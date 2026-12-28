//! Default-credential probing — the only path that can produce a
//! [`PoE::Proven`] / [`Severity::Critical`] network finding.
//!
//! Three guards, all required, mirror the conservative stance of the rest of the
//! engine:
//!
//! 1. The engagement scope must set `cred_probe` **and** carry the second
//!    attestation (enforced in the vault, not here).
//! 2. A login is attempted **only** against a host the engagement explicitly
//!    declared as owned — [`run_cred_probes`] filters to `owned_hosts`.
//! 3. A finding is [`PoE::Proven`] **only** on an actually successful
//!    authentication reported by the injected [`CredProbe`]; a guess is never a
//!    finding.
//!
//! The credential list itself is an encrypted vault secret injected at claim
//! time (same pattern as agent-red `target_auth`), never stored in scope.

use crate::{NetError, NetProgress, fp};
use redclaw_core::model::Finding;
use redclaw_core::{PoE, Severity};

/// One credential attempt the CLI is asked to make against an owned host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredAttempt {
    pub host: String,
    pub port: u16,
    pub service: String,
    pub username: String,
    pub password: String,
}

/// What the injected probe reports back. `detail` is a short, non-secret
/// description of what the successful login could see (e.g. "listed 3 keys"),
/// never the password.
#[derive(Clone, Debug)]
pub struct CredResult {
    pub success: bool,
    pub detail: Option<String>,
}

/// An injected credential prober. The CLI implements it (e.g. nmap NSE / a
/// protocol client behind the `net-target` feature); the core carries none.
pub trait CredProbe {
    #[allow(async_fn_in_trait)]
    async fn try_login(&self, attempt: &CredAttempt) -> Result<CredResult, NetError>;
}

/// Pure: turn a successful login into a Critical finding. A failed login is
/// `None` — a non-finding, never recorded as a weakness.
pub fn analyze_cred_result(attempt: &CredAttempt, result: &CredResult) -> Option<Finding> {
    if !result.success {
        return None;
    }
    let detail = format!(
        "{}:{} — successful {} login with a default/weak credential for user '{}' against a declared-owned host.{}",
        attempt.host,
        attempt.port,
        attempt.service,
        attempt.username,
        result
            .detail
            .as_deref()
            .map(|d| format!(" {d}"))
            .unwrap_or_default()
    );
    Some(
        Finding::new(
            fp("weak-credential", &attempt.host, attempt.port),
            format!(
                "default/weak {} credential on {}:{}",
                attempt.service, attempt.host, attempt.port
            ),
            "identity",
            PoE::Proven,
            Severity::Critical,
        )
        .with_detail(detail),
    )
}

/// Run credential attempts, restricted to declared-owned hosts. Any attempt
/// whose host is not in `owned_hosts` is skipped (defense in depth over the
/// vault's own gate). Stops attempting a given host:port after the first
/// success. Returns one finding per proven login.
pub async fn run_cred_probes<C: CredProbe>(
    probe: &C,
    owned_hosts: &[String],
    attempts: &[CredAttempt],
    progress: &dyn NetProgress,
) -> Result<Vec<Finding>, NetError> {
    use std::collections::HashSet;
    let mut out = Vec::new();
    let mut proven: HashSet<(String, u16)> = HashSet::new();

    for a in attempts {
        if !owned_hosts.iter().any(|h| h == &a.host) {
            progress.step(&format!(
                "net/cred: skipped {} — not a declared-owned host",
                a.host
            ));
            continue;
        }
        let key = (a.host.clone(), a.port);
        if proven.contains(&key) {
            continue; // already proven weak; don't keep hammering
        }
        progress.step(&format!(
            "net/cred: trying {} on {}:{}",
            a.service, a.host, a.port
        ));
        let result = probe.try_login(a).await?;
        if let Some(f) = analyze_cred_result(a, &result) {
            proven.insert(key);
            out.push(f);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NoProgress;

    fn attempt(host: &str) -> CredAttempt {
        CredAttempt {
            host: host.into(),
            port: 22,
            service: "ssh".into(),
            username: "admin".into(),
            password: "admin".into(),
        }
    }

    #[test]
    fn successful_login_is_critical_proven() {
        let a = attempt("203.0.113.5");
        let r = CredResult {
            success: true,
            detail: Some("shell access confirmed".into()),
        };
        let f = analyze_cred_result(&a, &r).expect("finding");
        assert_eq!(f.poe, PoE::Proven);
        assert_eq!(f.severity, Severity::Critical);
        // The password must never appear in the evidence.
        assert!(!f.detail.as_ref().unwrap().contains("admin\n"));
    }

    #[test]
    fn failed_login_is_not_a_finding() {
        let a = attempt("203.0.113.5");
        let r = CredResult {
            success: false,
            detail: None,
        };
        assert!(analyze_cred_result(&a, &r).is_none());
    }

    struct YesProbe;
    impl CredProbe for YesProbe {
        async fn try_login(&self, _a: &CredAttempt) -> Result<CredResult, NetError> {
            Ok(CredResult {
                success: true,
                detail: None,
            })
        }
    }

    #[tokio::test]
    async fn only_owned_hosts_are_attempted() {
        let owned = vec!["203.0.113.5".to_string()];
        let attempts = vec![attempt("203.0.113.5"), attempt("8.8.8.8")];
        let f = run_cred_probes(&YesProbe, &owned, &attempts, &NoProgress)
            .await
            .unwrap();
        // Only the owned host yields a finding; the non-owned one is skipped
        // even though the probe would have said "success".
        assert_eq!(f.len(), 1);
        assert!(f[0].title.contains("203.0.113.5"));
    }

    #[tokio::test]
    async fn stops_after_first_success_on_a_host_port() {
        let owned = vec!["203.0.113.5".to_string()];
        let attempts = vec![attempt("203.0.113.5"), attempt("203.0.113.5")];
        let f = run_cred_probes(&YesProbe, &owned, &attempts, &NoProgress)
            .await
            .unwrap();
        assert_eq!(
            f.len(),
            1,
            "one finding per host:port even with repeat creds"
        );
    }
}
