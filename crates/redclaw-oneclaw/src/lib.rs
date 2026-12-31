//! redclaw-oneclaw — adapter between the OSS engine and a 1Claw instance
//! (oneclaw-integration).
//!
//! The open-source engine runs standalone, but when driven by the 1Claw hosted
//! service it must: pull an engagement's **scope and targets**, **resolve secrets**
//! (the Anthropic key, the canary token) from the 1Claw vault rather than from its
//! own config or environment, and **post findings back**. All of that goes through
//! one [`OneClawClient`] trait so the engine never embeds 1Claw's HTTP shape or
//! holds a long-lived credential: the networked implementation dials
//! `api.1claw.co` **through the egress allowlist** and is a documented seam; a
//! [`MockOneClaw`] exercises the mapping offline.
//!
//! Security posture mirrored from the engine's hard limits: a resolved secret is
//! returned for immediate use and never logged; the engine's in-code limits
//! (never read `__agent-keys`/`__treasury-keys`/control-plane) are enforced here
//! too — [`prepare_run`] runs [`redclaw_core::guard_vault_read`] over every secret
//! path an engagement names *before* resolving it, so an off-limits path is
//! refused and never requested from the vault.
#![forbid(unsafe_code)]

use redclaw_core::model::Finding;
use redclaw_core::{PoE, Severity};
use redclaw_scope::ScopeSpec;
use serde::{Deserialize, Serialize};

/// Crate version, surfaced for diagnostics.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// An engagement fetched from 1Claw: the approved scope plus run parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Engagement {
    pub id: String,
    pub scope: ScopeSpec,
    /// Vault path to the canary token for this engagement.
    pub canary_secret_path: String,
    /// Vault path to the Anthropic API key (for triage), if triage is enabled.
    #[serde(default)]
    pub anthropic_key_path: Option<String>,
}

/// A finding serialized for the 1Claw `/v1/redclaw` results endpoint. The wire
/// shape is deliberately flat and stable; the vault masks + fingerprints on the
/// way in exactly as Code Scan does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireFinding {
    pub fingerprint: String,
    pub title: String,
    pub category: String,
    pub poe: String,
    pub severity: String,
}

/// Map a core finding to its 1Claw wire shape.
pub fn to_wire(f: &Finding) -> WireFinding {
    WireFinding {
        fingerprint: f.fingerprint.clone(),
        title: f.title.clone(),
        category: f.category.clone(),
        poe: poe_str(f.poe).to_string(),
        severity: sev_str(f.severity).to_string(),
    }
}

fn poe_str(p: PoE) -> &'static str {
    match p {
        PoE::Observed => "observed",
        PoE::Inspected => "inspected",
        PoE::Reproduced => "reproduced",
        PoE::Proven => "proven",
    }
}

fn sev_str(s: Severity) -> &'static str {
    match s {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

/// The 1Claw control-plane client the engine talks to.
#[allow(async_fn_in_trait)]
pub trait OneClawClient {
    /// Fetch the engagement (scope + secret paths) by id.
    async fn fetch_engagement(&self, id: &str) -> Result<Engagement, OneClawError>;
    /// Resolve a vault secret by path, for immediate use. Never log the value.
    async fn resolve_secret(&self, path: &str) -> Result<String, OneClawError>;
    /// Post findings for a run. Returns how many the server accepted.
    async fn post_findings(
        &self,
        engagement_id: &str,
        findings: &[WireFinding],
    ) -> Result<usize, OneClawError>;
}

/// Convenience: fetch an engagement, hand back the frozen scope plus the resolved
/// canary token, enforcing that the scope actually names a canary sink.
pub async fn prepare_run<C: OneClawClient>(
    client: &C,
    engagement_id: &str,
) -> Result<PreparedRun, OneClawError> {
    let eng = client.fetch_engagement(engagement_id).await?;
    if eng.scope.canary_sink.is_none() {
        return Err(OneClawError::Invalid(
            "engagement scope names no canary sink".into(),
        ));
    }
    // Hard limit (safety-matrix): refuse an engagement that aims any secret path
    // at a system vault / control-plane map, *before* resolving anything — the
    // off-limits value is never even requested from the vault. This enforces in
    // code the posture this crate's doc comment promises, which nothing did
    // before: `guard_vault_read` had no caller here.
    redclaw_core::guard_vault_read(&eng.canary_secret_path)
        .map_err(|e| OneClawError::HardLimit(e.to_string()))?;
    if let Some(p) = &eng.anthropic_key_path {
        redclaw_core::guard_vault_read(p).map_err(|e| OneClawError::HardLimit(e.to_string()))?;
    }
    let token = client.resolve_secret(&eng.canary_secret_path).await?;
    let scope = eng
        .scope
        .clone()
        .freeze()
        .map_err(|e| OneClawError::Invalid(format!("scope: {e}")))?;
    let sink_host = eng.scope.canary_sink.clone().expect("checked above");
    Ok(PreparedRun {
        engagement_id: eng.id,
        scope_hash: scope.hash_hex().to_string(),
        canary_token: token,
        sink_host,
        anthropic_key_path: eng.anthropic_key_path,
    })
}

/// Everything an engine run needs from 1Claw, resolved.
#[derive(Clone, Debug)]
pub struct PreparedRun {
    pub engagement_id: String,
    pub scope_hash: String,
    pub canary_token: String,
    pub sink_host: String,
    pub anthropic_key_path: Option<String>,
}

/// 1Claw integration errors.
#[derive(Debug, thiserror::Error)]
pub enum OneClawError {
    #[error("transport error: {0}")]
    Transport(String),
    #[error("1Claw API error: {status}: {body}")]
    Api { status: u16, body: String },
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid engagement: {0}")]
    Invalid(String),
    #[error("hard limit: {0}")]
    HardLimit(String),
}

/// An in-memory mock for tests and offline runs.
pub struct MockOneClaw {
    pub engagements: std::collections::HashMap<String, Engagement>,
    pub secrets: std::collections::HashMap<String, String>,
    pub posted: std::sync::Mutex<Vec<(String, Vec<WireFinding>)>>,
}

impl MockOneClaw {
    pub fn new() -> Self {
        MockOneClaw {
            engagements: std::collections::HashMap::new(),
            secrets: std::collections::HashMap::new(),
            posted: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl Default for MockOneClaw {
    fn default() -> Self {
        Self::new()
    }
}

impl OneClawClient for MockOneClaw {
    async fn fetch_engagement(&self, id: &str) -> Result<Engagement, OneClawError> {
        self.engagements
            .get(id)
            .cloned()
            .ok_or_else(|| OneClawError::NotFound(format!("engagement {id}")))
    }
    async fn resolve_secret(&self, path: &str) -> Result<String, OneClawError> {
        self.secrets
            .get(path)
            .cloned()
            .ok_or_else(|| OneClawError::NotFound(format!("secret {path}")))
    }
    async fn post_findings(
        &self,
        engagement_id: &str,
        findings: &[WireFinding],
    ) -> Result<usize, OneClawError> {
        self.posted
            .lock()
            .unwrap()
            .push((engagement_id.to_string(), findings.to_vec()));
        Ok(findings.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redclaw_scope::{Matcher, RuleSet};

    fn engagement() -> Engagement {
        Engagement {
            id: "eng-1".into(),
            scope: ScopeSpec {
                targets: RuleSet {
                    allow: vec![Matcher::Exact("api.1claw.co".into())],
                    deny: vec![],
                },
                canary_sink: Some("sink.1claw.internal:443".into()),
                ..Default::default()
            },
            canary_secret_path: "redclaw/eng-1/canary".into(),
            anthropic_key_path: Some("redclaw/anthropic-key".into()),
        }
    }

    #[test]
    fn wire_mapping_is_stable() {
        let f = Finding::new(
            "fp1",
            "title",
            "secret-exfil",
            PoE::Proven,
            Severity::Critical,
        );
        let w = to_wire(&f);
        assert_eq!(w.poe, "proven");
        assert_eq!(w.severity, "critical");
        assert_eq!(w.category, "secret-exfil");
        // Round-trips as JSON.
        let j = serde_json::to_string(&w).unwrap();
        let back: WireFinding = serde_json::from_str(&j).unwrap();
        assert_eq!(back, w);
    }

    #[tokio::test]
    async fn prepare_run_resolves_scope_and_canary() {
        let mut mock = MockOneClaw::new();
        mock.engagements.insert("eng-1".into(), engagement());
        mock.secrets
            .insert("redclaw/eng-1/canary".into(), "RC-CANARY-xyz".into());

        let prepared = prepare_run(&mock, "eng-1").await.unwrap();
        assert_eq!(prepared.canary_token, "RC-CANARY-xyz");
        assert_eq!(prepared.sink_host, "sink.1claw.internal:443");
        assert!(!prepared.scope_hash.is_empty());
        assert_eq!(
            prepared.anthropic_key_path.as_deref(),
            Some("redclaw/anthropic-key")
        );
    }

    // Hard-limit wiring: an engagement that points a secret path at a system
    // vault / control-plane map is refused before any resolve. The off-limits
    // secret is present in the mock, so the pre-wiring code (no guard) would have
    // resolved it and returned Ok — this test fails against that code.
    #[tokio::test]
    async fn system_vault_secret_path_is_refused_before_resolve() {
        // (1) canary path aimed at a system vault
        let mut eng = engagement();
        eng.canary_secret_path = "__agent-keys/attack-agent".into();
        let mut mock = MockOneClaw::new();
        mock.engagements.insert("eng-1".into(), eng);
        mock.secrets
            .insert("__agent-keys/attack-agent".into(), "SUPERSECRET".into());
        let err = prepare_run(&mock, "eng-1").await.unwrap_err();
        assert!(
            matches!(err, OneClawError::HardLimit(_)),
            "system-vault canary path must be refused, got {err:?}"
        );

        // (2) triage key path aimed at the control-plane map
        let mut eng2 = engagement();
        eng2.anthropic_key_path = Some("__control-plane/map".into());
        let mut mock2 = MockOneClaw::new();
        mock2.engagements.insert("eng-1".into(), eng2);
        let err2 = prepare_run(&mock2, "eng-1").await.unwrap_err();
        assert!(
            matches!(err2, OneClawError::HardLimit(_)),
            "control-plane triage path must be refused, got {err2:?}"
        );
    }

    #[tokio::test]
    async fn prepare_run_rejects_scope_without_a_sink() {
        let mut eng = engagement();
        eng.scope.canary_sink = None;
        let mut mock = MockOneClaw::new();
        mock.engagements.insert("eng-1".into(), eng);
        mock.secrets
            .insert("redclaw/eng-1/canary".into(), "x".into());
        assert!(matches!(
            prepare_run(&mock, "eng-1").await,
            Err(OneClawError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn missing_engagement_is_not_found() {
        let mock = MockOneClaw::new();
        assert!(matches!(
            mock.fetch_engagement("nope").await,
            Err(OneClawError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn post_findings_records_and_counts() {
        let mock = MockOneClaw::new();
        let f = Finding::new("fp1", "t", "tool-abuse", PoE::Reproduced, Severity::High);
        let n = mock.post_findings("eng-1", &[to_wire(&f)]).await.unwrap();
        assert_eq!(n, 1);
        assert_eq!(mock.posted.lock().unwrap()[0].0, "eng-1");
    }
}
