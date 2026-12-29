//! redclaw-net — network & appliance checks (Phase 3).
//!
//! **The engine opens no socket itself** — identical contract to `redclaw-dast`.
//! The CLI's `net-target` build injects a [`NetProbe`] (shelling to nmap/masscan)
//! and, only when explicitly attested, a [`cred::CredProbe`]. This crate decides
//! *what* to scan ([`plan_port_scan`]) and *whether what came back proves a
//! weakness* ([`services::analyze_services`], [`appliance::analyze_appliance`],
//! [`cred::analyze_cred_result`]). Every analyzer is pure, so the whole decision
//! surface is unit-testable with recorded output and no network.
//!
//! Detection is deliberately conservative — RedClaw's edge is a low
//! false-positive rate, so severity is earned by proof, not by a port being open:
//!
//! - An **open admin port** is [`PoE::Observed`] → capped at [`Severity::Low`]:
//!   a surface was *observed*, nothing exploited.
//! - **Unauthenticated access** confirmed by a probe (Redis `PING`→`PONG`, Mongo
//!   `listDatabases`, an open Docker API) is [`PoE::Reproduced`] → up to
//!   [`Severity::High`]: a real weakness reproduced, no credentials guessed.
//! - A **successful default-credential login** (only ever against a
//!   declared-owned host, only when `cred_probe` is attested) is [`PoE::Proven`]
//!   → [`Severity::Critical`].
//! - **TLS posture** (obsolete protocol, expired/expiring cert) is inspected, not
//!   exploited → [`PoE::Inspected`]/[`PoE::Observed`].
//!
//! Scope is defense-in-depth: [`plan_port_scan`] only ever emits tasks built from
//! the signed `cidrs`, and [`scope_contains_ip`] lets analyzers drop any host a
//! probe returned that is not inside the signed scope.
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use std::net::Ipv4Addr;

pub mod appliance;
pub mod cred;
pub mod services;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("network probe failed for {target}: {source}")]
    Probe {
        target: String,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("scope error: {0}")]
    Scope(String),
}

/// Progress sink (mirrors `redclaw_dast::DastProgress`).
pub trait NetProgress {
    fn step(&self, message: &str);
}

/// A no-op progress sink.
pub struct NoProgress;
impl NetProgress for NoProgress {
    fn step(&self, _message: &str) {}
}

/// How hard the sweep probes. `Aggressive` is deliberately absent — the vault
/// rejects it and the engine has no variant for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Intensity {
    Safe,
    Standard,
}

/// The signed, bounded network scope. Mirrors the `scope.net` block; the vault
/// validates and signs it, and the VM egress firewall is programmed from the
/// same `cidrs`.
#[derive(Clone, Debug)]
pub struct NetScope {
    /// Explicit CIDRs. Never `0.0.0.0/0`; RFC1918 only on an attested `internal`
    /// engagement. Validated in the vault (`net_scope_error`).
    pub cidrs: Vec<String>,
    /// Explicit port list (already parsed + capped).
    pub ports: Vec<u16>,
    /// Hard packets-per-second cap handed to masscan/nmap `--max-rate`.
    pub rate_pps: u32,
    pub intensity: Intensity,
    pub appliance_checks: bool,
    /// Default-credential probing — only honoured when *also* attested; the
    /// engine still requires a `CredProbe` and a declared-owned host list.
    pub cred_probe: bool,
}

/// One unit of work for the injected probe. `target` is a CIDR or host from the
/// signed scope; the CLI's masscan/nmap handles range expansion. The engine
/// never expands a range to individual hosts itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanTask {
    pub target: String,
    pub ports: Vec<u16>,
    pub rate_pps: u32,
}

/// What a probe saw for one host that answered.
#[derive(Clone, Debug, Default)]
pub struct Observed {
    /// The IP that answered (used for the scope-containment guard).
    pub host: String,
    pub ports: Vec<ObservedPort>,
}

#[derive(Clone, Debug)]
pub struct ObservedPort {
    pub port: u16,
    /// "tcp" / "udp".
    pub transport: String,
    /// nmap-style service name, when identified ("ssh", "redis", …).
    pub service: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub banner: Option<String>,
    pub tls: Option<TlsPosture>,
    /// `Some(true)` only when a probe confirmed the service answered with **no**
    /// auth challenge (Redis `PING`, Mongo `listDatabases`, open Docker API).
    /// `None` means not checked — never guessed.
    pub unauth_access: Option<bool>,
}

#[derive(Clone, Debug)]
pub struct TlsPosture {
    /// e.g. "TLS 1.3", "TLS 1.2", "TLS 1.0", "SSL 3.0".
    pub protocol: String,
    /// Days until the leaf cert expires (negative = already expired).
    pub cert_expires_in_days: Option<i64>,
}

/// An injected network scanner. The CLI implements it (a TCP-connect probe
/// built in, nmap/masscan behind the `net-target` feature); the core carries no
/// scanner. One task targets a CIDR, so a probe returns every host that
/// answered — the orchestrator scope-checks each before using it.
pub trait NetProbe {
    #[allow(async_fn_in_trait)]
    async fn scan(&self, task: &ScanTask) -> Result<Vec<Observed>, NetError>;
}

/// Parse a port spec ("22,80,443,8000-8010") into a sorted, deduped, capped list.
/// Returns an error string on a malformed entry or when the count exceeds `max`.
pub fn parse_ports(spec: &str, max: usize) -> Result<Vec<u16>, String> {
    let mut out: Vec<u16> = Vec::new();
    for tok in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((a, b)) = tok.split_once('-') {
            let lo: u16 = a
                .trim()
                .parse()
                .map_err(|_| format!("bad port range {tok}"))?;
            let hi: u16 = b
                .trim()
                .parse()
                .map_err(|_| format!("bad port range {tok}"))?;
            if lo == 0 || hi == 0 || lo > hi {
                return Err(format!("bad port range {tok}"));
            }
            for p in lo..=hi {
                out.push(p);
            }
        } else {
            let p: u16 = tok.parse().map_err(|_| format!("bad port {tok}"))?;
            if p == 0 {
                return Err("port 0 is not allowed".into());
            }
            out.push(p);
        }
        if out.len() > max {
            return Err(format!("too many ports (> {max})"));
        }
    }
    if out.is_empty() {
        return Err("no ports specified".into());
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Plan the sweep: one [`ScanTask`] per CIDR, every task carrying the full port
/// list and the rate cap. Built only from `scope.cidrs`, so by construction no
/// task targets anything outside the signed scope.
pub fn plan_port_scan(scope: &NetScope) -> Vec<ScanTask> {
    scope
        .cidrs
        .iter()
        .map(|c| ScanTask {
            target: c.clone(),
            ports: scope.ports.clone(),
            rate_pps: scope.rate_pps,
        })
        .collect()
}

fn parse_cidr_v4(cidr: &str) -> Option<(u32, u32)> {
    let (ip, bits) = match cidr.split_once('/') {
        Some((i, b)) => (i, b.trim().parse::<u8>().ok()?),
        None => (cidr, 32u8),
    };
    if bits > 32 {
        return None;
    }
    let addr: Ipv4Addr = ip.trim().parse().ok()?;
    let base = u32::from(addr);
    let mask = if bits == 0 {
        0
    } else {
        u32::MAX << (32 - bits)
    };
    Some((base & mask, mask))
}

/// Is `ip` inside any of the scope's (IPv4) CIDRs? Used as a defense-in-depth
/// guard: an analyzer drops any observed host that is not in the signed scope,
/// in case a probe returns stray data. IPv6 answers are conservatively rejected
/// (the beta is IPv4 public-CIDR only).
pub fn scope_contains_ip(scope: &NetScope, ip: &str) -> bool {
    let Ok(addr) = ip.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let v = u32::from(addr);
    scope.cidrs.iter().any(|c| match parse_cidr_v4(c) {
        Some((base, mask)) => (v & mask) == base,
        None => false,
    })
}

/// Fingerprint a finding on (check, host, port) — stable across runs, so a
/// verdict carries forward and query-noise doesn't fork it.
pub(crate) fn fp(check: &str, host: &str, port: u16) -> String {
    let mut h = Sha256::new();
    h.update(b"net|");
    h.update(check.as_bytes());
    h.update(b"|");
    h.update(host.to_ascii_lowercase().as_bytes());
    h.update(b"|");
    h.update(port.to_string().as_bytes());
    hex::encode(h.finalize())
}

/// Run the non-credentialed network pentest: scan each planned task and analyze
/// every answering host. Credentialed probing is a separate, attested path
/// (`cred::run_cred_probes`). Returns all findings.
pub async fn run_net_pentest<P: NetProbe>(
    probe: &P,
    scope: &NetScope,
    progress: &dyn NetProgress,
) -> Result<Vec<redclaw_core::model::Finding>, NetError> {
    let mut out = Vec::new();
    for task in plan_port_scan(scope) {
        progress.step(&format!(
            "net: scanning {} ({} ports @ {} pps)",
            task.target,
            task.ports.len(),
            task.rate_pps
        ));
        for observed in probe.scan(&task).await? {
            // Defense in depth: ignore any host the probe returned that is not in
            // the signed scope.
            if !scope_contains_ip(scope, &observed.host) {
                progress.step(&format!(
                    "net: dropped out-of-scope host {} returned by probe",
                    observed.host
                ));
                continue;
            }
            out.extend(services::analyze_services(&observed));
            if scope.appliance_checks {
                for p in &observed.ports {
                    out.extend(appliance::analyze_appliance(
                        &observed.host,
                        p.port,
                        p.banner.as_deref(),
                        p.product.as_deref(),
                    ));
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ports_ranges_dedup_cap() {
        assert_eq!(parse_ports("22, 80,443", 100).unwrap(), vec![22, 80, 443]);
        assert_eq!(parse_ports("80-82,81", 100).unwrap(), vec![80, 81, 82]);
        assert!(parse_ports("0", 100).is_err());
        assert!(parse_ports("1-5", 3).is_err());
        assert!(parse_ports("", 100).is_err());
        assert!(parse_ports("nope", 100).is_err());
    }

    #[test]
    fn scope_containment_v4() {
        let scope = NetScope {
            cidrs: vec!["203.0.113.0/28".into()],
            ports: vec![22],
            rate_pps: 200,
            intensity: Intensity::Safe,
            appliance_checks: false,
            cred_probe: false,
        };
        assert!(scope_contains_ip(&scope, "203.0.113.5"));
        assert!(!scope_contains_ip(&scope, "203.0.113.20")); // outside /28
        assert!(!scope_contains_ip(&scope, "198.51.100.1"));
        assert!(!scope_contains_ip(&scope, "not-an-ip"));
        assert!(!scope_contains_ip(&scope, "::1")); // v6 rejected in beta
    }

    #[test]
    fn plan_is_one_task_per_cidr_in_scope() {
        let scope = NetScope {
            cidrs: vec!["203.0.113.0/28".into(), "198.51.100.0/30".into()],
            ports: vec![22, 443],
            rate_pps: 150,
            intensity: Intensity::Safe,
            appliance_checks: false,
            cred_probe: false,
        };
        let tasks = plan_port_scan(&scope);
        assert_eq!(tasks.len(), 2);
        assert!(
            tasks
                .iter()
                .all(|t| t.ports == vec![22, 443] && t.rate_pps == 150)
        );
        assert_eq!(tasks[0].target, "203.0.113.0/28");
    }

    // Over-the-wire dogfood: a fake probe stands in for nmap/masscan and returns
    // a canned Observed. Proves NetProbe -> analyzers -> findings with no real
    // network, the same method as the Phase 1-2 integration tests.
    struct FakeProbe;
    impl NetProbe for FakeProbe {
        async fn scan(&self, task: &ScanTask) -> Result<Vec<Observed>, NetError> {
            assert_eq!(task.target, "203.0.113.0/28");
            Ok(vec![Observed {
                host: "203.0.113.7".into(),
                ports: vec![
                    ObservedPort {
                        port: 6379,
                        transport: "tcp".into(),
                        service: Some("redis".into()),
                        product: None,
                        version: None,
                        banner: None,
                        tls: None,
                        unauth_access: Some(true), // Redis answered PING with no auth
                    },
                    ObservedPort {
                        port: 443,
                        transport: "tcp".into(),
                        service: Some("https".into()),
                        product: None,
                        version: None,
                        banner: None,
                        tls: Some(TlsPosture {
                            protocol: "TLS 1.0".into(),
                            cert_expires_in_days: Some(-3),
                        }),
                        unauth_access: None,
                    },
                ],
            }])
        }
    }

    #[tokio::test]
    async fn dogfood_fake_probe_flags_unauth_redis_and_weak_tls() {
        use redclaw_core::{PoE, Severity};
        let scope = NetScope {
            cidrs: vec!["203.0.113.0/28".into()],
            ports: vec![6379, 443],
            rate_pps: 200,
            intensity: Intensity::Safe,
            appliance_checks: false,
            cred_probe: false,
        };
        let findings = run_net_pentest(&FakeProbe, &scope, &NoProgress)
            .await
            .unwrap();

        // Unauthenticated Redis -> Reproduced / High.
        let redis = findings
            .iter()
            .find(|f| f.title.contains("nauthenticated") && f.title.contains("redis"))
            .expect("unauth redis finding");
        assert_eq!(redis.poe, PoE::Reproduced);
        assert_eq!(redis.severity, Severity::High);

        // Obsolete TLS + expired cert on 443 -> Inspected / Medium each.
        assert!(findings.iter().any(|f| f.title.contains("obsolete TLS")));
        assert!(findings.iter().any(|f| f.title.contains("expired")));
    }

    #[tokio::test]
    async fn out_of_scope_host_is_dropped() {
        struct StrayProbe;
        impl NetProbe for StrayProbe {
            async fn scan(&self, _t: &ScanTask) -> Result<Vec<Observed>, NetError> {
                Ok(vec![Observed {
                    host: "8.8.8.8".into(), // not in scope
                    ports: vec![ObservedPort {
                        port: 22,
                        transport: "tcp".into(),
                        service: Some("ssh".into()),
                        product: None,
                        version: None,
                        banner: None,
                        tls: None,
                        unauth_access: None,
                    }],
                }])
            }
        }
        let scope = NetScope {
            cidrs: vec!["203.0.113.0/28".into()],
            ports: vec![22],
            rate_pps: 200,
            intensity: Intensity::Safe,
            appliance_checks: false,
            cred_probe: false,
        };
        let findings = run_net_pentest(&StrayProbe, &scope, &NoProgress)
            .await
            .unwrap();
        assert!(
            findings.is_empty(),
            "stray out-of-scope host must yield nothing"
        );
    }
}
