//! Service-exposure and TLS-posture analysis.
//!
//! Pure: an [`Observed`] host in, a `Vec<Finding>` out. No network.
//!
//! Severity discipline (see the crate docs): an open admin port is
//! [`PoE::Observed`] (capped [`Severity::Low`]); confirmed unauthenticated access
//! is [`PoE::Reproduced`] (up to [`Severity::High`]); TLS posture is
//! [`PoE::Inspected`].

use crate::{Observed, ObservedPort, fp};
use redclaw_core::model::Finding;
use redclaw_core::{PoE, Severity};

/// A port whose exposure to an untrusted network is notable, with a
/// human-readable service label and whether the protocol is cleartext.
struct Sensitive {
    service: &'static str,
    label: &'static str,
    cleartext: bool,
}

/// Well-known administrative / data-plane services that should rarely face an
/// untrusted network. Not exhaustive — a conservative, high-signal set.
fn sensitive_service(port: u16) -> Option<Sensitive> {
    let s = |service, label, cleartext| {
        Some(Sensitive {
            service,
            label,
            cleartext,
        })
    };
    match port {
        21 => s("ftp", "FTP", true),
        23 => s("telnet", "Telnet", true),
        22 => s("ssh", "SSH", false),
        135 => s("msrpc", "MS-RPC", false),
        139 => s("netbios-ssn", "NetBIOS", false),
        445 => s("smb", "SMB/CIFS", false),
        161 => s("snmp", "SNMP", true),
        623 => s("ipmi", "IPMI/BMC", false),
        1433 => s("mssql", "Microsoft SQL Server", false),
        1521 => s("oracle", "Oracle DB", false),
        2049 => s("nfs", "NFS", false),
        2375 => s("docker", "Docker Engine API (unencrypted)", true),
        2379 => s("etcd", "etcd", false),
        3306 => s("mysql", "MySQL", false),
        3389 => s("rdp", "RDP", false),
        5432 => s("postgresql", "PostgreSQL", false),
        5900 => s("vnc", "VNC", false),
        5984 => s("couchdb", "CouchDB", false),
        6379 => s("redis", "Redis", false),
        9200 | 9300 => s("elasticsearch", "Elasticsearch", false),
        11211 => s("memcached", "memcached", false),
        27017 | 27018 => s("mongodb", "MongoDB", false),
        _ => None,
    }
}

fn service_name<'a>(p: &'a ObservedPort, fallback: &'a str) -> &'a str {
    p.service.as_deref().unwrap_or(fallback)
}

/// Map a TLS protocol label to a comparable rank (higher = newer). Unknown
/// labels return `None` so we never flag what we can't read.
fn tls_rank(proto: &str) -> Option<u8> {
    let p = proto.to_ascii_uppercase();
    match p.replace(' ', "").as_str() {
        "TLS1.3" | "TLSV1.3" => Some(13),
        "TLS1.2" | "TLSV1.2" => Some(12),
        "TLS1.1" | "TLSV1.1" => Some(11),
        "TLS1.0" | "TLSV1.0" => Some(10),
        "SSL3.0" | "SSLV3" | "SSLV3.0" => Some(3),
        "SSL2.0" | "SSLV2" | "SSLV2.0" => Some(2),
        _ => None,
    }
}

/// Analyze one host's observed ports.
pub fn analyze_services(observed: &Observed) -> Vec<Finding> {
    let host = &observed.host;
    let mut out = Vec::new();

    for p in &observed.ports {
        if let Some(svc) = sensitive_service(p.port) {
            let name = service_name(p, svc.service);

            // Confirmed unauthenticated access -> Reproduced / High. This is the
            // high-value finding: a real weakness reproduced, nothing guessed.
            if p.unauth_access == Some(true) {
                let detail = format!(
                    "{}:{} — {} answered with no authentication challenge (unauthenticated access reproduced).{}",
                    host,
                    p.port,
                    svc.label,
                    p.banner
                        .as_deref()
                        .map(|b| format!(" Banner: {}", b.chars().take(160).collect::<String>()))
                        .unwrap_or_default()
                );
                out.push(
                    Finding::new(
                        fp("unauth-service", host, p.port),
                        format!("unauthenticated {name} reachable on {host}:{}", p.port),
                        "network",
                        PoE::Reproduced,
                        Severity::High,
                    )
                    .with_detail(detail),
                );
                continue; // the stronger finding supersedes the bare-exposure one
            }

            // Bare exposure -> Observed / Low (capped). Cleartext admin protocols
            // are called out in the detail but still Observed until proven.
            let detail = format!(
                "{}:{} — {} is reachable from the scanned network.{}{}",
                host,
                p.port,
                svc.label,
                if svc.cleartext {
                    " This is a cleartext protocol; credentials and data are exposed on the wire."
                } else {
                    ""
                },
                version_suffix(p),
            );
            // A cleartext admin protocol is weak by inspection (credentials and
            // data are sniffable), which legitimately supports Medium; a plain
            // exposed service is only an observed surface, capped at Low.
            let (poe, sev) = if svc.cleartext {
                (PoE::Inspected, Severity::Medium)
            } else {
                (PoE::Observed, Severity::Low)
            };
            out.push(
                Finding::new(
                    fp("exposed-service", host, p.port),
                    format!("exposed {name} service on {host}:{}", p.port),
                    "network",
                    poe,
                    sev,
                )
                .with_detail(detail),
            );
        }

        // TLS posture (independent of whether the port is "sensitive").
        if let Some(tls) = &p.tls {
            out.extend(analyze_tls(host, p.port, tls));
        }
    }

    out
}

fn version_suffix(p: &ObservedPort) -> String {
    match (&p.product, &p.version) {
        (Some(prod), Some(ver)) => format!(" Detected: {prod} {ver}."),
        (Some(prod), None) => format!(" Detected: {prod}."),
        _ => String::new(),
    }
}

fn analyze_tls(host: &str, port: u16, tls: &crate::TlsPosture) -> Vec<Finding> {
    let mut out = Vec::new();

    if let Some(rank) = tls_rank(&tls.protocol)
        && rank < 12
    {
        out.push(
            Finding::new(
                fp("tls-obsolete", host, port),
                format!("obsolete TLS ({}) on {host}:{port}", tls.protocol),
                "network",
                PoE::Inspected,
                Severity::Medium,
            )
            .with_detail(format!(
                "{host}:{port} negotiated {}, below the TLS 1.2 minimum. Downgrade and known-protocol attacks apply.",
                tls.protocol
            )),
        );
    }

    if let Some(days) = tls.cert_expires_in_days {
        if days < 0 {
            out.push(
                Finding::new(
                    fp("tls-cert-expired", host, port),
                    format!("expired TLS certificate on {host}:{port}"),
                    "network",
                    PoE::Inspected,
                    Severity::Medium,
                )
                .with_detail(format!(
                    "{host}:{port} presents a certificate that expired {} day(s) ago.",
                    -days
                )),
            );
        } else if days <= 14 {
            out.push(
                Finding::new(
                    fp("tls-cert-expiring", host, port),
                    format!("TLS certificate expiring soon on {host}:{port}"),
                    "network",
                    PoE::Observed,
                    Severity::Low,
                )
                .with_detail(format!(
                    "{host}:{port} certificate expires in {days} day(s)."
                )),
            );
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Observed, ObservedPort, TlsPosture};

    fn port(port: u16, service: &str, unauth: Option<bool>) -> ObservedPort {
        ObservedPort {
            port,
            transport: "tcp".into(),
            service: Some(service.into()),
            product: None,
            version: None,
            banner: None,
            tls: None,
            unauth_access: unauth,
        }
    }

    #[test]
    fn ssh_open_is_low_observed() {
        let obs = Observed {
            host: "203.0.113.5".into(),
            ports: vec![port(22, "ssh", None)],
        };
        let f = analyze_services(&obs);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].poe, PoE::Observed);
        assert_eq!(f[0].severity, Severity::Low);
        assert!(f[0].title.contains("exposed ssh"));
    }

    #[test]
    fn telnet_is_cleartext_medium() {
        let obs = Observed {
            host: "203.0.113.5".into(),
            ports: vec![port(23, "telnet", None)],
        };
        let f = analyze_services(&obs);
        assert_eq!(f[0].severity, Severity::Medium);
        assert!(f[0].detail.as_ref().unwrap().contains("cleartext"));
    }

    #[test]
    fn unauth_redis_is_high_reproduced_and_supersedes_exposure() {
        let obs = Observed {
            host: "203.0.113.5".into(),
            ports: vec![port(6379, "redis", Some(true))],
        };
        let f = analyze_services(&obs);
        assert_eq!(
            f.len(),
            1,
            "unauth finding supersedes the bare-exposure one"
        );
        assert_eq!(f[0].poe, PoE::Reproduced);
        assert_eq!(f[0].severity, Severity::High);
        assert!(f[0].title.contains("unauthenticated redis"));
    }

    #[test]
    fn open_redis_without_unauth_signal_is_only_low() {
        let obs = Observed {
            host: "203.0.113.5".into(),
            ports: vec![port(6379, "redis", None)], // not probed for auth
        };
        let f = analyze_services(&obs);
        assert_eq!(f[0].poe, PoE::Observed);
        assert_eq!(f[0].severity, Severity::Low);
    }

    #[test]
    fn obsolete_tls_and_expired_cert() {
        let mut p = port(443, "https", None);
        p.tls = Some(TlsPosture {
            protocol: "TLS 1.0".into(),
            cert_expires_in_days: Some(-5),
        });
        let obs = Observed {
            host: "203.0.113.5".into(),
            ports: vec![p],
        };
        let f = analyze_services(&obs);
        assert!(
            f.iter()
                .any(|x| x.title.contains("obsolete TLS") && x.severity == Severity::Medium)
        );
        assert!(
            f.iter()
                .any(|x| x.title.contains("expired") && x.severity == Severity::Medium)
        );
    }

    #[test]
    fn modern_tls_is_silent() {
        let mut p = port(443, "https", None);
        p.tls = Some(TlsPosture {
            protocol: "TLS 1.3".into(),
            cert_expires_in_days: Some(200),
        });
        let obs = Observed {
            host: "203.0.113.5".into(),
            ports: vec![p],
        };
        // 443 is not in the sensitive set, and TLS 1.3 + healthy cert -> nothing.
        assert!(analyze_services(&obs).is_empty());
    }

    #[test]
    fn unknown_tls_label_is_not_flagged() {
        assert_eq!(tls_rank("quantum-tls"), None);
    }
}
