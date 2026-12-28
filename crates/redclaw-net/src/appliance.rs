//! Appliance-fingerprint analysis.
//!
//! Pure: a banner / product string in, a `Vec<Finding>` out. No network.
//!
//! A matched fingerprint means a management interface for a known appliance
//! (router, switch, printer, camera, BMC, firewall) is reachable. That is a
//! real exposure but not an exploit, so it is [`PoE::Inspected`] /
//! [`Severity::Medium`] — a default-credential *hint*, never a claimed login.
//! An actual successful login is proven only by [`crate::cred`].

use crate::fp;
use redclaw_core::model::Finding;
use redclaw_core::{PoE, Severity};

/// Known appliance fingerprints: a lowercase needle to match in the banner or
/// product string, and a human label.
const FINGERPRINTS: &[(&str, &str)] = &[
    ("mikrotik", "MikroTik RouterOS"),
    ("routeros", "MikroTik RouterOS"),
    ("hikvision", "Hikvision camera/NVR"),
    ("dahua", "Dahua camera/NVR"),
    ("jetdirect", "HP JetDirect printer"),
    ("laserjet", "HP LaserJet printer"),
    ("ilo", "HPE iLO BMC"),
    ("idrac", "Dell iDRAC BMC"),
    ("lantronix", "Lantronix device server"),
    ("ubiquiti", "Ubiquiti device"),
    ("unifi", "Ubiquiti UniFi"),
    ("pfsense", "pfSense firewall"),
    ("fortigate", "Fortinet FortiGate"),
    ("fortios", "Fortinet FortiOS"),
    ("zyxel", "Zyxel device"),
    ("draytek", "DrayTek router"),
    ("vigor", "DrayTek Vigor router"),
    ("axis", "Axis camera"),
    ("cisco ios", "Cisco IOS device"),
    ("synology", "Synology NAS"),
    ("qnap", "QNAP NAS"),
    ("supermicro", "Supermicro BMC"),
];

/// Analyze an observed service's banner/product for an appliance fingerprint.
pub fn analyze_appliance(
    host: &str,
    port: u16,
    banner: Option<&str>,
    product: Option<&str>,
) -> Vec<Finding> {
    let hay = format!(
        "{} {}",
        banner.unwrap_or_default(),
        product.unwrap_or_default()
    )
    .to_ascii_lowercase();
    if hay.trim().is_empty() {
        return Vec::new();
    }

    // First fingerprint wins — the labels are distinct enough that one match is
    // the right answer; we don't want duplicate findings for the same host:port.
    for (needle, label) in FINGERPRINTS {
        if hay.contains(needle) {
            return vec![
                Finding::new(
                    fp("appliance-exposed", host, port),
                    format!("exposed {label} management interface on {host}:{port}"),
                    "network",
                    PoE::Inspected,
                    Severity::Medium,
                )
                .with_detail(format!(
                    "{host}:{port} fingerprints as {label}. Appliance management interfaces exposed to an untrusted network are a common entry point (default credentials, known CVEs). Verify it must be reachable and that default credentials are changed."
                )),
            ];
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mikrotik_banner_flags_medium() {
        let f = analyze_appliance("203.0.113.9", 8291, Some("MikroTik RouterOS 6.49"), None);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].poe, PoE::Inspected);
        assert_eq!(f[0].severity, Severity::Medium);
        assert!(f[0].title.contains("MikroTik"));
    }

    #[test]
    fn product_field_also_matches() {
        let f = analyze_appliance("203.0.113.9", 443, None, Some("HPE iLO 5"));
        assert_eq!(f.len(), 1);
        assert!(f[0].title.contains("iLO"));
    }

    #[test]
    fn no_banner_no_finding() {
        assert!(analyze_appliance("203.0.113.9", 443, None, None).is_empty());
    }

    #[test]
    fn unknown_banner_no_finding() {
        assert!(analyze_appliance("203.0.113.9", 80, Some("nginx/1.25"), None).is_empty());
    }

    #[test]
    fn single_finding_per_host_port() {
        // A banner that contains two needles still yields one finding.
        let f = analyze_appliance("203.0.113.9", 443, Some("MikroTik RouterOS / UniFi"), None);
        assert_eq!(f.len(), 1);
    }
}
