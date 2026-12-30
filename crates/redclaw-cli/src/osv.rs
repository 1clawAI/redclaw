//! OSV.dev client: the DAST engine's [`VulnLookup`] backed by the public OSV
//! query API (<https://api.osv.dev/v1/query>), consulted at scan time.
//!
//! The parsing and ecosystem-mapping logic is pure and lives outside the HTTP
//! path so it is unit-tested with captured responses and no network. The
//! reqwest-backed client is gated behind the `http-target` feature, matching the
//! rest of the CLI's network surface.

use redclaw_dast::KnownVuln;

/// Map a detected product to its OSV `(ecosystem, package name)`, but only where
/// OSV indexes it with confidence. Front-end libraries live in npm. Returns
/// `None` for products OSV does not track cleanly (most web-server banners), so
/// we never send a query that could only mislead.
#[cfg_attr(not(feature = "http-target"), allow(dead_code))]
pub fn osv_package(name: &str) -> Option<(&'static str, String)> {
    const NPM: &[&str] = &[
        "jquery",
        "angular",
        "react",
        "react-dom",
        "vue",
        "lodash",
        "underscore",
        "backbone",
        "moment",
        "d3",
        "bootstrap",
        "handlebars",
        "knockout",
        "ember",
        "dojo",
    ];
    if NPM.contains(&name) {
        return Some(("npm", name.to_string()));
    }
    None
}

/// Parse an OSV `/v1/query` response into our [`KnownVuln`] list. Pure, so it is
/// unit-tested against a captured response. Prefers a CVE alias for the id, and
/// takes the first line of the summary/details.
#[cfg_attr(not(feature = "http-target"), allow(dead_code))]
pub fn parse_osv_vulns(body: &serde_json::Value) -> Vec<KnownVuln> {
    let mut out = Vec::new();
    let Some(vulns) = body.get("vulns").and_then(|v| v.as_array()) else {
        return out;
    };
    for v in vulns {
        let osv_id = v.get("id").and_then(|x| x.as_str()).unwrap_or("");
        // Prefer a CVE alias — the identifier people recognize.
        let cve = v.get("aliases").and_then(|a| a.as_array()).and_then(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .find(|s| s.starts_with("CVE-"))
        });
        let id = cve.unwrap_or(osv_id).to_string();
        if id.is_empty() {
            continue;
        }
        let summary = v
            .get("summary")
            .and_then(|x| x.as_str())
            .or_else(|| v.get("details").and_then(|x| x.as_str()))
            .unwrap_or("no summary available");
        let summary = summary.lines().next().unwrap_or(summary).trim().to_string();
        out.push(KnownVuln {
            id,
            summary,
            severity: osv_severity(v),
        });
    }
    out
}

/// Map an OSV record to a [`Severity`]. Findings built from a version signal are
/// `PoE::Inspected` (capped at Medium) regardless, so this only needs to be
/// sensible, not CVSS-exact: use the GHSA `database_specific.severity` string
/// when present, else default to Medium.
#[cfg_attr(not(feature = "http-target"), allow(dead_code))]
fn osv_severity(v: &serde_json::Value) -> redclaw_core::Severity {
    use redclaw_core::Severity;
    if let Some(s) = v
        .get("database_specific")
        .and_then(|d| d.get("severity"))
        .and_then(|x| x.as_str())
    {
        return match s.to_ascii_uppercase().as_str() {
            "CRITICAL" => Severity::Critical,
            "HIGH" => Severity::High,
            "MODERATE" | "MEDIUM" => Severity::Medium,
            "LOW" => Severity::Low,
            _ => Severity::Medium,
        };
    }
    Severity::Medium
}

#[cfg(feature = "http-target")]
pub use client::OsvLookup;

#[cfg(feature = "http-target")]
mod client {
    use super::{osv_package, parse_osv_vulns};
    use redclaw_dast::{DastError, DetectedSoftware, KnownVuln, VulnLookup};
    use std::time::Duration;

    /// OSV.dev-backed [`VulnLookup`]. One POST per detected software that maps to
    /// an OSV ecosystem; unmapped products short-circuit with no network call.
    pub struct OsvLookup {
        client: reqwest::Client,
    }

    impl OsvLookup {
        pub fn new() -> Result<Self, DastError> {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .user_agent("redclaw-dast")
                .build()
                .map_err(|e| DastError::Probe {
                    url: "osv.dev".to_string(),
                    source: Box::new(e),
                })?;
            Ok(Self { client })
        }
    }

    impl VulnLookup for OsvLookup {
        async fn lookup(&self, sw: &DetectedSoftware) -> Result<Vec<KnownVuln>, DastError> {
            // Only query products OSV indexes; otherwise a query can only mislead.
            let Some((ecosystem, package)) = osv_package(&sw.name) else {
                return Ok(Vec::new());
            };
            let payload = serde_json::json!({
                "version": sw.version,
                "package": { "name": package, "ecosystem": ecosystem },
            });
            let resp = self
                .client
                .post("https://api.osv.dev/v1/query")
                .json(&payload)
                .send()
                .await
                .map_err(|e| DastError::Probe {
                    url: "https://api.osv.dev/v1/query".to_string(),
                    source: Box::new(e),
                })?;
            // A non-200 (rate limit, bad version string) is best-effort: skip, do
            // not fail the whole scan.
            if !resp.status().is_success() {
                return Ok(Vec::new());
            }
            let body: serde_json::Value = resp.json().await.map_err(|e| DastError::Probe {
                url: "https://api.osv.dev/v1/query".to_string(),
                source: Box::new(e),
            })?;
            Ok(parse_osv_vulns(&body))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "http-target")]
    use redclaw_dast::DetectedSoftware;

    #[test]
    fn osv_package_maps_npm_libs_only() {
        assert_eq!(osv_package("jquery"), Some(("npm", "jquery".to_string())));
        assert_eq!(
            osv_package("react-dom"),
            Some(("npm", "react-dom".to_string()))
        );
        assert_eq!(osv_package("nginx"), None);
        assert_eq!(osv_package("php"), None);
    }

    #[test]
    fn parse_prefers_cve_alias_and_reads_severity() {
        let json = serde_json::json!({
            "vulns": [{
                "id": "GHSA-gxr4-xjj5-5px2",
                "aliases": ["CVE-2020-11022", "SOMETHING-ELSE"],
                "summary": "jQuery before 3.5.0 cross-site scripting\nsecond line ignored",
                "database_specific": { "severity": "MODERATE" }
            }]
        });
        let v = parse_osv_vulns(&json);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].id, "CVE-2020-11022");
        assert!(v[0].summary.contains("cross-site scripting"));
        assert!(!v[0].summary.contains("second line"));
        assert_eq!(v[0].severity, redclaw_core::Severity::Medium);
    }

    #[test]
    fn parse_falls_back_to_osv_id_when_no_cve() {
        let json = serde_json::json!({
            "vulns": [{ "id": "GHSA-only-id", "details": "x" }]
        });
        let v = parse_osv_vulns(&json);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].id, "GHSA-only-id");
    }

    #[test]
    fn parse_empty_response_is_empty() {
        assert!(parse_osv_vulns(&serde_json::json!({})).is_empty());
        assert!(parse_osv_vulns(&serde_json::json!({ "vulns": [] })).is_empty());
    }

    // Live sanity check against the real OSV API. Ignored by default (network);
    // run with: cargo test -p redclaw-cli --features http-target -- --ignored osv_live
    #[cfg(feature = "http-target")]
    #[tokio::test]
    #[ignore]
    async fn osv_live_jquery_3_4_1_has_a_known_cve() {
        use redclaw_dast::VulnLookup;
        let lookup = OsvLookup::new().unwrap();
        let sw = DetectedSoftware {
            name: "jquery".to_string(),
            version: "3.4.1".to_string(),
            source_header: "script-src".to_string(),
        };
        let vulns = lookup.lookup(&sw).await.unwrap();
        assert!(
            !vulns.is_empty(),
            "OSV should list CVEs for jQuery 3.4.1 (e.g. CVE-2020-11022)"
        );
        assert!(vulns.iter().any(|v| v.id.starts_with("CVE-")));
    }
}
