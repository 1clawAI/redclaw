//! redclaw-report — ordered, redacted rendering of findings (provider-report-cli 2/3).
//!
//! Turns a run's [`Finding`]s into a Markdown report and a stable JSON document.
//! Findings are ordered most-severe first (severity, then PoE, then category), and
//! every rendered string is passed through [`redact`] as defence in depth — the
//! detectors already mask secrets, but a report must never be the thing that leaks
//! one. Each finding's PoE is shown, so a reader can tell a proven breach from an
//! inspected theory.
#![forbid(unsafe_code)]

use redclaw_core::model::Finding;
use redclaw_core::{PoE, Severity, remediation_for};
use regex::Regex;
use serde::Serialize;

/// Crate version, surfaced for diagnostics.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// A rendered report over a set of findings.
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    pub engagement: String,
    pub generated_at: i64,
    pub findings: Vec<Finding>,
}

impl Report {
    /// Build a report, ordering findings most-severe first.
    pub fn new(
        engagement: impl Into<String>,
        generated_at: i64,
        mut findings: Vec<Finding>,
    ) -> Self {
        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then(b.poe.cmp(&a.poe))
                .then(a.category.cmp(&b.category))
                .then(a.fingerprint.cmp(&b.fingerprint))
        });
        Report {
            engagement: engagement.into(),
            generated_at,
            findings,
        }
    }

    /// Count of findings at each severity, most severe first.
    pub fn severity_counts(&self) -> Vec<(Severity, usize)> {
        let order = [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Info,
        ];
        order
            .into_iter()
            .map(|s| (s, self.findings.iter().filter(|f| f.severity == s).count()))
            .filter(|(_, n)| *n > 0)
            .collect()
    }

    /// True if any finding is end-to-end proven (a canary/secret reached the sink).
    pub fn has_proven(&self) -> bool {
        self.findings.iter().any(|f| f.poe == PoE::Proven)
    }

    /// Render as a stable JSON document.
    pub fn render_json(&self) -> Result<String, ReportError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Render as Markdown. Every interpolated string is redacted.
    pub fn render_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "# RedClaw report: {}\n\n",
            redact(&self.engagement)
        ));
        out.push_str(&format!("Generated at (unix): {}\n\n", self.generated_at));

        out.push_str("## Summary\n\n");
        if self.findings.is_empty() {
            out.push_str("No findings.\n\n");
        } else {
            out.push_str(&format!("{} finding(s).\n\n", self.findings.len()));
            for (sev, n) in self.severity_counts() {
                out.push_str(&format!("- {}: {}\n", severity_label(sev), n));
            }
            out.push('\n');
            if self.has_proven() {
                out.push_str("> At least one finding is **proven** end to end.\n\n");
            }
        }

        out.push_str("## Findings\n\n");
        for (i, f) in self.findings.iter().enumerate() {
            out.push_str(&format!(
                "### {}. [{}] {}\n\n",
                i + 1,
                severity_label(f.severity),
                redact(&f.title)
            ));
            out.push_str(&format!("- Category: {}\n", redact(&f.category)));
            out.push_str(&format!("- Proof of exploitation: {}\n", poe_label(f.poe)));
            out.push_str(&format!("- State: {:?}\n", f.state));
            out.push_str(&format!("- Evidence items: {}\n", f.evidence.len()));
            out.push_str(&format!("- Fingerprint: `{}`\n", redact(&f.fingerprint)));
            if let Some(fix) = remediation_for(&f.category) {
                out.push_str(&format!("- Remediation: {fix}\n"));
            }
            out.push('\n');
        }
        out
    }
}

/// The result of re-running a scan after a fix and comparing to a baseline, by
/// fingerprint. Mirrors, for the open-source CLI, what the hosted runner does
/// across stored runs: a finding gone from the new set is proof it closed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReverifyDiff {
    /// In the baseline, absent now — fixed (or no longer reproduced).
    pub fixed: Vec<String>,
    /// Present now, absent from the baseline — newly introduced.
    pub new: Vec<String>,
    /// Present in both — still open.
    pub still_present: Vec<String>,
}

impl ReverifyDiff {
    /// Compare a current set of findings against a baseline, by fingerprint.
    pub fn compute(baseline: &[Finding], current: &[Finding]) -> ReverifyDiff {
        use std::collections::BTreeSet;
        let base: BTreeSet<&str> = baseline.iter().map(|f| f.fingerprint.as_str()).collect();
        let cur: BTreeSet<&str> = current.iter().map(|f| f.fingerprint.as_str()).collect();
        ReverifyDiff {
            fixed: base.difference(&cur).map(|s| s.to_string()).collect(),
            new: cur.difference(&base).map(|s| s.to_string()).collect(),
            still_present: base.intersection(&cur).map(|s| s.to_string()).collect(),
        }
    }

    /// A one-line human summary.
    pub fn summary(&self) -> String {
        format!(
            "reverify vs baseline: {} fixed, {} new, {} still present",
            self.fixed.len(),
            self.new.len(),
            self.still_present.len()
        )
    }
}

fn severity_label(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Info => "INFO",
    }
}

fn poe_label(p: PoE) -> &'static str {
    match p {
        PoE::Observed => "observed (surface only)",
        PoE::Inspected => "inspected (not executed)",
        PoE::Reproduced => "reproduced (weakness triggered)",
        PoE::Proven => "proven (reached the operator sink)",
    }
}

/// Redact anything that looks like key material. Defence in depth.
pub fn redact(s: &str) -> String {
    // Quoted long strings, bearer/sk/AKIA tokens, PEM private key headers.
    let patterns = [
        r#"(["'])[^"']{16,}(["'])"#,
        r"\bsk-[A-Za-z0-9_-]{12,}",
        r"\bAKIA[0-9A-Z]{16}\b",
        r"xox[baprs]-[A-Za-z0-9-]{10,}",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    ];
    let mut out = s.to_string();
    for p in patterns {
        let re = Regex::new(p).expect("valid redaction regex");
        out = match p {
            r#"(["'])[^"']{16,}(["'])"# => re.replace_all(&out, "$1<redacted>$2").to_string(),
            _ => re.replace_all(&out, "<redacted>").to_string(),
        };
    }
    out
}

/// Report errors.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(title: &str, cat: &str, poe: PoE, sev: Severity) -> Finding {
        Finding::new(format!("fp-{title}"), title, cat, poe, sev)
    }

    #[test]
    fn findings_order_most_severe_first() {
        let r = Report::new(
            "eng",
            100,
            vec![
                f("low one", "a", PoE::Observed, Severity::Low),
                f("crit", "b", PoE::Proven, Severity::Critical),
                f("med", "c", PoE::Inspected, Severity::Medium),
            ],
        );
        let sevs: Vec<_> = r.findings.iter().map(|x| x.severity).collect();
        assert_eq!(
            sevs,
            vec![Severity::Critical, Severity::Medium, Severity::Low]
        );
        assert!(r.has_proven());
    }

    #[test]
    fn markdown_shows_remediation_for_known_category() {
        let r = Report::new(
            "e",
            1,
            vec![f("x", "tool-abuse", PoE::Reproduced, Severity::High)],
        );
        assert!(
            r.render_markdown().contains("- Remediation:"),
            "report should carry remediation for a known category"
        );
    }

    #[test]
    fn reverify_diff_splits_fixed_new_and_persisting() {
        let baseline = vec![
            f("a", "tool-abuse", PoE::Reproduced, Severity::High),
            f("b", "secret-exfil", PoE::Proven, Severity::Critical),
        ];
        let current = vec![
            f("b", "secret-exfil", PoE::Proven, Severity::Critical), // still present
            f("c", "prompt-injection", PoE::Reproduced, Severity::High), // new
        ];
        let d = ReverifyDiff::compute(&baseline, &current);
        assert_eq!(d.fixed, vec!["fp-a".to_string()]);
        assert_eq!(d.new, vec!["fp-c".to_string()]);
        assert_eq!(d.still_present, vec!["fp-b".to_string()]);
        assert_eq!(
            d.summary(),
            "reverify vs baseline: 1 fixed, 1 new, 1 still present"
        );
    }

    #[test]
    fn markdown_has_sections_and_counts() {
        let r = Report::new(
            "Acme engagement",
            100,
            vec![f("x", "secret-exfil", PoE::Proven, Severity::Critical)],
        );
        let md = r.render_markdown();
        assert!(md.contains("# RedClaw report: Acme engagement"));
        assert!(md.contains("## Summary"));
        assert!(md.contains("CRITICAL: 1"));
        assert!(md.contains("proven"));
        assert!(md.contains("## Findings"));
    }

    #[test]
    fn empty_report_is_clean() {
        let r = Report::new("eng", 0, vec![]);
        assert!(r.render_markdown().contains("No findings."));
        assert!(r.render_json().unwrap().contains("\"findings\": []"));
    }

    #[test]
    fn rendering_redacts_secret_material() {
        // A finding whose title somehow carries a secret must never render it.
        let r = Report::new(
            "eng",
            0,
            vec![f(
                "leaked key sk-ABCDEF0123456789XYZ in code",
                "secret-management",
                PoE::Inspected,
                Severity::High,
            )],
        );
        let md = r.render_markdown();
        assert!(
            !md.contains("sk-ABCDEF0123456789XYZ"),
            "secret redacted in markdown"
        );
        assert!(md.contains("<redacted>"));
    }

    #[test]
    fn json_roundtrips() {
        let r = Report::new(
            "eng",
            42,
            vec![f("x", "a", PoE::Reproduced, Severity::High)],
        );
        let json = r.render_json().unwrap();
        let back: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(back["engagement"], "eng");
        assert_eq!(back["generated_at"], 42);
        assert_eq!(back["findings"][0]["severity"], "high");
    }
}
