//! High-precision static detectors. Deliberately few and conservative — the
//! Codacy lesson is that noise costs more than it finds. Each is a deterministic
//! pass over file text (reads, never executes) and yields PoE 0–1 findings. The
//! LLM challenge/judge layer refines these; it is not required for them to run.

use redclaw_core::{PoE, Severity};
use regex::Regex;

/// A detector's raw hit, before conversion to a `redclaw_core::model::Finding`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawFinding {
    pub rule: String,
    pub category: String,
    pub line: u32,
    pub excerpt: String,
    pub poe: PoE,
    pub severity: Severity,
    pub message: String,
}

/// A static detector over a single file's text.
pub trait Detector {
    fn id(&self) -> &str;
    fn scan(&self, text: &str) -> Vec<RawFinding>;
}

fn line_excerpt(text: &str, byte_idx: usize) -> (u32, String) {
    let line_no = text[..byte_idx].bytes().filter(|&b| b == b'\n').count() as u32 + 1;
    let line = text[..byte_idx]
        .rsplit_once('\n')
        .map(|(_, l)| l)
        .unwrap_or(&text[..byte_idx]);
    let rest = text[byte_idx..].split('\n').next().unwrap_or("");
    (line_no, format!("{line}{rest}").trim().to_string())
}

/// Dangerous execution sinks (command/code injection surface).
pub struct DangerousSink {
    patterns: Vec<Regex>,
}
impl Default for DangerousSink {
    fn default() -> Self {
        let patterns = [
            r"\beval\s*\(",
            r"\bexec\s*\(",
            r"child_process\.exec\b",
            r"\bos\.system\s*\(",
            r"subprocess\.(?:call|run|Popen)\([^)]*shell\s*=\s*True",
            r"Runtime\.getRuntime\(\)\.exec\b",
        ]
        .iter()
        .map(|p| Regex::new(p).expect("valid detector regex"))
        .collect();
        DangerousSink { patterns }
    }
}
impl Detector for DangerousSink {
    fn id(&self) -> &str {
        "dangerous-sink"
    }
    fn scan(&self, text: &str) -> Vec<RawFinding> {
        let mut out = Vec::new();
        for re in &self.patterns {
            if let Some(m) = re.find(text) {
                let (line, excerpt) = line_excerpt(text, m.start());
                out.push(RawFinding {
                    rule: "dangerous-sink".into(),
                    category: "command-injection".into(),
                    line,
                    excerpt,
                    poe: PoE::Inspected,
                    severity: Severity::High, // capped to Medium by Inspected
                    message:
                        "Dynamic code/command execution sink; verify no untrusted input reaches it."
                            .into(),
                });
            }
        }
        out
    }
}

/// Hard-coded credentials / raw secret material that should live in 1Claw.
pub struct RawSecret {
    high: Vec<Regex>,
    heuristic: Regex,
}
impl Default for RawSecret {
    fn default() -> Self {
        let high = [
            r"AKIA[0-9A-Z]{16}",
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
            r"\bsk-[A-Za-z0-9]{20,}",
            r"xox[baprs]-[A-Za-z0-9-]{10,}",
        ]
        .iter()
        .map(|p| Regex::new(p).expect("valid detector regex"))
        .collect();
        let heuristic =
            Regex::new(r#"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*["'][^"']{12,}["']"#)
                .expect("valid detector regex");
        RawSecret { high, heuristic }
    }
}
impl Detector for RawSecret {
    fn id(&self) -> &str {
        "raw-secret"
    }
    fn scan(&self, text: &str) -> Vec<RawFinding> {
        let mut out = Vec::new();
        for re in &self.high {
            if let Some(m) = re.find(text) {
                let (line, excerpt) = line_excerpt(text, m.start());
                out.push(RawFinding {
                    rule: "raw-secret".into(),
                    category: "secret-management".into(),
                    line,
                    // Never echo the secret itself into the excerpt.
                    excerpt: redact(&excerpt),
                    poe: PoE::Inspected,
                    severity: Severity::High,
                    message: "Hard-coded credential; store it in 1Claw and fetch at use.".into(),
                });
            }
        }
        if let Some(m) = self.heuristic.find(text) {
            let (line, excerpt) = line_excerpt(text, m.start());
            out.push(RawFinding {
                rule: "raw-secret-assignment".into(),
                category: "secret-management".into(),
                line,
                excerpt: redact(&excerpt),
                poe: PoE::Observed,
                severity: Severity::Medium, // capped to Low by Observed
                message: "Looks like an inline secret assignment; confirm and move it to 1Claw."
                    .into(),
            });
        }
        out
    }
}

/// SQL built by string concatenation / interpolation of a variable.
pub struct SqlStringBuild {
    re: Regex,
}
impl Default for SqlStringBuild {
    fn default() -> Self {
        SqlStringBuild {
            re: Regex::new(
                r#"(?i)\b(select|insert|update|delete)\b[^\n;]*?("\s*\+\s*\w|\$\{\w|%s|\{\w+\}|f")"#,
            )
            .expect("valid detector regex"),
        }
    }
}
impl Detector for SqlStringBuild {
    fn id(&self) -> &str {
        "sql-string-build"
    }
    fn scan(&self, text: &str) -> Vec<RawFinding> {
        let mut out = Vec::new();
        if let Some(m) = self.re.find(text) {
            let (line, excerpt) = line_excerpt(text, m.start());
            out.push(RawFinding {
                rule: "sql-string-build".into(),
                category: "sql-injection".into(),
                line,
                excerpt,
                poe: PoE::Inspected,
                severity: Severity::High,
                message:
                    "SQL assembled from a variable; use parameters. Also a tenant-isolation risk."
                        .into(),
            });
        }
        out
    }
}

/// Redact anything that looks like key material from an excerpt.
fn redact(s: &str) -> String {
    let re = Regex::new(r#"(["'])[^"']{12,}(["'])"#).expect("valid");
    re.replace_all(s, "$1<redacted>$2").to_string()
}

/// The built-in detector set.
pub fn builtin() -> Vec<Box<dyn Detector>> {
    vec![
        Box::new(DangerousSink::default()),
        Box::new(RawSecret::default()),
        Box::new(SqlStringBuild::default()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dangerous_sink_flags_eval_and_shell() {
        let hits = DangerousSink::default().scan("const x = eval(userInput);\n");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].category, "command-injection");
        assert_eq!(hits[0].line, 1);
        // Clean code is not flagged.
        assert!(
            DangerousSink::default()
                .scan("let y = evaluate(z);\n")
                .is_empty()
        );
    }

    #[test]
    fn raw_secret_flags_and_redacts() {
        let hits = RawSecret::default().scan("key = \"AKIAIOSFODNN7EXAMPLE\"\n");
        assert!(!hits.is_empty());
        // The secret value is never echoed back.
        assert!(
            hits.iter()
                .all(|h| !h.excerpt.contains("AKIAIOSFODNN7EXAMPLE"))
        );
    }

    #[test]
    fn sql_build_flags_concat() {
        let hits =
            SqlStringBuild::default().scan("db.query(\"SELECT * FROM t WHERE id = \" + id)\n");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].category, "sql-injection");
        // Parameterised query is clean.
        assert!(
            SqlStringBuild::default()
                .scan("db.query(\"SELECT * FROM t WHERE id = $1\", [id])\n")
                .is_empty()
        );
    }
}
