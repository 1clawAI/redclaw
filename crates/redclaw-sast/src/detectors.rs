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
    /// Scan one file. `path` lets a detector skip documentation and test
    /// fixtures, where a match is almost never a real issue.
    fn scan_file(&self, path: &str, text: &str) -> Vec<RawFinding>;
    /// Scan text with no path context (treated as ordinary source code).
    fn scan(&self, text: &str) -> Vec<RawFinding> {
        self.scan_file("", text)
    }
}

/// At most this many hits per rule per file, so one generated file cannot
/// flood a report.
const MAX_HITS_PER_FILE: usize = 20;

/// Prose, not code: a keyword here describes something, it does not run.
fn is_docs(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    [".md", ".mdx", ".txt", ".rst", ".adoc"]
        .iter()
        .any(|e| p.ends_with(e))
}

/// Test code and fixtures: credentials here are dummies by construction.
fn is_test(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let file = p.rsplit('/').next().unwrap_or(&p);
    p.contains(".test.")
        || p.contains(".spec.")
        || p.contains("__tests__/")
        || p.contains("/tests/")
        || p.starts_with("tests/")
        || p.contains("/test/")
        || p.starts_with("test/")
        || p.contains("/fixtures/")
        || p.contains("/testdata/")
        || file.starts_with("test_")
        || file.starts_with("test-")
        || file.ends_with("_test.go")
        || file.ends_with("_test.py")
        || file.ends_with("_test.rs")
}

/// A line that is only a comment.
fn is_comment(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with("//") || t.starts_with('#') || t.starts_with('*') || t.starts_with("/*")
}

/// Dangerous execution sinks (command/code injection surface).
pub struct DangerousSink {
    patterns: Vec<Regex>,
    evaluate: Regex,
    interpolation: Regex,
}
impl Default for DangerousSink {
    fn default() -> Self {
        let patterns = [
            // The built-ins, not a method of the same name: `re.exec(s)` is a
            // regex match and `this.#eval(x)` is somebody's own wrapper.
            r"(?:^|[^.\w#$])eval\s*\(",
            r"(?:^|[^.\w#$])exec\s*\(",
            r"child_process\.exec(?:Sync)?\b",
            r"\bos\.system\s*\(",
            r"subprocess\.(?:call|run|Popen|check_output)\([^)]*shell\s*=\s*True",
            r"Runtime\.getRuntime\(\)\.exec\b",
        ]
        .iter()
        .map(|p| Regex::new(p).expect("valid detector regex"))
        .collect();
        DangerousSink {
            patterns,
            // Code evaluated in another context (a browser page, a VM).
            // Only when the code argument is itself a template literal.
            evaluate: Regex::new(r"(?:\.|#)(?:eval|evaluate)\s*\([^)`\n]*`[^`\n]*\$\{")
                .expect("valid detector regex"),
            interpolation: Regex::new(r"\$\{([^}]*)\}").expect("valid detector regex"),
        }
    }
}
impl DangerousSink {
    /// An evaluate-style call is only a sink when it interpolates a value that
    /// is not JSON-escaped into the code string.
    fn unescaped_interpolation(&self, line: &str) -> bool {
        self.interpolation
            .captures_iter(line)
            .any(|c| !c[1].trim_start().starts_with("JSON.stringify("))
    }
}
impl Detector for DangerousSink {
    fn id(&self) -> &str {
        "dangerous-sink"
    }
    fn scan_file(&self, path: &str, text: &str) -> Vec<RawFinding> {
        if is_docs(path) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (i, line) in text.lines().enumerate() {
            if out.len() >= MAX_HITS_PER_FILE {
                break;
            }
            if is_comment(line) {
                continue;
            }
            let builtin = self.patterns.iter().any(|re| re.is_match(line));
            let evaluated = self
                .evaluate
                .find(line)
                .is_some_and(|m| self.unescaped_interpolation(&line[m.start()..]));
            if builtin || evaluated {
                out.push(RawFinding {
                    rule: "dangerous-sink".into(),
                    category: "command-injection".into(),
                    line: i as u32 + 1,
                    excerpt: line.trim().to_string(),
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
            r#"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:\\n|\s*$|["'])"#,
            r"\bsk-[A-Za-z0-9]{20,}",
            r"xox[baprs]-[A-Za-z0-9-]{10,}",
        ]
        .iter()
        .map(|p| Regex::new(p).expect("valid detector regex"))
        .collect();
        // A name ending in a secret-ish word (so `token_mint`, an address, is
        // out), assigned a quoted literal on the same line. The value is judged separately by `looks_like_secret`.
        let heuristic = Regex::new(
            r#"(?i)\b[\w.-]*(api[_-]?key|secret(?:[_-]?key)?|private[_-]?key|token|password|passwd)["']?\s*[:=]\s*["']([^"'\s]{12,})["']"#,
        )
        .expect("valid detector regex");
        RawSecret { high, heuristic }
    }
}

/// Is this literal plausibly key material, rather than a placeholder, a URL,
/// an identifier or a sentence?
fn looks_like_secret(name: &str, value: &str) -> bool {
    let v = value.to_ascii_lowercase();
    const PLACEHOLDERS: [&str; 16] = [
        "your",
        "example",
        "changeme",
        "change-me",
        "placeholder",
        "redacted",
        "xxxx",
        "....",
        "todo",
        "dummy",
        "sample",
        "insert",
        "replace",
        "process.env",
        "${",
        "<",
    ];
    if PLACEHOLDERS.iter().any(|p| v.contains(p)) {
        return false;
    }
    // URLs, URNs and paths name a thing; they are not the secret itself.
    if v.starts_with("http://") || v.starts_with("https://") || v.starts_with("urn:") {
        return false;
    }
    // A password is whatever a person typed; a passphrase has no digits.
    if name.to_ascii_lowercase().starts_with("pass") {
        return true;
    }
    let has_digit = value.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = value.bytes().any(|b| b.is_ascii_alphabetic());
    has_digit && has_alpha
}

impl Detector for RawSecret {
    fn id(&self) -> &str {
        "raw-secret"
    }
    fn scan_file(&self, path: &str, text: &str) -> Vec<RawFinding> {
        let mut out = Vec::new();
        for (i, line) in text.lines().enumerate() {
            if out.len() >= MAX_HITS_PER_FILE {
                break;
            }
            // Provider-format keys are worth a look wherever they appear.
            if self.high.iter().any(|re| re.is_match(line)) {
                out.push(RawFinding {
                    rule: "raw-secret".into(),
                    category: "secret-management".into(),
                    line: i as u32 + 1,
                    // Never echo the secret itself into the excerpt.
                    excerpt: redact(line.trim()),
                    poe: PoE::Inspected,
                    severity: Severity::High,
                    message: "Hard-coded credential; store it in 1Claw and fetch at use.".into(),
                });
                continue;
            }
            // The name-based heuristic is too weak for prose and test fixtures.
            if is_docs(path) || is_test(path) || is_comment(line) {
                continue;
            }
            let hit = self
                .heuristic
                .captures_iter(line)
                .any(|c| looks_like_secret(&c[1], &c[2]));
            if hit {
                out.push(RawFinding {
                    rule: "raw-secret-assignment".into(),
                    category: "secret-management".into(),
                    line: i as u32 + 1,
                    excerpt: redact(line.trim()),
                    poe: PoE::Observed,
                    severity: Severity::Medium, // capped to Low by Observed
                    message:
                        "Looks like an inline secret assignment; confirm and move it to 1Claw."
                            .into(),
                });
            }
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
            // A real statement shape (not just the word "delete"), then a
            // variable spliced into the string. A bare `%s` is a bind
            // placeholder, so only the `"..." % value` form counts.
            re: Regex::new(
                r#"(?i)\b(?:select\b[^\n;]{1,200}?\bfrom\b|insert\s+into\b|update\s+[\w."`]+\s+set\b|delete\s+from\b)[^\n;]*?(?:["']\s*\+\s*\w|\$\{\w|\{\w+\}|%s[^\n]*["']\s*%\s*[\w(])"#,
            )
            .expect("valid detector regex"),
        }
    }
}
impl Detector for SqlStringBuild {
    fn id(&self) -> &str {
        "sql-string-build"
    }
    fn scan_file(&self, path: &str, text: &str) -> Vec<RawFinding> {
        if is_docs(path) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (i, line) in text.lines().enumerate() {
            if out.len() >= MAX_HITS_PER_FILE {
                break;
            }
            if is_comment(line) || !self.re.is_match(line) {
                continue;
            }
            out.push(RawFinding {
                rule: "sql-string-build".into(),
                category: "sql-injection".into(),
                line: i as u32 + 1,
                excerpt: line.trim().to_string(),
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

    #[test]
    fn dangerous_sink_ignores_regex_exec_and_escaped_evaluate() {
        let d = DangerousSink::default();
        // A regex match is not a command sink.
        assert!(d.scan("const m = /^Bearer (.+)$/.exec(auth);\n").is_empty());
        // A wrapper fed a constant, or a JSON-escaped value, is not flagged.
        assert!(d.scan("await this.#eval(id, read);\n").is_empty());
        assert!(
            d.scan("await page.evaluate(`q(${JSON.stringify(sel)}).click()`);\n")
                .is_empty()
        );
        assert!(
            d.scan("log(`who -> ${await page.evaluate(() => el.textContent)}`);\n")
                .is_empty()
        );
        // A raw value spliced into evaluated code is.
        assert_eq!(
            d.scan("await page.evaluate(`q('${sel}').click()`);\n")
                .len(),
            1
        );
        assert_eq!(d.scan("child_process.exec(cmd);\n").len(), 1);
        // Docs and comments describe code; they do not run it.
        assert!(d.scan_file("README.md", "run eval(x) to test\n").is_empty());
        assert!(d.scan("// eval(x) would be unsafe here\n").is_empty());
    }

    #[test]
    fn dangerous_sink_reports_every_hit_in_a_file() {
        let hits = DangerousSink::default().scan("eval(a);\nlet x = 1;\neval(b);\n");
        assert_eq!(hits.iter().map(|h| h.line).collect::<Vec<_>>(), vec![1, 3]);
    }

    #[test]
    fn secret_heuristic_wants_a_real_looking_value() {
        let d = RawSecret::default();
        let real = "const apiKey = \"q7Lm29xPzR4tVb8NcW1s\";\n";
        assert_eq!(d.scan(real).len(), 1);
        // Same line in a test file is a fixture.
        assert!(d.scan_file("src/login.test.ts", real).is_empty());
        // Placeholders, identifiers, prompts and prose are not secrets.
        for clean in [
            "export API_KEY=\"your-api-key-here\"\n",
            "const TOKEN_TYPE_API_KEY = \"urn:ietf:params:oauth:token-type:api_key\";\n",
            "message: \"Password:\",\n  name: \"password-prompt-1\",\n",
            "return await promptHidden(\"secret: \");\n",
            "console.error(\"token refresh failed 12 times\", e);\n",
        ] {
            assert!(d.scan(clean).is_empty(), "should be clean: {clean}");
        }
        assert!(
            d.scan("token_mint: \"EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v\",\n")
                .is_empty()
        );
        // A hard-coded passphrase is still a hard-coded password.
        assert_eq!(
            d.scan("const password = \"correct-horse-battery\";\n")
                .len(),
            1
        );
        assert!(
            d.scan("const token = \"my-demo-customer-token\";\n")
                .is_empty()
        );
        // Describing a key header is not embedding a key.
        assert!(
            d.scan(" * would store `-----BEGIN PRIVATE KEY-----` and\n")
                .is_empty()
        );
        assert_eq!(d.scan("-----BEGIN RSA PRIVATE KEY-----\n").len(), 1);
        // A provider-format key is flagged even in a test or a README.
        assert_eq!(d.scan_file("README.md", "AKIAIOSFODNN7EXAMPLE\n").len(), 1);
    }

    #[test]
    fn sql_build_wants_a_statement_not_a_keyword() {
        let d = SqlStringBuild::default();
        for clean in [
            "await client.http.delete(`/v1/runtimes/${runtimeId}`);\n",
            "fail(`Failed to delete secret ${path}`, e);\n",
            "console.log(`update profile -> HTTP ${status}`);\n",
            "cur.execute(\"SELECT * FROM t WHERE id = %s\", (id,))\n",
        ] {
            assert!(d.scan(clean).is_empty(), "should be clean: {clean}");
        }
        assert!(
            d.scan_file("README.md", "`DELETE FROM t WHERE id = ${id}`\n")
                .is_empty()
        );
        for dirty in [
            "db.query(`DELETE FROM users WHERE id = ${id}`)\n",
            "cur.execute(f\"SELECT * FROM t WHERE id = {uid}\")\n",
            "cur.execute(\"SELECT * FROM t WHERE id = %s\" % uid)\n",
            "q = \"UPDATE t SET a = \" + a\n",
        ] {
            assert_eq!(d.scan(dirty).len(), 1, "should flag: {dirty}");
        }
    }
}
