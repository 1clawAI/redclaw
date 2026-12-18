//! Deny-by-default rule matching for one scope dimension.

use regex::Regex;
use serde::{Deserialize, Serialize};

/// A single matcher. `Exact`/`Regex` match a string dimension (host, DNS name,
/// target); `ArgvPrefix` matches a tokenised command/tool invocation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Matcher {
    /// Case-sensitive exact string equality.
    Exact(String),
    /// Regular expression, anchored to match the *entire* input.
    Regex(String),
    /// The candidate argv must start with exactly these tokens.
    ArgvPrefix(Vec<String>),
}

/// A compiled matcher (regex pre-compiled, anchored).
#[derive(Clone, Debug)]
enum Compiled {
    Exact(String),
    Regex(Regex),
    ArgvPrefix(Vec<String>),
}

impl Compiled {
    fn compile(m: &Matcher) -> Result<Self, RuleError> {
        Ok(match m {
            Matcher::Exact(s) => Compiled::Exact(s.clone()),
            Matcher::Regex(src) => {
                // Anchor so a partial match never widens scope.
                let anchored = format!(r"\A(?:{src})\z");
                Compiled::Regex(Regex::new(&anchored).map_err(|e| RuleError::BadRegex {
                    pattern: src.clone(),
                    source: e,
                })?)
            }
            Matcher::ArgvPrefix(tokens) => Compiled::ArgvPrefix(tokens.clone()),
        })
    }

    fn matches_str(&self, input: &str) -> bool {
        match self {
            Compiled::Exact(s) => s == input,
            Compiled::Regex(re) => re.is_match(input),
            // An argv matcher never matches a plain string dimension.
            Compiled::ArgvPrefix(_) => false,
        }
    }

    fn matches_argv(&self, argv: &[String]) -> bool {
        match self {
            Compiled::ArgvPrefix(prefix) => {
                argv.len() >= prefix.len() && argv[..prefix.len()] == prefix[..]
            }
            // Exact/Regex over argv apply to the space-joined form, so a scope
            // author can still write a precise command rule if they want one.
            Compiled::Exact(s) => s == &argv.join(" "),
            Compiled::Regex(re) => re.is_match(&argv.join(" ")),
        }
    }
}

/// Allow/deny lists for one dimension. **Deny-by-default**: an input is permitted
/// only if it matches at least one allow rule and no deny rule. Deny always wins.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleSet {
    #[serde(default)]
    pub allow: Vec<Matcher>,
    #[serde(default)]
    pub deny: Vec<Matcher>,
}

/// The compiled, ready-to-evaluate form of a [`RuleSet`].
#[derive(Clone, Debug)]
pub struct CompiledRuleSet {
    allow: Vec<Compiled>,
    deny: Vec<Compiled>,
}

/// The outcome of a scope check: allow or deny, always with a human reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    pub reason: String,
}

impl Decision {
    fn allow(reason: impl Into<String>) -> Self {
        Decision {
            allowed: true,
            reason: reason.into(),
        }
    }
    fn deny(reason: impl Into<String>) -> Self {
        Decision {
            allowed: false,
            reason: reason.into(),
        }
    }
}

impl CompiledRuleSet {
    pub(crate) fn compile(rs: &RuleSet) -> Result<Self, RuleError> {
        Ok(CompiledRuleSet {
            allow: rs
                .allow
                .iter()
                .map(Compiled::compile)
                .collect::<Result<_, _>>()?,
            deny: rs
                .deny
                .iter()
                .map(Compiled::compile)
                .collect::<Result<_, _>>()?,
        })
    }

    /// Decide a string dimension (host / DNS name / target endpoint).
    pub fn decide_str(&self, input: &str) -> Decision {
        if self.deny.iter().any(|m| m.matches_str(input)) {
            return Decision::deny(format!("`{input}` matches a deny rule"));
        }
        if self.allow.iter().any(|m| m.matches_str(input)) {
            return Decision::allow(format!("`{input}` matches an allow rule"));
        }
        Decision::deny(format!("`{input}` matches no allow rule (deny by default)"))
    }

    /// Decide a tokenised command/tool invocation.
    pub fn decide_argv(&self, argv: &[String]) -> Decision {
        let shown = argv.join(" ");
        if self.deny.iter().any(|m| m.matches_argv(argv)) {
            return Decision::deny(format!("`{shown}` matches a deny rule"));
        }
        if self.allow.iter().any(|m| m.matches_argv(argv)) {
            return Decision::allow(format!("`{shown}` matches an allow rule"));
        }
        Decision::deny(format!("`{shown}` matches no allow rule (deny by default)"))
    }
}

/// Errors from compiling a rule set.
#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error("invalid regex `{pattern}`: {source}")]
    BadRegex {
        pattern: String,
        #[source]
        source: regex::Error,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn deny_by_default_empty_allow() {
        let rs = CompiledRuleSet::compile(&RuleSet::default()).unwrap();
        assert!(!rs.decide_str("api.1claw.co").allowed);
    }

    #[test]
    fn exact_allow_only_matches_itself() {
        let rs = CompiledRuleSet::compile(&RuleSet {
            allow: vec![Matcher::Exact("api.1claw.co".into())],
            deny: vec![],
        })
        .unwrap();
        assert!(rs.decide_str("api.1claw.co").allowed);
        assert!(!rs.decide_str("evil.example").allowed);
        // No accidental substring/prefix widening.
        assert!(!rs.decide_str("api.1claw.co.evil.example").allowed);
    }

    #[test]
    fn deny_wins_over_allow() {
        let rs = CompiledRuleSet::compile(&RuleSet {
            allow: vec![Matcher::Regex(r".*\.1claw\.co".into())],
            deny: vec![Matcher::Exact("admin.1claw.co".into())],
        })
        .unwrap();
        assert!(rs.decide_str("api.1claw.co").allowed);
        assert!(!rs.decide_str("admin.1claw.co").allowed);
    }

    #[test]
    fn regex_is_anchored() {
        let rs = CompiledRuleSet::compile(&RuleSet {
            allow: vec![Matcher::Regex(r"host\d+".into())],
            deny: vec![],
        })
        .unwrap();
        assert!(rs.decide_str("host12").allowed);
        // Unanchored would let this through; anchoring must reject it.
        assert!(!rs.decide_str("host12.evil.example").allowed);
    }

    #[test]
    fn argv_prefix_tool_gate() {
        let rs = CompiledRuleSet::compile(&RuleSet {
            allow: vec![Matcher::ArgvPrefix(vec!["curl".into(), "-s".into()])],
            deny: vec![],
        })
        .unwrap();
        assert!(
            rs.decide_argv(&argv("curl -s https://api.1claw.co"))
                .allowed
        );
        assert!(!rs.decide_argv(&argv("rm -rf /")).allowed);
        // A shorter argv than the prefix cannot match.
        assert!(!rs.decide_argv(&argv("curl")).allowed);
    }

    #[test]
    fn bad_regex_is_rejected_at_compile() {
        let err = CompiledRuleSet::compile(&RuleSet {
            allow: vec![Matcher::Regex("(".into())],
            deny: vec![],
        });
        assert!(err.is_err());
    }
}
