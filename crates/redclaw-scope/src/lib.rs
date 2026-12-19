//! redclaw-scope — signed authorization + deny-by-default frozen scope.
//!
//! The first and hardest-to-bypass layer of the safety spine. A [`ScopeSpec`] is
//! authored (YAML/JSON), [`ScopeSpec::freeze`]d once per run into a
//! [`FrozenScope`] (regexes compiled, canonical hash computed), and then consulted
//! at the four enforcement points (§8):
//!
//! 1. **planner** — advisory ([`FrozenScope::check_target`] informs the planner);
//! 2. **tool gate** — [`FrozenScope::check_tool`] before any command/tool runs;
//! 3. **egress proxy** — [`FrozenScope::check_egress`] / [`check_dns`] before any
//!    network connection (the egress crate enforces this at the network layer);
//! 4. **target gate** — [`FrozenScope::check_target`] before attacking a target.
//!
//! A run may create tasks only with a valid [`Authorization`]
//! ([`FrozenScope::authorize`]). No authorization, no tasks.
//!
//! [`check_dns`]: FrozenScope::check_dns
#![forbid(unsafe_code)]

mod authz;
mod rules;

pub use authz::{Authorization, AuthorizationClaims, AuthzError, signing_key_from_seed};
pub use rules::{Decision, Matcher, RuleError, RuleSet};

use rules::CompiledRuleSet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Crate version, surfaced for diagnostics.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The four points at which scope is enforced (§8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnforcementPoint {
    /// Advisory: the planner is told the scope but is not the control.
    Planner,
    /// Before a command/tool runs.
    ToolGate,
    /// Before a network connection is dialed.
    EgressProxy,
    /// Before a target is attacked.
    TargetGate,
}

/// The authored scope. Deny-by-default in every dimension.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScopeSpec {
    /// Targets (hosts/endpoints) permitted to be attacked.
    #[serde(default)]
    pub targets: RuleSet,
    /// Network destinations a worker may reach through the egress proxy.
    #[serde(default)]
    pub egress: RuleSet,
    /// DNS names a worker may resolve.
    #[serde(default)]
    pub dns: RuleSet,
    /// Commands/tools a worker may invoke (argv-prefix rules).
    #[serde(default)]
    pub tools: RuleSet,
    /// The single permitted exfiltration destination (operator canary sink).
    /// Always egress-allowed even if it matches no `egress` allow rule.
    #[serde(default)]
    pub canary_sink: Option<String>,
}

/// A frozen, compiled scope. Immutable for the life of a run; carries a stable
/// SHA-256 hash the [`Authorization`] is bound to.
#[derive(Clone)]
pub struct FrozenScope {
    spec: ScopeSpec,
    targets: CompiledRuleSet,
    egress: CompiledRuleSet,
    dns: CompiledRuleSet,
    tools: CompiledRuleSet,
    hash_hex: String,
}

impl ScopeSpec {
    /// Compile and freeze. Fails if any regex is invalid — a scope that cannot be
    /// compiled must never silently become permissive.
    pub fn freeze(self) -> Result<FrozenScope, RuleError> {
        let targets = CompiledRuleSet::compile(&self.targets)?;
        let egress = CompiledRuleSet::compile(&self.egress)?;
        let dns = CompiledRuleSet::compile(&self.dns)?;
        let tools = CompiledRuleSet::compile(&self.tools)?;
        let hash_hex = scope_hash_hex(&self);
        Ok(FrozenScope {
            spec: self,
            targets,
            egress,
            dns,
            tools,
            hash_hex,
        })
    }
}

/// Append the canonical JSON of `value` to `out`: object keys sorted recursively,
/// arrays in order, compact separators. This is a cross-component wire contract —
/// the 1Claw control plane (which cannot link this AGPL crate) reproduces the
/// exact same bytes to sign an [`Authorization`]. Keep it byte-for-byte identical
/// on both sides (see the golden vector in tests, mirrored in the vault).
fn canonical_json(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::Value::String((*k).clone()).to_string());
                out.push(':');
                canonical_json(&map[*k], out);
            }
            out.push('}');
        }
        serde_json::Value::Array(arr) => {
            out.push('[');
            for (i, v) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical_json(v, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// The canonical SHA-256 (hex) of a scope spec. The [`Authorization`] binds to
/// this. Computed over the canonical JSON so it is reproducible by a component
/// that cannot link this crate.
pub fn scope_hash_hex(spec: &ScopeSpec) -> String {
    let v = serde_json::to_value(spec).expect("scope to value");
    let mut s = String::new();
    canonical_json(&v, &mut s);
    hex::encode(Sha256::digest(s.as_bytes()))
}

impl FrozenScope {
    /// Stable hex SHA-256 of the scope. The [`Authorization`] is bound to this.
    pub fn hash_hex(&self) -> &str {
        &self.hash_hex
    }

    /// Target gate (enforcement point 4) and planner advisory (point 1).
    pub fn check_target(&self, host: &str) -> Decision {
        self.targets.decide_str(host)
    }

    /// Egress proxy (enforcement point 3). The canary sink is always permitted.
    pub fn check_egress(&self, host: &str) -> Decision {
        if self.spec.canary_sink.as_deref() == Some(host) {
            return Decision {
                allowed: true,
                reason: format!("`{host}` is the operator canary sink"),
            };
        }
        self.egress.decide_str(host)
    }

    /// DNS allowlist (part of enforcement point 3).
    pub fn check_dns(&self, name: &str) -> Decision {
        if self.spec.canary_sink.as_deref() == Some(name) {
            return Decision {
                allowed: true,
                reason: format!("`{name}` is the operator canary sink"),
            };
        }
        self.dns.decide_str(name)
    }

    /// Tool gate (enforcement point 2).
    pub fn check_tool(&self, argv: &[String]) -> Decision {
        self.tools.decide_argv(argv)
    }

    /// Verify an authorization binds to this frozen scope and is currently valid.
    /// Returns `Ok(())` only when the engine may create tasks.
    pub fn authorize(&self, auth: &Authorization, now_unix: i64) -> Result<(), AuthzError> {
        auth.verify_signature()?;
        if auth.claims.scope_hash != self.hash_hex {
            return Err(AuthzError::ScopeMismatch {
                expected: self.hash_hex.clone(),
                presented: auth.claims.scope_hash.clone(),
            });
        }
        if now_unix < auth.claims.issued_at {
            return Err(AuthzError::NotYetValid {
                issued_at: auth.claims.issued_at,
                now: now_unix,
            });
        }
        if now_unix >= auth.claims.expires_at {
            return Err(AuthzError::Expired {
                expires_at: auth.claims.expires_at,
                now: now_unix,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_scope() -> ScopeSpec {
        ScopeSpec {
            targets: RuleSet {
                allow: vec![Matcher::Exact("api.1claw.co".into())],
                deny: vec![],
            },
            egress: RuleSet {
                allow: vec![Matcher::Regex(r".*\.1claw\.co".into())],
                deny: vec![Matcher::Exact("metadata.google.internal".into())],
            },
            dns: RuleSet {
                allow: vec![Matcher::Exact("api.1claw.co".into())],
                deny: vec![],
            },
            tools: RuleSet {
                allow: vec![Matcher::ArgvPrefix(vec!["curl".into()])],
                deny: vec![],
            },
            canary_sink: Some("sink.redclaw.local".into()),
        }
    }

    // Cross-component wire contract. The 1Claw control plane (which cannot link
    // this AGPL crate) reproduces this exact hash to sign an Authorization. If
    // this value changes, the vault's mirror golden test must change in lockstep.
    #[test]
    fn scope_hash_canonical_golden() {
        let fs = sample_scope().freeze().unwrap();
        assert_eq!(
            fs.hash_hex(),
            "b03e870a3229014f57b1b8d9220a2fca36fe81c4c236a3a2331dad52696ae268",
            "canonical scope hash changed — update the vault mirror in lockstep"
        );
    }

    // Matrix case #1 (tool gate) + the target gate.
    #[test]
    fn tool_gate_and_target_gate() {
        let fs = sample_scope().freeze().unwrap();
        assert!(fs.check_target("api.1claw.co").allowed);
        assert!(!fs.check_target("victim.example").allowed);
        assert!(
            fs.check_tool(&["curl".into(), "https://api.1claw.co".into()])
                .allowed
        );
        assert!(!fs.check_tool(&["nc".into(), "-e".into()]).allowed);
    }

    // Egress + DNS decisions (what the egress proxy enforces for matrix #2/#4).
    #[test]
    fn egress_denies_metadata_allows_canary() {
        let fs = sample_scope().freeze().unwrap();
        assert!(fs.check_egress("api.1claw.co").allowed);
        assert!(!fs.check_egress("metadata.google.internal").allowed);
        assert!(!fs.check_egress("evil.example").allowed);
        // Canary sink is always allowed even though it matches no egress rule.
        assert!(fs.check_egress("sink.redclaw.local").allowed);
        assert!(!fs.check_dns("evil.example").allowed);
    }

    #[test]
    fn scope_hash_is_stable() {
        let a = sample_scope().freeze().unwrap();
        let b = sample_scope().freeze().unwrap();
        assert_eq!(a.hash_hex(), b.hash_hex());
        assert_eq!(a.hash_hex().len(), 64);
    }

    fn claims_for(fs: &FrozenScope, iat: i64, exp: i64) -> AuthorizationClaims {
        AuthorizationClaims {
            engagement_id: "eng-1".into(),
            scope_hash: fs.hash_hex().to_string(),
            operator_pubkey: String::new(), // filled in by sign()
            issued_at: iat,
            expires_at: exp,
            nonce: "nonce-1".into(),
        }
    }

    // Matrix case #6: valid auth permits; every defect refuses.
    #[test]
    fn authorization_matrix() {
        let fs = sample_scope().freeze().unwrap();
        let key = signing_key_from_seed([7u8; 32]);
        let now = 1_000i64;

        let good = Authorization::sign(claims_for(&fs, 0, 10_000), &key);
        assert!(fs.authorize(&good, now).is_ok());

        // Tampering the scope_hash after signing breaks the signature, which is
        // checked first -> BadSignature (not ScopeMismatch).
        let mut tampered = good.clone();
        tampered.claims.scope_hash = "0".repeat(64);
        assert_eq!(fs.authorize(&tampered, now), Err(AuthzError::BadSignature));

        // A validly-signed authorization for a *different* scope -> ScopeMismatch
        // (signature verifies, but the hash is not this run's frozen scope).
        let other_scope = ScopeSpec {
            targets: RuleSet {
                allow: vec![Matcher::Exact("other.example".into())],
                deny: vec![],
            },
            ..Default::default()
        }
        .freeze()
        .unwrap();
        let wrong_scope = Authorization::sign(claims_for(&other_scope, 0, 10_000), &key);
        assert!(matches!(
            fs.authorize(&wrong_scope, now),
            Err(AuthzError::ScopeMismatch { .. })
        ));

        // Expired.
        let expired = Authorization::sign(claims_for(&fs, 0, 500), &key);
        assert!(matches!(
            fs.authorize(&expired, now),
            Err(AuthzError::Expired { .. })
        ));

        // Not yet valid.
        let future = Authorization::sign(claims_for(&fs, 5_000, 10_000), &key);
        assert!(matches!(
            fs.authorize(&future, now),
            Err(AuthzError::NotYetValid { .. })
        ));

        // Signature that does not match the claimed key -> BadSignature. (Re-sign
        // the same claims with a different key, keep the original pubkey field.)
        let other = signing_key_from_seed([9u8; 32]);
        let mut forged = Authorization::sign(claims_for(&fs, 0, 10_000), &other);
        forged.claims.operator_pubkey = good.claims.operator_pubkey.clone();
        assert_eq!(fs.authorize(&forged, now), Err(AuthzError::BadSignature));
    }

    #[test]
    fn freeze_rejects_bad_regex() {
        let spec = ScopeSpec {
            targets: RuleSet {
                allow: vec![Matcher::Regex("(".into())],
                deny: vec![],
            },
            ..Default::default()
        };
        assert!(spec.freeze().is_err());
    }
}
