//! Identity / authentication attacks (OAuth 2.0, OIDC, JWT).
//!
//! Same contract as the rest of the crate: **the engine opens no socket**. The
//! CLI injects an [`ActiveProbe`]; parsing and the verdict functions here are
//! pure, so the whole decision surface is unit-testable without a network.
//!
//! Three capabilities, from safest to most intrusive:
//!   1. [`analyze_oidc_discovery`] — pure inspection of an OpenID Provider /
//!      OAuth authorization-server metadata document (`/.well-known/...`). Flags
//!      implicit grant, missing PKCE, a `none` token-endpoint auth method,
//!      cleartext endpoints and a missing JWKS. No request is sent to analyze a
//!      document that was already fetched.
//!   2. [`analyze_jwt`] — pure structural inspection of a bearer token: `alg:none`,
//!      a symmetric `alg` (algorithm-confusion risk), no expiry, an excessive
//!      lifetime. Advisory (`PoE::Inspected`): it reads the token, it does not
//!      prove the server mis-validates it.
//!   3. [`run_jwt_none_probe`] — the one *active* check: forge an `alg:none`
//!      variant of a real token and replay it against a protected endpoint. A
//!      2xx where the unauthenticated baseline was rejected is a proven auth
//!      bypass (`PoE::Proven`, Critical).
//!
//! Detection stays conservative (RedClaw's whole value is a low false-positive
//! rate): the active probe only fires when a credential-less baseline to the
//! same URL was itself rejected, so a hit is a real bypass, not a guess.
#![allow(clippy::result_large_err)]

use crate::active::{ActiveProbe, ProbeRequest};
use crate::{DastError, DastProgress};
use redclaw_core::model::Finding;
use redclaw_core::{PoE, Severity};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn fp(check: &str, scope: &str, param: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"dast-identity|");
    h.update(check.as_bytes());
    h.update(b"|");
    h.update(scope.as_bytes());
    h.update(b"|");
    h.update(param.as_bytes());
    hex::encode(h.finalize())
}

// --- base64url (no padding), just enough to read a JWT's two JSON segments ----

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4 + 3);
    let mut acc: u32 = 0;
    let mut nbits = 0u32;
    for &c in bytes {
        let v = val(c)? as u32;
        acc = (acc << 6) | v;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
        }
    }
    Some(out)
}

/// The decoded header and payload JSON of a JWT (signature ignored). `None` if
/// the string is not a well-formed three-segment token with JSON segments.
fn decode_jwt(token: &str) -> Option<(Value, Value)> {
    let t = token.strip_prefix("Bearer ").unwrap_or(token).trim();
    let mut parts = t.split('.');
    let h = parts.next()?;
    let p = parts.next()?;
    let _sig = parts.next()?; // must have three segments
    if parts.next().is_some() {
        return None;
    }
    let header: Value = serde_json::from_slice(&b64url_decode(h)?).ok()?;
    let payload: Value = serde_json::from_slice(&b64url_decode(p)?).ok()?;
    Some((header, payload))
}

// --- 1. OIDC / OAuth discovery metadata (pure) --------------------------------

fn str_list<'a>(doc: &'a Value, key: &str) -> Vec<&'a str> {
    doc.get(key)
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default()
}

/// Inspect an OpenID Provider / OAuth2 authorization-server metadata document.
/// `source` is the URL it came from, for the evidence and fingerprint.
pub fn analyze_oidc_discovery(doc: &Value, source: &str) -> Vec<Finding> {
    let mut out = Vec::new();

    // Cleartext endpoints: tokens and codes would cross the wire in the clear.
    for key in [
        "issuer",
        "authorization_endpoint",
        "token_endpoint",
        "jwks_uri",
        "userinfo_endpoint",
    ] {
        if let Some(u) = doc.get(key).and_then(|v| v.as_str())
            && u.starts_with("http://")
        {
            out.push(
                Finding::new(
                    fp("oidc-cleartext", source, key),
                    format!("oidc-config: {key} is a cleartext http:// endpoint"),
                    "identity",
                    PoE::Inspected,
                    Severity::High,
                )
                .with_detail(format!(
                    "The provider metadata at {source} advertises {key} = {u}. Tokens, \
                     authorization codes or keys would be exchanged over an unencrypted \
                     channel; an on-path attacker can read or substitute them."
                )),
            );
        }
    }

    // Implicit grant: tokens returned in the redirect fragment. Deprecated by
    // OAuth 2.1 precisely because it leaks tokens through the browser.
    let response_types = str_list(doc, "response_types_supported");
    if response_types
        .iter()
        .any(|rt| rt.split_whitespace().any(|w| w == "token"))
    {
        out.push(
            Finding::new(
                fp("oidc-implicit", source, "response_types_supported"),
                "oidc-config: implicit grant (response_type=token) is enabled".to_string(),
                "identity",
                PoE::Inspected,
                Severity::Medium,
            )
            .with_detail(format!(
                "{source} lists response_types_supported containing `token` ({}). The implicit \
                 flow returns access tokens in the URL fragment, where they leak through browser \
                 history, referrers and logs; OAuth 2.1 removes it in favour of authorization \
                 code + PKCE.",
                response_types.join(", ")
            )),
        );
    }

    // PKCE: if the code grant is offered but no code_challenge method is, public
    // clients cannot defend against authorization-code interception.
    let grant_types = str_list(doc, "grant_types_supported");
    let offers_code = response_types.iter().any(|rt| rt == &"code")
        || grant_types.iter().any(|g| g == &"authorization_code")
        || (response_types.is_empty() && grant_types.is_empty());
    let pkce = str_list(doc, "code_challenge_methods_supported");
    if offers_code && !pkce.iter().any(|m| m == &"S256") {
        out.push(
            Finding::new(
                fp("oidc-no-pkce", source, "code_challenge_methods_supported"),
                "oidc-config: authorization code grant without PKCE (S256)".to_string(),
                "identity",
                PoE::Inspected,
                Severity::Medium,
            )
            .with_detail(format!(
                "{source} offers the authorization code grant but does not advertise the S256 \
                 code_challenge method. Without PKCE a stolen authorization code can be redeemed \
                 by an attacker; S256 PKCE is mandatory for public clients under OAuth 2.1."
            )),
        );
    }

    // token_endpoint_auth_methods_supported = none: the token endpoint accepts
    // an unauthenticated client.
    if str_list(doc, "token_endpoint_auth_methods_supported")
        .iter()
        .any(|m| m == &"none")
    {
        out.push(
            Finding::new(
                fp(
                    "oidc-auth-none",
                    source,
                    "token_endpoint_auth_methods_supported",
                ),
                "oidc-config: token endpoint allows `none` client authentication".to_string(),
                "identity",
                PoE::Inspected,
                Severity::Medium,
            )
            .with_detail(format!(
                "{source} advertises token_endpoint_auth_methods_supported including `none`, so \
                 the token endpoint will mint tokens for a client that presents no secret. \
                 Confirm every client registered here is genuinely public and uses PKCE."
            )),
        );
    }

    // No JWKS: relying parties cannot verify signatures.
    if doc.get("jwks_uri").and_then(|v| v.as_str()).is_none() {
        out.push(
            Finding::new(
                fp("oidc-no-jwks", source, "jwks_uri"),
                "oidc-config: metadata declares no jwks_uri".to_string(),
                "identity",
                PoE::Inspected,
                Severity::Low,
            )
            .with_detail(format!(
                "{source} does not advertise a jwks_uri, so relying parties have no published key \
                 set to verify ID-token or access-token signatures against."
            )),
        );
    }

    out
}

// --- 2. JWT structural inspection (pure) --------------------------------------

/// Inspect a bearer token's structure. Advisory only: it reads the token, it
/// does not prove the server mis-validates it (that is [`run_jwt_none_probe`]).
pub fn analyze_jwt(token: &str, scope: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some((header, payload)) = decode_jwt(token) else {
        return out;
    };
    let alg = header
        .get("alg")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    if alg.eq_ignore_ascii_case("none") {
        out.push(
            Finding::new(
                fp("jwt-alg-none", scope, "alg"),
                "jwt: token uses alg=none (unsigned)".to_string(),
                "identity",
                PoE::Inspected,
                Severity::High,
            )
            .with_detail(
                "The supplied bearer token carries header alg=none and has no signature. If the \
                 server accepts it, authentication is trivially forgeable. Confirm with the active \
                 alg=none probe."
                    .to_string(),
            ),
        );
    } else if alg.to_ascii_uppercase().starts_with("HS") {
        out.push(
            Finding::new(
                fp("jwt-symmetric", scope, "alg"),
                format!("jwt: token signed with symmetric {alg}"),
                "identity",
                PoE::Inspected,
                Severity::Low,
            )
            .with_detail(format!(
                "The token is signed with the symmetric algorithm {alg}. If any issuer in this \
                 system also verifies with an asymmetric key, an attacker who learns the public \
                 key can forge an HS-signed token (algorithm-confusion). Prefer asymmetric \
                 signing and pin the accepted alg."
            )),
        );
    }

    // Expiry hygiene.
    let exp = payload.get("exp").and_then(|v| v.as_i64());
    let iat = payload.get("iat").and_then(|v| v.as_i64());
    if exp.is_none() {
        out.push(
            Finding::new(
                fp("jwt-no-exp", scope, "exp"),
                "jwt: token has no exp (never expires)".to_string(),
                "identity",
                PoE::Inspected,
                Severity::Medium,
            )
            .with_detail(
                "The token payload has no `exp` claim. A leaked token stays valid forever; set a \
                 short expiry and rotate."
                    .to_string(),
            ),
        );
    } else if let (Some(e), Some(i)) = (exp, iat)
        && e - i > 30 * 24 * 3600
    {
        out.push(
            Finding::new(
                fp("jwt-long-lived", scope, "exp"),
                "jwt: token lifetime exceeds 30 days".to_string(),
                "identity",
                PoE::Inspected,
                Severity::Low,
            )
            .with_detail(format!(
                "The token's lifetime (exp - iat) is {} days. A long-lived bearer token widens \
                 the window for a leaked credential; prefer short access tokens with refresh.",
                (e - i) / (24 * 3600)
            )),
        );
    }

    out
}

// --- 3. Active alg=none bypass probe ------------------------------------------

/// Forge an `alg:none` variant of `sample_token` (same payload, empty
/// signature) and replay it against `protected_url`. A 2xx where the
/// credential-less baseline was rejected is a proven authentication bypass.
pub async fn run_jwt_none_probe<P: ActiveProbe>(
    probe: &P,
    protected_url: &str,
    auth_header: &str,
    sample_token: &str,
) -> Result<Option<Finding>, DastError> {
    let Some((_h, payload)) = decode_jwt(sample_token) else {
        return Ok(None);
    };

    // Baseline: the endpoint must actually require auth, or a 2xx proves nothing.
    let baseline = probe
        .send(&ProbeRequest {
            method: "GET".into(),
            url: protected_url.into(),
            headers: Vec::new(),
            body: None,
            follow_redirects: false,
        })
        .await?;
    if is_2xx(baseline.status) {
        return Ok(None); // endpoint is not actually protected; not our finding
    }

    // Forge `{"alg":"none","typ":"JWT"}.<original payload>.` (empty signature).
    let forged = format!(
        "{}.{}.",
        b64url_encode(br#"{"alg":"none","typ":"JWT"}"#),
        b64url_encode(payload.to_string().as_bytes())
    );
    let value = if auth_header.eq_ignore_ascii_case("authorization") {
        format!("Bearer {forged}")
    } else {
        forged.clone()
    };
    let req = ProbeRequest {
        method: "GET".into(),
        url: protected_url.into(),
        headers: vec![(auth_header.to_string(), value)],
        body: None,
        follow_redirects: false,
    };
    let resp = probe.send(&req).await?;
    if is_2xx(resp.status) {
        return Ok(Some(
            Finding::new(
                fp("jwt-alg-none-bypass", protected_url, "Authorization"),
                "jwt-alg-none: authentication bypassed with an unsigned (alg=none) token"
                    .to_string(),
                "identity",
                PoE::Proven,
                Severity::Critical,
            )
            .with_detail(format!(
                "A request with no credentials to {protected_url} was rejected (HTTP {}), but the \
                 same endpoint returned HTTP {} to a forged token whose header is alg=none and \
                 whose signature is empty. The server does not verify the signature, so any \
                 claims — including identity and role — can be forged.",
                baseline.status, resp.status
            )),
        ));
    }
    Ok(None)
}

fn b64url_encode(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | (b[2] as u32);
        out.push(A[((n >> 18) & 63) as usize] as char);
        out.push(A[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(A[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(A[(n & 63) as usize] as char);
        }
    }
    out
}

fn is_2xx(status: u16) -> bool {
    (200..300).contains(&status)
}

// --- Orchestrator -------------------------------------------------------------

/// What an identity engagement was asked to test. All fields optional so the
/// engagement can do config-only, token-only, or the full active bypass.
#[derive(Clone, Debug, Default)]
pub struct IdentityPlan {
    /// A provider metadata URL to fetch and inspect (`/.well-known/...`).
    pub discovery_url: Option<String>,
    /// A real bearer token to inspect structurally, and (if `active`) to base
    /// the alg=none forgery on.
    pub sample_token: Option<String>,
    /// A protected endpoint to replay the forged token against.
    pub protected_url: Option<String>,
    /// The header the protected endpoint reads the credential from.
    pub auth_header: String,
    /// Opt-in to the active alg=none bypass probe.
    pub active: bool,
}

pub async fn run_identity_pentest<P: ActiveProbe>(
    probe: &P,
    plan: &IdentityPlan,
    progress: &dyn DastProgress,
) -> Result<Vec<Finding>, DastError> {
    let mut out = Vec::new();

    if let Some(url) = &plan.discovery_url {
        progress.step(&format!("identity: inspecting provider metadata {url}"));
        let resp = probe
            .send(&ProbeRequest {
                method: "GET".into(),
                url: url.clone(),
                headers: Vec::new(),
                body: None,
                follow_redirects: true,
            })
            .await?;
        if let Ok(doc) = serde_json::from_str::<Value>(&resp.body) {
            out.extend(analyze_oidc_discovery(&doc, url));
        } else {
            progress.step("identity: metadata was not valid JSON; skipped");
        }
    }

    if let Some(tok) = &plan.sample_token {
        let scope = plan.discovery_url.as_deref().unwrap_or("token");
        out.extend(analyze_jwt(tok, scope));

        if plan.active
            && let Some(prot) = &plan.protected_url
        {
            let header = if plan.auth_header.is_empty() {
                "Authorization"
            } else {
                &plan.auth_header
            };
            progress.step(&format!("identity: alg=none bypass probe against {prot}"));
            if let Some(f) = run_jwt_none_probe(probe, prot, header, tok).await? {
                out.push(f);
            }
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jwt(header: &str, payload: &str) -> String {
        format!(
            "{}.{}.{}",
            b64url_encode(header.as_bytes()),
            b64url_encode(payload.as_bytes()),
            b64url_encode(b"sig")
        )
    }

    #[test]
    fn b64url_roundtrip() {
        for s in [&b""[..], b"a", b"ab", b"abc", b"abcd", br#"{"alg":"none"}"#] {
            assert_eq!(b64url_decode(&b64url_encode(s)).unwrap(), s);
        }
    }

    #[test]
    fn discovery_flags_the_weak_shapes() {
        let doc = serde_json::json!({
            "issuer": "http://idp.example",
            "authorization_endpoint": "https://idp.example/authorize",
            "token_endpoint": "https://idp.example/token",
            "response_types_supported": ["code", "token", "id_token token"],
            "grant_types_supported": ["authorization_code", "implicit"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "none"],
            // no code_challenge_methods_supported, no jwks_uri
        });
        let f =
            analyze_oidc_discovery(&doc, "https://idp.example/.well-known/openid-configuration");
        let titles: Vec<&str> = f.iter().map(|x| x.title.as_str()).collect();
        assert!(
            titles.iter().any(|t| t.contains("cleartext http")),
            "{titles:?}"
        );
        assert!(
            titles.iter().any(|t| t.contains("implicit grant")),
            "{titles:?}"
        );
        assert!(
            titles.iter().any(|t| t.contains("without PKCE")),
            "{titles:?}"
        );
        assert!(
            titles.iter().any(|t| t.contains("`none` client auth")),
            "{titles:?}"
        );
        assert!(
            titles.iter().any(|t| t.contains("no jwks_uri")),
            "{titles:?}"
        );
        assert!(f.iter().all(|x| x.category == "identity"));
    }

    #[test]
    fn discovery_clean_config_is_silent() {
        let doc = serde_json::json!({
            "issuer": "https://idp.example",
            "authorization_endpoint": "https://idp.example/authorize",
            "token_endpoint": "https://idp.example/token",
            "jwks_uri": "https://idp.example/jwks",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
        });
        assert!(
            analyze_oidc_discovery(&doc, "https://idp.example/.well-known/openid-configuration")
                .is_empty()
        );
    }

    #[test]
    fn jwt_alg_none_and_expiry() {
        let none = jwt(r#"{"alg":"none","typ":"JWT"}"#, r#"{"sub":"a"}"#);
        let f = analyze_jwt(&none, "token");
        assert!(f.iter().any(|x| x.title.contains("alg=none")));
        assert!(f.iter().any(|x| x.title.contains("no exp")));

        let hs = jwt(r#"{"alg":"HS256"}"#, r#"{"sub":"a","iat":0,"exp":100}"#);
        let f = analyze_jwt(&hs, "token");
        assert!(f.iter().any(|x| x.title.contains("symmetric HS256")));
        assert!(!f.iter().any(|x| x.title.contains("no exp")));

        let long = jwt(r#"{"alg":"RS256"}"#, r#"{"iat":0,"exp":5184000}"#); // 60 days
        let f = analyze_jwt(&long, "token");
        assert!(f.iter().any(|x| x.title.contains("exceeds 30 days")));
    }

    #[test]
    fn jwt_garbage_is_silent() {
        assert!(analyze_jwt("not-a-jwt", "token").is_empty());
        assert!(analyze_jwt("only.two", "token").is_empty());
        assert!(decode_jwt("a.b.c.d").is_none());
    }
}
