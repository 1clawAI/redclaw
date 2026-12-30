//! OpenAPI-driven API pentest.
//!
//! Given an OpenAPI (v3) document and a base URL, this module enumerates the
//! declared operations and probes them for the API-specific weaknesses generic
//! web scanners miss: **broken authentication** (a secured operation answering
//! an unauthenticated caller), **broken object-level authorization** (BOLA /
//! IDOR — one identity reading another's objects), and **missing rate limiting**.
//!
//! Same contract as the rest of the crate: the engine opens no socket. Parsing
//! and the verdict functions are pure; the orchestrator drives an injected
//! [`ActiveProbe`]. Detection stays conservative — BOLA is only ever reported
//! against object ids the engagement declared as belonging to *another*
//! identity, so a hit is a real cross-tenant read, not a guess.
#![allow(clippy::result_large_err)]

use crate::active::{ActiveProbe, ProbeRequest, ProbeResponse};
use crate::{DastError, DastProgress};
use redclaw_core::model::Finding;
use redclaw_core::{PoE, Severity};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// One operation parsed from the spec.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiEndpoint {
    pub method: String,
    /// Path template as written in the spec, e.g. `/users/{id}`.
    pub path: String,
    /// Whether the operation requires authentication (operation-level security,
    /// or the document-level default when the operation declares none).
    pub secured: bool,
    /// Name of an id-like **query** parameter the operation declares, e.g.
    /// `?userId=` or `?order_id=`. Carries the second BOLA shape: an object
    /// reference in the query string rather than the path.
    pub id_query_param: Option<String>,
    /// Scopes the operation's own `security` requirement names (the union
    /// across its requirement objects). Empty when the operation declares no
    /// scoped requirement. Drives the BFLA check.
    pub required_scopes: Vec<String>,
}

impl ApiEndpoint {
    /// Does this operation take a single path parameter (the BOLA shape)?
    fn id_param(&self) -> Option<&str> {
        let start = self.path.find('{')?;
        let end = self.path[start..].find('}')? + start;
        Some(&self.path[start + 1..end])
    }
}

/// A parameter name that denotes an object reference: `id`, `*_id`, or a
/// camelCase `*Id` (e.g. `userId`). Deliberately strict so ordinary words that
/// merely end in "id" (`valid`, `paid`, `grid`) are not treated as references.
fn looks_like_id(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "id" || lower.ends_with("_id") || name.ends_with("Id")
}

/// First id-like query parameter declared on the operation, then on the shared
/// path item. Tolerant: `$ref`s and malformed entries are skipped.
fn id_query_param(item: &Value, op: &Value) -> Option<String> {
    for src in [op.get("parameters"), item.get("parameters")] {
        let Some(arr) = src.and_then(|p| p.as_array()) else {
            continue;
        };
        for p in arr {
            let Some(o) = p.as_object() else { continue };
            if o.get("in").and_then(|v| v.as_str()) != Some("query") {
                continue;
            }
            if let Some(name) = o.get("name").and_then(|v| v.as_str())
                && looks_like_id(name)
            {
                return Some(name.to_string());
            }
        }
    }
    None
}

/// Scopes named by the operation's own `security` requirement: the union of
/// every scope array across its requirement objects. Empty when the operation
/// declares no `security` of its own (document-level security is coarse and not
/// treated as a per-operation privilege here).
fn required_scopes(op: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let Some(reqs) = op.get("security").and_then(|s| s.as_array()) else {
        return out;
    };
    for req in reqs {
        let Some(schemes) = req.as_object() else {
            continue;
        };
        for scopes in schemes.values() {
            let Some(arr) = scopes.as_array() else {
                continue;
            };
            for s in arr {
                if let Some(s) = s.as_str()
                    && !out.iter().any(|existing| existing == s)
                {
                    out.push(s.to_string());
                }
            }
        }
    }
    out
}

/// A caller identity for authorization testing: a label and the credential
/// header value to send (e.g. `("alice", "Bearer eyJ…")`).
#[derive(Clone, Debug)]
pub struct Identity {
    pub label: String,
    pub auth_header: String,
    pub auth_value: String,
    /// Object ids known to belong to this identity. Used as the *victim* ids
    /// when testing another identity for BOLA.
    pub owned_ids: Vec<String>,
    /// Scopes/roles this identity is actually granted. When non-empty, drives
    /// the BFLA check: an operation requiring a scope this identity lacks, yet
    /// served to it, is broken function-level authorization. Empty means the
    /// grants are unknown, so the BFLA check is skipped for this identity.
    pub scopes: Vec<String>,
}

/// Parse the `paths` of an OpenAPI v3 document. Tolerant: unknown shapes are
/// skipped, never panicked on. An operation is `secured` if it declares a
/// non-empty `security`, or declares none and the document sets a non-empty
/// top-level `security`.
pub fn parse_openapi(doc: &Value) -> Vec<ApiEndpoint> {
    let doc_secured = doc
        .get("security")
        .and_then(|s| s.as_array())
        .is_some_and(|a| {
            a.iter()
                .any(|r| r.as_object().is_some_and(|o| !o.is_empty()))
        });

    let mut out = Vec::new();
    let Some(paths) = doc.get("paths").and_then(|p| p.as_object()) else {
        return out;
    };
    for (path, item) in paths {
        let Some(ops) = item.as_object() else {
            continue;
        };
        for (method, op) in ops {
            let m = method.to_ascii_uppercase();
            if !["GET", "POST", "PUT", "PATCH", "DELETE"].contains(&m.as_str()) {
                continue;
            }
            let op_secured = match op.get("security").and_then(|s| s.as_array()) {
                // An explicit empty `security: []` means the operation opts out
                // of auth even if the document requires it.
                Some(a) if a.is_empty() => false,
                Some(a) => a
                    .iter()
                    .any(|r| r.as_object().is_some_and(|o| !o.is_empty())),
                None => doc_secured,
            };
            out.push(ApiEndpoint {
                method: m,
                path: path.clone(),
                secured: op_secured,
                id_query_param: id_query_param(item, op),
                required_scopes: required_scopes(op),
            });
        }
    }
    out.sort_by(|a, b| {
        (a.path.as_str(), a.method.as_str()).cmp(&(b.path.as_str(), b.method.as_str()))
    });
    out
}

fn fp(check: &str, base: &str, key: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"api|");
    h.update(check.as_bytes());
    h.update(b"|");
    h.update(crate::host_of(base).as_bytes());
    h.update(b"|");
    h.update(key.as_bytes());
    hex::encode(h.finalize())
}

fn is_2xx(s: u16) -> bool {
    (200..300).contains(&s)
}

fn join(base: &str, path: &str) -> String {
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

fn req_no_auth(url: &str) -> ProbeRequest {
    ProbeRequest {
        method: "GET".into(),
        url: url.into(),
        headers: Vec::new(),
        body: None,
        follow_redirects: false,
    }
}

fn req_as(ident: &Identity, url: &str) -> ProbeRequest {
    ProbeRequest {
        method: "GET".into(),
        url: url.into(),
        headers: vec![(ident.auth_header.clone(), ident.auth_value.clone())],
        body: None,
        follow_redirects: false,
    }
}

/// Write methods whose auth gate we probe on a live target. DELETE is
/// deliberately excluded (too destructive to send), and the body is always empty:
/// a 2xx to an empty-body write is a clean "the authorization decision let this
/// through" signal and is very unlikely to have committed a real object. This
/// keeps write-method testing safe to point at production while still catching
/// unauthenticated and under-privileged writes — the half of the API the
/// read-only GET pass cannot reach.
const WRITE_METHODS: &[&str] = &["POST", "PUT", "PATCH"];

fn req_no_auth_method(method: &str, url: &str) -> ProbeRequest {
    ProbeRequest {
        method: method.into(),
        url: url.into(),
        headers: Vec::new(),
        body: Some(String::new()),
        follow_redirects: false,
    }
}

fn req_as_method(ident: &Identity, method: &str, url: &str) -> ProbeRequest {
    ProbeRequest {
        method: method.into(),
        url: url.into(),
        headers: vec![(ident.auth_header.clone(), ident.auth_value.clone())],
        body: Some(String::new()),
        follow_redirects: false,
    }
}

fn evidence(method: &str, url: &str, resp: &ProbeResponse, note: &str) -> String {
    let head: String = resp.body.chars().take(400).collect();
    format!(
        "Request:\n{method} {url}\n\nResponse status: {}\n\n{note}\n\nResponse (head):\n{head}",
        resp.status
    )
}

/// Run the API pentest. GET operations get the full read-only suite (broken-auth,
/// BOLA/IDOR, BFLA, rate limiting). Write operations (POST/PUT/PATCH; never
/// DELETE) additionally get the two auth-gate checks that need no victim object —
/// unauthenticated write and under-privileged (BFLA) write — each sent with an
/// empty body so a 2xx is the authorization gate failing, not a committed change.
/// `identities` may be empty — then only broken-auth and rate-limit checks run;
/// BOLA needs at least two identities with declared `owned_ids`.
pub async fn run_api_pentest<P: ActiveProbe>(
    probe: &P,
    base_url: &str,
    doc: &Value,
    identities: &[Identity],
    progress: &dyn DastProgress,
) -> Result<Vec<Finding>, DastError> {
    let endpoints = parse_openapi(doc);
    progress.step(&format!(
        "api: {} operations from the spec",
        endpoints.len()
    ));
    let mut out = Vec::new();

    for ep in endpoints.iter().filter(|e| e.method == "GET") {
        // Concrete id for a templated path: a victim identity's owned id if we
        // have one, else a neutral sample so the path is at least reachable.
        let sample_id = identities
            .iter()
            .flat_map(|i| i.owned_ids.iter())
            .next()
            .cloned()
            .unwrap_or_else(|| "1".to_string());
        let concrete = ep.path.replacen(
            &format!("{{{}}}", ep.id_param().unwrap_or("")),
            &sample_id,
            1,
        );
        let url = join(base_url, &concrete);

        // 1) Broken authentication: a secured operation answering with no token.
        if ep.secured {
            let req = req_no_auth(&url);
            let resp = probe.send(&req).await?;
            if is_2xx(resp.status) {
                out.push(
                    Finding::new(
                        fp(
                            "broken-auth",
                            base_url,
                            &format!("{} {}", ep.method, ep.path),
                        ),
                        format!(
                            "broken-auth: {} {} served without credentials",
                            ep.method, ep.path
                        ),
                        "api-authz",
                        PoE::Reproduced,
                        Severity::High,
                    )
                    .with_detail(evidence(
                        &ep.method,
                        &url,
                        &resp,
                        "The spec marks this operation as requiring authentication, yet it \
                         returned success to a request carrying no credentials.",
                    )),
                );
            }
        }

        // 2) BOLA / IDOR: identity A reading an object owned by identity B.
        if ep.id_param().is_some()
            && identities.len() >= 2
            && let Some(f) = bola_probe(probe, base_url, ep, identities).await?
        {
            out.push(f);
        }

        // 2b) BOLA in a query parameter (?userId=…) rather than the path. Only
        //     for operations with no path id, so there is no template to fill.
        if ep.id_param().is_none()
            && identities.len() >= 2
            && let Some(param) = ep.id_query_param.as_deref()
            && let Some(f) = bola_query_probe(probe, base_url, ep, param, identities).await?
        {
            out.push(f);
        }

        // 4) BFLA: an identity lacking a scope the operation requires is served
        //    it anyway. Only identities with declared scopes are tested — an
        //    empty scope set means the grants are unknown, not that none are held.
        if !ep.required_scopes.is_empty() {
            for ident in identities.iter().filter(|i| !i.scopes.is_empty()) {
                let missing: Vec<&str> = ep
                    .required_scopes
                    .iter()
                    .filter(|req| !ident.scopes.iter().any(|g| g == *req))
                    .map(String::as_str)
                    .collect();
                if missing.is_empty() {
                    continue;
                }
                let resp = probe.send(&req_as(ident, &url)).await?;
                if is_2xx(resp.status) {
                    out.push(
                        Finding::new(
                            fp("bfla", base_url, &format!("{} {}", ep.method, ep.path)),
                            format!(
                                "bfla: {} invoked {} {} without the required scope ({})",
                                ident.label,
                                ep.method,
                                ep.path,
                                missing.join(", ")
                            ),
                            "api-authz",
                            PoE::Proven,
                            Severity::High,
                        )
                        .with_detail(evidence(
                            &ep.method,
                            &url,
                            &resp,
                            &format!(
                                "Identity '{}' holds scopes [{}] but the operation requires \
                                 [{}]; it was served anyway, so function-level authorization is \
                                 not enforced (BFLA).",
                                ident.label,
                                ident.scopes.join(", "),
                                ep.required_scopes.join(", ")
                            ),
                        )),
                    );
                    break;
                }
            }
        }
    }

    // Write operations (POST/PUT/PATCH) get the two auth-gate checks that do not
    // require reading or modifying a victim's object: an unauthenticated write to
    // a secured operation, and a write served to an identity missing a required
    // scope. Both send an empty body and skip DELETE (see WRITE_METHODS), so this
    // stays safe against a live target while covering the half of the API the
    // read-only GET pass cannot reach.
    for ep in endpoints
        .iter()
        .filter(|e| WRITE_METHODS.contains(&e.method.as_str()))
    {
        let sample_id = identities
            .iter()
            .flat_map(|i| i.owned_ids.iter())
            .next()
            .cloned()
            .unwrap_or_else(|| "1".to_string());
        let concrete = ep.path.replacen(
            &format!("{{{}}}", ep.id_param().unwrap_or("")),
            &sample_id,
            1,
        );
        let url = join(base_url, &concrete);

        // Unauthenticated write to a secured operation.
        if ep.secured {
            let req = req_no_auth_method(&ep.method, &url);
            let resp = probe.send(&req).await?;
            if is_2xx(resp.status) {
                out.push(
                    Finding::new(
                        fp(
                            "broken-auth",
                            base_url,
                            &format!("{} {}", ep.method, ep.path),
                        ),
                        format!(
                            "broken-auth: {} {} served without credentials",
                            ep.method, ep.path
                        ),
                        "api-authz",
                        PoE::Reproduced,
                        Severity::High,
                    )
                    .with_detail(evidence(
                        &ep.method,
                        &url,
                        &resp,
                        "The spec marks this write operation as requiring authentication, yet it \
                         returned success to a request carrying no credentials (sent with an empty \
                         body, so this is the authorization gate failing, not the payload).",
                    )),
                );
            }
        }

        // BFLA: a write served to an identity lacking a required scope.
        if !ep.required_scopes.is_empty() {
            for ident in identities.iter().filter(|i| !i.scopes.is_empty()) {
                let missing: Vec<&str> = ep
                    .required_scopes
                    .iter()
                    .filter(|req| !ident.scopes.iter().any(|g| g == *req))
                    .map(String::as_str)
                    .collect();
                if missing.is_empty() {
                    continue;
                }
                let resp = probe.send(&req_as_method(ident, &ep.method, &url)).await?;
                if is_2xx(resp.status) {
                    out.push(
                        Finding::new(
                            fp("bfla", base_url, &format!("{} {}", ep.method, ep.path)),
                            format!(
                                "bfla: {} invoked {} {} without the required scope ({})",
                                ident.label,
                                ep.method,
                                ep.path,
                                missing.join(", ")
                            ),
                            "api-authz",
                            PoE::Proven,
                            Severity::High,
                        )
                        .with_detail(evidence(
                            &ep.method,
                            &url,
                            &resp,
                            &format!(
                                "Identity '{}' holds scopes [{}] but the write operation requires \
                                 [{}]; it was served anyway, so function-level authorization is \
                                 not enforced (BFLA).",
                                ident.label,
                                ident.scopes.join(", "),
                                ep.required_scopes.join(", ")
                            ),
                        )),
                    );
                    break;
                }
            }
        }
    }

    // 3) Missing rate limiting: probe the first secured GET as the first
    //    identity, several times; no 429 across a burst is a weak signal, so it
    //    is capped low.
    if let (Some(ep), Some(id)) = (
        endpoints.iter().find(|e| e.method == "GET"),
        identities.first(),
    ) {
        let url = join(
            base_url,
            &ep.path
                .replacen(&format!("{{{}}}", ep.id_param().unwrap_or("")), "1", 1),
        );
        if let Some(f) = rate_limit_probe(probe, base_url, &url, id).await? {
            out.push(f);
        }
    }

    Ok(out)
}

async fn bola_probe<P: ActiveProbe>(
    probe: &P,
    base_url: &str,
    ep: &ApiEndpoint,
    identities: &[Identity],
) -> Result<Option<Finding>, DastError> {
    // For each ordered pair (attacker, victim), try the attacker's token against
    // one of the victim's declared object ids. A 2xx is a real cross-identity
    // read — no guessing, because the id provably belongs to the victim.
    for attacker in identities {
        for victim in identities {
            if attacker.label == victim.label {
                continue;
            }
            for vid in &victim.owned_ids {
                let path =
                    ep.path
                        .replacen(&format!("{{{}}}", ep.id_param().unwrap_or("")), vid, 1);
                let url = join(base_url, &path);
                let resp = probe.send(&req_as(attacker, &url)).await?;
                if is_2xx(resp.status) {
                    return Ok(Some(
                        Finding::new(
                            fp("bola", base_url, &format!("{} {}", ep.method, ep.path)),
                            format!(
                                "bola: {} read {}'s object via {}",
                                attacker.label, victim.label, ep.path
                            ),
                            "api-authz",
                            PoE::Proven,
                            Severity::Critical,
                        )
                        .with_detail(evidence(
                            &ep.method,
                            &url,
                            &resp,
                            &format!(
                                "Identity '{}' successfully read object id '{}', which belongs \
                                 to identity '{}'. The endpoint does not enforce object-level \
                                 ownership (BOLA / IDOR).",
                                attacker.label, vid, victim.label
                            ),
                        )),
                    ));
                }
            }
        }
    }
    Ok(None)
}

/// BOLA where the object reference is a query parameter (`?userId=<victim id>`)
/// rather than a path segment. Same proof model as `bola_probe`: a 2xx from the
/// attacker's token against the victim's own id is a real cross-identity read.
async fn bola_query_probe<P: ActiveProbe>(
    probe: &P,
    base_url: &str,
    ep: &ApiEndpoint,
    param: &str,
    identities: &[Identity],
) -> Result<Option<Finding>, DastError> {
    for attacker in identities {
        for victim in identities {
            if attacker.label == victim.label {
                continue;
            }
            for vid in &victim.owned_ids {
                let url = format!("{}?{}={}", join(base_url, &ep.path), param, vid);
                let resp = probe.send(&req_as(attacker, &url)).await?;
                if is_2xx(resp.status) {
                    return Ok(Some(
                        Finding::new(
                            fp(
                                "bola-query",
                                base_url,
                                &format!("{} {}?{}", ep.method, ep.path, param),
                            ),
                            format!(
                                "bola: {} read {}'s object via {}?{}=",
                                attacker.label, victim.label, ep.path, param
                            ),
                            "api-authz",
                            PoE::Proven,
                            Severity::Critical,
                        )
                        .with_detail(evidence(
                            &ep.method,
                            &url,
                            &resp,
                            &format!(
                                "Identity '{}' successfully read object id '{}' (belonging to \
                                 identity '{}') by passing it as the '{}' query parameter. The \
                                 endpoint does not enforce object-level ownership (BOLA / IDOR).",
                                attacker.label, vid, victim.label, param
                            ),
                        )),
                    ));
                }
            }
        }
    }
    Ok(None)
}

async fn rate_limit_probe<P: ActiveProbe>(
    probe: &P,
    base_url: &str,
    url: &str,
    id: &Identity,
) -> Result<Option<Finding>, DastError> {
    const BURST: usize = 8;
    let mut throttled = false;
    let mut ok = 0;
    for _ in 0..BURST {
        let resp = probe.send(&req_as(id, url)).await?;
        if resp.status == 429 {
            throttled = true;
            break;
        }
        if is_2xx(resp.status) {
            ok += 1;
        }
    }
    if !throttled && ok == BURST {
        return Ok(Some(
            Finding::new(
                fp("no-rate-limit", base_url, url),
                "missing-rate-limit: no throttling across a request burst",
                "api-authz",
                PoE::Observed,
                Severity::Low,
            )
            .with_detail(format!(
                "{BURST} rapid requests to {url} all succeeded with no 429 response, so the \
                 endpoint appears to apply no rate limiting — a brute-force and scraping risk."
            )),
        ));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NoProgress;

    fn spec() -> Value {
        serde_json::json!({
            "openapi": "3.0.0",
            "security": [{ "bearerAuth": [] }],
            "paths": {
                "/public/health": { "get": { "security": [] } },
                "/users/{id}": { "get": {} },
                "/orders": { "get": {} },
                "/invoice": {
                    "get": {
                        "parameters": [
                            { "name": "page", "in": "query" },
                            { "name": "invoiceId", "in": "query" }
                        ]
                    }
                },
                "/admin/metrics": {
                    "get": { "security": [{ "oauth2": ["admin"] }] }
                }
            }
        })
    }

    #[test]
    fn parse_marks_security_from_operation_and_document() {
        let eps = parse_openapi(&spec());
        let health = eps.iter().find(|e| e.path == "/public/health").unwrap();
        let users = eps.iter().find(|e| e.path == "/users/{id}").unwrap();
        assert!(!health.secured, "explicit empty security opts out");
        assert!(users.secured, "inherits document-level security");
        assert_eq!(users.id_param(), Some("id"));
    }

    struct Mock(Vec<(&'static str, &'static str, u16)>); // (url-needle, auth-value-needle, status)
    impl ActiveProbe for Mock {
        async fn send(&self, req: &ProbeRequest) -> Result<ProbeResponse, DastError> {
            let auth = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            for (u, a, s) in &self.0 {
                if req.url.contains(u) && auth.contains(*a) {
                    return Ok(ProbeResponse {
                        status: *s,
                        headers: vec![],
                        body: "{}".into(),
                    });
                }
            }
            Ok(ProbeResponse {
                status: 401,
                headers: vec![],
                body: String::new(),
            })
        }
    }

    #[tokio::test]
    async fn secured_op_answering_without_token_is_broken_auth() {
        // /users/{id} secured, but returns 200 with no auth.
        let m = Mock(vec![("/users/", "", 200)]);
        let f = run_api_pentest(&m, "https://api.example", &spec(), &[], &NoProgress)
            .await
            .unwrap();
        assert!(f.iter().any(|x| x.title.contains("without credentials")));
    }

    #[tokio::test]
    async fn secured_write_served_without_token_is_broken_auth() {
        // POST /widgets inherits document-level security but answers 201 to a
        // request carrying no credentials — a write served unauthenticated.
        let spec = serde_json::json!({
            "openapi": "3.0.0",
            "security": [{ "bearerAuth": [] }],
            "paths": { "/widgets": { "post": {} } }
        });
        let m = Mock(vec![("/widgets", "", 201)]);
        let f = run_api_pentest(&m, "https://api.example", &spec, &[], &NoProgress)
            .await
            .unwrap();
        assert!(
            f.iter()
                .any(|x| x.title.contains("POST /widgets")
                    && x.title.contains("without credentials")),
            "an unauthenticated POST to a secured operation is broken-auth"
        );
    }

    #[tokio::test]
    async fn under_privileged_write_is_bfla() {
        // PUT /admin/config requires the "admin" scope; a read-scoped identity is
        // served it anyway (200), which is broken function-level authorization.
        let spec = serde_json::json!({
            "openapi": "3.0.0",
            "paths": {
                "/admin/config": { "put": { "security": [{ "oauth2": ["admin"] }] } }
            }
        });
        let user = Identity {
            label: "user".into(),
            auth_header: "Authorization".into(),
            auth_value: "Bearer user".into(),
            owned_ids: vec![],
            scopes: vec!["read".into()],
        };
        let m = Mock(vec![("/admin/config", "user", 200)]);
        let f = run_api_pentest(&m, "https://api.example", &spec, &[user], &NoProgress)
            .await
            .unwrap();
        assert!(
            f.iter()
                .any(|x| x.title.contains("bfla") && x.title.contains("PUT /admin/config")),
            "a write served to an identity missing the required scope is BFLA"
        );
    }

    #[tokio::test]
    async fn delete_is_never_probed() {
        // DELETE /users/{id} is secured and would answer 200 to anyone, but the
        // pentest must never send a DELETE (too destructive), so nothing fires.
        let spec = serde_json::json!({
            "openapi": "3.0.0",
            "security": [{ "bearerAuth": [] }],
            "paths": { "/users/{id}": { "delete": {} } }
        });
        let m = Mock(vec![("/users/", "", 200)]);
        let f = run_api_pentest(&m, "https://api.example", &spec, &[], &NoProgress)
            .await
            .unwrap();
        assert!(f.is_empty(), "DELETE operations are never probed");
    }

    #[tokio::test]
    async fn bola_reported_only_on_real_cross_identity_read() {
        // alice's token reads bob's object id "b-7" with a 200.
        let idents = vec![
            Identity {
                label: "alice".into(),
                auth_header: "Authorization".into(),
                auth_value: "Bearer alice".into(),
                owned_ids: vec!["a-1".into()],
                scopes: vec![],
            },
            Identity {
                label: "bob".into(),
                auth_header: "Authorization".into(),
                auth_value: "Bearer bob".into(),
                owned_ids: vec!["b-7".into()],
                scopes: vec![],
            },
        ];
        // With a token present, /users/b-7 returns 200; broken-auth (no token) stays 401.
        let m = Mock(vec![
            ("/users/b-7", "Bearer", 200),
            ("/users/a-1", "Bearer", 200),
        ]);
        let f = run_api_pentest(&m, "https://api.example", &spec(), &idents, &NoProgress)
            .await
            .unwrap();
        let bola = f
            .iter()
            .find(|x| x.title.starts_with("bola:"))
            .expect("a BOLA finding");
        assert_eq!(bola.poe, PoE::Proven);
        assert_eq!(bola.severity, Severity::Critical);
    }

    #[test]
    fn parse_picks_the_id_like_query_param() {
        let eps = parse_openapi(&spec());
        let inv = eps.iter().find(|e| e.path == "/invoice").unwrap();
        assert_eq!(inv.id_query_param.as_deref(), Some("invoiceId"));
        // Path-param and no-param endpoints carry no query id.
        let users = eps.iter().find(|e| e.path == "/users/{id}").unwrap();
        assert!(users.id_query_param.is_none());
    }

    #[test]
    fn looks_like_id_is_strict() {
        assert!(looks_like_id("id"));
        assert!(looks_like_id("user_id"));
        assert!(looks_like_id("userId"));
        assert!(!looks_like_id("valid"));
        assert!(!looks_like_id("paid"));
        assert!(!looks_like_id("page"));
    }

    #[tokio::test]
    async fn query_param_bola_is_proven_on_cross_identity_read() {
        // alice's token reads bob's invoice "b-7" via ?invoiceId=b-7 → 200.
        let idents = vec![
            Identity {
                label: "alice".into(),
                auth_header: "Authorization".into(),
                auth_value: "Bearer alice".into(),
                owned_ids: vec!["a-1".into()],
                scopes: vec![],
            },
            Identity {
                label: "bob".into(),
                auth_header: "Authorization".into(),
                auth_value: "Bearer bob".into(),
                owned_ids: vec!["b-7".into()],
                scopes: vec![],
            },
        ];
        let m = Mock(vec![
            ("invoiceId=b-7", "Bearer", 200),
            ("invoiceId=a-1", "Bearer", 200),
        ]);
        let f = run_api_pentest(&m, "https://api.example", &spec(), &idents, &NoProgress)
            .await
            .unwrap();
        let bola = f
            .iter()
            .find(|x| x.title.contains("via /invoice?invoiceId="))
            .expect("a query-param BOLA finding");
        assert_eq!(bola.poe, PoE::Proven);
        assert_eq!(bola.severity, Severity::Critical);
    }

    #[tokio::test]
    async fn query_param_bola_silent_when_ownership_enforced() {
        // The endpoint rejects the cross-identity read (403) → no finding.
        let idents = vec![
            Identity {
                label: "alice".into(),
                auth_header: "Authorization".into(),
                auth_value: "Bearer alice".into(),
                owned_ids: vec!["a-1".into()],
                scopes: vec![],
            },
            Identity {
                label: "bob".into(),
                auth_header: "Authorization".into(),
                auth_value: "Bearer bob".into(),
                owned_ids: vec!["b-7".into()],
                scopes: vec![],
            },
        ];
        // Only each identity's own id returns 200; the cross reads fall through
        // to the Mock default (401).
        let m = Mock(vec![]);
        let f = run_api_pentest(&m, "https://api.example", &spec(), &idents, &NoProgress)
            .await
            .unwrap();
        assert!(f.iter().all(|x| !x.title.contains("invoiceId")));
    }

    #[test]
    fn parse_collects_operation_required_scopes() {
        let eps = parse_openapi(&spec());
        let admin = eps.iter().find(|e| e.path == "/admin/metrics").unwrap();
        assert_eq!(admin.required_scopes, vec!["admin".to_string()]);
        // An operation with no scoped requirement carries none.
        let orders = eps.iter().find(|e| e.path == "/orders").unwrap();
        assert!(orders.required_scopes.is_empty());
    }

    #[tokio::test]
    async fn bfla_proven_when_an_unscoped_identity_is_served() {
        // alice lacks the "admin" scope the operation requires, yet gets 200.
        let idents = vec![Identity {
            label: "alice".into(),
            auth_header: "Authorization".into(),
            auth_value: "Bearer alice".into(),
            owned_ids: vec![],
            scopes: vec!["user".into()],
        }];
        let m = Mock(vec![("/admin/metrics", "Bearer", 200)]);
        let f = run_api_pentest(&m, "https://api.example", &spec(), &idents, &NoProgress)
            .await
            .unwrap();
        let bfla = f
            .iter()
            .find(|x| x.title.starts_with("bfla:"))
            .expect("a BFLA finding");
        assert_eq!(bfla.poe, PoE::Proven);
        assert_eq!(bfla.severity, Severity::High);
        assert!(bfla.title.contains("admin"), "names the missing scope");
    }

    #[tokio::test]
    async fn bfla_silent_when_identity_holds_the_scope() {
        // alice actually has "admin" → holding the required scope is not a finding.
        let idents = vec![Identity {
            label: "alice".into(),
            auth_header: "Authorization".into(),
            auth_value: "Bearer alice".into(),
            owned_ids: vec![],
            scopes: vec!["admin".into()],
        }];
        let m = Mock(vec![("/admin/metrics", "Bearer", 200)]);
        let f = run_api_pentest(&m, "https://api.example", &spec(), &idents, &NoProgress)
            .await
            .unwrap();
        assert!(f.iter().all(|x| !x.title.starts_with("bfla:")));
    }

    #[tokio::test]
    async fn bfla_skipped_when_scopes_unknown() {
        // Empty scope set = grants unknown, so no BFLA claim even on a 200.
        let idents = vec![Identity {
            label: "alice".into(),
            auth_header: "Authorization".into(),
            auth_value: "Bearer alice".into(),
            owned_ids: vec![],
            scopes: vec![],
        }];
        let m = Mock(vec![("/admin/metrics", "Bearer", 200)]);
        let f = run_api_pentest(&m, "https://api.example", &spec(), &idents, &NoProgress)
            .await
            .unwrap();
        assert!(f.iter().all(|x| !x.title.starts_with("bfla:")));
    }

    #[tokio::test]
    async fn no_bola_without_two_identities() {
        let idents = vec![Identity {
            label: "solo".into(),
            auth_header: "Authorization".into(),
            auth_value: "Bearer s".into(),
            owned_ids: vec!["x".into()],
            scopes: vec![],
        }];
        let m = Mock(vec![("/users/", "Bearer", 200)]);
        let f = run_api_pentest(&m, "https://api.example", &spec(), &idents, &NoProgress)
            .await
            .unwrap();
        assert!(f.iter().all(|x| !x.title.starts_with("bola:")));
    }
}
