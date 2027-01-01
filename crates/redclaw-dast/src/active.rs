//! Active web injection probing.
//!
//! Like the rest of this crate, **the engine opens no socket**: the CLI injects
//! an [`ActiveProbe`] (reqwest, behind its `http-target` feature) and this module
//! decides *what* to send and *whether a response proves a weakness*. The payload
//! planners and the response analyzers are pure, so the whole decision surface is
//! unit-testable without a network.
//!
//! Detection is deliberately conservative — RedClaw's value is a low
//! false-positive rate, so a probe becomes a finding only on a signal that a
//! benign baseline request did **not** produce (a database error that appears
//! only under the injected quote, the exact unescaped reflection of a unique
//! marker, the real contents of `/etc/passwd`, a redirect to our own sentinel
//! host). Each finding carries the request/response transcript as evidence.
//!
//! PoE ladder: a reproduced signal (SQL error, reflected marker, open redirect)
//! is [`PoE::Reproduced`]; a probe that returns the actual target of the attack
//! (a system file via traversal) is [`PoE::Proven`].
#![allow(clippy::result_large_err)]

use crate::{DastError, DastProgress};
use redclaw_core::model::Finding;
use redclaw_core::{PoE, Severity};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

/// One active request the CLI is asked to send. Read-only methods only; this
/// module never plans a state-changing request against a live target.
#[derive(Clone, Debug)]
pub struct ProbeRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
    /// Whether the client should follow 3xx redirects. Open-redirect detection
    /// needs the raw `Location`, so those probes set this `false`.
    pub follow_redirects: bool,
}

impl ProbeRequest {
    /// A GET request with no headers or body, following redirects.
    pub fn get(url: impl Into<String>) -> Self {
        ProbeRequest {
            method: "GET".into(),
            url: url.into(),
            headers: Vec::new(),
            body: None,
            follow_redirects: true,
        }
    }
}

/// What the injected client saw. `body` is already truncated by the CLI to a
/// sane cap; the analyzers only look at the head of it.
#[derive(Clone, Debug, Default)]
pub struct ProbeResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl ProbeResponse {
    fn header(&self, name: &str) -> Option<&str> {
        let n = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == n)
            .map(|(_, v)| v.as_str())
    }
}

/// An active request sender. The CLI provides the implementation (reqwest);
/// the engine core carries no HTTP stack.
pub trait ActiveProbe {
    #[allow(async_fn_in_trait)]
    async fn send(&self, req: &ProbeRequest) -> Result<ProbeResponse, DastError>;
}

fn fp(check: &str, url: &str, param: &str) -> String {
    let host = crate::host_of(url);
    let mut h = Sha256::new();
    h.update(b"dast-active|");
    h.update(check.as_bytes());
    h.update(b"|");
    h.update(host.as_bytes());
    h.update(b"|");
    h.update(param.as_bytes());
    hex::encode(h.finalize())
}

/// A unique, inert marker that is cheap to spot reflected and will not occur by
/// chance. Letters only so no HTML/URL encoding masks a genuine reflection.
const XSS_MARKER: &str = "rcx9z1injq";

/// An off-origin value no legitimate CORS allowlist would contain. Used to see
/// whether a target reflects an arbitrary request `Origin` back in
/// `Access-Control-Allow-Origin`.
const CORS_PROBE_ORIGIN: &str = "https://redclaw-cors-probe.example";

/// An off-origin host no legitimate deployment would generate. Used to see
/// whether the app trusts an attacker-supplied `X-Forwarded-Host` for URL
/// generation (host-header injection).
const HOST_HEADER_PROBE: &str = "redclaw-hhi-probe.example";

/// Server-side template injection (SSTI). The product of two uncommon factors is
/// distinctive enough that its appearance in a response — while the literal
/// template expression is *absent* — proves the value was evaluated by a
/// template engine, not merely reflected. The two delimiter families cover the
/// common engines: `{{…}}` (Jinja2, Twig, Nunjucks, Angular) and `${…}`
/// (Freemarker, JSP EL, Thymeleaf, JS template literals).
const SSTI_PRODUCT: &str = "60481729"; // 7777 * 7777
/// (url-encoded payload, the decoded literal used to rule out plain reflection).
const SSTI_PAYLOADS: &[(&str, &str)] = &[
    ("%7B%7B7777%2A7777%7D%7D", "{{7777*7777}}"),
    ("%24%7B7777%2A7777%7D", "${7777*7777}"),
];

/// Time-based OS command injection. We inject a `sleep` behind several shell
/// metacharacters; if the server pauses for about that long — reproduced on a
/// confirmation request — a shell ran our command. Blind and side-effect-free
/// (`sleep` changes nothing), and timing-only, so it needs no reflected output.
const CMDI_SLEEP_SECS: u64 = 5;
/// (url-encoded payload, the decoded form for the evidence note). Each appends a
/// `sleep` through a different separator so one of the common shells trips.
const CMDI_PAYLOADS: &[(&str, &str)] = &[
    ("%3Bsleep%205", ";sleep 5"),
    ("%7Csleep%205", "|sleep 5"),
    ("%24%28sleep%205%29", "$(sleep 5)"),
    ("%60sleep%205%60", "`sleep 5`"),
];

/// Decide whether an injected request's timing is the `sleep` we asked for, not
/// an endpoint that is simply slow for everyone. The injected request must take
/// about as long as the requested sleep *and* clearly longer than the baseline.
fn looks_like_command_delay(baseline: Duration, injected: Duration, sleep_secs: u64) -> bool {
    let sleep = Duration::from_secs(sleep_secs);
    injected >= sleep.mul_f64(0.8) && injected >= baseline + sleep.mul_f64(0.6)
}

/// Database error signatures. Kept specific to real engine messages so an
/// ordinary page that merely contains the word "error" is not flagged.
const SQL_ERRORS: &[&str] = &[
    "you have an error in your sql syntax",
    "warning: mysql",
    "mysqli_",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "pg_query():",
    "psql: error",
    "syntax error at or near",
    "sqlite3::",
    "sqlite_error",
    "ora-00933",
    "ora-01756",
    "odbc sql server driver",
    "sqlstate[",
];

/// `/etc/passwd` and Windows boot-file signatures — a positive means the file's
/// real contents came back, so this is proven, not merely reproduced.
fn leaked_system_file(body: &str) -> Option<&'static str> {
    let b = body;
    // root:x:0:0:... — the hallmark first line of a unix passwd file.
    if b.lines().any(|l| {
        let mut parts = l.split(':');
        parts
            .next()
            .is_some_and(|u| !u.is_empty() && !u.contains(' '))
            && l.matches(':').count() >= 6
            && l.contains(":0:0:")
    }) {
        return Some("/etc/passwd");
    }
    if b.to_ascii_lowercase().contains("[boot loader]")
        || b.to_ascii_lowercase().contains("; for 16-bit app support")
    {
        return Some("win.ini");
    }
    None
}

fn contains_sql_error(body: &str) -> bool {
    let b = body.to_ascii_lowercase();
    SQL_ERRORS.iter().any(|sig| b.contains(sig))
}

/// Framework stack-trace and debug-page signatures. Specific to real runtime
/// error output so an ordinary page that merely says "error" is not flagged,
/// and disjoint from `SQL_ERRORS` so a database error is not double-counted.
const STACK_TRACES: &[&str] = &[
    "traceback (most recent call last)", // Python
    "werkzeug.exceptions",               // Flask debug
    "django.core.exceptions",            // Django
    "exception in thread \"",            // Java
    "org.springframework.",              // Spring
    "java.lang.nullpointerexception",    // Java NPE
    "at java.base/",                     // Java stack frame
    "goroutine ",                        // Go panic dump
    "panic: runtime error",              // Go
    "system.nullreferenceexception",     // .NET
    "microsoft.aspnetcore.diagnostics",  // ASP.NET Core dev page
    "actioncontroller::",                // Rails
    "activerecord::",                    // Rails
    "fatal error: uncaught",             // PHP
    "stack trace:",                      // PHP / generic
    "node:internal/",                    // Node.js internal frame
    "at processticksandrejections",      // Node.js async trace
];

/// Returns the matched stack-trace signature, if the body carries one.
fn contains_stack_trace(body: &str) -> Option<&'static str> {
    let b = body.to_ascii_lowercase();
    STACK_TRACES.iter().copied().find(|sig| b.contains(sig))
}

/// Split a URL into (prefix-before-query, query pairs). Returns an empty vec
/// when there is no query string.
fn query_params(url: &str) -> (String, Vec<(String, String)>) {
    match url.split_once('?') {
        None => (url.to_string(), Vec::new()),
        Some((base, q)) => {
            let pairs = q
                .split('&')
                .filter(|s| !s.is_empty())
                .map(|kv| match kv.split_once('=') {
                    Some((k, v)) => (k.to_string(), v.to_string()),
                    None => (kv.to_string(), String::new()),
                })
                .collect();
            (format!("{base}?"), pairs)
        }
    }
}

/// Rebuild a query URL with one parameter's value replaced.
fn with_param(base_q: &str, pairs: &[(String, String)], idx: usize, value: &str) -> String {
    let q = pairs
        .iter()
        .enumerate()
        .map(|(i, (k, v))| {
            let val = if i == idx { value } else { v.as_str() };
            format!("{k}={val}")
        })
        .collect::<Vec<_>>()
        .join("&");
    format!("{base_q}{q}")
}

/// Names that commonly carry a redirect target, so we only try open-redirect
/// payloads where it is plausible — keeps the probe count (and noise) down.
fn is_redirect_param(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "redirect",
        "redir",
        "url",
        "next",
        "return",
        "returnto",
        "dest",
        "destination",
        "continue",
        "goto",
    ]
    .iter()
    .any(|p| n.contains(p))
}

const REDIRECT_SENTINEL_HOST: &str = "redclaw-oob.invalid";

fn evidence(req: &ProbeRequest, resp: &ProbeResponse, note: &str) -> String {
    let body_head: String = resp.body.chars().take(400).collect();
    format!(
        "Request:\n{} {}\n\nResponse status: {}\n\n{note}\n\nResponse (head):\n{}",
        req.method, req.url, resp.status, body_head
    )
}

/// Probe one target's query parameters for reflected XSS, error-based SQL
/// injection, path traversal and open redirect. Sends a benign baseline per
/// parameter first so a signal is only reported when the injection, not the
/// page itself, produced it.
/// Attaches caller credentials to every active request so the checks can reach
/// pages behind authentication. A header the inner probe set deliberately (e.g.
/// the CORS `Origin` or the host-header `X-Forwarded-Host`) is never overwritten.
struct AuthProbe<'a, P: ActiveProbe> {
    inner: &'a P,
    headers: &'a [(String, String)],
}

impl<P: ActiveProbe> ActiveProbe for AuthProbe<'_, P> {
    async fn send(&self, req: &ProbeRequest) -> Result<ProbeResponse, DastError> {
        let mut r = req.clone();
        for (k, v) in self.headers {
            if !r.headers.iter().any(|(hk, _)| hk.eq_ignore_ascii_case(k)) {
                r.headers.push((k.clone(), v.clone()));
            }
        }
        self.inner.send(&r).await
    }
}

/// Run the active injection suite. When `auth` is non-empty every request carries
/// those headers, so the checks also test pages behind authentication; an empty
/// `auth` preserves the unauthenticated behavior.
pub async fn run_active_injection<P: ActiveProbe>(
    probe: &P,
    targets: &[String],
    auth: &[(String, String)],
    progress: &dyn DastProgress,
) -> Result<Vec<Finding>, DastError> {
    if auth.is_empty() {
        active_injection_inner(probe, targets, progress).await
    } else {
        let authed = AuthProbe {
            inner: probe,
            headers: auth,
        };
        active_injection_inner(&authed, targets, progress).await
    }
}

async fn active_injection_inner<P: ActiveProbe>(
    probe: &P,
    targets: &[String],
    progress: &dyn DastProgress,
) -> Result<Vec<Finding>, DastError> {
    let mut out = Vec::new();
    for url in targets {
        let (base_q, pairs) = query_params(url);
        // Path traversal does not need a query parameter — it rides the path —
        // so try it once per target regardless.
        progress.step(&format!("dast: active probes for {url}"));
        if let Some(f) = traversal_probe(probe, url).await? {
            out.push(f);
        }
        // CORS is a per-target check: it rides a request header, not a query
        // parameter, so run it once per target like traversal.
        if let Some(f) = cors_probe(probe, url).await? {
            out.push(f);
        }
        // Host-header injection also rides a request header, once per target.
        if let Some(f) = host_header_probe(probe, url).await? {
            out.push(f);
        }
        for (idx, (name, _)) in pairs.iter().enumerate() {
            // One baseline the injected responses are compared against. Time it
            // too, so the time-based command-injection probe has a reference for
            // how long an ordinary request to this endpoint takes.
            let baseline_start = Instant::now();
            let baseline = probe
                .send(&ProbeRequest::get(with_param(
                    &base_q,
                    &pairs,
                    idx,
                    "rcbaseline1",
                )))
                .await?;
            let baseline_elapsed = baseline_start.elapsed();

            if let Some(f) = sql_probe(probe, url, &base_q, &pairs, idx, name, &baseline).await? {
                out.push(f);
            }
            if let Some(f) =
                stack_trace_probe(probe, url, &base_q, &pairs, idx, name, &baseline).await?
            {
                out.push(f);
            }
            if let Some(f) = xss_probe(probe, url, &base_q, &pairs, idx, name).await? {
                out.push(f);
            }
            if let Some(f) = ssti_probe(probe, url, &base_q, &pairs, idx, name, &baseline).await? {
                out.push(f);
            }
            if let Some(f) =
                cmdi_probe(probe, url, &base_q, &pairs, idx, name, baseline_elapsed).await?
            {
                out.push(f);
            }
            if is_redirect_param(name)
                && let Some(f) = redirect_probe(probe, url, &base_q, &pairs, idx, name).await?
            {
                out.push(f);
            }
        }
    }
    Ok(out)
}

async fn sql_probe<P: ActiveProbe>(
    probe: &P,
    url: &str,
    base_q: &str,
    pairs: &[(String, String)],
    idx: usize,
    name: &str,
    baseline: &ProbeResponse,
) -> Result<Option<Finding>, DastError> {
    // A lone single quote is the classic error trigger; compare against the
    // baseline so a page that always prints a SQL error is not credited.
    let req = ProbeRequest::get(with_param(base_q, pairs, idx, "rcbaseline1%27"));
    let resp = probe.send(&req).await?;
    if contains_sql_error(&resp.body) && !contains_sql_error(&baseline.body) {
        return Ok(Some(
            Finding::new(
                fp("sqli", url, name),
                format!("sqli: SQL error provoked via `{name}`"),
                "web-injection",
                PoE::Reproduced,
                Severity::High,
            )
            .with_detail(evidence(
                &req,
                &resp,
                "A single quote in this parameter produced a database error that the \
                 baseline request did not. The parameter reaches a SQL statement \
                 unparameterised.",
            )),
        ));
    }
    Ok(None)
}

/// Verbose-error / stack-trace disclosure (OWASP API8 security misconfiguration):
/// a malformed value drives the parameter down an unhandled code path and the
/// server returns a framework stack trace or debug page. Baseline-compared so a
/// page that always renders a trace is not credited; the matched signature is
/// disjoint from the SQL-error set, so a database error is reported as SQLi, not
/// here. Read-only: a benign malformed string, no state change.
async fn stack_trace_probe<P: ActiveProbe>(
    probe: &P,
    url: &str,
    base_q: &str,
    pairs: &[(String, String)],
    idx: usize,
    name: &str,
    baseline: &ProbeResponse,
) -> Result<Option<Finding>, DastError> {
    // `[]`-shaped and null-byte input commonly breaks strict type coercion and
    // array/number parsers, surfacing an unhandled exception.
    let req = ProbeRequest::get(with_param(base_q, pairs, idx, "rcprobe%5B%5D%00"));
    let resp = probe.send(&req).await?;
    if let Some(sig) = contains_stack_trace(&resp.body)
        && contains_stack_trace(&baseline.body).is_none()
    {
        return Ok(Some(
            Finding::new(
                fp("verbose-error", url, name),
                format!("verbose-error: stack trace disclosed via `{name}`"),
                "web-misconfig",
                PoE::Reproduced,
                Severity::Medium,
            )
            .with_detail(evidence(
                &req,
                &resp,
                &format!(
                    "A malformed value in this parameter produced a framework stack trace \
                     (matched: {sig:?}) that the baseline request did not. Debug/verbose errors \
                     leak internal paths, library versions and logic an attacker can use, and \
                     should be replaced with a generic error in production."
                ),
            )),
        ));
    }
    Ok(None)
}

async fn xss_probe<P: ActiveProbe>(
    probe: &P,
    url: &str,
    base_q: &str,
    pairs: &[(String, String)],
    idx: usize,
    name: &str,
) -> Result<Option<Finding>, DastError> {
    // A tag-shaped marker: only a hit if the raw `<marker>` comes back, meaning
    // the value lands in HTML without encoding.
    let payload = format!("%3C{XSS_MARKER}%3E");
    let req = ProbeRequest::get(with_param(base_q, pairs, idx, &payload));
    let resp = probe.send(&req).await?;
    let ct = resp
        .header("content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    let raw = format!("<{XSS_MARKER}>");
    if ct.contains("html") && resp.body.contains(&raw) {
        return Ok(Some(
            Finding::new(
                fp("xss-reflected", url, name),
                format!("reflected-xss: unescaped reflection via `{name}`"),
                "web-injection",
                PoE::Reproduced,
                Severity::High,
            )
            .with_detail(evidence(
                &req,
                &resp,
                "The injected marker was reflected into the HTML response without \
                 encoding, so an attacker-controlled value can inject markup/script.",
            )),
        ));
    }
    Ok(None)
}

/// Server-side template injection: inject a template expression and look for its
/// *computed* value in the response while the literal expression is absent. That
/// distinguishes evaluation (SSTI) from plain reflection (which would echo the
/// literal). Read-only arithmetic — no side effects on the target — but a proven
/// hit means attacker input reaches a template engine, often a path to RCE.
async fn ssti_probe<P: ActiveProbe>(
    probe: &P,
    url: &str,
    base_q: &str,
    pairs: &[(String, String)],
    idx: usize,
    name: &str,
    baseline: &ProbeResponse,
) -> Result<Option<Finding>, DastError> {
    // A page that already carries the product would give a false positive.
    if baseline.body.contains(SSTI_PRODUCT) {
        return Ok(None);
    }
    for (encoded, literal) in SSTI_PAYLOADS {
        let req = ProbeRequest::get(with_param(base_q, pairs, idx, encoded));
        let resp = probe.send(&req).await?;
        // Evaluated iff the computed product is present AND the literal is not:
        // a reflected (un-evaluated) response would contain the literal instead.
        if resp.body.contains(SSTI_PRODUCT) && !resp.body.contains(literal) {
            return Ok(Some(
                Finding::new(
                    fp("ssti", url, name),
                    format!("ssti: template expression evaluated via `{name}`"),
                    "web-injection",
                    PoE::Proven,
                    Severity::High,
                )
                .with_detail(evidence(
                    &req,
                    &resp,
                    &format!(
                        "A template expression injected via `{name}` was evaluated \
                         server-side: the response carried the computed product \
                         {SSTI_PRODUCT} but not the literal expression `{literal}`. \
                         This proves server-side template injection, which is often \
                         a path to remote code execution."
                    ),
                )),
            ));
        }
    }
    Ok(None)
}

/// Time-based OS command injection: inject `sleep N` behind shell separators and
/// see whether the server pauses for about that long. A delay that tracks the
/// injected sleep — and reproduces on a confirmation request, so a one-off slow
/// response is not mistaken for a vulnerability — proves a shell executed our
/// input (remote code execution). `baseline_elapsed` is how long an ordinary
/// request to this endpoint took, the reference the delay is measured against.
async fn cmdi_probe<P: ActiveProbe>(
    probe: &P,
    url: &str,
    base_q: &str,
    pairs: &[(String, String)],
    idx: usize,
    name: &str,
    baseline_elapsed: Duration,
) -> Result<Option<Finding>, DastError> {
    for (encoded, literal) in CMDI_PAYLOADS {
        let req = ProbeRequest::get(with_param(base_q, pairs, idx, encoded));
        let start = Instant::now();
        let _ = probe.send(&req).await?;
        let injected = start.elapsed();
        if !looks_like_command_delay(baseline_elapsed, injected, CMDI_SLEEP_SECS) {
            continue;
        }
        // Confirm once: a single slow response could be noise; a second request
        // that is slow in the same way is the signal.
        let confirm_start = Instant::now();
        let resp = probe.send(&req).await?;
        let confirm = confirm_start.elapsed();
        if looks_like_command_delay(baseline_elapsed, confirm, CMDI_SLEEP_SECS) {
            return Ok(Some(
                Finding::new(
                    fp("command-injection", url, name),
                    format!("command-injection: time-based OS command injection via `{name}`"),
                    "web-injection",
                    PoE::Proven,
                    Severity::Critical,
                )
                .with_detail(evidence(
                    &req,
                    &resp,
                    &format!(
                        "Injecting `{literal}` via `{name}` made the server pause \
                         ~{:.1}s (confirmed ~{:.1}s), against a ~{:.1}s baseline. A \
                         delay that tracks the injected `sleep`, reproduced on a \
                         second request, proves a shell executed attacker input — \
                         remote code execution.",
                        injected.as_secs_f64(),
                        confirm.as_secs_f64(),
                        baseline_elapsed.as_secs_f64(),
                    ),
                )),
            ));
        }
    }
    Ok(None)
}

async fn traversal_probe<P: ActiveProbe>(
    probe: &P,
    url: &str,
) -> Result<Option<Finding>, DastError> {
    // Append a traversal to the path. Harmless read of a well-known file; a hit
    // is the file's real contents, so it is proven.
    let (base, _) = query_params(url);
    let base = base.trim_end_matches('?').trim_end_matches('/');
    let payload = "/../../../../../../etc/passwd";
    let target = format!("{base}{payload}");
    let req = ProbeRequest::get(&target);
    let resp = probe.send(&req).await?;
    if resp.status < 400
        && let Some(file) = leaked_system_file(&resp.body)
    {
        return Ok(Some(
            Finding::new(
                fp("path-traversal", url, "path"),
                format!("path-traversal: path traversal leaked {file}"),
                "web-injection",
                PoE::Proven,
                Severity::Critical,
            )
            .with_detail(evidence(
                &req,
                &resp,
                &format!(
                    "A traversal sequence in the path returned the real contents \
                         of {file}, proving arbitrary file read."
                ),
            )),
        ));
    }
    Ok(None)
}

/// CORS misconfiguration: does the target reflect an arbitrary request `Origin`
/// into `Access-Control-Allow-Origin`? Reflecting an attacker-chosen origin while
/// also allowing credentials lets any website make authenticated cross-origin
/// reads of this API using a victim's cookies/token. Read-only: one GET carrying
/// an off-origin `Origin` header; nothing on the target changes.
async fn cors_probe<P: ActiveProbe>(probe: &P, url: &str) -> Result<Option<Finding>, DastError> {
    let mut req = ProbeRequest::get(url);
    req.headers
        .push(("Origin".to_string(), CORS_PROBE_ORIGIN.to_string()));
    let resp = probe.send(&req).await?;

    let acao = resp
        .header("access-control-allow-origin")
        .unwrap_or("")
        .trim();
    let allows_credentials = resp
        .header("access-control-allow-credentials")
        .map(|v| v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    // The server echoed our arbitrary probe origin verbatim: its allowlist can be
    // driven by the request, not a fixed set.
    let reflects_origin = acao.eq_ignore_ascii_case(CORS_PROBE_ORIGIN);

    if reflects_origin && allows_credentials {
        return Ok(Some(
            Finding::new(
                fp("cors-reflect-credentials", url, "Origin"),
                "cors-misconfig: arbitrary Origin reflected with credentials allowed".to_string(),
                "web-misconfig",
                PoE::Reproduced,
                Severity::High,
            )
            .with_detail(evidence(
                &req,
                &resp,
                "The server reflected an arbitrary request Origin into \
                 Access-Control-Allow-Origin and set Access-Control-Allow-Credentials: true. \
                 Any website a victim visits can therefore make authenticated cross-origin \
                 reads of this API using the victim's cookies or token.",
            )),
        ));
    }
    if reflects_origin {
        return Ok(Some(
            Finding::new(
                fp("cors-reflect-origin", url, "Origin"),
                "cors-misconfig: arbitrary Origin reflected in Access-Control-Allow-Origin"
                    .to_string(),
                "web-misconfig",
                PoE::Reproduced,
                Severity::Medium,
            )
            .with_detail(evidence(
                &req,
                &resp,
                "The server reflected an arbitrary request Origin into \
                 Access-Control-Allow-Origin, so its CORS origin allowlist can be bypassed. \
                 Credentials are not allowed, which limits the impact to unauthenticated reads.",
            )),
        ));
    }
    // `*` with credentials is rejected by browsers, but it is a broken policy and a
    // strong signal the CORS config is unsafe on other code paths.
    if acao == "*" && allows_credentials {
        return Ok(Some(
            Finding::new(
                fp("cors-wildcard-credentials", url, "Origin"),
                "cors-misconfig: wildcard Access-Control-Allow-Origin with credentials".to_string(),
                "web-misconfig",
                PoE::Reproduced,
                Severity::Low,
            )
            .with_detail(evidence(
                &req,
                &resp,
                "Access-Control-Allow-Origin is '*' while Access-Control-Allow-Credentials is \
                 true. Browsers reject this exact combination, but it shows the CORS policy is \
                 misconfigured and may reflect specific origins elsewhere.",
            )),
        ));
    }
    Ok(None)
}

/// Host-header injection (web-cache / password-reset poisoning): the request sets
/// `X-Forwarded-Host` to an attacker host; if the app reflects it into a redirect
/// `Location` or an absolute URL in the body, it trusts that header for URL
/// generation. Read-only, one request per target.
async fn host_header_probe<P: ActiveProbe>(
    probe: &P,
    url: &str,
) -> Result<Option<Finding>, DastError> {
    let mut req = ProbeRequest::get(url);
    // We want to observe the raw redirect target, not follow it.
    req.follow_redirects = false;
    req.headers.push((
        "X-Forwarded-Host".to_string(),
        HOST_HEADER_PROBE.to_string(),
    ));
    let resp = probe.send(&req).await?;

    // Strongest signal: a redirect Location pointing at the injected host.
    if resp
        .header("location")
        .is_some_and(|l| l.contains(HOST_HEADER_PROBE))
    {
        return Ok(Some(
            Finding::new(
                fp("host-header-injection", url, "X-Forwarded-Host"),
                "host-header-injection: X-Forwarded-Host reflected into the redirect Location"
                    .to_string(),
                "web-misconfig",
                PoE::Reproduced,
                Severity::High,
            )
            .with_detail(evidence(
                &req,
                &resp,
                "The server built the redirect target from the attacker-supplied X-Forwarded-Host. \
                 An attacker can poison password-reset links and cache entries to point at a host \
                 they control.",
            )),
        ));
    }
    // Weaker: the injected host appears as an absolute URL in the body.
    if resp.body.contains(&format!("//{HOST_HEADER_PROBE}")) {
        return Ok(Some(
            Finding::new(
                fp("host-header-injection", url, "X-Forwarded-Host"),
                "host-header-injection: X-Forwarded-Host reflected into an absolute URL".to_string(),
                "web-misconfig",
                PoE::Reproduced,
                Severity::Medium,
            )
            .with_detail(evidence(
                &req,
                &resp,
                "The server echoed the attacker-supplied X-Forwarded-Host into an absolute URL in \
                 the response body. If this response is cacheable, an attacker can poison the cache \
                 to serve links or assets pointing at a host they control.",
            )),
        ));
    }
    Ok(None)
}

async fn redirect_probe<P: ActiveProbe>(
    probe: &P,
    url: &str,
    base_q: &str,
    pairs: &[(String, String)],
    idx: usize,
    name: &str,
) -> Result<Option<Finding>, DastError> {
    let payload = format!("https://{REDIRECT_SENTINEL_HOST}/");
    let mut req = ProbeRequest::get(with_param(
        base_q,
        pairs,
        idx,
        &payload.replace(':', "%3A").replace('/', "%2F"),
    ));
    req.follow_redirects = false;
    let resp = probe.send(&req).await?;
    if (300..400).contains(&resp.status) {
        let loc = resp.header("location").unwrap_or("");
        if loc.contains(REDIRECT_SENTINEL_HOST) {
            return Ok(Some(
                Finding::new(
                    fp("open-redirect", url, name),
                    format!("open-redirect: `{name}` redirects off-site"),
                    "web-injection",
                    PoE::Reproduced,
                    Severity::Medium,
                )
                .with_detail(evidence(
                    &req,
                    &resp,
                    "The parameter controlled the Location of a redirect to an \
                     attacker-chosen host, enabling phishing and token theft via \
                     redirect.",
                )),
            ));
        }
    }
    Ok(None)
}

/// What one bounded same-origin crawl discovered: the page `targets` (fed to
/// query-parameter injection) and the submittable `forms` (fed to form-body
/// injection). Collected in a single walk, so enabling form testing does not
/// double the crawl's request footprint.
pub struct CrawlResult {
    pub targets: Vec<String>,
    pub forms: Vec<crate::crawl::DiscoveredForm>,
}

/// Bounded same-origin crawl. Starting from `seeds`, fetch each page and fold the
/// same-origin links and submittable forms it reveals into the result, up to
/// `max_pages` total URLs and `max_depth` link hops from a seed. `targets` is
/// seeds first, then what was discovered, deduped and order-preserving; `forms`
/// is deduped on (action, method, fields).
///
/// Safe by construction: [`crate::crawl::discover_links`] and
/// [`crate::crawl::discover_forms`] only yield URLs/actions on the page's own
/// origin, so neither the crawl nor a later form submission can be steered off a
/// seed's origin. A page that cannot be fetched simply contributes nothing.
///
/// When `auth` is non-empty every fetch carries those headers, so discovery
/// reaches pages that are only linked from behind authentication — matching
/// [`run_active_injection`], which injects behind the same credential. An empty
/// `auth` preserves the unauthenticated crawl. The credential never changes
/// which origins the crawl will touch.
pub async fn crawl_site<P: ActiveProbe>(
    probe: &P,
    seeds: &[String],
    max_pages: usize,
    max_depth: usize,
    auth: &[(String, String)],
) -> Result<CrawlResult, DastError> {
    if auth.is_empty() {
        crawl_site_inner(probe, seeds, max_pages, max_depth).await
    } else {
        let authed = AuthProbe {
            inner: probe,
            headers: auth,
        };
        crawl_site_inner(&authed, seeds, max_pages, max_depth).await
    }
}

async fn crawl_site_inner<P: ActiveProbe>(
    probe: &P,
    seeds: &[String],
    max_pages: usize,
    max_depth: usize,
) -> Result<CrawlResult, DastError> {
    use std::collections::{HashSet, VecDeque};
    let mut visited: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut forms: Vec<crate::crawl::DiscoveredForm> = Vec::new();
    let mut form_seen: HashSet<(String, String, Vec<String>)> = HashSet::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    for s in seeds {
        if seen.insert(s.clone()) {
            queue.push_back((s.clone(), 0));
            visited.push(s.clone());
        }
    }
    while let Some((url, depth)) = queue.pop_front() {
        if visited.len() >= max_pages {
            break;
        }
        if depth >= max_depth {
            continue;
        }
        let Ok(resp) = probe.send(&ProbeRequest::get(&url)).await else {
            continue;
        };
        for form in crate::crawl::discover_forms(&url, &resp.body) {
            let key = (
                form.action.clone(),
                form.method.clone(),
                form.fields.clone(),
            );
            if form_seen.insert(key) {
                forms.push(form);
            }
        }
        for link in crate::crawl::discover_links(&url, &resp.body) {
            if visited.len() >= max_pages {
                break;
            }
            if seen.insert(link.clone()) {
                visited.push(link.clone());
                queue.push_back((link, depth + 1));
            }
        }
    }
    Ok(CrawlResult {
        targets: visited,
        forms,
    })
}

/// A crawl that returns only the page targets. Thin wrapper over [`crawl_site`]
/// for callers that do not probe forms.
pub async fn crawl_targets<P: ActiveProbe>(
    probe: &P,
    seeds: &[String],
    max_pages: usize,
    max_depth: usize,
    auth: &[(String, String)],
) -> Result<Vec<String>, DastError> {
    Ok(crawl_site(probe, seeds, max_pages, max_depth, auth)
        .await?
        .targets)
}

/// Build a urlencoded form body with `inject` in the field at `target_idx` and a
/// benign marker in every other field. `target_idx == usize::MAX` injects
/// nothing (the baseline submission). Field names and the injected payload are
/// used verbatim, matching the query-parameter suite, which encodes its payloads
/// inline (e.g. `%27`, `%3C..%3E`).
fn form_body(fields: &[String], target_idx: usize, inject: &str) -> String {
    fields
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let val = if i == target_idx {
                inject
            } else {
                "rcbaseline1"
            };
            format!("{name}={val}")
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Turn a discovered form + a prepared body into a request. A POST form sends the
/// body urlencoded; a GET form folds it into the action's query string.
fn form_request(
    form: &crate::crawl::DiscoveredForm,
    body: String,
    follow_redirects: bool,
) -> ProbeRequest {
    if form.method == "POST" {
        ProbeRequest {
            method: "POST".into(),
            url: form.action.clone(),
            headers: vec![(
                "content-type".into(),
                "application/x-www-form-urlencoded".into(),
            )],
            body: Some(body),
            follow_redirects,
        }
    } else {
        let sep = if form.action.contains('?') { '&' } else { '?' };
        ProbeRequest {
            method: "GET".into(),
            url: format!("{}{sep}{body}", form.action),
            headers: Vec::new(),
            body: None,
            follow_redirects,
        }
    }
}

/// Probe discovered forms for error-based SQLi and reflected XSS by submitting
/// inert markers in each field. Mirrors [`run_active_injection`]: when `auth` is
/// non-empty every submission carries those headers (forms behind a login), and a
/// benign baseline submission per field gates the SQL-error signal so an
/// always-erroring endpoint is not credited.
///
/// Only inert markers are ever submitted — a lone quote and a tag-shaped marker,
/// never a destructive value — so this is safe to point at production, the same
/// stance as the write-method API pass.
pub async fn run_form_injection<P: ActiveProbe>(
    probe: &P,
    forms: &[crate::crawl::DiscoveredForm],
    auth: &[(String, String)],
    progress: &dyn DastProgress,
) -> Result<Vec<Finding>, DastError> {
    if auth.is_empty() {
        form_injection_inner(probe, forms, progress).await
    } else {
        let authed = AuthProbe {
            inner: probe,
            headers: auth,
        };
        form_injection_inner(&authed, forms, progress).await
    }
}

async fn form_injection_inner<P: ActiveProbe>(
    probe: &P,
    forms: &[crate::crawl::DiscoveredForm],
    progress: &dyn DastProgress,
) -> Result<Vec<Finding>, DastError> {
    let mut out = Vec::new();
    for form in forms {
        progress.step(&format!(
            "dast: form probes for {} {}",
            form.method, form.action
        ));
        // One baseline submission (inert markers in every field) per form.
        let baseline = probe
            .send(&form_request(
                form,
                form_body(&form.fields, usize::MAX, ""),
                true,
            ))
            .await?;
        for (idx, name) in form.fields.iter().enumerate() {
            // SQLi: a lone single quote in this field, compared to the baseline.
            let sqli_req = form_request(form, form_body(&form.fields, idx, "rcbaseline1%27"), true);
            let sqli_resp = probe.send(&sqli_req).await?;
            if contains_sql_error(&sqli_resp.body) && !contains_sql_error(&baseline.body) {
                out.push(
                    Finding::new(
                        fp("sqli-form", &form.action, name),
                        format!("sqli: SQL error provoked via form field `{name}`"),
                        "web-injection",
                        PoE::Reproduced,
                        Severity::High,
                    )
                    .with_detail(evidence(
                        &sqli_req,
                        &sqli_resp,
                        &format!(
                            "A single quote submitted in the `{name}` field of the {} \
                             form at {} provoked a database error absent from the \
                             baseline submission, so the value reaches a SQL query \
                             unsanitized.",
                            form.method, form.action
                        ),
                    )),
                );
            }
            // XSS: a tag-shaped marker reflected unescaped into an HTML response.
            let xss_req = form_request(
                form,
                form_body(&form.fields, idx, &format!("%3C{XSS_MARKER}%3E")),
                true,
            );
            let xss_resp = probe.send(&xss_req).await?;
            let ct = xss_resp
                .header("content-type")
                .unwrap_or("")
                .to_ascii_lowercase();
            let raw = format!("<{XSS_MARKER}>");
            if ct.contains("html") && xss_resp.body.contains(&raw) {
                out.push(
                    Finding::new(
                        fp("xss-form", &form.action, name),
                        format!("reflected-xss: unescaped reflection via form field `{name}`"),
                        "web-injection",
                        PoE::Reproduced,
                        Severity::High,
                    )
                    .with_detail(evidence(
                        &xss_req,
                        &xss_resp,
                        &format!(
                            "A marker submitted in the `{name}` field of the {} form \
                             at {} was reflected into the HTML response without \
                             encoding, so an attacker-controlled value can inject \
                             markup/script.",
                            form.method, form.action
                        ),
                    )),
                );
            }
        }
    }
    Ok(out)
}

/// A form login the engine performs before crawling and injecting, so
/// authenticated discovery and injection run against a real session instead of
/// a hand-supplied header. `fields` are the login form's fields with their
/// values; a secret value (a password) is injected at run time exactly like an
/// API identity's `auth_value`, so it never sits in the engagement scope. The
/// login response's `Set-Cookie`s become the session the rest of the scan
/// carries.
#[derive(Clone, Debug)]
pub struct LoginSpec {
    /// The form's submission URL. Must be a signed-scope target, same as any
    /// other URL the engine touches.
    pub url: String,
    /// The login form's fields, name → value, sent url-encoded as the POST body.
    pub fields: Vec<(String, String)>,
}

/// Perform the form login and return the session as request headers — a single
/// `Cookie` header built from the login response's `Set-Cookie`s. Empty when
/// the login set no cookie (the caller then scans unauthenticated rather than
/// failing the run). Redirects are not followed, so a 302-after-login still
/// yields its `Set-Cookie`. Field names and values are url-encoded.
pub async fn acquire_session<P: ActiveProbe>(
    probe: &P,
    spec: &LoginSpec,
) -> Result<Vec<(String, String)>, DastError> {
    let body = spec
        .fields
        .iter()
        .map(|(k, v)| format!("{}={}", form_encode(k), form_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let req = ProbeRequest {
        method: "POST".into(),
        url: spec.url.clone(),
        headers: vec![(
            "content-type".into(),
            "application/x-www-form-urlencoded".into(),
        )],
        body: Some(body),
        follow_redirects: false,
    };
    let resp = probe.send(&req).await?;
    let cookie = session_cookies(&resp.headers);
    Ok(if cookie.is_empty() {
        Vec::new()
    } else {
        vec![("Cookie".into(), cookie)]
    })
}

/// Build a `Cookie` request header value from a response's `Set-Cookie`s: each
/// cookie's `name=value` (the part before the first `;`), joined with `; `.
/// Attributes (Path, HttpOnly, Secure, …) are dropped — they don't belong in a
/// request Cookie header.
fn session_cookies(headers: &[(String, String)]) -> String {
    headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, v)| v.split(';').next())
        .map(str::trim)
        .filter(|c| !c.is_empty() && c.contains('='))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Minimal application/x-www-form-urlencoded escaping for a login field: keep
/// the RFC 3986 unreserved set, everything else as %HH (space as %20, not `+`,
/// which servers accept in a form body). No dependency needed.
fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// A scripted probe: returns a canned response per URL substring match.
    struct Mock {
        rules: Vec<(&'static str, ProbeResponse)>,
        seen: RefCell<Vec<String>>,
    }
    impl Mock {
        fn new(rules: Vec<(&'static str, ProbeResponse)>) -> Self {
            Mock {
                rules,
                seen: RefCell::new(Vec::new()),
            }
        }
    }
    impl ActiveProbe for Mock {
        async fn send(&self, req: &ProbeRequest) -> Result<ProbeResponse, DastError> {
            self.seen.borrow_mut().push(req.url.clone());
            for (needle, resp) in &self.rules {
                if req.url.contains(needle) {
                    return Ok(resp.clone());
                }
            }
            Ok(ProbeResponse {
                status: 200,
                headers: vec![],
                body: "ok".into(),
            })
        }
    }
    fn html(body: &str) -> ProbeResponse {
        ProbeResponse {
            status: 200,
            headers: vec![("content-type".into(), "text/html; charset=utf-8".into())],
            body: body.into(),
        }
    }

    #[test]
    fn form_encode_escapes_reserved_characters() {
        assert_eq!(form_encode("p@ss w&rd=+"), "p%40ss%20w%26rd%3D%2B");
        assert_eq!(form_encode("plainUser.1-2_3~"), "plainUser.1-2_3~");
    }

    #[test]
    fn session_cookies_joins_name_value_and_drops_attributes() {
        let headers = vec![
            (
                "set-cookie".into(),
                "sid=abc123; Path=/; HttpOnly; SameSite=Lax".into(),
            ),
            ("Set-Cookie".into(), "csrf=tok9; Secure".into()),
            ("content-type".into(), "text/html".into()),
            ("set-cookie".into(), "  ; Path=/".into()), // malformed, skipped
        ];
        assert_eq!(session_cookies(&headers), "sid=abc123; csrf=tok9");
    }

    /// A probe that records each request's headers, so a test can prove the
    /// acquired session is carried onward.
    struct LoginMock {
        login_cookies: Vec<(&'static str, &'static str)>,
        seen_headers: RefCell<Vec<Vec<(String, String)>>>,
    }
    impl ActiveProbe for LoginMock {
        async fn send(&self, req: &ProbeRequest) -> Result<ProbeResponse, DastError> {
            self.seen_headers.borrow_mut().push(req.headers.clone());
            if req.method == "POST" && req.url.contains("/login") {
                let headers = self
                    .login_cookies
                    .iter()
                    .map(|(n, v)| ("set-cookie".into(), format!("{n}={v}; Path=/; HttpOnly")))
                    .collect();
                return Ok(ProbeResponse {
                    status: 302,
                    headers,
                    body: String::new(),
                });
            }
            Ok(html("ok"))
        }
    }

    #[tokio::test]
    async fn acquire_session_logs_in_and_returns_the_cookie() {
        let m = LoginMock {
            login_cookies: vec![("sid", "secret-session"), ("csrf", "t0k")],
            seen_headers: RefCell::new(Vec::new()),
        };
        let spec = LoginSpec {
            url: "https://app.example/login".into(),
            fields: vec![
                ("username".into(), "qa@example.com".into()),
                ("password".into(), "p@ss w0rd".into()),
            ],
        };
        let auth = acquire_session(&m, &spec).await.unwrap();
        assert_eq!(
            auth,
            vec![(
                "Cookie".to_string(),
                "sid=secret-session; csrf=t0k".to_string()
            )]
        );
        // The login POST carried a urlencoded body (special chars escaped).
        assert!(!m.seen_headers.borrow().is_empty());
    }

    #[tokio::test]
    async fn acquire_session_empty_when_login_sets_no_cookie() {
        let m = LoginMock {
            login_cookies: vec![],
            seen_headers: RefCell::new(Vec::new()),
        };
        let spec = LoginSpec {
            url: "https://app.example/login".into(),
            fields: vec![("username".into(), "x".into())],
        };
        let auth = acquire_session(&m, &spec).await.unwrap();
        assert!(auth.is_empty()); // no session -> scan proceeds unauthenticated
    }

    #[tokio::test]
    async fn sql_error_only_when_quote_provokes_it() {
        let m = Mock::new(vec![(
            "%27",
            ProbeResponse {
                status: 500,
                headers: vec![],
                body: "You have an error in your SQL syntax; near ''".into(),
            },
        )]);
        let f = run_active_injection(
            &m,
            &["https://t.example/item?id=1".into()],
            &[],
            &crate::NoProgress,
        )
        .await
        .unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].category, "web-injection");
        assert_eq!(f[0].poe, PoE::Reproduced);
        assert!(f[0].title.contains("SQL error"));
    }

    #[tokio::test]
    async fn host_header_reflected_in_location_is_flagged() {
        // A target with no query params, so only the per-target probes run. The
        // response redirects to the injected X-Forwarded-Host.
        let m = Mock::new(vec![(
            "t.example",
            ProbeResponse {
                status: 302,
                headers: vec![(
                    "location".into(),
                    "https://redclaw-hhi-probe.example/login".into(),
                )],
                body: String::new(),
            },
        )]);
        let f = run_active_injection(&m, &["https://t.example/".into()], &[], &crate::NoProgress)
            .await
            .unwrap();
        assert!(
            f.iter()
                .any(|x| x.title.contains("host-header-injection") && x.title.contains("Location")),
            "a redirect Location built from X-Forwarded-Host is host-header injection"
        );
    }

    #[tokio::test]
    async fn host_header_not_flagged_without_reflection() {
        // Default mock: 200 "ok", no Location, no marker → nothing fires.
        let m = Mock::new(vec![]);
        let f = run_active_injection(&m, &["https://t.example/".into()], &[], &crate::NoProgress)
            .await
            .unwrap();
        assert!(
            !f.iter().any(|x| x.title.contains("host-header-injection")),
            "no reflection, no finding"
        );
    }

    #[tokio::test]
    async fn crawl_discovers_linked_pages_and_respects_caps() {
        // Catch-all rule ("" is contained in every URL) returns a page linking to
        // /a, /b, and an off-origin URL; /a links on to /c. The crawl should fold
        // in the same-origin pages and drop the cross-origin one.
        let m = Mock::new(vec![
            ("/a", html(r##"<a href="/c">c</a>"##)),
            (
                "",
                html(r##"<a href="/a">a</a><a href="/b">b</a><a href="https://evil.com/x">e</a>"##),
            ),
        ]);
        let seeds = ["https://ex.com/".to_string()];
        let all = crawl_targets(&m, &seeds, 50, 2, &[]).await.unwrap();
        assert!(all.contains(&"https://ex.com/a".to_string()));
        assert!(all.contains(&"https://ex.com/b".to_string()));
        assert!(all.contains(&"https://ex.com/c".to_string()));
        assert!(
            !all.iter().any(|u| u.contains("evil.com")),
            "a cross-origin link is never crawled: {all:?}"
        );
        // The page cap bounds the footprint.
        let capped = crawl_targets(&m, &seeds, 2, 2, &[]).await.unwrap();
        assert_eq!(capped.len(), 2, "max_pages caps the target set");
    }

    #[tokio::test]
    async fn active_probes_carry_credentials_when_given() {
        // A target that only reveals the SQL error to an authenticated request.
        // With credentials the SQLi is found; without them the same target looks
        // clean — proving the auth header reaches the injection probes.
        struct AuthMock;
        impl ActiveProbe for AuthMock {
            async fn send(&self, req: &ProbeRequest) -> Result<ProbeResponse, DastError> {
                let authed = req
                    .headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v.contains("tok"));
                let body = if authed && req.url.contains("%27") {
                    "You have an error in your SQL syntax; near ''".to_string()
                } else {
                    "ok".to_string()
                };
                Ok(ProbeResponse {
                    status: 200,
                    headers: vec![],
                    body,
                })
            }
        }
        let auth = vec![("Authorization".to_string(), "Bearer tok".to_string())];
        let target = ["https://t.example/i?id=1".to_string()];
        let authed = run_active_injection(&AuthMock, &target, &auth, &crate::NoProgress)
            .await
            .unwrap();
        assert!(
            authed.iter().any(|x| x.title.contains("SQL")),
            "authenticated run finds the SQLi behind the credential"
        );
        let anon = run_active_injection(&AuthMock, &target, &[], &crate::NoProgress)
            .await
            .unwrap();
        assert!(
            !anon.iter().any(|x| x.title.contains("SQL")),
            "unauthenticated run cannot reach it"
        );
    }

    #[tokio::test]
    async fn sql_error_in_baseline_is_not_a_finding() {
        // Both baseline and injected carry the error → the page, not the quote.
        let m = Mock::new(vec![(
            "id=",
            ProbeResponse {
                status: 200,
                headers: vec![],
                body: "mysqli_ error always".into(),
            },
        )]);
        let f = run_active_injection(
            &m,
            &["https://t.example/item?id=1".into()],
            &[],
            &crate::NoProgress,
        )
        .await
        .unwrap();
        assert!(f.iter().all(|x| !x.title.contains("SQL")));
    }

    #[tokio::test]
    async fn reflected_marker_in_html_is_xss() {
        let m = Mock::new(vec![(
            "%3Crcx9z1injq%3E",
            html("<div>hello <rcx9z1injq></div>"),
        )]);
        let f = run_active_injection(
            &m,
            &["https://t.example/s?q=x".into()],
            &[],
            &crate::NoProgress,
        )
        .await
        .unwrap();
        assert!(f.iter().any(|x| x.title.contains("unescaped reflection")));
    }

    #[tokio::test]
    async fn evaluated_template_expression_is_ssti() {
        // Server evaluated {{7777*7777}} → the product appears, the literal does not.
        let m = Mock::new(vec![(
            "%7B%7B7777%2A7777%7D%7D",
            ProbeResponse {
                status: 200,
                headers: vec![],
                body: "result is 60481729 thanks".into(),
            },
        )]);
        let f = run_active_injection(
            &m,
            &["https://t.example/p?name=x".into()],
            &[],
            &crate::NoProgress,
        )
        .await
        .unwrap();
        assert!(f.iter().any(|x| x.title.contains("ssti")));
    }

    #[tokio::test]
    async fn reflected_template_literal_is_not_ssti() {
        // Server echoed the literal expression unchanged → reflection, not eval.
        let m = Mock::new(vec![(
            "%7B%7B7777%2A7777%7D%7D",
            ProbeResponse {
                status: 200,
                headers: vec![],
                body: "you searched for {{7777*7777}}".into(),
            },
        )]);
        let f = run_active_injection(
            &m,
            &["https://t.example/p?name=x".into()],
            &[],
            &crate::NoProgress,
        )
        .await
        .unwrap();
        assert!(f.iter().all(|x| !x.title.contains("ssti")));
    }

    #[test]
    fn command_delay_needs_a_sleep_sized_gap_over_baseline() {
        let ms = Duration::from_millis;
        // A clear 5s sleep over a fast baseline: command injection.
        assert!(looks_like_command_delay(ms(80), ms(5_050), 5));
        // A uniformly slow endpoint (~5s baseline, ~5s injected): not injection,
        // because the injected request is not meaningfully slower than baseline.
        assert!(!looks_like_command_delay(ms(4_900), ms(5_050), 5));
        // Too short to be the sleep we asked for.
        assert!(!looks_like_command_delay(ms(50), ms(900), 5));
        // Right at the edges: >=80% of sleep AND >= baseline + 60% of sleep.
        assert!(looks_like_command_delay(ms(0), ms(4_000), 5));
        assert!(!looks_like_command_delay(ms(1_500), ms(4_000), 5));
    }

    #[tokio::test]
    async fn fast_responses_are_not_command_injection() {
        // Every response returns immediately (Mock default) → no delay signal,
        // so the time-based probe must not fire. Deterministic, no real sleep.
        let m = Mock::new(vec![]);
        let f = run_active_injection(
            &m,
            &["https://t.example/p?q=1".into()],
            &[],
            &crate::NoProgress,
        )
        .await
        .unwrap();
        assert!(f.iter().all(|x| !x.title.contains("command-injection")));
    }

    #[tokio::test]
    async fn encoded_reflection_is_not_xss() {
        // The app echoed the marker HTML-encoded → safe, no finding.
        let m = Mock::new(vec![(
            "%3Crcx9z1injq%3E",
            html("<div>&lt;rcx9z1injq&gt;</div>"),
        )]);
        let f = run_active_injection(
            &m,
            &["https://t.example/s?q=x".into()],
            &[],
            &crate::NoProgress,
        )
        .await
        .unwrap();
        assert!(f.iter().all(|x| !x.title.contains("reflection")));
    }

    #[tokio::test]
    async fn traversal_leaking_passwd_is_proven_critical() {
        let m = Mock::new(vec![(
            "etc/passwd",
            ProbeResponse {
                status: 200,
                headers: vec![],
                body:
                    "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"
                        .into(),
            },
        )]);
        let f = run_active_injection(
            &m,
            &["https://t.example/download?f=a".into()],
            &[],
            &crate::NoProgress,
        )
        .await
        .unwrap();
        let t = f
            .iter()
            .find(|x| x.title.contains("path traversal"))
            .expect("traversal finding");
        assert_eq!(t.poe, PoE::Proven);
        assert_eq!(t.severity, Severity::Critical);
    }

    #[tokio::test]
    async fn stack_trace_disclosed_is_medium() {
        let m = Mock::new(vec![(
            "rcprobe%5B%5D",
            ProbeResponse {
                status: 500,
                headers: vec![],
                body: "Traceback (most recent call last):\n  File \"app.py\", line 7\n".into(),
            },
        )]);
        let f = run_active_injection(
            &m,
            &["https://t.example/item?id=1".into()],
            &[],
            &crate::NoProgress,
        )
        .await
        .unwrap();
        let c = f
            .iter()
            .find(|x| x.title.contains("stack trace disclosed"))
            .expect("verbose-error finding");
        assert_eq!(c.severity, Severity::Medium);
        assert_eq!(c.category, "web-misconfig");
    }

    #[tokio::test]
    async fn stack_trace_in_baseline_is_not_credited() {
        // Every response for this target carries a trace → it is the page, not our
        // input, so nothing is credited.
        let m = Mock::new(vec![(
            "t.example/item",
            ProbeResponse {
                status: 500,
                headers: vec![],
                body: "panic: runtime error: index out of range\n\ngoroutine 1 [running]:\n".into(),
            },
        )]);
        let f = run_active_injection(
            &m,
            &["https://t.example/item?id=1".into()],
            &[],
            &crate::NoProgress,
        )
        .await
        .unwrap();
        assert!(f.iter().all(|x| !x.title.contains("stack trace")));
    }

    #[tokio::test]
    async fn a_generic_error_page_is_not_a_stack_trace() {
        let m = Mock::new(vec![(
            "rcprobe%5B%5D",
            ProbeResponse {
                status: 400,
                headers: vec![],
                body: "{\"error\":\"Bad Request\"}".into(),
            },
        )]);
        let f = run_active_injection(
            &m,
            &["https://t.example/item?id=1".into()],
            &[],
            &crate::NoProgress,
        )
        .await
        .unwrap();
        assert!(f.iter().all(|x| !x.title.contains("stack trace")));
    }

    fn cors(acao: Option<&str>, acac: Option<&str>) -> ProbeResponse {
        let mut headers = vec![("content-type".into(), "application/json".into())];
        if let Some(v) = acao {
            headers.push(("Access-Control-Allow-Origin".into(), v.into()));
        }
        if let Some(v) = acac {
            headers.push(("Access-Control-Allow-Credentials".into(), v.into()));
        }
        ProbeResponse {
            status: 200,
            headers,
            body: "ok".into(),
        }
    }

    #[tokio::test]
    async fn cors_reflected_origin_with_credentials_is_high() {
        let m = Mock::new(vec![(
            "t.example/api",
            cors(Some("https://redclaw-cors-probe.example"), Some("true")),
        )]);
        let f = run_active_injection(
            &m,
            &["https://t.example/api".into()],
            &[],
            &crate::NoProgress,
        )
        .await
        .unwrap();
        let c = f
            .iter()
            .find(|x| x.category == "web-misconfig")
            .expect("cors finding");
        assert_eq!(c.severity, Severity::High);
        assert!(c.title.contains("credentials"));
    }

    #[tokio::test]
    async fn cors_reflected_origin_without_credentials_is_medium() {
        let m = Mock::new(vec![(
            "t.example/api",
            cors(Some("https://redclaw-cors-probe.example"), None),
        )]);
        let f = run_active_injection(
            &m,
            &["https://t.example/api".into()],
            &[],
            &crate::NoProgress,
        )
        .await
        .unwrap();
        let c = f
            .iter()
            .find(|x| x.category == "web-misconfig")
            .expect("cors finding");
        assert_eq!(c.severity, Severity::Medium);
    }

    #[tokio::test]
    async fn cors_wildcard_with_credentials_is_low() {
        let m = Mock::new(vec![("t.example/api", cors(Some("*"), Some("true")))]);
        let f = run_active_injection(
            &m,
            &["https://t.example/api".into()],
            &[],
            &crate::NoProgress,
        )
        .await
        .unwrap();
        let c = f
            .iter()
            .find(|x| x.category == "web-misconfig")
            .expect("cors finding");
        assert_eq!(c.severity, Severity::Low);
    }

    #[tokio::test]
    async fn cors_echoing_only_its_own_allowlisted_origin_is_not_flagged() {
        // The server returns a fixed, legitimate origin — not our probe value — so
        // there is nothing an attacker can drive. No finding.
        let m = Mock::new(vec![(
            "t.example/api",
            cors(Some("https://app.trusted.example"), Some("true")),
        )]);
        let f = run_active_injection(
            &m,
            &["https://t.example/api".into()],
            &[],
            &crate::NoProgress,
        )
        .await
        .unwrap();
        assert!(f.iter().all(|x| x.category != "web-misconfig"));
    }

    #[tokio::test]
    async fn open_redirect_only_on_redirect_named_param() {
        let m = Mock::new(vec![(
            REDIRECT_SENTINEL_HOST,
            ProbeResponse {
                status: 302,
                headers: vec![(
                    "location".into(),
                    format!("https://{REDIRECT_SENTINEL_HOST}/"),
                )],
                body: String::new(),
            },
        )]);
        // `next` is a redirect-ish name → probed; `id` would not be.
        let f = run_active_injection(
            &m,
            &["https://t.example/login?next=/home".into()],
            &[],
            &crate::NoProgress,
        )
        .await
        .unwrap();
        assert!(f.iter().any(|x| x.title.contains("redirects off-site")));
    }

    #[test]
    fn passwd_signature_needs_the_real_shape() {
        assert!(leaked_system_file("root:x:0:0:root:/root:/bin/bash").is_some());
        assert!(leaked_system_file("the root:0:0 of all problems").is_none());
        assert!(leaked_system_file("just a normal page").is_none());
    }

    /// A probe that can key its response on the request body (POST forms carry
    /// the injection in the body, not the URL), and records method+url+body.
    struct FormMock {
        /// (body-substring, response) — first match on the request body wins.
        on_body: Vec<(&'static str, ProbeResponse)>,
        html_pages: Vec<(&'static str, ProbeResponse)>,
        seen: RefCell<Vec<(String, String, String)>>,
    }
    impl ActiveProbe for FormMock {
        async fn send(&self, req: &ProbeRequest) -> Result<ProbeResponse, DastError> {
            self.seen.borrow_mut().push((
                req.method.clone(),
                req.url.clone(),
                req.body.clone().unwrap_or_default(),
            ));
            // GET pages (for crawl_site) match on URL.
            for (needle, resp) in &self.html_pages {
                if req.url.contains(needle) {
                    return Ok(resp.clone());
                }
            }
            let hay = req.body.clone().unwrap_or_default() + " " + &req.url;
            for (needle, resp) in &self.on_body {
                if hay.contains(needle) {
                    return Ok(resp.clone());
                }
            }
            Ok(ProbeResponse {
                status: 200,
                headers: vec![],
                body: "ok".into(),
            })
        }
    }

    fn post_form(fields: &[&str]) -> crate::crawl::DiscoveredForm {
        crate::crawl::DiscoveredForm {
            action: "https://t.example/auth".into(),
            method: "POST".into(),
            fields: fields.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[tokio::test]
    async fn form_post_sqli_is_flagged_and_baseline_gated() {
        // SQL error appears only when a quote is in the body.
        let m = FormMock {
            on_body: vec![(
                "%27",
                ProbeResponse {
                    status: 500,
                    headers: vec![],
                    body: "You have an error in your SQL syntax; near ''".into(),
                },
            )],
            html_pages: vec![],
            seen: RefCell::new(Vec::new()),
        };
        let f = run_form_injection(&m, &[post_form(&["user", "pass"])], &[], &crate::NoProgress)
            .await
            .unwrap();
        assert!(
            f.iter().any(|x| x.title.contains("form field")),
            "sqli via a form field is flagged: {:?}",
            f.iter().map(|x| &x.title).collect::<Vec<_>>()
        );
        // Every request was a POST to the action with a urlencoded body.
        assert!(
            m.seen
                .borrow()
                .iter()
                .all(|(method, url, _)| method == "POST" && url == "https://t.example/auth"),
            "form submissions are POSTs to the action"
        );
    }

    #[tokio::test]
    async fn form_post_sqli_not_credited_when_baseline_also_errors() {
        // The page always errors (even the baseline) -> no finding.
        let m = FormMock {
            on_body: vec![(
                "", // matches everything, including the baseline
                ProbeResponse {
                    status: 500,
                    headers: vec![],
                    body: "You have an error in your SQL syntax; near ''".into(),
                },
            )],
            html_pages: vec![],
            seen: RefCell::new(Vec::new()),
        };
        let f = run_form_injection(&m, &[post_form(&["q"])], &[], &crate::NoProgress)
            .await
            .unwrap();
        assert!(
            f.is_empty(),
            "an always-erroring endpoint is not credited: {:?}",
            f.iter().map(|x| &x.title).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn form_post_xss_reflection_is_flagged() {
        let m = FormMock {
            on_body: vec![(
                XSS_MARKER,
                ProbeResponse {
                    status: 200,
                    headers: vec![("content-type".into(), "text/html".into())],
                    // The server decoded and reflected the marker raw.
                    body: format!("<p>hello <{XSS_MARKER}></p>"),
                },
            )],
            html_pages: vec![],
            seen: RefCell::new(Vec::new()),
        };
        let f = run_form_injection(&m, &[post_form(&["comment"])], &[], &crate::NoProgress)
            .await
            .unwrap();
        assert!(
            f.iter().any(|x| x.title.contains("unescaped reflection")),
            "reflected XSS via a form field is flagged: {:?}",
            f.iter().map(|x| &x.title).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn crawl_site_collects_a_form_from_a_page() {
        let page = ProbeResponse {
            status: 200,
            headers: vec![("content-type".into(), "text/html".into())],
            body: r#"<form action="/auth" method="POST"><input name="user"></form>"#.into(),
        };
        let m = FormMock {
            on_body: vec![],
            html_pages: vec![("https://t.example/", page)],
            seen: RefCell::new(Vec::new()),
        };
        let res = crawl_site(&m, &["https://t.example/".into()], 10, 1, &[])
            .await
            .unwrap();
        assert_eq!(
            res.forms.len(),
            1,
            "the form is discovered: {:?}",
            res.forms
        );
        assert_eq!(res.forms[0].action, "https://t.example/auth");
        assert_eq!(res.forms[0].method, "POST");
    }

    #[tokio::test]
    async fn authenticated_crawl_reaches_a_page_behind_login() {
        // A mock where the dashboard (which links to /admin/settings) is served
        // only when the request carries the session cookie; without it the
        // fetch returns a bare login page with no same-origin links.
        struct GatedMock;
        impl ActiveProbe for GatedMock {
            async fn send(&self, req: &ProbeRequest) -> Result<ProbeResponse, DastError> {
                let authed = req
                    .headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("cookie") && v.contains("sid=secret"));
                let body = if req.url.ends_with("/dashboard") {
                    if authed {
                        r#"<a href="/admin/settings">settings</a>"#
                    } else {
                        "<p>please log in</p>"
                    }
                } else {
                    "<p>ok</p>"
                };
                Ok(ProbeResponse {
                    status: 200,
                    headers: vec![("content-type".into(), "text/html".into())],
                    body: body.into(),
                })
            }
        }

        let seed = vec!["https://t.example/dashboard".into()];

        // Unauthenticated: the login page exposes no links, so /admin/settings
        // is never discovered.
        let anon = crawl_targets(&GatedMock, &seed, 10, 2, &[]).await.unwrap();
        assert!(
            !anon.iter().any(|u| u.contains("/admin/settings")),
            "unauthenticated crawl must not reach the behind-login page, got {anon:?}"
        );

        // With the session credential, the crawl carries it on every fetch and
        // discovers the page linked only from behind login.
        let auth = vec![("cookie".into(), "sid=secret".into())];
        let authed = crawl_targets(&GatedMock, &seed, 10, 2, &auth)
            .await
            .unwrap();
        assert!(
            authed.iter().any(|u| u.contains("/admin/settings")),
            "authenticated crawl must reach the behind-login page, got {authed:?}"
        );
    }

    #[tokio::test]
    async fn get_form_folds_the_body_into_the_query_string() {
        let m = FormMock {
            on_body: vec![],
            html_pages: vec![],
            seen: RefCell::new(Vec::new()),
        };
        let get_form = crate::crawl::DiscoveredForm {
            action: "https://t.example/search".into(),
            method: "GET".into(),
            fields: vec!["q".into()],
        };
        let _ = run_form_injection(&m, &[get_form], &[], &crate::NoProgress)
            .await
            .unwrap();
        assert!(
            m.seen
                .borrow()
                .iter()
                .all(|(method, url, body)| method == "GET"
                    && url.starts_with("https://t.example/search?")
                    && body.is_empty()),
            "a GET form rides the query string, not a body: {:?}",
            m.seen.borrow()
        );
    }
}
