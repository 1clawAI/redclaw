//! redclaw-dast — dynamic web checks.
//!
//! **The engine opens no socket itself.** Two sources feed it:
//!
//! 1. *Passive* ([`analyze`] / [`run_passive`]): the CLI injects a [`WebProbe`]
//!    that makes at most one ordinary request per target and reads what any
//!    browser would see — status, headers, cookies, URL scheme. No payloads, no
//!    redirects, no fuzzing. Every passive finding is [`PoE::Observed`], capped
//!    at [`Severity::Low`] on construction: a weakness was *observed*, not
//!    *proven*.
//! 2. *Active* ([`map_nuclei_line`]): the CLI's `http-target` build shells out
//!    to `nuclei` (non-intrusive template folders only) and hands the JSONL
//!    output here one line at a time. The mapping is pure — a line of JSON in, a
//!    `Finding` out — so this crate still touches no network. A nuclei match is
//!    active evidence the condition is present, so these are [`PoE::Reproduced`]
//!    (reproduced by probing), capped at [`Severity::High`] rather than claiming
//!    full exploitation.
#![forbid(unsafe_code)]

use redclaw_core::model::Finding;
use redclaw_core::{PoE, Severity};
use sha2::{Digest, Sha256};

pub mod active;
pub mod api;
pub mod crawl;
pub mod identity;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, thiserror::Error)]
pub enum DastError {
    #[error("web probe failed for {url}: {source}")]
    Probe {
        url: String,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

/// What a passive fetch observed. The CLI fills this in with a real HTTP client;
/// the engine never opens a socket itself.
#[derive(Clone, Debug, Default)]
pub struct ResponseInfo {
    pub status: u16,
    /// Response headers, lower-cased names, in arrival order.
    pub headers: Vec<(String, String)>,
    /// TLS facts, when the probe could see them. `None` leaves the TLS checks
    /// unrun rather than guessing.
    pub tls: Option<TlsInfo>,
}

#[derive(Clone, Debug)]
pub struct TlsInfo {
    /// e.g. "TLS 1.3", "TLS 1.2", "TLS 1.0".
    pub protocol: String,
    /// Days until the leaf certificate expires (negative = already expired).
    pub cert_expires_in_days: Option<i64>,
}

impl ResponseInfo {
    fn header(&self, name: &str) -> Option<&str> {
        let n = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == n)
            .map(|(_, v)| v.as_str())
    }

    fn headers_all<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a str> {
        let n = name.to_ascii_lowercase();
        self.headers
            .iter()
            .filter(move |(k, _)| k.to_ascii_lowercase() == n)
            .map(|(_, v)| v.as_str())
    }
}

/// A passive web fetch. One request, no redirects, read-only. The CLI provides
/// the implementation (reqwest, behind its `http-target` feature) so the engine
/// core carries no TLS or HTTP stack.
pub trait WebProbe {
    #[allow(async_fn_in_trait)]
    async fn fetch(&self, url: &str) -> Result<ResponseInfo, DastError>;
}

/// Progress callback so the runner can stream per-target progress.
pub trait DastProgress {
    fn step(&self, message: &str);
}

/// A no-op progress sink.
pub struct NoProgress;
impl DastProgress for NoProgress {
    fn step(&self, _message: &str) {}
}

fn fp(check: &str, url: &str) -> String {
    // Fingerprint on the host, not the full URL, so query strings and run-time
    // noise don't fork a finding across runs.
    let host = host_of(url);
    let mut h = Sha256::new();
    h.update(b"dast|");
    h.update(check.as_bytes());
    h.update(b"|");
    h.update(host.as_bytes());
    hex::encode(h.finalize())
}

pub(crate) fn host_of(url: &str) -> String {
    let no_scheme = url.split("://").nth(1).unwrap_or(url);
    no_scheme
        .split('/')
        .next()
        .unwrap_or(no_scheme)
        .to_ascii_lowercase()
}

fn finding(check: &str, url: &str, title: String, detail: String) -> Finding {
    // Passive observation only: PoE::Observed caps severity at Low.
    Finding::new(
        fp(check, url),
        title,
        "web-config",
        PoE::Observed,
        Severity::Medium,
    )
    .with_detail(detail)
}

/// Does the named CSP directive carry a wildcard (`*`) or bare `http:` source —
/// i.e. "any origin may serve script"? `csp_lower` is the whole policy, already
/// lower-cased. Matches the directive exactly (so `script-src-elem` does not
/// satisfy a query for `script-src`).
fn csp_source_is_wildcard(csp_lower: &str, directive: &str) -> bool {
    for part in csp_lower.split(';') {
        let part = part.trim();
        if let Some(rest) = part.strip_prefix(directive) {
            // The directive name must be followed by a space (its sources) and
            // not be a longer directive that merely shares this prefix.
            if !rest.is_empty() && !rest.starts_with(' ') {
                continue;
            }
            return rest.split_whitespace().any(|t| t == "*" || t == "http:");
        }
    }
    false
}

/// Analyze one response passively and return findings. Pure and synchronous, so
/// it is fully unit-testable without a network.
pub fn analyze(url: &str, info: &ResponseInfo) -> Vec<Finding> {
    let mut out = Vec::new();
    let is_https = url.starts_with("https://");

    if !is_https {
        out.push(finding(
            "no-https",
            url,
            "Served over plain HTTP".into(),
            format!("{url} is not served over HTTPS; traffic can be read or altered in transit."),
        ));
    }

    // Security headers. A missing one is a hardening gap, not a breach.
    let header_checks: &[(&str, &str, &str)] = &[
        (
            "hsts",
            "strict-transport-security",
            "No HSTS header; a browser may be downgraded to HTTP on a later visit.",
        ),
        (
            "csp",
            "content-security-policy",
            "No Content-Security-Policy; the page has no declared script/content allowlist.",
        ),
        (
            "nosniff",
            "x-content-type-options",
            "No X-Content-Type-Options: nosniff; the browser may MIME-sniff responses.",
        ),
        (
            "referrer",
            "referrer-policy",
            "No Referrer-Policy; full URLs may leak to other sites in the Referer header.",
        ),
        (
            "permissions",
            "permissions-policy",
            "No Permissions-Policy; powerful browser features are not restricted.",
        ),
        (
            "coop",
            "cross-origin-opener-policy",
            "No Cross-Origin-Opener-Policy; the page shares a browsing context group with openers.",
        ),
    ];
    for (id, header, why) in header_checks {
        if info.header(header).is_none() {
            out.push(finding(
                id,
                url,
                format!("Missing {header}"),
                (*why).to_string(),
            ));
        }
    }

    // Framing: either X-Frame-Options or a CSP frame-ancestors directive.
    let csp = info.header("content-security-policy").unwrap_or("");
    let has_frame_ancestors = csp.to_ascii_lowercase().contains("frame-ancestors");
    if info.header("x-frame-options").is_none() && !has_frame_ancestors {
        out.push(finding(
            "framing",
            url,
            "No clickjacking protection".into(),
            "Neither X-Frame-Options nor a CSP frame-ancestors directive is set; the page can be framed by any site.".into(),
        ));
    }

    // A present CSP can still be toothless: `unsafe-inline` re-enables the inline
    // script CSP exists to stop, and a wildcard/`http:` script source lets any
    // origin serve executable code. Flag the specific weakness, not mere presence
    // (the missing-CSP case is already covered above).
    if !csp.is_empty() {
        let lc = csp.to_ascii_lowercase();
        let mut weak = Vec::new();
        if lc.contains("unsafe-inline") {
            weak.push("'unsafe-inline' allows inline script");
        }
        if csp_source_is_wildcard(&lc, "script-src") || csp_source_is_wildcard(&lc, "default-src") {
            weak.push("a wildcard or http: script source lets any origin serve script");
        }
        if !weak.is_empty() {
            out.push(finding(
                "weak-csp",
                url,
                "Weak Content-Security-Policy".into(),
                format!(
                    "A CSP is set but not restrictive: {}. An attacker who can inject markup can still run script.",
                    weak.join("; ")
                ),
            ));
        }
    }

    // Version disclosure.
    for (id, header) in [("server-banner", "server"), ("powered-by", "x-powered-by")] {
        if let Some(v) = info.header(header) {
            // A bare product name without a version is fine; flag only when it
            // looks like it leaks a version (contains a digit).
            if v.chars().any(|c| c.is_ascii_digit()) {
                out.push(finding(
                    id,
                    url,
                    format!("{header} reveals a version"),
                    format!("The {header} header is \"{}\", which names a software version an attacker can match to known CVEs.", clip(v, 120)),
                ));
            }
        }
    }

    // Cookies.
    for raw in info.headers_all("set-cookie") {
        let lc = raw.to_ascii_lowercase();
        let name = raw.split('=').next().unwrap_or("cookie").trim();
        let mut missing = Vec::new();
        if !lc.contains("secure") {
            missing.push("Secure");
        }
        if !lc.contains("httponly") {
            missing.push("HttpOnly");
        }
        if !lc.contains("samesite") {
            missing.push("SameSite");
        }
        if !missing.is_empty() {
            out.push(finding(
                &format!("cookie-{}", name.to_ascii_lowercase()),
                url,
                format!("Cookie {name} missing {}", missing.join(", ")),
                format!(
                    "The Set-Cookie for {name} is missing: {}.",
                    missing.join(", ")
                ),
            ));
        }
    }

    // TLS, only when the probe saw it.
    if let Some(tls) = &info.tls {
        let weak = matches!(tls.protocol.as_str(), "TLS 1.0" | "TLS 1.1" | "SSL 3.0");
        if weak {
            out.push(finding(
                "tls-version",
                url,
                format!("Weak TLS: {}", tls.protocol),
                format!(
                    "The connection negotiated {}, which is deprecated.",
                    tls.protocol
                ),
            ));
        }
        if let Some(days) = tls.cert_expires_in_days {
            if days < 0 {
                out.push(finding(
                    "cert-expired",
                    url,
                    "TLS certificate expired".into(),
                    format!("The leaf certificate expired {} day(s) ago.", -days),
                ));
            } else if days <= 14 {
                out.push(finding(
                    "cert-expiring",
                    url,
                    "TLS certificate expiring soon".into(),
                    format!("The leaf certificate expires in {days} day(s)."),
                ));
            }
        }
    }

    out
}

/// Software a response advertised in a banner header, with its version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectedSoftware {
    /// Lower-cased product name, e.g. "nginx".
    pub name: String,
    /// Version string, e.g. "1.18.0".
    pub version: String,
    /// The header it came from, e.g. "server" or "x-powered-by".
    pub source_header: String,
}

/// A known vulnerability a lookup returned for a detected version.
#[derive(Clone, Debug)]
pub struct KnownVuln {
    /// Preferred identifier — a CVE id where the advisory has one, else the OSV id.
    pub id: String,
    /// One-line summary of the advisory.
    pub summary: String,
    /// Severity from the advisory; the finding caps it by its proof-of-exploit.
    pub severity: Severity,
}

/// A known-vulnerability lookup the CLI implements (OSV.dev at scan time). The
/// engine core carries no HTTP stack, so this mirrors [`WebProbe`].
pub trait VulnLookup {
    #[allow(async_fn_in_trait)]
    async fn lookup(&self, sw: &DetectedSoftware) -> Result<Vec<KnownVuln>, DastError>;
}

/// Parse advertised software+version from a response's banner headers. A token
/// is taken only when it carries a dotted version, so a bare product name is
/// ignored: `Apache/2.4.41 (Ubuntu) PHP/8.1.2` yields apache 2.4.41 and php 8.1.2.
pub fn detected_software(info: &ResponseInfo) -> Vec<DetectedSoftware> {
    let mut out: Vec<DetectedSoftware> = Vec::new();
    for header in ["server", "x-powered-by"] {
        for raw in info.headers_all(header) {
            for token in raw.split_whitespace() {
                let Some((name, ver)) = token.split_once('/') else {
                    continue;
                };
                let name = name.trim().to_ascii_lowercase();
                let ver = ver.trim();
                // A real version: starts with a digit and carries a dot.
                if name.is_empty()
                    || !ver.starts_with(|c: char| c.is_ascii_digit())
                    || !ver.contains('.')
                {
                    continue;
                }
                // Keep only the leading numeric/dot version, dropping a build or
                // distro suffix ("1.18.0-ubuntu" -> "1.18.0").
                let version: String = ver
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '.')
                    .collect();
                let sw = DetectedSoftware {
                    name,
                    version,
                    source_header: header.to_string(),
                };
                if !out.contains(&sw) {
                    out.push(sw);
                }
            }
        }
    }
    out
}

/// Query the lookup for each advertised software version and emit a finding per
/// known CVE. A version banner can be spoofed or carry a back-ported fix, so
/// these are [`PoE::Inspected`] (capped at Medium), not proven-exploitable.
pub async fn enrich_with_known_cves<L: VulnLookup>(
    lookup: &L,
    url: &str,
    info: &ResponseInfo,
) -> Result<Vec<Finding>, DastError> {
    enrich_software(lookup, url, &detected_software(info)).await
}

/// Query the lookup for each supplied software version and emit a finding per
/// known CVE. Callers pass whatever they detected — banner versions, client-side
/// library versions, or both. A version signal can be spoofed or carry a
/// back-ported fix, so these are [`PoE::Inspected`] (capped at Medium).
pub async fn enrich_software<L: VulnLookup>(
    lookup: &L,
    url: &str,
    software: &[DetectedSoftware],
) -> Result<Vec<Finding>, DastError> {
    let mut out = Vec::new();
    for sw in software {
        for v in lookup.lookup(sw).await? {
            // Phrase the evidence by where the version came from.
            let origin = if sw.source_header == "script-src" {
                format!("A script on the page loads {} {}", sw.name, sw.version)
            } else {
                format!(
                    "The {} header advertises {} {}",
                    sw.source_header, sw.name, sw.version
                )
            };
            out.push(
                Finding::new(
                    fp(&format!("known-cve:{}", v.id), url),
                    format!("{} {} is affected by {}", sw.name, sw.version, v.id),
                    "vuln-known-cve",
                    PoE::Inspected,
                    v.severity,
                )
                .with_detail(format!(
                    "{origin}, which OSV lists as affected by {}: {}. The version signal can be \
                     spoofed or the fix back-ported, so confirm before relying on it; if \
                     accurate, upgrade the component.",
                    v.id,
                    clip(&v.summary, 200)
                )),
            );
        }
    }
    Ok(out)
}

/// Known front-end libraries whose versioned URLs we parse from page bodies.
const JS_LIBS: &[&str] = &[
    "jquery",
    "angular",
    "react-dom",
    "react",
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

/// Parse client-side library versions from a page body by scanning the common
/// CDN/bundle URL shapes: `name@1.2.3`, `name-1.2.3(.min).js`, and
/// `.../libs/name/1.2.3/...`. These map cleanly onto OSV's npm coverage, so a
/// version here can be matched to real CVEs. A URL with no dotted version is
/// ignored.
pub fn detected_js_libraries(body: &str) -> Vec<DetectedSoftware> {
    let b = body.to_ascii_lowercase();
    let mut out: Vec<DetectedSoftware> = Vec::new();
    for &lib in JS_LIBS {
        // The delimiter between the library name and its version differs by CDN:
        // '@' (unpkg/jsdelivr), '-' (bundled file name), '/' (cdnjs path).
        for delim in ['@', '-', '/'] {
            let pat = format!("{lib}{delim}");
            let mut from = 0;
            while let Some(i) = b[from..].find(&pat) {
                let start = from + i + pat.len();
                let ver: String = b[start..]
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '.')
                    .collect();
                let version = ver.trim_matches('.').to_string();
                if version.contains('.') && version.starts_with(|c: char| c.is_ascii_digit()) {
                    let sw = DetectedSoftware {
                        name: lib.to_string(),
                        version,
                        source_header: "script-src".to_string(),
                    };
                    if !out.contains(&sw) {
                        out.push(sw);
                    }
                }
                from = start.max(from + 1);
            }
        }
    }
    out
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max).collect();
        format!("{t}…")
    }
}

/// Fetch and analyze each target in turn. Targets must already be
/// scope-authorized by the caller; this does not consult a scope itself.
pub async fn run_passive<P: WebProbe>(
    probe: &P,
    targets: &[String],
    progress: &dyn DastProgress,
) -> Result<Vec<Finding>, DastError> {
    let mut all = Vec::new();
    for url in targets {
        progress.step(&format!("dast: fetching {url}"));
        let info = probe.fetch(url).await?;
        let mut found = analyze(url, &info);
        progress.step(&format!("dast: {url} \u{2192} {} finding(s)", found.len()));
        all.append(&mut found);
    }
    Ok(all)
}

// ── active web probing (nuclei) ───────────────────────────────────────────
//
// The engine still opens no socket: the runner shells out to `nuclei` (in the
// CLI's `http-target` build) and feeds the JSONL lines here one at a time. This
// function is pure — a line of JSON in, a `Finding` out — so it is fully unit-
// testable without a network or the `nuclei` binary. A nuclei match is active
// evidence the condition is really present, so these are `PoE::Reproduced`
// (the engine reproduced the weakness by probing), which caps severity at High
// rather than claiming full exploitation.

/// Map a nuclei severity string to ours. Unknown or empty maps to `Info`.
fn nuclei_severity(s: &str) -> Severity {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}

/// Map one line of `nuclei -jsonl` output to a [`Finding`]. Returns `None` for a
/// blank line or one that is not valid JSON, so a partial/corrupt output file
/// never aborts the run. `host` is the target the line came from, used for a
/// stable per-host fingerprint and as the URL fallback.
pub fn map_nuclei_line(host: &str, line: &str) -> Option<Finding> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let info = v.get("info");
    let sev = info
        .and_then(|i| i.get("severity"))
        .and_then(|s| s.as_str())
        .unwrap_or("info");
    let template = v
        .get("template-id")
        .and_then(|t| t.as_str())
        .unwrap_or("nuclei");
    let matcher = v.get("matcher-name").and_then(|m| m.as_str()).unwrap_or("");
    // One template can match several ways (e.g. one per missing header); keep
    // them apart so each matcher is its own finding and fingerprint.
    let rule = if matcher.is_empty() {
        template.to_string()
    } else {
        format!("{template}:{matcher}")
    };
    let name = info
        .and_then(|i| i.get("name"))
        .and_then(|n| n.as_str())
        .unwrap_or(template);
    let title = if matcher.is_empty() {
        name.to_string()
    } else {
        format!("{name}: {matcher}")
    };
    let matched_at = v
        .get("matched-at")
        .or_else(|| v.get("url"))
        .and_then(|u| u.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| format!("https://{host}/"));
    let desc: String = info
        .and_then(|i| i.get("description"))
        .and_then(|d| d.as_str())
        .unwrap_or("")
        .chars()
        .take(1500)
        .collect();
    let extracted: String = v
        .get("extracted-results")
        .and_then(|e| e.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default()
        .chars()
        .take(600)
        .collect();
    let mut detail = format!("nuclei `{rule}` matched at {matched_at}");
    if !desc.is_empty() {
        detail.push_str("\n\n");
        detail.push_str(&desc);
    }
    if !extracted.is_empty() {
        detail.push_str("\n\nExtracted: ");
        detail.push_str(&extracted);
    }
    Some(
        Finding::new(
            fp(&rule, host),
            title,
            "web-active",
            PoE::Reproduced,
            nuclei_severity(sev),
        )
        .with_detail(detail),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(headers: &[(&str, &str)]) -> ResponseInfo {
        ResponseInfo {
            status: 200,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            tls: None,
        }
    }

    #[test]
    fn a_bare_response_flags_the_missing_headers() {
        let f = analyze("https://example.com", &resp(&[]));
        let titles: Vec<_> = f.iter().map(|x| x.title.as_str()).collect();
        assert!(
            titles
                .iter()
                .any(|t| t.contains("strict-transport-security"))
        );
        assert!(titles.iter().any(|t| t.contains("content-security-policy")));
        assert!(titles.iter().any(|t| t.contains("clickjacking")));
        // Passive => every finding is Low.
        assert!(f.iter().all(|x| x.severity == Severity::Low));
    }

    #[test]
    fn weak_csp_flagged_for_unsafe_inline_not_for_a_strict_policy() {
        let weak = resp(&[(
            "content-security-policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'",
        )]);
        assert!(
            analyze("https://x.example/", &weak)
                .iter()
                .any(|x| x.title.contains("Weak Content-Security-Policy")),
            "'unsafe-inline' is a weak CSP"
        );
        let strict = resp(&[(
            "content-security-policy",
            "default-src 'self'; script-src 'self'",
        )]);
        assert!(
            !analyze("https://x.example/", &strict)
                .iter()
                .any(|x| x.title.contains("Weak Content-Security-Policy")),
            "a strict policy is not flagged weak"
        );
    }

    #[test]
    fn weak_csp_flagged_for_a_wildcard_script_source() {
        // A bare `*` source; `script-src-elem` must not satisfy the `script-src`
        // query, so the directive match is exact.
        let w = resp(&[("content-security-policy", "script-src * 'self'")]);
        assert!(
            analyze("https://x.example/", &w)
                .iter()
                .any(|x| x.title.contains("Weak Content-Security-Policy"))
        );
        assert!(!csp_source_is_wildcard("script-src-elem *", "script-src"));
    }

    #[test]
    fn a_well_configured_response_is_quiet() {
        let f = analyze(
            "https://example.com",
            &resp(&[
                ("strict-transport-security", "max-age=63072000"),
                (
                    "content-security-policy",
                    "default-src 'self'; frame-ancestors 'none'",
                ),
                ("x-content-type-options", "nosniff"),
                ("referrer-policy", "no-referrer"),
                ("permissions-policy", "geolocation=()"),
                ("cross-origin-opener-policy", "same-origin"),
            ]),
        );
        assert!(
            f.is_empty(),
            "expected no findings, got {:?}",
            f.iter().map(|x| &x.title).collect::<Vec<_>>()
        );
    }

    #[test]
    fn plain_http_is_flagged() {
        let f = analyze("http://example.com", &resp(&[]));
        assert!(f.iter().any(|x| x.title.contains("plain HTTP")));
    }

    #[test]
    fn an_insecure_cookie_is_flagged_but_a_hardened_one_is_not() {
        let bad = analyze("https://e.com", &resp(&[("set-cookie", "sid=abc; Path=/")]));
        assert!(
            bad.iter()
                .any(|x| x.title.contains("sid") && x.title.contains("Secure"))
        );
        let good = analyze(
            "https://e.com",
            &resp(&[("set-cookie", "sid=abc; Secure; HttpOnly; SameSite=Lax")]),
        );
        assert!(!good.iter().any(|x| x.title.contains("sid")));
    }

    #[test]
    fn a_version_banner_is_flagged_but_a_bare_name_is_not() {
        let v = analyze("https://e.com", &resp(&[("server", "nginx/1.21.0")]));
        assert!(v.iter().any(|x| x.title.contains("server")));
        let bare = analyze("https://e.com", &resp(&[("server", "nginx")]));
        assert!(!bare.iter().any(|x| x.title.contains("server")));
    }

    #[test]
    fn detected_software_parses_each_versioned_token() {
        let sw = detected_software(&resp(&[
            ("server", "Apache/2.4.41 (Ubuntu) PHP/8.1.2"),
            ("x-powered-by", "Express"), // no version → ignored
        ]));
        assert!(sw.contains(&DetectedSoftware {
            name: "apache".into(),
            version: "2.4.41".into(),
            source_header: "server".into(),
        }));
        assert!(sw.iter().any(|s| s.name == "php" && s.version == "8.1.2"));
        assert!(sw.iter().all(|s| s.name != "express"));
    }

    #[test]
    fn detected_software_strips_distro_and_build_suffix() {
        let sw = detected_software(&resp(&[("server", "nginx/1.18.0-0ubuntu1.4")]));
        assert_eq!(sw.len(), 1);
        assert_eq!(sw[0].version, "1.18.0");
    }

    struct MockLookup(Vec<(&'static str, KnownVuln)>);
    impl VulnLookup for MockLookup {
        async fn lookup(&self, sw: &DetectedSoftware) -> Result<Vec<KnownVuln>, DastError> {
            Ok(self
                .0
                .iter()
                .filter(|(n, _)| *n == sw.name)
                .map(|(_, v)| v.clone())
                .collect())
        }
    }

    #[tokio::test]
    async fn enrich_emits_cve_finding_capped_at_medium() {
        // The advisory is Critical, but a banner match is PoE::Inspected, so the
        // finding is capped at Medium — honest about a spoofable signal.
        let lookup = MockLookup(vec![(
            "nginx",
            KnownVuln {
                id: "CVE-2021-23017".into(),
                summary: "nginx resolver off-by-one".into(),
                severity: Severity::Critical,
            },
        )]);
        let f = enrich_with_known_cves(
            &lookup,
            "https://e.com",
            &resp(&[("server", "nginx/1.18.0")]),
        )
        .await
        .unwrap();
        let c = f
            .iter()
            .find(|x| x.category == "vuln-known-cve")
            .expect("cve finding");
        assert!(c.title.contains("CVE-2021-23017"));
        assert_eq!(c.severity, Severity::Medium);
    }

    #[tokio::test]
    async fn enrich_with_no_advisory_is_empty() {
        let lookup = MockLookup(vec![]);
        let f = enrich_with_known_cves(
            &lookup,
            "https://e.com",
            &resp(&[("server", "nginx/1.18.0")]),
        )
        .await
        .unwrap();
        assert!(f.is_empty());
    }

    #[test]
    fn js_library_detected_from_each_cdn_shape() {
        // cdnjs path, unpkg @version, and a bundled filename.
        let body = r#"
            <script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js"></script>
            <script src="https://unpkg.com/lodash@4.17.15/lodash.js"></script>
            <script src="/static/js/bootstrap-4.5.2.min.js"></script>
        "#;
        let libs = detected_js_libraries(body);
        assert!(
            libs.iter()
                .any(|s| s.name == "jquery" && s.version == "3.4.1")
        );
        assert!(
            libs.iter()
                .any(|s| s.name == "lodash" && s.version == "4.17.15")
        );
        assert!(
            libs.iter()
                .any(|s| s.name == "bootstrap" && s.version == "4.5.2")
        );
    }

    #[test]
    fn js_library_without_a_version_is_ignored() {
        let libs = detected_js_libraries(r#"<script src="/js/jquery.min.js"></script>"#);
        assert!(libs.is_empty());
    }

    #[tokio::test]
    async fn enrich_software_flags_a_vulnerable_js_library() {
        let lookup = MockLookup(vec![(
            "jquery",
            KnownVuln {
                id: "CVE-2020-11022".into(),
                summary: "jQuery cross-site scripting".into(),
                severity: Severity::High,
            },
        )]);
        let libs = detected_js_libraries(
            r#"<script src="/ajax/libs/jquery/3.4.1/jquery.min.js"></script>"#,
        );
        let f = enrich_software(&lookup, "https://e.com", &libs)
            .await
            .unwrap();
        let c = f
            .iter()
            .find(|x| x.category == "vuln-known-cve")
            .expect("cve finding");
        assert!(c.title.contains("CVE-2020-11022"));
        assert!(
            c.detail
                .as_deref()
                .unwrap_or("")
                .contains("script on the page")
        );
        assert_eq!(c.severity, Severity::Medium); // Inspected cap
    }

    #[test]
    fn a_weak_tls_version_and_expired_cert_are_flagged() {
        let mut r = resp(&[]);
        r.tls = Some(TlsInfo {
            protocol: "TLS 1.0".into(),
            cert_expires_in_days: Some(-3),
        });
        let f = analyze("https://e.com", &r);
        assert!(f.iter().any(|x| x.title.contains("Weak TLS")));
        assert!(f.iter().any(|x| x.title.contains("expired")));
    }

    #[test]
    fn the_fingerprint_is_stable_across_runs_and_query_strings() {
        assert_eq!(
            fp("hsts", "https://x.com/a?t=1"),
            fp("hsts", "https://x.com/b?t=2")
        );
        assert_ne!(fp("hsts", "https://x.com"), fp("csp", "https://x.com"));
    }

    #[tokio::test]
    async fn run_passive_collects_across_targets() {
        struct P;
        impl WebProbe for P {
            async fn fetch(&self, _url: &str) -> Result<ResponseInfo, DastError> {
                Ok(ResponseInfo::default())
            }
        }
        let f = run_passive(
            &P,
            &["https://a.com".into(), "https://b.com".into()],
            &NoProgress,
        )
        .await
        .unwrap();
        assert!(!f.is_empty());
    }

    #[test]
    fn nuclei_line_maps_to_a_reproduced_finding() {
        let line = r#"{"template-id":"git-config","matcher-name":"","info":{"name":"Exposed .git config","severity":"high","description":"A .git/config was served."},"matched-at":"https://x.com/.git/config","extracted-results":["[core]"]}"#;
        let f = map_nuclei_line("x.com", line).expect("should map");
        assert_eq!(f.category, "web-active");
        assert_eq!(f.poe, PoE::Reproduced);
        // high survives the Reproduced cap (which is High).
        assert_eq!(f.severity, Severity::High);
        assert!(f.title.contains("Exposed .git config"));
        assert!(f.detail.as_deref().unwrap().contains("git-config"));
    }

    #[test]
    fn nuclei_critical_is_capped_to_high_by_reproduced_poe() {
        let line =
            r#"{"template-id":"takeover","info":{"name":"Dangling CNAME","severity":"critical"}}"#;
        let f = map_nuclei_line("x.com", line).expect("should map");
        // A probe match is Reproduced, not Proven, so critical caps to High.
        assert_eq!(f.severity, Severity::High);
    }

    #[test]
    fn nuclei_matcher_name_forks_the_fingerprint() {
        let a = r#"{"template-id":"headers","matcher-name":"csp","info":{"name":"Headers","severity":"low"}}"#;
        let b = r#"{"template-id":"headers","matcher-name":"hsts","info":{"name":"Headers","severity":"low"}}"#;
        let fa = map_nuclei_line("x.com", a).unwrap();
        let fb = map_nuclei_line("x.com", b).unwrap();
        assert_ne!(
            fa.fingerprint, fb.fingerprint,
            "each matcher is its own finding"
        );
    }

    #[test]
    fn blank_or_invalid_nuclei_lines_are_skipped() {
        assert!(map_nuclei_line("x.com", "").is_none());
        assert!(map_nuclei_line("x.com", "   ").is_none());
        assert!(map_nuclei_line("x.com", "not json").is_none());
    }

    #[test]
    fn nuclei_line_falls_back_when_fields_missing() {
        let f = map_nuclei_line("x.com", "{}").expect("empty object still maps");
        assert_eq!(f.severity, Severity::Info);
        assert_eq!(f.poe, PoE::Reproduced);
        // URL falls back to the host.
        assert!(f.detail.as_deref().unwrap().contains("https://x.com/"));
    }
}
