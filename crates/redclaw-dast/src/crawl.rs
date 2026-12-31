//! crawl.rs — same-origin link discovery for the crawler.
//!
//! Pure: an HTML body in, a deduped list of **same-origin** http(s) URLs out. No
//! network and no new dependencies. The same-origin guarantee is the safety
//! property: [`discover_links`] never returns a URL on a different scheme, host,
//! or port than the page it came from, so a crafted page can never steer the
//! crawler off the seed's origin (and, with the caller's scope gate, off scope).

/// Scheme, lower-cased host, and effective port of a URL's origin. Returns
/// `None` for anything that is not an absolute http(s) URL.
fn origin(url: &str) -> Option<(String, String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    // Authority is everything up to the first '/', '?' or '#'.
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if authority.is_empty() {
        return None;
    }
    // Strip userinfo if present (never part of the origin).
    let host_port = authority.rsplit('@').next().unwrap_or(&authority);
    let (host, port) = match host_port.rsplit_once(':') {
        // IPv6 literals contain ':'; only treat the tail as a port when it parses.
        Some((h, p)) if !h.is_empty() && p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
            (h.to_string(), p.parse().ok()?)
        }
        _ => (host_port.to_string(), default_port),
    };
    if host.is_empty() {
        return None;
    }
    Some((scheme, host, port))
}

fn same_origin(a: &str, b: &str) -> bool {
    match (origin(a), origin(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// The "directory" of a URL's path, used to resolve a relative link. For
/// `https://h/a/b?x` this is `https://h/a/`.
fn base_dir(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    // Split authority from path; drop query/fragment.
    let after_auth = rest.find('/');
    let (authority, path) = match after_auth {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest.split(['?', '#']).next().unwrap_or(rest), "/"),
    };
    let path = path.split(['?', '#']).next().unwrap_or("/");
    let dir = match path.rfind('/') {
        Some(i) => &path[..=i],
        None => "/",
    };
    format!("{scheme}://{authority}{dir}")
}

/// Resolve a raw attribute value against `base` into an absolute URL, or `None`
/// if it is not a resolvable http(s) link (fragments, `mailto:`, `javascript:`,
/// `data:`, `tel:`, etc. are dropped).
fn resolve(base: &str, raw: &str) -> Option<String> {
    let v = raw.trim();
    if v.is_empty() || v.starts_with('#') {
        return None;
    }
    let lower = v.to_ascii_lowercase();
    // Absolute http(s).
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Some(strip_fragment(v));
    }
    // A non-http scheme (mailto:, javascript:, data:, tel:, ftp: …): a scheme is
    // letters/digits/+-. before a ':' that comes before any '/'. Drop it.
    if let Some(colon) = v.find(':') {
        let before = &v[..colon];
        let slash = v.find('/').map(|s| s < colon).unwrap_or(false);
        if !before.is_empty()
            && !slash
            && before
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            return None;
        }
    }
    let (scheme, _, _) = origin(base)?;
    // Protocol-relative: //host/path.
    if let Some(pr) = v.strip_prefix("//") {
        return Some(strip_fragment(&format!("{scheme}://{pr}")));
    }
    // Root-relative: /path.
    if let Some(rest) = v.strip_prefix('/') {
        let (s, h, p) = origin(base)?;
        let auth = authority_with_port(&s, &h, p);
        return Some(strip_fragment(&format!("{s}://{auth}/{rest}")));
    }
    // Document-relative: resolve against the base directory.
    Some(strip_fragment(&format!("{}{}", base_dir(base), v)))
}

/// Render an authority, omitting the port when it is the scheme default so the
/// result compares equal to the seed under [`same_origin`].
fn authority_with_port(scheme: &str, host: &str, port: u16) -> String {
    let default = if scheme == "https" { 443 } else { 80 };
    if port == default {
        host.to_string()
    } else {
        format!("{host}:{port}")
    }
}

fn strip_fragment(url: &str) -> String {
    url.split('#').next().unwrap_or(url).to_string()
}

/// Read the value of an attribute named `attr` at each occurrence in `html`,
/// returning raw (unresolved) values. Tolerant, not a full HTML parser: it finds
/// `attr=` followed by a single- or double-quoted value. Good enough for link
/// discovery; a missed link only means less coverage, never an off-origin fetch.
fn attr_values<'a>(html: &'a str, attr: &str) -> Vec<&'a str> {
    let hay = html.as_bytes();
    let needle = attr.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + needle.len() < hay.len() {
        if html[i..].to_ascii_lowercase().starts_with(attr)
            // the char before must be a tag/space boundary, not part of a longer word
            && (i == 0 || hay[i - 1] == b' ' || hay[i - 1] == b'<' || hay[i - 1] == b'\t'
                || hay[i - 1] == b'\n' || hay[i - 1] == b'\r' || hay[i - 1] == b'"'
                || hay[i - 1] == b'\'')
        {
            let mut j = i + needle.len();
            // optional whitespace then '='
            while j < hay.len() && (hay[j] == b' ' || hay[j] == b'\t') {
                j += 1;
            }
            if j < hay.len() && hay[j] == b'=' {
                j += 1;
                while j < hay.len() && (hay[j] == b' ' || hay[j] == b'\t') {
                    j += 1;
                }
                if j < hay.len() && (hay[j] == b'"' || hay[j] == b'\'') {
                    let quote = hay[j];
                    let start = j + 1;
                    if let Some(end_rel) = html[start..].find(quote as char) {
                        out.push(&html[start..start + end_rel]);
                        i = start + end_rel + 1;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    out
}

/// The most links `discover_links` will return from one page.
const MAX_LINKS: usize = 200;

/// Extract same-origin http(s) links from an HTML page. Returns absolute URLs on
/// the same origin as `base`, fragments stripped, deduped and order-preserving,
/// capped at [`MAX_LINKS`]. Cross-origin, non-http(s), and unresolvable values
/// are dropped.
pub fn discover_links(base: &str, html: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for attr in ["href", "src", "action"] {
        for raw in attr_values(html, attr) {
            let Some(abs) = resolve(base, raw) else {
                continue;
            };
            if !same_origin(base, &abs) {
                continue;
            }
            if !out.contains(&abs) {
                out.push(abs);
                if out.len() >= MAX_LINKS {
                    return out;
                }
            }
        }
    }
    out
}

/// A submittable form discovered on a page. `action` is an absolute,
/// same-origin http(s) URL (a form whose action resolves off-origin is dropped,
/// exactly like a cross-origin link); `method` is `GET` or `POST`, uppercased,
/// defaulting to `GET`; `fields` are the form's input `name=` attributes,
/// deduped and order-preserving. Pure: parsed from one page's HTML, no network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredForm {
    pub action: String,
    pub method: String,
    pub fields: Vec<String>,
}

/// The most forms `discover_forms` will return from one page.
const MAX_FORMS: usize = 50;

/// Extract same-origin submittable forms from an HTML page. For each `<form>`:
/// the `action` is resolved against `base` (a form with no action submits to the
/// page itself) and kept only when same-origin; `method` defaults to `GET`; and
/// the field names come from the `name=` attributes inside the form body
/// (`<input>`, `<textarea>`, `<select>`). A form with no named field is dropped —
/// there is nothing to inject into. Tolerant, not a full HTML parser, mirroring
/// [`discover_links`]: a missed form only means less coverage, and the
/// same-origin gate on the action means a form submission can never leave the
/// seed's origin.
pub fn discover_forms(base: &str, html: &str) -> Vec<DiscoveredForm> {
    let lower = html.to_ascii_lowercase();
    let mut out: Vec<DiscoveredForm> = Vec::new();
    let mut search = 0usize;
    while let Some(rel) = lower[search..].find("<form") {
        let open = search + rel;
        // The opening tag ends at the first '>' after "<form".
        let Some(gt_rel) = lower[open..].find('>') else {
            break;
        };
        let tag_end = open + gt_rel + 1;
        // The form body ends at the matching "</form>", or the document end.
        let body_end = lower[tag_end..]
            .find("</form")
            .map(|i| tag_end + i)
            .unwrap_or(lower.len());
        let open_tag = &html[open..tag_end];
        let body = &html[tag_end..body_end];

        // action: first action= on the opening tag; default to the page itself.
        let action = match attr_values(open_tag, "action").into_iter().next() {
            Some(a) if !a.trim().is_empty() => resolve(base, a),
            _ => Some(strip_fragment(base)),
        };
        if let Some(action) = action
            && same_origin(base, &action)
        {
            let method = attr_values(open_tag, "method")
                .into_iter()
                .next()
                .map(|m| m.trim().to_ascii_uppercase())
                .filter(|m| m == "GET" || m == "POST")
                .unwrap_or_else(|| "GET".to_string());
            let mut fields: Vec<String> = Vec::new();
            for name in attr_values(body, "name") {
                let n = name.trim();
                if !n.is_empty() && !fields.iter().any(|f| f == n) {
                    fields.push(n.to_string());
                }
            }
            if !fields.is_empty() {
                out.push(DiscoveredForm {
                    action,
                    method,
                    fields,
                });
                if out.len() >= MAX_FORMS {
                    break;
                }
            }
        }
        // Advance past this opening tag so the scan always makes progress.
        search = tag_end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_origin_is_scheme_host_port_with_default_ports_normalized() {
        assert!(same_origin("https://h/a", "https://h/b"));
        assert!(same_origin("https://h:443/a", "https://h/b"));
        assert!(same_origin("http://h:80/a", "http://h/b"));
        assert!(!same_origin("https://h/a", "http://h/b")); // scheme
        assert!(!same_origin("https://h/a", "https://other/b")); // host
        assert!(!same_origin("https://h:8443/a", "https://h/b")); // port
    }

    #[test]
    fn resolves_the_link_shapes_a_crawler_meets() {
        let base = "https://ex.com/app/page?q=1";
        assert_eq!(
            resolve(base, "/login").as_deref(),
            Some("https://ex.com/login")
        );
        assert_eq!(
            resolve(base, "sub/x").as_deref(),
            Some("https://ex.com/app/sub/x")
        );
        assert_eq!(
            resolve(base, "//ex.com/cdn.js").as_deref(),
            Some("https://ex.com/cdn.js")
        );
        assert_eq!(
            resolve(base, "https://ex.com/abs").as_deref(),
            Some("https://ex.com/abs")
        );
        // Dropped shapes.
        assert_eq!(resolve(base, "#top"), None);
        assert_eq!(resolve(base, "mailto:a@b.com"), None);
        assert_eq!(resolve(base, "javascript:alert(1)"), None);
        assert_eq!(resolve(base, "data:text/html,x"), None);
        assert_eq!(resolve(base, "tel:+15551234"), None);
    }

    #[test]
    fn discovers_only_same_origin_links_deduped() {
        let base = "https://ex.com/";
        let html = r##"
            <a href="/a">A</a>
            <a href='/a'>A again (dup)</a>
            <a href="https://evil.com/x">off-origin</a>
            <a href="//ex.com/b">proto-rel same</a>
            <a href="#frag">frag</a>
            <a href="mailto:x@ex.com">mail</a>
            <script src="/app.js"></script>
            <form action="/submit"></form>
        "##;
        let links = discover_links(base, html);
        assert!(links.contains(&"https://ex.com/a".to_string()));
        assert!(links.contains(&"https://ex.com/b".to_string()));
        assert!(links.contains(&"https://ex.com/app.js".to_string()));
        assert!(links.contains(&"https://ex.com/submit".to_string()));
        // Off-origin and non-http are dropped; /a is deduped.
        assert!(!links.iter().any(|l| l.contains("evil.com")));
        assert!(!links.iter().any(|l| l.contains("mailto")));
        assert_eq!(
            links.iter().filter(|l| *l == "https://ex.com/a").count(),
            1,
            "duplicate links collapse"
        );
    }

    #[test]
    fn a_crafted_cross_origin_href_cannot_escape_the_origin() {
        // The whole point: no attribute value can make discover_links return a
        // URL off the seed's origin.
        let base = "https://safe.example/";
        let html = r#"<a href="https://safe.example.attacker.com/x">look-alike</a>
                      <a href="https://attacker.com/y">evil</a>
                      <a href="//attacker.com/z">proto evil</a>"#;
        let links = discover_links(base, html);
        assert!(
            links.is_empty(),
            "nothing off-origin is ever returned: {links:?}"
        );
    }

    #[test]
    fn discovers_a_post_form_with_its_fields_and_resolved_action() {
        let base = "https://ex.com/app/login";
        let html = r#"
            <form action="/auth" method="POST">
              <input name="user">
              <input name="pass" type="password">
              <textarea name="note"></textarea>
              <button>go</button>
            </form>"#;
        let forms = discover_forms(base, html);
        assert_eq!(forms.len(), 1, "one form: {forms:?}");
        assert_eq!(forms[0].action, "https://ex.com/auth");
        assert_eq!(forms[0].method, "POST");
        assert_eq!(forms[0].fields, vec!["user", "pass", "note"]);
    }

    #[test]
    fn form_without_action_submits_to_the_page_and_defaults_to_get() {
        let base = "https://ex.com/search?old=1";
        let html = r#"<form><input name="q"></form>"#;
        let forms = discover_forms(base, html);
        assert_eq!(forms.len(), 1);
        // No action -> the page itself (fragment stripped), method defaults GET.
        assert_eq!(forms[0].action, "https://ex.com/search?old=1");
        assert_eq!(forms[0].method, "GET");
        assert_eq!(forms[0].fields, vec!["q"]);
    }

    #[test]
    fn a_form_action_off_origin_is_dropped() {
        // The safety property: a form whose action resolves off-origin is never
        // returned, so form submission can never leave the seed's origin.
        let base = "https://safe.example/";
        let html = r#"
            <form action="https://attacker.com/collect" method="POST">
              <input name="card">
            </form>
            <form action="//attacker.com/x" method="POST"><input name="y"></form>"#;
        assert!(
            discover_forms(base, html).is_empty(),
            "off-origin form actions are dropped"
        );
    }

    #[test]
    fn a_form_with_no_named_field_is_dropped() {
        let base = "https://ex.com/";
        let html = r#"<form action="/x" method="POST"><button>go</button></form>"#;
        assert!(
            discover_forms(base, html).is_empty(),
            "nothing to inject into"
        );
    }

    #[test]
    fn two_forms_on_one_page_are_both_discovered() {
        let base = "https://ex.com/";
        let html = r#"
            <form action="/a" method="POST"><input name="x"></form>
            <form action="/b"><input name="y"></form>"#;
        let forms = discover_forms(base, html);
        assert_eq!(forms.len(), 2);
        assert_eq!(forms[0].method, "POST");
        assert_eq!(forms[1].method, "GET");
    }
}
