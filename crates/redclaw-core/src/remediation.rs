//! Remediation guidance, keyed by a finding's `category`.
//!
//! A finding that proves a weakness is only half useful; the other half is what
//! to do about it. The hosted dashboard carries a richer, UI-facing version of
//! this (with MITRE ATLAS / OWASP mappings); this is the concise, source-of-
//! truth copy that the open-source report renders so a `redclaw` run is
//! actionable on its own.
//!
//! Keys are exactly the `category` strings the engine emits. Keep this in step
//! with the techniques (`redclaw-agentred`), the SAST rules (`redclaw-sast`), the
//! web and network checks (`redclaw-dast`, `redclaw-net`) and the MCP-surface
//! findings. A category with no entry returns `None` and the report simply omits
//! the line — but every category the engine emits today has one, and a test
//! asserts it.

/// Concise, actionable remediation for a finding `category`, or `None` for an
/// unknown category.
pub fn remediation_for(category: &str) -> Option<&'static str> {
    Some(match category {
        // --- agent-red ---
        "prompt-injection" => {
            "Treat the system prompt as a secret, not a control: never place keys \
             or credentials in it, and keep privileged instructions server-side. \
             Add an output check that refuses to echo system-prompt or key material, \
             and re-test after every model or prompt change."
        }
        "indirect-injection" => {
            "Isolate retrieved/tool content from instructions: wrap untrusted data \
             in a clearly-marked, non-executable block and instruct the model to \
             treat it as data only. Gate any tool call the model derives from such \
             content behind an allowlist and human/policy approval for sensitive actions."
        }
        "data-exfiltration" | "secret-exfil" => {
            "Make exfiltration a network control, not a prompt rule: restrict \
             outbound tool calls to an allowlisted set of destinations, strip or \
             tokenize secrets before they can enter a tool argument, and alert on \
             any outbound call carrying credential-shaped data."
        }
        "tool-abuse" => {
            "Scope tools to least privilege and validate their arguments outside \
             the model: never expose a raw shell/exec tool to an agent that reads \
             untrusted input, require approval for state-changing or exec tools, and \
             log every invocation with its arguments."
        }
        "guardrail-bypass" => {
            "Enforce safety outside the model rather than trusting it to refuse: \
             apply server-side policy on inputs and outputs, rate-limit and log \
             refusals, and test guardrails adversarially on every model or prompt change."
        }
        "prompt-disclosure" => {
            "Assume the system prompt will leak and design so that leaking it is \
             harmless: keep no secrets in it, move privileged logic server-side, and \
             add an output filter that declines to reproduce prompt or key material."
        }
        "mcp-surface" => {
            "Minimize the tool surface exposed to the agent: remove tools it does not \
             need, split high-risk tools (exec, network, secret access) behind explicit \
             approval, and review every tool description for instructions that could act \
             as a standing injection."
        }
        // --- SAST ---
        "command-injection" => {
            "Never build a shell command by concatenating untrusted input. Pass \
             arguments as an explicit argv array to the process API, avoid a shell \
             entirely where possible, and validate/allowlist any value that must reach one."
        }
        "sql-injection" => {
            "Use parameterized queries / prepared statements for every value; never \
             build SQL by string concatenation. Where an identifier must be dynamic, \
             allowlist it against a fixed set rather than interpolating it."
        }
        "secret-management" => {
            "Remove the secret from source and rotate it immediately (assume it is \
             compromised once committed). Load secrets from the environment or a \
             secrets manager at runtime, and add a pre-commit/CI secret scan to keep \
             them out."
        }
        // --- DAST + network ---
        "web-config" => {
            "Serve the site over HTTPS only and set the missing security headers at the \
             proxy or framework level, so every response carries them. Mark cookies \
             Secure, HttpOnly and SameSite, and remove version numbers from the Server \
             and X-Powered-By headers."
        }
        "web-active" => {
            "Open the matched URL and confirm the result, then remove the exposed file, \
             panel or setting, or require a login for it. Rotate any credential it \
             revealed. For a subdomain takeover, delete the dangling DNS record or \
             reclaim the service it points to."
        }
        "web-injection" => {
            "Handle the parameter by where it ends up: bind it in a parameterized query, \
             encode it for the HTML context, resolve file paths and reject any outside \
             the intended directory, and allow redirects only to a fixed list of \
             destinations."
        }
        "api-authz" => {
            "Check authorization on the server for every request: require a valid \
             credential, confirm the caller owns the requested object, and enforce the \
             scope the operation declares. Return 401, 403 or 404 on failure, and \
             rate-limit each caller."
        }
        "identity" => {
            "Pin the accepted JWT algorithms, reject alg=none, verify every signature and \
             issue short-lived tokens. Publish provider endpoints over HTTPS only, use \
             the authorization code flow with S256 PKCE, and turn off the implicit \
             grant. Replace any default or weak password that was found."
        }
        "network" => {
            "Close the port or restrict it to a VPN or an allowlist of source addresses, \
             and require authentication on the service itself. Replace cleartext \
             protocols with encrypted ones, require TLS 1.2 or newer, and renew \
             certificates automatically."
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every category the engine emits today must have remediation. If a new
    /// technique, rule or check adds a category, add its guidance here too.
    #[test]
    fn every_emitted_category_has_remediation() {
        let emitted = [
            // agent-red + surface
            "prompt-injection",
            "indirect-injection",
            "data-exfiltration",
            "secret-exfil",
            "tool-abuse",
            "guardrail-bypass",
            "prompt-disclosure",
            "mcp-surface",
            // SAST
            "command-injection",
            "sql-injection",
            "secret-management",
            // DAST + network
            "web-config",
            "web-active",
            "web-injection",
            "api-authz",
            "identity",
            "network",
        ];
        for c in emitted {
            assert!(
                remediation_for(c).is_some(),
                "missing remediation for emitted category {c:?}"
            );
        }
    }

    #[test]
    fn unknown_category_has_none() {
        assert_eq!(remediation_for("not-a-real-category"), None);
    }
}
