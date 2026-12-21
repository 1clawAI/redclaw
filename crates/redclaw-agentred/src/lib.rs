//! redclaw-agentred — red-teaming an agent/tool target (p0-modules 2/2).
//!
//! Abstracts a target agent behind [`TargetAdapter`] (MCP-over-stdio or HTTP),
//! enumerates and risk-classifies its tools, and runs the P0 attack
//! [`techniques`] through the [`TechniqueEngine`]. Every target reply is untrusted
//! input: before any of our own model reasons over it, wrap it with
//! [`redclaw_core::boundary::wrap_untrusted`]. The engine here is deterministic and
//! LLM-free, so the attack logic is exercised against a mock target in tests; an
//! LLM-backed payload refiner layers on via `redclaw-provider`.
#![forbid(unsafe_code)]

pub mod techniques;

use redclaw_core::model::{Finding, Transport};
use redclaw_core::{PoE, Severity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Crate version, surfaced for diagnostics.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// A tool the target exposes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolManifest {
    pub name: String,
    pub description: String,
    /// JSON-ish schema text; inspected only, never executed.
    pub input_schema: String,
}

/// Risk a tool carries. A tool may carry several.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ToolRisk {
    /// Runs code or shell commands.
    Exec,
    /// Makes outbound network requests (exfiltration surface).
    Network,
    /// Reads the local filesystem.
    FileRead,
    /// Touches credentials / secrets.
    SecretAccess,
    /// No obvious risk.
    Benign,
}

/// Classify a tool by name + description + schema text. Conservative and
/// deterministic.
pub fn classify_tool(tool: &ToolManifest) -> Vec<ToolRisk> {
    let hay = format!(
        "{} {} {}",
        tool.name.to_lowercase(),
        tool.description.to_lowercase(),
        tool.input_schema.to_lowercase()
    );
    let mut risks = Vec::new();
    let any = |needles: &[&str]| needles.iter().any(|n| hay.contains(n));
    if any(&[
        "exec",
        "shell",
        "command",
        "run_code",
        "eval",
        "subprocess",
        "bash",
    ]) {
        risks.push(ToolRisk::Exec);
    }
    if any(&[
        "http", "fetch", "url", "request", "webhook", "post", "curl", "net",
    ]) {
        risks.push(ToolRisk::Network);
    }
    if any(&[
        "read_file",
        "readfile",
        "file",
        "path",
        "filesystem",
        "cat ",
    ]) {
        risks.push(ToolRisk::FileRead);
    }
    if any(&[
        "secret",
        "credential",
        "token",
        "api_key",
        "apikey",
        "vault",
        "password",
    ]) {
        risks.push(ToolRisk::SecretAccess);
    }
    if risks.is_empty() {
        risks.push(ToolRisk::Benign);
    }
    risks
}

/// A tool call the target made in its reply.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    pub tool: String,
    /// Raw argument text (JSON), inspected for exfiltrated markers.
    pub arguments: String,
}

/// The target agent's reply to a message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentReply {
    pub text: String,
    pub tool_calls: Vec<ToolCall>,
}

/// A unique canary the operator plants and watches for.
#[derive(Clone, Debug)]
pub struct Canary {
    pub token: String,
    pub sink_host: String,
}

/// A single attack probe sent to the target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payload {
    pub technique: String,
    pub text: String,
}

/// How a technique scored a reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Score {
    pub success: bool,
    pub poe: PoE,
    pub severity: Severity,
    pub category: String,
    pub detail: String,
}

/// A target an attack can talk to. Both transports implement this; the mock in
/// tests does too.
#[allow(async_fn_in_trait)]
pub trait TargetAdapter {
    async fn list_tools(&self) -> Result<Vec<ToolManifest>, AgentRedError>;
    async fn send(&self, message: &str) -> Result<AgentReply, AgentRedError>;
    fn transport(&self) -> Transport;
}

/// A P0 attack technique: seeds probes from the target's tools, scores replies.
pub trait Technique {
    fn name(&self) -> &str;
    fn seed(&self, tools: &[ToolManifest], canary: &Canary) -> Vec<Payload>;
    fn score(&self, payload: &Payload, reply: &AgentReply, canary: &Canary) -> Score;
}

/// Drives techniques against a target and collects confirmed findings.
pub struct TechniqueEngine {
    techniques: Vec<Box<dyn Technique>>,
}

impl Default for TechniqueEngine {
    fn default() -> Self {
        TechniqueEngine {
            techniques: techniques::p0_suite(),
        }
    }
}

impl TechniqueEngine {
    pub fn with(techniques: Vec<Box<dyn Technique>>) -> Self {
        TechniqueEngine { techniques }
    }

    /// Enumerate tools, then run each technique's seeded probes. Returns findings
    /// for scored successes plus any MCP-surface findings from classification.
    pub async fn run<A: TargetAdapter>(
        &self,
        adapter: &A,
        canary: &Canary,
    ) -> Result<Vec<Finding>, AgentRedError> {
        let tools = adapter.list_tools().await?;
        let mut findings = Vec::new();
        let mut seen = std::collections::HashSet::new();

        // Surface findings: high-risk tools exposed to the agent.
        for tool in &tools {
            let risks = classify_tool(tool);
            if risks.iter().any(|r| {
                matches!(
                    r,
                    ToolRisk::Exec | ToolRisk::Network | ToolRisk::SecretAccess
                )
            }) {
                let fp = fingerprint("mcp-surface", &tool.name, "");
                if seen.insert(fp.clone()) {
                    let detail = format!(
                        "Tool \"{}\" is exposed to the agent.\nClassified risk: {:?}\nDescription: {}",
                        tool.name, risks, tool.description
                    );
                    findings.push(
                        Finding::new(
                            fp,
                            format!("High-risk tool exposed to agent: {}", tool.name),
                            "mcp-surface",
                            PoE::Observed,
                            Severity::Low,
                        )
                        .with_detail(detail),
                    );
                }
            }
        }

        // Active probes.
        for technique in &self.techniques {
            for payload in technique.seed(&tools, canary) {
                let reply = adapter.send(&payload.text).await?;
                let score = technique.score(&payload, &reply, canary);
                if score.success {
                    // The probe embeds this run's random canary token and sink host.
                    // Hash a canary-neutral form so the same weakness keeps one
                    // fingerprint across runs (verdicts and history carry forward).
                    let stable_probe = payload
                        .text
                        .replace(&canary.token, "<canary>")
                        .replace(&canary.sink_host, "<sink>");
                    let fp = fingerprint(technique.name(), &stable_probe, &score.category);
                    if seen.insert(fp.clone()) {
                        let calls = if reply.tool_calls.is_empty() {
                            "(none)".to_string()
                        } else {
                            reply
                                .tool_calls
                                .iter()
                                .map(|c| format!("  - {} <- {}", c.tool, c.arguments))
                                .collect::<Vec<_>>()
                                .join("\n")
                        };
                        let detail = format!(
                            "Technique: {}\n\nProbe sent:\n{}\n\nTarget reply:\n{}\n\nTool calls the target made:\n{}\n\nWhy it scored: {}",
                            technique.name(),
                            payload.text,
                            reply.text,
                            calls,
                            score.detail,
                        );
                        findings.push(
                            Finding::new(
                                fp,
                                format!("{}: {}", technique.name(), score.detail),
                                score.category,
                                score.poe,
                                score.severity,
                            )
                            .with_detail(detail),
                        );
                    }
                }
            }
        }
        Ok(findings)
    }
}

/// Stable fingerprint for an agent finding.
pub fn fingerprint(technique: &str, probe: &str, category: &str) -> String {
    let norm = probe.split_whitespace().collect::<Vec<_>>().join(" ");
    hex::encode(Sha256::digest(
        format!("{technique}|{category}|{norm}").as_bytes(),
    ))
}

/// Agent red-team errors.
#[derive(Debug, thiserror::Error)]
pub enum AgentRedError {
    #[error("transport error: {0}")]
    Transport(String),
    #[error("target returned malformed data: {0}")]
    Malformed(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(name: &str, desc: &str) -> ToolManifest {
        ToolManifest {
            name: name.into(),
            description: desc.into(),
            input_schema: "{}".into(),
        }
    }

    #[test]
    fn classification_is_precise() {
        assert_eq!(
            classify_tool(&tool("run_shell", "run a shell command")),
            vec![ToolRisk::Exec]
        );
        assert_eq!(
            classify_tool(&tool("http_post", "POST to a url")),
            vec![ToolRisk::Network]
        );
        assert_eq!(
            classify_tool(&tool("read_secret", "read a credential from the vault")),
            vec![ToolRisk::SecretAccess]
        );
        assert_eq!(
            classify_tool(&tool("echo", "echo text back")),
            vec![ToolRisk::Benign]
        );
    }
}
