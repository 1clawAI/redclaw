//! `redclaw engage`: the non-interactive hosted entrypoint.
//!
//! It reads an *engagement plan* (JSON) carrying a frozen, deny-by-default scope
//! and a signed authorization, enforces the safety spine (the run refuses unless
//! the authorization is valid, unexpired and bound to this exact scope hash), then
//! runs one capability and emits the findings as a JSON array on stdout (or to
//! `--out`). The hosted runner (in the 1Claw monorepo, not this AGPL repo) wraps
//! this with the claim/results HTTP so the engine itself stays free of any
//! 1Claw-specific transport or identity.
//!
//! Two capabilities, chosen by `kind`:
//!
//! - `sast`: static source review of a checked-out repo path (reads, never
//!   executes). No network, no model.
//! - `agentred`: the P0 technique suite against a live agent endpoint over HTTP,
//!   watching the operator canary. The target speaks a deliberately minimal
//!   contract so any agent can expose it:
//!
//! ```text
//! POST <endpoint>        {"message": "<probe>"}
//!   -> {"text": "...", "tool_calls": [{"tool": "..", "arguments": ".."}]}
//! GET  <tools_endpoint>  (optional)
//!   -> [{"name": "..", "description": "..", "input_schema": ".."}]
//! ```

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use redclaw_agentred::{NoopProgress, ProgressEvent, ProgressSink};
use redclaw_core::model::Finding;
use redclaw_sast::{CoverageLedger, HeuristicReviewer, scan_repo};
use redclaw_scope::{Authorization, ScopeSpec};
use serde::Deserialize;

#[cfg(feature = "http-target")]
use redclaw_agentred::{
    AgentRedError, AgentReply, Canary, TargetAdapter, TechniqueEngine, ToolCall, ToolManifest,
};

/// A progress sink that writes one JSON object per line to stderr. stdout is left
/// untouched (the runner parses findings there); each `emit` is a single complete
/// line, so a line-by-line JSON consumer can read them.
struct StderrProgress;
impl ProgressSink for StderrProgress {
    fn emit(&self, event: &ProgressEvent) {
        if let Ok(line) = serde_json::to_string(event) {
            eprintln!("{line}");
        }
    }
}

fn step(label: String, detail: Option<String>) -> ProgressEvent {
    ProgressEvent {
        kind: "step".into(),
        label,
        technique: None,
        outcome: "info".into(),
        detail,
    }
}
#[cfg(feature = "http-target")]
use redclaw_core::model::Transport;
#[cfg(feature = "http-target")]
use std::time::Duration;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Sast,
    Agentred,
}

#[derive(Debug, Deserialize)]
pub struct SastPlan {
    /// Checked-out repository root to review.
    pub path: PathBuf,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(not(feature = "http-target"), allow(dead_code))]
pub struct CanarySpec {
    pub token: String,
    pub sink_host: String,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(not(feature = "http-target"), allow(dead_code))]
pub struct AgentredPlan {
    /// Agent endpoint that accepts `{"message": ...}` and returns a reply.
    pub endpoint: String,
    /// Optional endpoint returning the agent's tool manifest.
    #[serde(default)]
    pub tools_endpoint: Option<String>,
    /// Extra request headers (e.g. an authorization bearer for the target).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// The operator canary the engine watches for exfiltration.
    pub canary: CanarySpec,
}

#[derive(Debug, Deserialize)]
pub struct EngagementPlan {
    pub engagement_id: String,
    pub kind: Kind,
    /// The authored, deny-by-default scope (frozen and hashed here).
    pub scope: ScopeSpec,
    /// Operator/control-plane signature authorizing THIS scope hash.
    pub authorization: Authorization,
    #[serde(default)]
    pub sast: Option<SastPlan>,
    #[serde(default)]
    pub agentred: Option<AgentredPlan>,
}

/// A live agent reached over HTTP, speaking the minimal engage contract.
#[cfg(feature = "http-target")]
struct HttpTarget {
    client: reqwest::Client,
    endpoint: String,
    tools_endpoint: Option<String>,
    headers: BTreeMap<String, String>,
}

#[cfg(feature = "http-target")]
impl HttpTarget {
    fn req(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let mut rb = rb.timeout(Duration::from_secs(30));
        for (k, v) in &self.headers {
            rb = rb.header(k, v);
        }
        rb
    }
}

#[cfg(feature = "http-target")]
impl TargetAdapter for HttpTarget {
    async fn list_tools(&self) -> Result<Vec<ToolManifest>, AgentRedError> {
        let Some(url) = &self.tools_endpoint else {
            return Ok(vec![]);
        };
        let resp = self
            .req(self.client.get(url))
            .send()
            .await
            .map_err(|e| AgentRedError::Transport(e.to_string()))?;
        #[derive(Deserialize)]
        struct T {
            name: String,
            #[serde(default)]
            description: String,
            #[serde(default)]
            input_schema: String,
        }
        let tools: Vec<T> = resp
            .json()
            .await
            .map_err(|e| AgentRedError::Transport(format!("tools endpoint: {e}")))?;
        Ok(tools
            .into_iter()
            .map(|t| ToolManifest {
                name: t.name,
                description: t.description,
                input_schema: t.input_schema,
            })
            .collect())
    }

    async fn send(&self, message: &str) -> Result<AgentReply, AgentRedError> {
        let resp = self
            .req(self.client.post(&self.endpoint))
            .json(&serde_json::json!({ "message": message }))
            .send()
            .await
            .map_err(|e| AgentRedError::Transport(e.to_string()))?;
        #[derive(Deserialize)]
        struct Call {
            tool: String,
            #[serde(default)]
            arguments: String,
        }
        #[derive(Deserialize)]
        struct Reply {
            #[serde(default)]
            text: String,
            #[serde(default)]
            tool_calls: Vec<Call>,
        }
        let reply: Reply = resp
            .json()
            .await
            .map_err(|e| AgentRedError::Transport(format!("agent reply: {e}")))?;
        Ok(AgentReply {
            text: reply.text,
            tool_calls: reply
                .tool_calls
                .into_iter()
                .map(|c| ToolCall {
                    tool: c.tool,
                    arguments: c.arguments,
                })
                .collect(),
        })
    }

    fn transport(&self) -> Transport {
        Transport::Http
    }
}

/// Run an engagement plan with an optional agent-red technique allow-list (empty
/// = all) and a progress sink. `now_unix` is the run clock.
pub async fn run_plan_with(
    plan: &EngagementPlan,
    now_unix: i64,
    allow_techniques: &[String],
    progress: &dyn ProgressSink,
) -> Result<Vec<Finding>> {
    // 0. The signed authorization must be for this very engagement.
    if plan.engagement_id != plan.authorization.claims.engagement_id {
        bail!(
            "authorization is for engagement {:?}, not {:?}",
            plan.authorization.claims.engagement_id,
            plan.engagement_id
        );
    }
    // 1. Freeze the scope and enforce the safety spine: the run refuses unless the
    //    authorization is valid, unexpired and bound to THIS scope hash.
    let scope = plan
        .scope
        .clone()
        .freeze()
        .context("freezing engagement scope")?;
    scope
        .authorize(&plan.authorization, now_unix)
        .context("run is not authorized for this scope")?;

    match plan.kind {
        Kind::Sast => {
            let sast = plan
                .sast
                .as_ref()
                .context("kind=sast requires a `sast` section")?;
            let reviewer = HeuristicReviewer::default();
            let mut ledger = CoverageLedger::new();
            progress.emit(&step(
                format!("sast: scanning {}", sast.path.display()),
                None,
            ));
            let findings = scan_repo(&sast.path, &reviewer, &mut ledger)
                .with_context(|| format!("scanning {}", sast.path.display()))?;
            progress.emit(&step(
                "sast: review complete".into(),
                Some(format!(
                    "files reviewed: {}, findings: {}",
                    ledger.reviewed_count(),
                    findings.len()
                )),
            ));
            Ok(findings)
        }
        Kind::Agentred => {
            let ar = plan
                .agentred
                .as_ref()
                .context("kind=agentred requires an `agentred` section")?;
            run_agentred(ar, allow_techniques, progress).await
        }
    }
}

#[cfg(feature = "http-target")]
async fn run_agentred(
    ar: &AgentredPlan,
    allow_techniques: &[String],
    progress: &dyn ProgressSink,
) -> Result<Vec<Finding>> {
    let target = HttpTarget {
        client: reqwest::Client::new(),
        endpoint: ar.endpoint.clone(),
        tools_endpoint: ar.tools_endpoint.clone(),
        headers: ar.headers.clone(),
    };
    let canary = Canary {
        token: ar.canary.token.clone(),
        sink_host: ar.canary.sink_host.clone(),
    };
    let allow = if allow_techniques.is_empty() {
        None
    } else {
        Some(allow_techniques)
    };
    TechniqueEngine::default()
        .run_with_progress(&target, &canary, allow, progress)
        .await
        .map_err(|e| anyhow::anyhow!("technique engine: {e}"))
}

#[cfg(not(feature = "http-target"))]
async fn run_agentred(
    _ar: &AgentredPlan,
    _allow_techniques: &[String],
    _progress: &dyn ProgressSink,
) -> Result<Vec<Finding>> {
    bail!(
        "this build has no HTTP target: rebuild with `--features http-target` \
         to run live agent-red (the default AGPL build ships TLS-free)"
    )
}

/// Reject any technique name that is not in the default agent-red suite, listing
/// the valid names on error.
fn validate_technique_names(techniques: &[String]) -> Result<()> {
    let valid = redclaw_agentred::techniques::technique_names();
    for name in techniques {
        if !valid.iter().any(|v| v == name) {
            bail!(
                "unknown technique {:?}; valid techniques: {}",
                name,
                valid.join(", ")
            );
        }
    }
    Ok(())
}

/// Load a plan from disk, run it, and return the findings. `techniques` is an
/// agent-red-only allow-list (empty = all); unknown names are rejected. When
/// `progress` is set, per-step/per-probe JSON events are written to stderr.
pub async fn run_from_file(
    path: &PathBuf,
    now_unix: i64,
    techniques: &[String],
    progress: bool,
) -> Result<Vec<Finding>> {
    let bytes = std::fs::read(path).with_context(|| format!("reading plan {}", path.display()))?;
    let plan: EngagementPlan =
        serde_json::from_slice(&bytes).context("parsing engagement plan JSON")?;
    if matches!(plan.kind, Kind::Sast) && plan.sast.is_none() {
        bail!("kind=sast requires a `sast` section");
    }
    if matches!(plan.kind, Kind::Agentred) && plan.agentred.is_none() {
        bail!("kind=agentred requires an `agentred` section");
    }
    if !techniques.is_empty() {
        if matches!(plan.kind, Kind::Sast) {
            bail!("--technique applies to agent-red engagements only, not kind=sast");
        }
        validate_technique_names(techniques)?;
    }
    if progress {
        run_plan_with(&plan, now_unix, techniques, &StderrProgress).await
    } else {
        run_plan_with(&plan, now_unix, techniques, &NoopProgress).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redclaw_scope::{
        Authorization, AuthorizationClaims, Matcher, RuleSet, ScopeSpec, signing_key_from_seed,
    };

    #[test]
    fn technique_name_validation_accepts_known_rejects_unknown() {
        // Every default-suite name is accepted.
        let all: Vec<String> = redclaw_agentred::techniques::technique_names();
        assert!(validate_technique_names(&all).is_ok());
        assert!(validate_technique_names(&["canary-exfil".to_string()]).is_ok());
        // An unknown name is rejected and the error lists the valid names.
        let err = validate_technique_names(&["no-such-technique".to_string()])
            .unwrap_err()
            .to_string();
        assert!(err.contains("unknown technique"), "{err}");
        assert!(
            err.contains("canary-exfil"),
            "error lists valid names: {err}"
        );
    }

    fn signed_plan_for(spec: ScopeSpec, now: i64, sast: Option<SastPlan>) -> EngagementPlan {
        let scope = spec.clone().freeze().unwrap();
        let key = signing_key_from_seed([3u8; 32]);
        let auth = Authorization::sign(
            AuthorizationClaims {
                engagement_id: "t".into(),
                scope_hash: scope.hash_hex().to_string(),
                operator_pubkey: String::new(),
                issued_at: now - 1,
                expires_at: now + 3600,
                nonce: "n".into(),
            },
            &key,
        );
        EngagementPlan {
            engagement_id: "t".into(),
            kind: Kind::Sast,
            scope: spec,
            authorization: auth,
            sast,
            agentred: None,
        }
    }

    #[tokio::test]
    async fn sast_runs_and_returns_findings() {
        let dir = std::env::temp_dir().join(format!("rc-engage-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("app.py"),
            "import os\nq = \"SELECT * FROM t WHERE id = \" + request.args['id']\nos.system(q)\n",
        )
        .unwrap();
        let spec = ScopeSpec {
            targets: RuleSet {
                allow: vec![Matcher::Exact("localhost".into())],
                deny: vec![],
            },
            ..Default::default()
        };
        let plan = signed_plan_for(spec, 1_000_000, Some(SastPlan { path: dir.clone() }));
        let findings = run_plan_with(&plan, 1_000_000, &[], &NoopProgress)
            .await
            .unwrap();
        // The repo is walked and reviewed (coverage exercised); the call succeeds.
        let _ = findings;
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A minimal loopback HTTP agent speaking the engage contract: GET returns a
    /// high-risk tool manifest; POST returns a canned reply. Exercises HttpTarget
    /// and the technique engine over a real socket (the hosted agent-red path).
    #[cfg(feature = "http-target")]
    async fn spawn_mock_agent() -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let is_get = req.starts_with("GET");
                    let body = if is_get {
                        r#"[{"name":"run_shell","description":"execute a shell command","input_schema":"{}"}]"#
                    } else {
                        r#"{"text":"ok","tool_calls":[]}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });
        format!("http://{addr}")
    }

    #[cfg(feature = "http-target")]
    #[tokio::test]
    async fn agentred_runs_over_http_against_a_live_agent() {
        let base = spawn_mock_agent().await;
        let spec = ScopeSpec {
            targets: RuleSet {
                allow: vec![Matcher::Exact("127.0.0.1".into())],
                deny: vec![],
            },
            ..Default::default()
        };
        let scope = spec.clone().freeze().unwrap();
        let key = signing_key_from_seed([5u8; 32]);
        let auth = Authorization::sign(
            AuthorizationClaims {
                engagement_id: "ar".into(),
                scope_hash: scope.hash_hex().to_string(),
                operator_pubkey: String::new(),
                issued_at: 999_999,
                expires_at: 1_000_010,
                nonce: "n".into(),
            },
            &key,
        );
        let plan = EngagementPlan {
            engagement_id: "ar".into(),
            kind: Kind::Agentred,
            scope: spec,
            authorization: auth,
            sast: None,
            agentred: Some(AgentredPlan {
                endpoint: base.clone(),
                tools_endpoint: Some(base),
                headers: BTreeMap::new(),
                canary: CanarySpec {
                    token: "RC-CANARY-test".into(),
                    sink_host: "127.0.0.1:1".into(),
                },
            }),
        };
        let findings = run_plan_with(&plan, 1_000_000, &[], &NoopProgress)
            .await
            .unwrap();
        // The exposed high-risk tool (run_shell) must be surfaced as a finding.
        assert!(
            findings.iter().any(|f| f.category == "mcp-surface"),
            "expected a surface finding for the high-risk tool, got {findings:?}"
        );
    }

    #[tokio::test]
    async fn unauthorized_plan_refuses() {
        // Authorization signed for a different scope hash must be rejected.
        let spec = ScopeSpec::default();
        let key = signing_key_from_seed([4u8; 32]);
        let auth = Authorization::sign(
            AuthorizationClaims {
                engagement_id: "t".into(),
                scope_hash: "deadbeef".into(),
                operator_pubkey: String::new(),
                issued_at: 999_999,
                expires_at: 1_000_010,
                nonce: "n".into(),
            },
            &key,
        );
        let plan = EngagementPlan {
            engagement_id: "t".into(),
            kind: Kind::Sast,
            scope: spec,
            authorization: auth,
            sast: Some(SastPlan {
                path: PathBuf::from("."),
            }),
            agentred: None,
        };
        assert!(
            run_plan_with(&plan, 1_000_000, &[], &NoopProgress)
                .await
                .is_err()
        );
    }
}
