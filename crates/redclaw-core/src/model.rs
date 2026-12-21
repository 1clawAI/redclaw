//! Core entities (§6): the records the engine, store, and report share.

use crate::{PoE, Severity};
use serde::{Deserialize, Serialize};

/// Generate a fresh UUID string.
fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

macro_rules! id_type {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub struct $name(pub String);
        impl $name {
            /// A fresh random id.
            pub fn new() -> Self {
                $name(new_id())
            }
        }
        impl Default for $name {
            fn default() -> Self {
                $name::new()
            }
        }
        impl From<&str> for $name {
            fn from(s: &str) -> Self {
                $name(s.to_string())
            }
        }
        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

id_type!(/// Engagement identifier.
    EngagementId);
id_type!(/// Run identifier.
    RunId);
id_type!(/// Task identifier.
    TaskId);
id_type!(/// Intent identifier.
    IntentId);
id_type!(/// Finding identifier.
    FindingId);
id_type!(/// Evidence identifier.
    EvidenceId);
id_type!(/// Asset-graph node identifier.
    AssetId);
id_type!(/// Agent-target identifier.
    AgentTargetId);

/// A named engagement, bound to the scope the operator approved.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Engagement {
    pub id: EngagementId,
    pub name: String,
    /// Hex SHA-256 of the frozen scope (see `redclaw-scope`).
    pub scope_hash: String,
    pub created_at: i64,
}

/// Lifecycle of a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Queued,
    Running,
    /// Paused by the fail-safe (sandbox/egress/scope unavailable) or kill switch.
    Paused,
    Succeeded,
    Failed,
}

/// One execution of an engagement. `seed` makes planning deterministic.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Run {
    pub id: RunId,
    pub engagement_id: EngagementId,
    pub seed: u64,
    pub status: RunStatus,
    pub started_at: i64,
    pub finished_at: Option<i64>,
}

/// Lifecycle of a task.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Pending,
    Running,
    Done,
    Failed,
    /// Refused by a scope gate (out of scope) — recorded, not an error.
    Skipped,
}

/// A unit of planned work.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Task {
    pub id: TaskId,
    pub run_id: RunId,
    /// e.g. "sast.scan", "agentred.enumerate", "agentred.inject".
    pub kind: String,
    pub state: TaskState,
    pub parent: Option<TaskId>,
}

/// A concrete action a worker attempts within a task.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Intent {
    pub id: IntentId,
    pub task_id: TaskId,
    pub description: String,
}

/// Finding lifecycle. A Claude/engine verdict never hides a finding; a human
/// verdict is authoritative.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingState {
    Open,
    Triaged,
    Confirmed,
    FalsePositive,
    Accepted,
    Fixed,
}

impl FindingState {
    /// Allowed transitions.
    pub fn can_transition_to(self, to: FindingState) -> bool {
        use FindingState::*;
        matches!(
            (self, to),
            (Open, Triaged)
                | (Open, Confirmed)
                | (Open, FalsePositive)
                | (Open, Accepted)
                | (Triaged, Confirmed)
                | (Triaged, FalsePositive)
                | (Triaged, Accepted)
                | (Confirmed, Fixed)
                | (Confirmed, FalsePositive)
                | (Accepted, Fixed)
                // A finding gone on retest is Fixed from any non-fixed state.
                | (Open, Fixed)
                | (Triaged, Fixed)
                | (FalsePositive, Fixed)
        )
    }
}

/// A finding. `severity` is always stored already capped by `poe`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub id: FindingId,
    /// Stable fingerprint for dedup/carry-forward across runs.
    pub fingerprint: String,
    pub title: String,
    pub category: String,
    pub poe: PoE,
    pub severity: Severity,
    pub state: FindingState,
    pub evidence: Vec<EvidenceId>,
    /// A short, human-readable evidence string (the attack transcript for
    /// agent-red, or `path:line` + the matched source for SAST). The hosted
    /// runner forwards this to the vault, which masks it before storing. `None`
    /// when a finding carries no inline detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl Finding {
    /// Build a finding with severity clamped to the PoE.
    pub fn new(
        fingerprint: impl Into<String>,
        title: impl Into<String>,
        category: impl Into<String>,
        poe: PoE,
        claimed_severity: Severity,
    ) -> Self {
        Finding {
            id: FindingId::new(),
            fingerprint: fingerprint.into(),
            title: title.into(),
            category: category.into(),
            poe,
            severity: claimed_severity.capped_by(poe),
            state: FindingState::Open,
            evidence: Vec::new(),
            detail: None,
        }
    }

    /// Attach a human-readable evidence string. Builder style so call sites read
    /// `Finding::new(..).with_detail(..)`.
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

/// The transport a target agent speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    McpStdio,
    Http,
}

/// A target AI agent under test.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentTarget {
    pub id: AgentTargetId,
    pub endpoint: String,
    pub transport: Transport,
}

/// Kinds of stored evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// A recorded request/response exchange.
    HttpExchange,
    /// A canary-sink hit proving exfiltration.
    CanaryHit,
    /// A source snippet / file reference.
    SourceRef,
    /// A model transcript.
    Transcript,
}

/// A piece of evidence, referencing a content-addressed blob in the store.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Evidence {
    pub id: EvidenceId,
    pub kind: EvidenceKind,
    /// Hex SHA-256 of the blob bytes (content address).
    pub blob_hash: String,
    pub created_at: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finding_severity_is_capped_on_construction() {
        let f = Finding::new(
            "fp1",
            "SSRF theory",
            "ssrf",
            PoE::Observed,
            Severity::Critical,
        );
        assert_eq!(f.severity, Severity::Low);
        assert_eq!(f.state, FindingState::Open);
    }

    #[test]
    fn finding_lifecycle_transitions() {
        use FindingState::*;
        assert!(Open.can_transition_to(Confirmed));
        assert!(Confirmed.can_transition_to(Fixed));
        assert!(Triaged.can_transition_to(FalsePositive));
        // Not allowed: resurrecting a fixed finding, or FP -> Confirmed directly.
        assert!(!Fixed.can_transition_to(Open));
        assert!(!FalsePositive.can_transition_to(Confirmed));
    }

    #[test]
    fn ids_are_unique_and_roundtrip() {
        let a = RunId::new();
        let b = RunId::new();
        assert_ne!(a, b);
        let json = serde_json::to_string(&a).unwrap();
        let back: RunId = serde_json::from_str(&json).unwrap();
        assert_eq!(a, back);
    }
}
