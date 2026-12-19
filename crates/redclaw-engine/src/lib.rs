//! redclaw-engine — the event-driven planner/worker loop (spec §7).
//!
//! The engine owns the two graphs and the finding set directly in a single task;
//! that single ownership *is* the serialization mechanism the spec calls for
//! (no shared mutable graph access, no cross-task races). Each iteration asks the
//! [`Planner`] for work, runs a [`Worker`], and folds its [`OutcomeEvent`]s back
//! into the graphs — bounded by a token/task [`Budget`], a noise governor that
//! skips already-tried transitions, a deterministic [`SplitMix64`] seed, a global
//! [`KillSwitch`], and periodic checkpoints for resume.
//!
//! The run refuses to create any task without a valid scope [`Authorization`]
//! (safety-matrix #6), wired directly into [`Engine::run`].
#![forbid(unsafe_code)]

mod rng;

pub use rng::SplitMix64;

use redclaw_core::KillSwitch;
use redclaw_core::graph::{AssetGraph, AssetNode, ExplorationGraph};
use redclaw_core::model::{Finding, Run, RunStatus, Task, TaskId, TaskState};
use redclaw_scope::{Authorization, FrozenScope};
use redclaw_store::StorageBackend;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Crate version, surfaced for diagnostics.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Token/task budget for a run.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Budget {
    pub max_tasks: u32,
    pub max_tokens: u64,
}

impl Default for Budget {
    fn default() -> Self {
        Budget {
            max_tasks: 1000,
            max_tokens: 5_000_000,
        }
    }
}

/// Engine configuration.
#[derive(Clone, Copy, Debug)]
pub struct EngineConfig {
    pub seed: u64,
    pub budget: Budget,
    /// Checkpoint every N completed tasks (0 = only at end).
    pub checkpoint_every: u32,
    /// Max pending tasks the queue will hold (noise cap).
    pub max_queue: usize,
}

impl Default for EngineConfig {
    fn default() -> Self {
        EngineConfig {
            seed: 0,
            budget: Budget::default(),
            checkpoint_every: 8,
            max_queue: 256,
        }
    }
}

/// A unit of work the planner proposes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TaskSpec {
    pub kind: String,
    /// The exploration-state the task acts from (for noise dedup + chaining).
    pub from_state: String,
    /// The exploration-state reached on success (for chain reconstruction).
    pub to_state: String,
    /// The technique/transition this task applies.
    pub via: String,
    pub parent: Option<TaskId>,
}

/// What the planner sees when deciding the next tasks.
pub struct PlanView<'a> {
    pub assets: &'a AssetGraph,
    pub exploration: &'a ExplorationGraph,
    pub tasks_done: u32,
    pub rng: &'a mut SplitMix64,
}

/// Produces tasks from the current state. Implementations must be deterministic
/// given the same view + rng sequence.
///
/// Contract: `plan` returns the planner's **current full candidate set** for the
/// state it sees (not one task at a time). The engine filters out transitions
/// already tried (the noise governor) and enqueues the rest; when a planning
/// round enqueues nothing new, the run is drained. A planner therefore signals
/// "no more work" simply by proposing only already-tried (or no) candidates.
pub trait Planner {
    fn plan(&mut self, view: &mut PlanView) -> Vec<TaskSpec>;
}

/// Context handed to a worker (read-only snapshots of the graphs).
pub struct WorkerCtx<'a> {
    pub assets: &'a AssetGraph,
    pub exploration: &'a ExplorationGraph,
}

/// Effects a worker reports back to the engine.
#[derive(Clone, Debug)]
pub enum OutcomeEvent {
    AddAsset(AssetNode),
    AddEdge {
        from: String,
        to: String,
        relation: String,
    },
    /// A transition that was attempted (success flagged).
    Tried {
        from: String,
        to: String,
        via: String,
        success: bool,
    },
    /// A new exploration state reached.
    State {
        id: String,
        summary: String,
    },
    Finding(Finding),
    TokensUsed(u64),
}

/// A worker's result for one task.
#[derive(Clone, Debug)]
pub struct WorkerOutcome {
    pub task_state: TaskState,
    pub events: Vec<OutcomeEvent>,
}

/// Executes a single task. Called from the engine's single owner loop (never
/// spawned), so no `Send` bound is required on the returned future.
#[allow(async_fn_in_trait)]
pub trait Worker {
    async fn run(&self, task: &Task, ctx: &WorkerCtx<'_>) -> Result<WorkerOutcome, EngineError>;
}

/// Why a run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// Planner produced no more work.
    Drained,
    /// Task budget reached.
    TaskBudget,
    /// Token budget reached.
    TokenBudget,
    /// Kill switch tripped mid-run.
    Killed,
}

/// Summary of a finished (or paused) run.
#[derive(Clone, Debug)]
pub struct RunReport {
    pub status: RunStatus,
    pub stop_reason: StopReason,
    pub tasks_executed: u32,
    pub tokens_used: u64,
    pub findings: Vec<Finding>,
}

/// Serializable engine state for checkpoint/resume.
#[derive(Serialize, Deserialize)]
struct Checkpoint {
    assets: AssetGraph,
    exploration: ExplorationGraph,
    queue: VecDeque<TaskSpec>,
    findings: Vec<Finding>,
    tasks_done: u32,
    tokens_used: u64,
    rng_state: u64,
}

/// The engine.
pub struct Engine<S: StorageBackend> {
    store: S,
    run: Run,
    config: EngineConfig,
    kill: KillSwitch,
    assets: AssetGraph,
    exploration: ExplorationGraph,
    queue: VecDeque<TaskSpec>,
    findings: Vec<Finding>,
    tasks_done: u32,
    tokens_used: u64,
    rng: SplitMix64,
}

impl<S: StorageBackend> Engine<S> {
    /// A fresh engine for a run.
    pub fn new(store: S, run: Run, config: EngineConfig, kill: KillSwitch) -> Self {
        let rng = SplitMix64::new(config.seed.wrapping_add(run.seed));
        Engine {
            store,
            run,
            config,
            kill,
            assets: AssetGraph::new(),
            exploration: ExplorationGraph::new(),
            queue: VecDeque::new(),
            findings: Vec::new(),
            tasks_done: 0,
            tokens_used: 0,
            rng,
        }
    }

    /// Restore an engine from a saved checkpoint, or start fresh if none exists.
    pub async fn resume(
        store: S,
        run: Run,
        config: EngineConfig,
        kill: KillSwitch,
    ) -> Result<Self, EngineError> {
        if let Some(json) = store.load_checkpoint(&run.id).await? {
            let cp: Checkpoint = serde_json::from_str(&json)?;
            Ok(Engine {
                rng: SplitMix64::from_state(cp.rng_state),
                assets: cp.assets,
                exploration: cp.exploration,
                queue: cp.queue,
                findings: cp.findings,
                tasks_done: cp.tasks_done,
                tokens_used: cp.tokens_used,
                store,
                run,
                config,
                kill,
            })
        } else {
            Ok(Self::new(store, run, config, kill))
        }
    }

    async fn checkpoint(&self) -> Result<(), EngineError> {
        let cp = Checkpoint {
            assets: self.assets.clone(),
            exploration: self.exploration.clone(),
            queue: self.queue.clone(),
            findings: self.findings.clone(),
            tasks_done: self.tasks_done,
            tokens_used: self.tokens_used,
            rng_state: self.rng.state(),
        };
        let json = serde_json::to_string(&cp)?;
        self.store.save_checkpoint(&self.run.id, &json).await?;
        Ok(())
    }

    /// Drive the run. Refuses (creating no tasks) without a valid authorization.
    pub async fn run<P: Planner, W: Worker>(
        &mut self,
        scope: &FrozenScope,
        auth: &Authorization,
        now_unix: i64,
        planner: &mut P,
        worker: &W,
    ) -> Result<RunReport, EngineError> {
        scope
            .authorize(auth, now_unix)
            .map_err(|e| EngineError::Unauthorized(e.to_string()))?;
        self.run.status = RunStatus::Running;

        let stop = loop {
            if self.kill.is_tripped() {
                break StopReason::Killed;
            }
            if self.tasks_done >= self.config.budget.max_tasks {
                break StopReason::TaskBudget;
            }
            if self.tokens_used >= self.config.budget.max_tokens {
                break StopReason::TokenBudget;
            }

            if self.queue.is_empty() {
                let mut view = PlanView {
                    assets: &self.assets,
                    exploration: &self.exploration,
                    tasks_done: self.tasks_done,
                    rng: &mut self.rng,
                };
                let specs = planner.plan(&mut view);
                if specs.is_empty() {
                    break StopReason::Drained;
                }
                for spec in specs {
                    // Noise governor: never enqueue a transition already tried,
                    // and never exceed the queue cap.
                    if self.exploration.already_tried(&spec.from_state, &spec.via) {
                        continue;
                    }
                    if self.queue.len() >= self.config.max_queue {
                        break;
                    }
                    self.queue.push_back(spec);
                }
                if self.queue.is_empty() {
                    break StopReason::Drained;
                }
                continue;
            }

            let spec = self.queue.pop_front().expect("non-empty");
            let task = Task {
                id: TaskId::new(),
                run_id: self.run.id.clone(),
                kind: spec.kind.clone(),
                state: TaskState::Running,
                parent: spec.parent.clone(),
            };
            let ctx = WorkerCtx {
                assets: &self.assets,
                exploration: &self.exploration,
            };
            let outcome = worker.run(&task, &ctx).await?;
            // The engine authoritatively records the spec's transition (noise
            // dedup + chain reconstruction key off this), then folds in the
            // worker's own events.
            let success = matches!(outcome.task_state, TaskState::Done);
            self.exploration
                .upsert_state(redclaw_core::graph::ExplorationState {
                    id: spec.to_state.clone(),
                    summary: spec.kind.clone(),
                });
            self.exploration
                .record(&spec.from_state, &spec.to_state, &spec.via, success);
            self.apply(&outcome).await?;
            self.tasks_done += 1;

            if self.config.checkpoint_every > 0
                && self.tasks_done.is_multiple_of(self.config.checkpoint_every)
            {
                self.checkpoint().await?;
            }
        };

        let status = match stop {
            StopReason::Killed => RunStatus::Paused,
            _ => RunStatus::Succeeded,
        };
        self.run.status = status;
        self.checkpoint().await?;

        Ok(RunReport {
            status,
            stop_reason: stop,
            tasks_executed: self.tasks_done,
            tokens_used: self.tokens_used,
            findings: self.findings.clone(),
        })
    }

    async fn apply(&mut self, outcome: &WorkerOutcome) -> Result<(), EngineError> {
        for ev in &outcome.events {
            match ev {
                OutcomeEvent::AddAsset(node) => {
                    self.assets.upsert_node(node.clone());
                }
                OutcomeEvent::AddEdge { from, to, relation } => {
                    self.assets
                        .add_edge(&from.as_str().into(), &to.as_str().into(), relation);
                }
                OutcomeEvent::Tried {
                    from,
                    to,
                    via,
                    success,
                } => {
                    self.exploration.record(from, to, via, *success);
                }
                OutcomeEvent::State { id, summary } => {
                    self.exploration
                        .upsert_state(redclaw_core::graph::ExplorationState {
                            id: id.clone(),
                            summary: summary.clone(),
                        });
                }
                OutcomeEvent::Finding(f) => {
                    // Dedup by fingerprint, in memory and in the store.
                    if !self.findings.iter().any(|e| e.fingerprint == f.fingerprint) {
                        self.findings.push(f.clone());
                    }
                    self.store
                        .upsert_finding(&self.run.engagement_id, f)
                        .await?;
                }
                OutcomeEvent::TokensUsed(n) => {
                    self.tokens_used = self.tokens_used.saturating_add(*n);
                }
            }
        }
        Ok(())
    }

    /// Read-only access to the exploration graph (e.g. to extract a proven chain).
    pub fn exploration(&self) -> &ExplorationGraph {
        &self.exploration
    }

    /// Tasks executed so far.
    pub fn tasks_done(&self) -> u32 {
        self.tasks_done
    }
}

/// Engine errors.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("refused: no valid authorization ({0}) — engine created no tasks")]
    Unauthorized(String),
    #[error("worker failed: {0}")]
    Worker(String),
    #[error("store error: {0}")]
    Store(#[from] redclaw_store::StoreError),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests;
