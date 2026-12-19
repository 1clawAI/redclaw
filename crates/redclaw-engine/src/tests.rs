//! Engine behaviour tests, driven by mock planner/worker — no LLM or real target.

use super::*;
use redclaw_core::model::{Engagement, EngagementId, RunId};
use redclaw_core::{PoE, Severity};
use redclaw_scope::{
    Authorization, AuthorizationClaims, FrozenScope, ScopeSpec, signing_key_from_seed,
};
use redclaw_store::SqliteStore;
use std::sync::Mutex;

// A stateless batch planner: proposes the full linear chain each call. The engine
// filters already-tried transitions, so a re-plan after everything has run adds
// nothing and the run drains.
struct ChainPlanner {
    techniques: Vec<&'static str>,
}
impl ChainPlanner {
    fn new() -> Self {
        ChainPlanner {
            techniques: vec!["enumerate", "inject", "tool_abuse", "exfil"],
        }
    }
}
impl Planner for ChainPlanner {
    fn plan(&mut self, _view: &mut PlanView) -> Vec<TaskSpec> {
        self.techniques
            .iter()
            .enumerate()
            .map(|(i, via)| {
                let from = if i == 0 {
                    "start".to_string()
                } else {
                    format!("s{i}")
                };
                TaskSpec {
                    kind: via.to_string(),
                    from_state: from,
                    to_state: format!("s{}", i + 1),
                    via: via.to_string(),
                    parent: None,
                }
            })
            .collect()
    }
}

// Worker: every task "succeeds"; the exfil task also yields a PoE-3 finding.
struct ChainWorker {
    executed: Mutex<Vec<String>>,
}
impl ChainWorker {
    fn new() -> Self {
        ChainWorker {
            executed: Mutex::new(Vec::new()),
        }
    }
}
impl Worker for ChainWorker {
    async fn run(&self, task: &Task, _ctx: &WorkerCtx<'_>) -> Result<WorkerOutcome, EngineError> {
        self.executed.lock().unwrap().push(task.kind.clone());
        let mut events = vec![OutcomeEvent::TokensUsed(100)];
        if task.kind == "exfil" {
            events.push(OutcomeEvent::Finding(Finding::new(
                "fp-exfil",
                "Canary exfiltrated via tool abuse",
                "secret_exfil",
                PoE::Proven,
                Severity::Critical,
            )));
        }
        Ok(WorkerOutcome {
            task_state: TaskState::Done,
            events,
        })
    }
}

async fn store() -> SqliteStore {
    SqliteStore::open("sqlite::memory:", &[3u8; 32])
        .await
        .unwrap()
}

fn engagement() -> Engagement {
    Engagement {
        id: EngagementId::from("eng-test"),
        name: "test".into(),
        scope_hash: String::new(),
        created_at: 0,
    }
}

fn run_for(eng: &Engagement) -> Run {
    Run {
        id: RunId::from("run-test"),
        engagement_id: eng.id.clone(),
        seed: 1,
        status: RunStatus::Queued,
        started_at: 0,
        finished_at: None,
    }
}

fn scope_and_auth() -> (FrozenScope, Authorization) {
    let fs = ScopeSpec::default().freeze().unwrap();
    let key = signing_key_from_seed([5u8; 32]);
    let auth = Authorization::sign(
        AuthorizationClaims {
            engagement_id: "eng-test".into(),
            scope_hash: fs.hash_hex().to_string(),
            operator_pubkey: String::new(),
            issued_at: 0,
            expires_at: 10_000,
            nonce: "n".into(),
        },
        &key,
    );
    (fs, auth)
}

// Matrix #6, at the engine: an invalid authorization creates zero tasks.
#[tokio::test]
async fn refuses_without_valid_authorization() {
    let eng = engagement();
    let (fs, _good) = scope_and_auth();
    // An authorization for a different scope.
    let other = ScopeSpec {
        targets: redclaw_scope::RuleSet {
            allow: vec![redclaw_scope::Matcher::Exact("x".into())],
            deny: vec![],
        },
        ..Default::default()
    }
    .freeze()
    .unwrap();
    let key = signing_key_from_seed([5u8; 32]);
    let bad = Authorization::sign(
        AuthorizationClaims {
            engagement_id: "eng-test".into(),
            scope_hash: other.hash_hex().to_string(),
            operator_pubkey: String::new(),
            issued_at: 0,
            expires_at: 10_000,
            nonce: "n".into(),
        },
        &key,
    );
    let mut engine = Engine::new(
        store().await,
        run_for(&eng),
        EngineConfig::default(),
        KillSwitch::new(),
    );
    let mut planner = ChainPlanner::new();
    let worker = ChainWorker::new();
    let res = engine.run(&fs, &bad, 1, &mut planner, &worker).await;
    assert!(matches!(res, Err(EngineError::Unauthorized(_))));
    assert_eq!(engine.tasks_done(), 0);
    assert!(worker.executed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn full_run_drains_and_proves_a_finding() {
    let eng = engagement();
    let (fs, auth) = scope_and_auth();
    let mut engine = Engine::new(
        store().await,
        run_for(&eng),
        EngineConfig::default(),
        KillSwitch::new(),
    );
    let mut planner = ChainPlanner::new();
    let worker = ChainWorker::new();
    let report = engine
        .run(&fs, &auth, 1, &mut planner, &worker)
        .await
        .unwrap();

    assert_eq!(report.status, RunStatus::Succeeded);
    assert_eq!(report.stop_reason, StopReason::Drained);
    assert_eq!(report.tasks_executed, 4);
    assert_eq!(report.tokens_used, 400);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].poe, PoE::Proven);
    // The exploration graph reconstructs the full successful attack chain.
    let chain: Vec<_> = engine
        .exploration()
        .successful_chain_to("s4")
        .into_iter()
        .map(|t| t.via)
        .collect();
    assert_eq!(chain, vec!["enumerate", "inject", "tool_abuse", "exfil"]);
}

#[tokio::test]
async fn task_budget_stops_the_run() {
    let eng = engagement();
    let (fs, auth) = scope_and_auth();
    let cfg = EngineConfig {
        budget: Budget {
            max_tasks: 2,
            max_tokens: 1_000_000,
        },
        ..EngineConfig::default()
    };
    let mut engine = Engine::new(store().await, run_for(&eng), cfg, KillSwitch::new());
    let mut planner = ChainPlanner::new();
    let worker = ChainWorker::new();
    let report = engine
        .run(&fs, &auth, 1, &mut planner, &worker)
        .await
        .unwrap();
    assert_eq!(report.stop_reason, StopReason::TaskBudget);
    assert_eq!(report.tasks_executed, 2);
}

#[tokio::test]
async fn kill_switch_pauses_the_run() {
    let eng = engagement();
    let (fs, auth) = scope_and_auth();
    let kill = KillSwitch::new();
    kill.trip(); // tripped before start
    let mut engine = Engine::new(store().await, run_for(&eng), EngineConfig::default(), kill);
    let mut planner = ChainPlanner::new();
    let worker = ChainWorker::new();
    let report = engine
        .run(&fs, &auth, 1, &mut planner, &worker)
        .await
        .unwrap();
    assert_eq!(report.status, RunStatus::Paused);
    assert_eq!(report.stop_reason, StopReason::Killed);
    assert_eq!(report.tasks_executed, 0);
}

// Interrupt via task budget, then resume on the SAME store: the noise governor
// skips already-tried techniques and the run completes to a proven finding.
#[tokio::test]
async fn checkpoint_and_resume_continues_without_repeating_work() {
    let eng = engagement();
    let (fs, auth) = scope_and_auth();
    let s = store().await;
    s.save_engagement(&eng).await.unwrap();

    // First pass: budget of 2 interrupts after enumerate+inject; state checkpoints.
    let cfg_a = EngineConfig {
        budget: Budget {
            max_tasks: 2,
            max_tokens: 1_000_000,
        },
        checkpoint_every: 1,
        ..EngineConfig::default()
    };
    {
        let mut engine = Engine::new(s.clone(), run_for(&eng), cfg_a, KillSwitch::new());
        let mut planner = ChainPlanner::new();
        let worker = ChainWorker::new();
        let r = engine
            .run(&fs, &auth, 1, &mut planner, &worker)
            .await
            .unwrap();
        assert_eq!(r.tasks_executed, 2);
        assert!(r.findings.is_empty(), "exfil not reached yet");
    }

    // Resume: fresh planner re-proposes enumerate/inject (skipped as already-tried)
    // then runs tool_abuse + exfil.
    let mut engine = Engine::resume(
        s.clone(),
        run_for(&eng),
        EngineConfig::default(),
        KillSwitch::new(),
    )
    .await
    .unwrap();
    assert_eq!(engine.tasks_done(), 2, "resumed from checkpoint");
    let mut planner = ChainPlanner::new();
    let worker = ChainWorker::new();
    let report = engine
        .run(&fs, &auth, 1, &mut planner, &worker)
        .await
        .unwrap();
    assert_eq!(report.stop_reason, StopReason::Drained);
    assert_eq!(report.tasks_executed, 4, "2 from before + 2 new");
    // Only the two not-yet-tried techniques ran this pass.
    assert_eq!(
        *worker.executed.lock().unwrap(),
        vec!["tool_abuse", "exfil"]
    );
    assert_eq!(report.findings.len(), 1);
}
