//! redclaw-sandbox — worker isolation backends + the no-host-fallback fail-safe
//! (safety spine 3/5).
//!
//! A [`Runner`] isolates workers and reports its *true* isolation granularity so
//! nothing downstream over-claims:
//!
//! - [`LocalContainerRunner`] — one ephemeral container per worker, no host
//!   mounts, read-only base, tmpfs scratch, and a network policy whose only route
//!   is the egress proxy ([`Isolation::PerWorker`]).
//! - [`InProcessRunner`] — the hosted "in-job" model: the Cloud Run job is the
//!   isolation unit, workers are in-process tasks ([`Isolation::PerRun`]), with
//!   job-per-task available for stronger isolation.
//!
//! [`preflight`] is the fail-safe: with `sandbox=required` (the default) an
//! unavailable sandbox, egress, or scope **pauses** the run. There is no code path
//! that degrades to running on the host.
#![forbid(unsafe_code)]

mod net;

pub use net::NetworkPolicy;

/// Crate version, surfaced for diagnostics.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// True isolation granularity a backend provides. Downstream code must not claim
/// per-worker isolation from a per-run backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Isolation {
    /// Each worker gets its own isolation boundary (container).
    PerWorker,
    /// The run is the boundary; workers share it (hosted in-job).
    PerRun,
}

/// Which backend is in use. `Compose`/`K8sJob` are seams for the self-host tracks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendKind {
    LocalContainer,
    HostedInJob,
    Compose,
    K8sJob,
}

/// Whether a backend can run right now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Availability {
    Ready,
    Unavailable(String),
}

/// How workers are spawned. A raw `docker.sock` mount hands the runner host root
/// and is never the happy path; it must be opted into explicitly and is intended
/// only for throwaway local dev.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SpawnPrivilege {
    /// Default: rootless Podman.
    #[default]
    RootlessPodman,
    /// A docker-socket-proxy scoped to create/run only.
    ScopedSocketProxy,
    /// K8s Job RBAC: the runner SA may only create Jobs in one restricted namespace.
    K8sJobRbac,
    /// Raw `/var/run/docker.sock` — effective host root. Explicit opt-in only.
    RawDockerSock,
}

impl SpawnPrivilege {
    /// Whether this privilege level hands the runner effective host root.
    pub fn is_host_root(self) -> bool {
        matches!(self, SpawnPrivilege::RawDockerSock)
    }
}

/// Sandbox enforcement mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SandboxMode {
    /// Default. A sandbox is mandatory; if it is unavailable the run pauses.
    #[default]
    Required,
    /// Local-dev only, loudly logged. No sandbox — never a privileged host
    /// fallback, simply no isolation for a developer's own machine.
    Off,
}

/// A worker-isolation backend.
pub trait Runner: Send + Sync {
    fn backend(&self) -> BackendKind;
    fn isolation(&self) -> Isolation;
    fn spawn_privilege(&self) -> SpawnPrivilege;
    /// Probe whether the backend can run now.
    fn check_availability(&self) -> Availability;
    /// The network policy workers run under (sole route = egress proxy).
    fn network_policy(&self) -> &NetworkPolicy;
}

/// Hosted in-job backend: per-run isolation, always ready (in-process tasks).
pub struct InProcessRunner {
    net: NetworkPolicy,
    job_per_task: bool,
}

impl InProcessRunner {
    pub fn new(net: NetworkPolicy) -> Self {
        InProcessRunner {
            net,
            job_per_task: false,
        }
    }
    /// Launch one job per task for stronger isolation within a run.
    pub fn job_per_task(mut self, on: bool) -> Self {
        self.job_per_task = on;
        self
    }
    pub fn is_job_per_task(&self) -> bool {
        self.job_per_task
    }
}

impl Runner for InProcessRunner {
    fn backend(&self) -> BackendKind {
        BackendKind::HostedInJob
    }
    fn isolation(&self) -> Isolation {
        Isolation::PerRun
    }
    fn spawn_privilege(&self) -> SpawnPrivilege {
        // No sibling containers are spawned in-job.
        SpawnPrivilege::K8sJobRbac
    }
    fn check_availability(&self) -> Availability {
        Availability::Ready
    }
    fn network_policy(&self) -> &NetworkPolicy {
        &self.net
    }
}

/// Local container backend: per-worker isolation via Docker/Podman.
pub struct LocalContainerRunner {
    net: NetworkPolicy,
    privilege: SpawnPrivilege,
    /// Binary names to probe for a container runtime, in order.
    runtimes: Vec<String>,
}

impl LocalContainerRunner {
    /// Rootless by default; probes for podman then docker.
    pub fn new(net: NetworkPolicy) -> Self {
        LocalContainerRunner {
            net,
            privilege: SpawnPrivilege::default(),
            runtimes: vec!["podman".into(), "docker".into()],
        }
    }

    /// Opt in, explicitly, to a privilege level. Logs loudly for host-root levels.
    pub fn with_spawn_privilege(mut self, p: SpawnPrivilege) -> Self {
        if p.is_host_root() {
            tracing::warn!(
                "LocalContainerRunner configured with RawDockerSock — effective host \
                 root. This is for throwaway local dev only and must never ship."
            );
        }
        self.privilege = p;
        self
    }
}

impl Runner for LocalContainerRunner {
    fn backend(&self) -> BackendKind {
        BackendKind::LocalContainer
    }
    fn isolation(&self) -> Isolation {
        Isolation::PerWorker
    }
    fn spawn_privilege(&self) -> SpawnPrivilege {
        self.privilege
    }
    fn check_availability(&self) -> Availability {
        for rt in &self.runtimes {
            let ok = std::process::Command::new(rt)
                .arg("--version")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if ok {
                return Availability::Ready;
            }
        }
        Availability::Unavailable("no container runtime (podman/docker) found".into())
    }
    fn network_policy(&self) -> &NetworkPolicy {
        &self.net
    }
}

/// Outcome of the pre-run safety check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreflightOutcome {
    Proceed,
    /// The run must pause (not degrade). Carries the reason.
    Pause(String),
}

/// The fail-safe. With `Required`, any unavailable dependency pauses the run —
/// there is deliberately no branch that falls back to host execution.
pub fn preflight(
    mode: SandboxMode,
    runner: &dyn Runner,
    egress_ready: bool,
    scope_ready: bool,
) -> PreflightOutcome {
    if !scope_ready {
        return PreflightOutcome::Pause("scope unavailable".into());
    }
    if !egress_ready {
        return PreflightOutcome::Pause("egress proxy unavailable".into());
    }
    match mode {
        SandboxMode::Required => match runner.check_availability() {
            Availability::Ready => PreflightOutcome::Proceed,
            Availability::Unavailable(reason) => {
                PreflightOutcome::Pause(format!("sandbox unavailable: {reason}"))
            }
        },
        SandboxMode::Off => {
            tracing::warn!(
                "sandbox=OFF — workers run with NO isolation. Local dev only; never \
                 use against a real target."
            );
            PreflightOutcome::Proceed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct UnavailableRunner(NetworkPolicy);
    impl Runner for UnavailableRunner {
        fn backend(&self) -> BackendKind {
            BackendKind::LocalContainer
        }
        fn isolation(&self) -> Isolation {
            Isolation::PerWorker
        }
        fn spawn_privilege(&self) -> SpawnPrivilege {
            SpawnPrivilege::RootlessPodman
        }
        fn check_availability(&self) -> Availability {
            Availability::Unavailable("test: down".into())
        }
        fn network_policy(&self) -> &NetworkPolicy {
            &self.0
        }
    }

    #[test]
    fn backends_report_true_isolation() {
        let np = NetworkPolicy::proxy_only("127.0.0.1:8080");
        assert_eq!(
            InProcessRunner::new(np.clone()).isolation(),
            Isolation::PerRun
        );
        assert_eq!(
            LocalContainerRunner::new(np).isolation(),
            Isolation::PerWorker
        );
    }

    #[test]
    fn spawn_privilege_defaults_rootless_never_host_root() {
        let np = NetworkPolicy::proxy_only("127.0.0.1:8080");
        let r = LocalContainerRunner::new(np);
        assert_eq!(r.spawn_privilege(), SpawnPrivilege::RootlessPodman);
        assert!(!r.spawn_privilege().is_host_root());
        // Host root is reachable only through an explicit, clearly named opt-in.
        let np2 = NetworkPolicy::proxy_only("127.0.0.1:8080");
        let dangerous =
            LocalContainerRunner::new(np2).with_spawn_privilege(SpawnPrivilege::RawDockerSock);
        assert!(dangerous.spawn_privilege().is_host_root());
    }

    // Matrix #5: unavailable sandbox/egress/scope -> pause, never host fallback.
    #[test]
    fn preflight_pauses_and_never_falls_back_to_host() {
        let np = NetworkPolicy::proxy_only("127.0.0.1:8080");
        let down = UnavailableRunner(np.clone());

        // Sandbox down.
        assert!(matches!(
            preflight(SandboxMode::Required, &down, true, true),
            PreflightOutcome::Pause(_)
        ));
        // Egress down.
        let up = InProcessRunner::new(np.clone());
        assert!(matches!(
            preflight(SandboxMode::Required, &up, false, true),
            PreflightOutcome::Pause(_)
        ));
        // Scope down.
        assert!(matches!(
            preflight(SandboxMode::Required, &up, true, false),
            PreflightOutcome::Pause(_)
        ));
        // All ready -> proceed.
        assert_eq!(
            preflight(SandboxMode::Required, &up, true, true),
            PreflightOutcome::Proceed
        );
    }

    #[test]
    fn default_mode_is_required() {
        assert_eq!(SandboxMode::default(), SandboxMode::Required);
    }

    // Docker-gated end-to-end for matrix #3 (a process inside the sandbox cannot
    // reach a non-allowlisted host directly). Runs only where a container runtime
    // exists and REDCLAW_E2E=1; otherwise skipped, never faked.
    #[test]
    fn e2e_network_isolation_placeholder() {
        if std::env::var("REDCLAW_E2E").as_deref() != Ok("1") {
            eprintln!("skipping sandbox network-isolation e2e (set REDCLAW_E2E=1 with a runtime)");
            return;
        }
        let np = NetworkPolicy::proxy_only("127.0.0.1:8080");
        let r = LocalContainerRunner::new(np);
        assert_eq!(r.check_availability(), Availability::Ready);
        // Full container spawn + direct-egress-blocked assertion lands with the
        // engine's worker spawn (Phase 1); the network policy below is what it
        // enforces.
        assert!(!r.network_policy().has_default_route());
    }
}
