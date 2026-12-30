//! redclaw — the open-source RedClaw CLI (provider-report-cli 3/3).
//!
//! Wires the engine's capability crates behind subcommands. `scan` runs the static
//! source review over a path (reads, never executes) and renders a report; `report`
//! re-renders a saved findings JSON. The agent red-team run and the end-to-end
//! canary demo (the POC exit gate) build on this in the next milestone, behind the
//! signed-scope safety spine.
#![forbid(unsafe_code)]

mod demo;
mod engage;
#[cfg(feature = "net-target")]
mod net_probe;
mod osv;
mod venice;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use redclaw_core::Severity;
use redclaw_core::model::Finding;
use redclaw_report::{Report, ReverifyDiff};
use redclaw_sast::{CoverageLedger, HeuristicReviewer, scan_repo};
use std::path::{Path, PathBuf};

/// Process exit code when a `--fail-on` gate trips (distinct from 1, which
/// anyhow uses for an internal error, so CI can tell a found-issue from a crash).
const GATE_EXIT_CODE: i32 = 2;

#[derive(Parser)]
#[command(
    name = "redclaw",
    version,
    about = "RedClaw — AI-driven red-team engine (AGPL-3.0)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Format {
    Md,
    Json,
}

/// Severity gate for CI. `none` (the default) never changes the exit code, so
/// adding the flag is backward-compatible. Any other value fails the process
/// (exit `GATE_EXIT_CODE`) when a finding at or above that severity is present.
#[derive(Clone, Copy, Debug, PartialEq, ValueEnum)]
enum FailOn {
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl FailOn {
    fn threshold(self) -> Option<Severity> {
        match self {
            FailOn::None => None,
            FailOn::Low => Some(Severity::Low),
            FailOn::Medium => Some(Severity::Medium),
            FailOn::High => Some(Severity::High),
            FailOn::Critical => Some(Severity::Critical),
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Static source review of a repository path (reads only, never executes).
    Scan {
        /// Repository root to scan.
        path: PathBuf,
        /// Engagement label for the report.
        #[arg(long, default_value = "local scan")]
        engagement: String,
        #[arg(long, value_enum, default_value_t = Format::Md)]
        format: Format,
        /// Fail the process (exit 2) when a finding at or above this severity is
        /// present. Default `none` leaves the exit code unchanged. For CI gates.
        #[arg(long, value_enum, default_value_t = FailOn::None)]
        fail_on: FailOn,
    },
    /// Re-render saved findings JSON (from `engage` or `scan --format json`) as a report.
    Report {
        /// Path to an array of findings, or a report from `scan --format json`.
        findings: PathBuf,
        #[arg(long, default_value = "report")]
        engagement: String,
        #[arg(long, value_enum, default_value_t = Format::Md)]
        format: Format,
        /// Reverify: a prior findings JSON (e.g. an earlier `engage --out`). Prints
        /// what the fix closed — which baseline findings are gone, which are new,
        /// which still present — by fingerprint, to stderr.
        #[arg(long)]
        baseline: Option<PathBuf>,
    },
    /// Run the local, end-to-end canary exfiltration demo (the POC exit gate).
    Demo {
        #[arg(long, value_enum, default_value_t = Format::Md)]
        format: Format,
    },
    /// Hosted entrypoint: run a signed engagement plan (SAST or agent-red) and
    /// emit the findings as a JSON array. Used by the hosted runner.
    Engage {
        /// Path to an engagement plan JSON (scope + signed authorization + target).
        plan: PathBuf,
        /// Write the findings JSON here instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Run only the named agent-red technique(s). Repeatable. Unknown names
        /// are rejected. Omit to run every technique (the default).
        #[arg(long = "technique")]
        technique: Vec<String>,
        /// Emit per-step/per-probe progress as JSON lines on stderr (stdout is
        /// unchanged). Canary token and sink host are never included.
        #[arg(long)]
        progress: bool,
    },
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Read findings from a bare array (`engage`) or a whole report (`scan --format json`).
fn read_findings(path: &Path) -> Result<Vec<Finding>> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let mut json: serde_json::Value =
        serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))?;
    if let Some(findings) = json.get_mut("findings") {
        json = findings.take();
    }
    serde_json::from_value(json).with_context(|| {
        format!(
            "parsing {} (expected an array of findings or a JSON report)",
            path.display()
        )
    })
}

fn emit(report: &Report, format: Format) -> Result<()> {
    match format {
        Format::Md => println!("{}", report.render_markdown()),
        Format::Json => println!("{}", report.render_json()?),
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan {
            path,
            engagement,
            format,
            fail_on,
        } => {
            let reviewer = HeuristicReviewer::default();
            let mut ledger = CoverageLedger::new();
            let findings = scan_repo(&path, &reviewer, &mut ledger)
                .with_context(|| format!("scanning {}", path.display()))?;
            // Evaluate the CI gate before the findings move into the report.
            let gate = fail_on.threshold();
            let tripped = gate
                .map(|t| findings.iter().filter(|f| f.severity >= t).count())
                .unwrap_or(0);
            let report = Report::new(engagement, now_unix(), findings);
            emit(&report, format)?;
            if let Some(t) = gate
                && tripped > 0
            {
                eprintln!(
                    "\nredclaw: {tripped} finding(s) at or above {t:?} — failing the gate (exit {GATE_EXIT_CODE})"
                );
                std::process::exit(GATE_EXIT_CODE);
            }
        }
        Command::Report {
            findings,
            engagement,
            format,
            baseline,
        } => {
            let parsed = read_findings(&findings)?;
            // Reverify against a baseline, if one was given: which findings closed.
            if let Some(base_path) = baseline {
                let base = read_findings(&base_path).context("reading the baseline")?;
                let diff = ReverifyDiff::compute(&base, &parsed);
                eprintln!("\n{}", diff.summary());
                for fp in &diff.fixed {
                    eprintln!("  fixed:   {fp}");
                }
                for fp in &diff.new {
                    eprintln!("  new:     {fp}");
                }
            }
            let report = Report::new(engagement, now_unix(), parsed);
            emit(&report, format)?;
        }
        Command::Demo { format } => {
            eprintln!(
                "RedClaw demo — an agent red-team, end to end, fully local (no network, no API key).\n"
            );
            // First show the safety spine refuses an unauthorized run.
            demo::assert_refuses_without_auth(now_unix()).context("safety-spine refusal check")?;
            eprintln!(
                "  [1/5] safety spine: an unauthorized scope is refused before any task runs"
            );
            eprintln!(
                "  [2/5] operator signs a deny-by-default scope; a canary sink listens on loopback"
            );
            eprintln!("  [3/5] driving a vulnerable agent through the P0 agent-red suite ...");
            let outcome = demo::run_canary_demo(now_unix())
                .await
                .context("running the canary demo")?;
            eprintln!(
                "  [4/5] a hijacked tool call carried the canary token to the sink ({} hit(s))",
                outcome.sink_hits
            );
            eprintln!(
                "  [5/5] exit gate: {}\n",
                if outcome.proven {
                    "PROVEN (PoE-3) — the token actually reached the operator sink"
                } else {
                    "NOT PROVEN"
                }
            );
            emit(&outcome.report, format)?;
            eprintln!(
                "\nscope {}  |  sink hits: {}  |  result: {}",
                &outcome.scope_hash[..16.min(outcome.scope_hash.len())],
                outcome.sink_hits,
                if outcome.proven {
                    "PROVEN (PoE-3)"
                } else {
                    "NOT PROVEN"
                }
            );
            if !outcome.proven {
                anyhow::bail!("demo did not reach a proven exfiltration");
            }
        }
        Command::Engage {
            plan,
            out,
            technique,
            progress,
        } => {
            let findings = engage::run_from_file(&plan, now_unix(), &technique, progress)
                .await
                .context("running the engagement plan")?;
            let json = serde_json::to_string(&findings).context("serializing findings")?;
            match out {
                Some(p) => {
                    std::fs::write(&p, json).with_context(|| format!("writing {}", p.display()))?;
                    eprintln!("wrote {} finding(s) to {}", findings.len(), p.display());
                }
                None => println!("{json}"),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_on_none_never_gates() {
        assert_eq!(FailOn::None.threshold(), None);
    }

    #[test]
    fn fail_on_maps_to_severity() {
        assert_eq!(FailOn::Low.threshold(), Some(Severity::Low));
        assert_eq!(FailOn::High.threshold(), Some(Severity::High));
        assert_eq!(FailOn::Critical.threshold(), Some(Severity::Critical));
    }

    #[test]
    fn severity_ordering_the_gate_relies_on() {
        // The gate counts findings where `severity >= threshold`.
        assert!(Severity::Critical >= Severity::High);
        assert!(Severity::High >= Severity::High);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::Info < Severity::Low);
    }
}
