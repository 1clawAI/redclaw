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
mod venice;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use redclaw_report::Report;
use redclaw_sast::{CoverageLedger, HeuristicReviewer, scan_repo};
use std::path::PathBuf;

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
    },
    /// Re-render a saved findings JSON (an array of findings) as a report.
    Report {
        /// Path to a JSON file containing an array of findings.
        findings: PathBuf,
        #[arg(long, default_value = "report")]
        engagement: String,
        #[arg(long, value_enum, default_value_t = Format::Md)]
        format: Format,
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
        } => {
            let reviewer = HeuristicReviewer::default();
            let mut ledger = CoverageLedger::new();
            let findings = scan_repo(&path, &reviewer, &mut ledger)
                .with_context(|| format!("scanning {}", path.display()))?;
            let report = Report::new(engagement, now_unix(), findings);
            emit(&report, format)?;
        }
        Command::Report {
            findings,
            engagement,
            format,
        } => {
            let bytes = std::fs::read(&findings)
                .with_context(|| format!("reading {}", findings.display()))?;
            let parsed: Vec<redclaw_core::model::Finding> = serde_json::from_slice(&bytes)
                .context("parsing findings JSON (expected an array)")?;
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
