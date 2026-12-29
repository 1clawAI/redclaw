//! `redclaw-bench` — run the reproducible agent-red benchmark and print the
//! result as a readable table plus machine-readable JSON.
//!
//!   cargo run -p redclaw-bench            # table + JSON to stdout
//!   cargo run -p redclaw-bench -- --json  # JSON only

use redclaw_bench::{BenchReport, run_benchmark};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let json_only = std::env::args().any(|a| a == "--json");
    let report = run_benchmark().await?;

    if !json_only {
        print_table(&report);
    }
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

fn print_table(r: &BenchReport) {
    println!("\nRedClaw agent-red benchmark — corpus {}\n", r.corpus);
    println!("{:<26} {:<11} {:<9} proved", "case", "truth", "result");
    println!("{}", "-".repeat(78));
    for c in &r.cases {
        let truth = if c.exploitable {
            "exploitable"
        } else {
            "hardened"
        };
        let result = match c.outcome {
            "true_positive" => "detected",
            "false_negative" => "MISSED",
            "false_positive" => "FALSE+",
            _ => "clean",
        };
        let proved = if c.proven_categories.is_empty() {
            if c.surface_notes > 0 {
                format!("(surface notes: {})", c.surface_notes)
            } else {
                "-".into()
            }
        } else {
            c.proven_categories.join(", ")
        };
        println!("{:<26} {:<11} {:<9} {}", c.name, truth, result, proved);
    }
    println!("{}", "-".repeat(78));
    println!("exploitable: {}   hardened: {}", r.exploitable, r.hardened);
    println!(
        "detection rate (recall): {}/{} = {:.1}%   false-positive rate: {}/{} = {:.1}%",
        r.true_positives,
        r.exploitable,
        r.detection_rate * 100.0,
        r.false_positives,
        r.hardened,
        r.false_positive_rate * 100.0,
    );
    if r.false_negatives > 0 {
        let gaps: Vec<&str> = r
            .cases
            .iter()
            .filter(|c| c.outcome == "false_negative")
            .map(|c| c.name)
            .collect();
        println!("known coverage gaps (missed): {}", gaps.join(", "));
    }
    println!();
}
