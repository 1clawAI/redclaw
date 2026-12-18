//! redclaw-cli — command-line entrypoint: scope/scan/agent-test/engage/findings/retest/report/sink
#![forbid(unsafe_code)]

fn main() {
    println!("redclaw {}", env!("CARGO_PKG_VERSION"));
}
