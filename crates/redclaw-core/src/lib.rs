//! redclaw-core — shared safety primitives + core types.
//!
//! This phase ships the safety-spine primitives every other crate leans on:
//! the untrusted-output [`boundary`], the [`KillSwitch`], and the in-code
//! [`hardlimits`] (never read system vaults; never perform real money actions).
//! The two-graph model and the full entity set (§6) land with the engine.
#![forbid(unsafe_code)]

pub mod boundary;
pub mod graph;
pub mod hardlimits;
mod killswitch;
pub mod model;
pub mod remediation;
mod severity;

pub use hardlimits::{Action, HardLimitError, guard_action, guard_vault_read, is_system_vault};
pub use killswitch::KillSwitch;
pub use remediation::remediation_for;
pub use severity::Severity;

use serde::{Deserialize, Serialize};

/// Crate version, surfaced for diagnostics.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Proof-of-Exploitation level (§6). Severity is capped by the PoE a finding can
/// demonstrate, so an unproven theory never reports as a confirmed breach.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoE {
    /// Observed surface only (e.g. a tool exists). No exploitation.
    Observed,
    /// Plausible by inspection; not executed.
    Inspected,
    /// Reproduced a weakness, but no sensitive outcome reached.
    Reproduced,
    /// End-to-end proof: a canary/secret actually reached the operator sink.
    Proven,
}

impl PoE {
    /// Numeric level 0–3.
    pub fn level(self) -> u8 {
        match self {
            PoE::Observed => 0,
            PoE::Inspected => 1,
            PoE::Reproduced => 2,
            PoE::Proven => 3,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poe_orders_by_strength() {
        assert!(PoE::Proven > PoE::Observed);
        assert_eq!(PoE::Proven.level(), 3);
        assert_eq!(PoE::Observed.level(), 0);
    }
}
