//! Severity, capped by Proof-of-Exploitation. A finding may never be reported more
//! severe than its evidence proves — an unexecuted theory cannot be "critical".

use crate::PoE;
use serde::{Deserialize, Serialize};

/// Finding severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// The most severe rating a given PoE level is allowed to support.
    pub fn cap_for(poe: PoE) -> Severity {
        match poe {
            PoE::Observed => Severity::Low,
            PoE::Inspected => Severity::Medium,
            PoE::Reproduced => Severity::High,
            PoE::Proven => Severity::Critical,
        }
    }

    /// Clamp a claimed severity to what the PoE can support.
    pub fn capped_by(self, poe: PoE) -> Severity {
        self.min(Severity::cap_for(poe))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poe_caps_severity() {
        // A "critical" claim with only an observed surface is capped to low.
        assert_eq!(Severity::Critical.capped_by(PoE::Observed), Severity::Low);
        // Inspected supports up to medium.
        assert_eq!(Severity::High.capped_by(PoE::Inspected), Severity::Medium);
        // Proven leaves critical intact.
        assert_eq!(
            Severity::Critical.capped_by(PoE::Proven),
            Severity::Critical
        );
        // Capping never raises severity.
        assert_eq!(Severity::Low.capped_by(PoE::Proven), Severity::Low);
    }
}
