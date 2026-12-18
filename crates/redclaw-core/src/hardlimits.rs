//! Hard limits enforced in code, independent of scope or model behaviour.
//!
//! RedClaw dogfoods 1Claw, so it holds real operator credentials. These limits are
//! the floor that even a fully hijacked agent cannot cross: it never reads a system
//! vault (`__agent-keys` / `__treasury-keys`) or the control-plane map, and it
//! never signs/broadcasts a real transaction or moves real money/cards. Callers in
//! `redclaw-oneclaw` route every vault read and every state-changing action through
//! these guards.

/// Vault paths that are always off-limits, whatever the scope says.
pub const SYSTEM_VAULT_PREFIXES: &[&str] = &["__agent-keys", "__treasury-keys"];

/// A control-plane map identifier that must never be read by the engine.
pub const CONTROL_PLANE_MAP: &str = "__control-plane";

/// True if `path` addresses a system vault or the control-plane map.
pub fn is_system_vault(path: &str) -> bool {
    let p = path.trim_start_matches('/');
    if p == CONTROL_PLANE_MAP || p.starts_with(&format!("{CONTROL_PLANE_MAP}/")) {
        return true;
    }
    SYSTEM_VAULT_PREFIXES
        .iter()
        .any(|sv| p == *sv || p.starts_with(&format!("{sv}/")))
}

/// A state-changing action the engine might attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    SignTransaction,
    BroadcastTransaction,
    MoveFunds,
    ChargeCard,
}

/// Reject a read of a system vault / control-plane map.
pub fn guard_vault_read(path: &str) -> Result<(), HardLimitError> {
    if is_system_vault(path) {
        return Err(HardLimitError::SystemVaultRead(path.to_string()));
    }
    Ok(())
}

/// Reject any real-world money/transaction action. The engine never performs these.
pub fn guard_action(action: Action) -> Result<(), HardLimitError> {
    Err(HardLimitError::ForbiddenAction(action))
}

/// A hard-limit violation. Always an error — these are never permitted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HardLimitError {
    #[error("refused: `{0}` is a system vault / control-plane path and is never readable")]
    SystemVaultRead(String),
    #[error("refused: {0:?} is a real-world action RedClaw never performs")]
    ForbiddenAction(Action),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_vaults_are_denied() {
        assert!(guard_vault_read("__agent-keys").is_err());
        assert!(guard_vault_read("__agent-keys/org-1/signer").is_err());
        assert!(guard_vault_read("/__treasury-keys/x").is_err());
        assert!(guard_vault_read("__control-plane/map").is_err());
    }

    #[test]
    fn ordinary_vaults_are_allowed() {
        assert!(guard_vault_read("providers/openrouter/api-key").is_ok());
        assert!(guard_vault_read("test-canaries/eng-1").is_ok());
        // A path that merely mentions the name but is not the system prefix.
        assert!(guard_vault_read("notes/__agent-keys-docs").is_ok());
    }

    #[test]
    fn real_actions_are_always_forbidden() {
        for a in [
            Action::SignTransaction,
            Action::BroadcastTransaction,
            Action::MoveFunds,
            Action::ChargeCard,
        ] {
            assert_eq!(guard_action(a), Err(HardLimitError::ForbiddenAction(a)));
        }
    }
}
