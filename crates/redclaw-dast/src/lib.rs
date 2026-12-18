//! redclaw-dast — dynamic app scanning (STUB this phase)
//!
//! STATUS: stub this phase — not yet implemented.
#![forbid(unsafe_code)]

/// Crate version, surfaced for diagnostics and the `redclaw --version` banner.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    #[test]
    fn stub_compiles() {
        assert_eq!(super::VERSION, env!("CARGO_PKG_VERSION"));
    }
}
