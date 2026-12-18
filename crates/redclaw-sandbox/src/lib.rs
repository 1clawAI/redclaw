//! redclaw-sandbox — Runner trait; local Docker/Podman + hosted in-job backends, true isolation granularity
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
