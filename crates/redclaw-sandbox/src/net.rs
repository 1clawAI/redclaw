//! Worker network policy. The invariant across every backend: a worker has **no
//! default route** — its only egress is the allowlist proxy. This is the design
//! contract the concrete backends wire into Docker networks, K8s NetworkPolicies,
//! or a VPC connector.

/// The network a worker runs under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkPolicy {
    /// `host:port` of the egress allowlist proxy — the sole permitted route.
    egress_proxy: String,
    /// Whether the worker has a general default route. Must stay `false`.
    default_route: bool,
}

impl NetworkPolicy {
    /// The only policy a worker may run under: egress proxy only, no default route.
    pub fn proxy_only(egress_proxy: impl Into<String>) -> Self {
        NetworkPolicy {
            egress_proxy: egress_proxy.into(),
            default_route: false,
        }
    }

    pub fn egress_proxy(&self) -> &str {
        &self.egress_proxy
    }

    /// Whether the worker has a general default route (must be `false`).
    pub fn has_default_route(&self) -> bool {
        self.default_route
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_only_has_no_default_route() {
        let np = NetworkPolicy::proxy_only("127.0.0.1:8080");
        assert!(!np.has_default_route());
        assert_eq!(np.egress_proxy(), "127.0.0.1:8080");
    }
}
