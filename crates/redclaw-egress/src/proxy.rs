//! HTTP CONNECT allowlist proxy — the sole permitted network path for workers.
//!
//! Every tunnel request is checked against the frozen scope *by host name, before
//! any DNS resolution or dial*. A denied host gets `403` and no connection is ever
//! made — the proxy is a network control, not a hint. DNS names must pass the DNS
//! allowlist too; IP literals skip the DNS gate (no resolution happens).
//!
//! The name gate is necessary but not sufficient: a name the scope allows can
//! still *resolve* to an address that must never be dialed. So after the name
//! passes, the proxy resolves it **once**, refuses the tunnel if any resolved
//! address is link-local or the cloud metadata endpoint (169.254.169.254 — a
//! name pointing there is an attempt to steal the runner's own identity token,
//! the 2026-11 artx-style metadata SSRF, never a legitimate egress target), and
//! then dials the **vetted address directly**. Dialing the vetted IP rather than
//! re-resolving the name closes the resolve-after-check (DNS-rebinding) window:
//! the kernel never gets a second chance to resolve the name to a different IP
//! than the one the proxy approved. Loopback and RFC1918 stay reachable by
//! design — a loopback canary sink and explicitly-scoped internal targets are
//! legitimate — and are controlled by the scope plus the network-layer firewall.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use redclaw_scope::FrozenScope;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::task::JoinHandle;

const MAX_HEADER_BYTES: usize = 8 * 1024;

/// The allowlist CONNECT proxy.
pub struct EgressProxy {
    scope: Arc<FrozenScope>,
}

/// Why a tunnel was refused (for logs/tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusedReason {
    /// Egress host not permitted by the scope's egress rules.
    EgressDenied(String),
    /// DNS name not permitted by the scope's DNS rules.
    DnsDenied(String),
    /// The host passed the name allowlist but resolved to an address the proxy
    /// will never dial (link-local / cloud metadata). Carries the offending IP.
    BlockedAddress(String),
    /// The request was not a well-formed CONNECT.
    BadRequest(String),
}

/// Addresses the proxy refuses to dial whatever the scope says: the cloud
/// metadata endpoint and link-local space (169.254.0.0/16, fe80::/10), plus the
/// unspecified and broadcast addresses. A target name that resolves into this
/// space is an SSRF attempt against the runner's own identity (metadata token
/// theft), not a reachable target. Loopback and RFC1918 are deliberately *not*
/// here — a loopback canary sink and scoped internal targets are legitimate, and
/// the network-layer firewall is the control for those on the hosted path.
fn is_never_dialable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            // An IPv4-mapped address (::ffff:a.b.c.d) is dialed as IPv4; vet its
            // v4 form so a mapped link-local can't slip past the v6 arm.
            match v6.to_ipv4_mapped() {
                Some(m) => m.is_link_local() || m.is_broadcast() || m.is_unspecified(),
                None => false,
            }
        }
    }
}

impl EgressProxy {
    pub fn new(scope: Arc<FrozenScope>) -> Self {
        EgressProxy { scope }
    }

    /// Bind and start serving. Returns the bound address and a task handle; abort
    /// the handle to stop the proxy.
    pub async fn spawn(self, bind: &str) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
        let listener = TcpListener::bind(bind).await?;
        let addr = listener.local_addr()?;
        let scope = self.scope;
        let handle = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((inbound, _peer)) => {
                        let scope = scope.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_conn(inbound, scope).await {
                                tracing::debug!(error = %e, "egress connection ended");
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "egress accept failed");
                        break;
                    }
                }
            }
        });
        Ok((addr, handle))
    }

    /// Decide a host the way the proxy does, without any socket. Exposed for tests
    /// and for callers that want to pre-check. `Ok(())` means the dial is allowed.
    pub fn decide(&self, host: &str) -> Result<(), RefusedReason> {
        decide(&self.scope, host)
    }
}

/// Pure allow decision: egress rule first, then the DNS gate for names.
fn decide(scope: &FrozenScope, host: &str) -> Result<(), RefusedReason> {
    let egress = scope.check_egress(host);
    if !egress.allowed {
        return Err(RefusedReason::EgressDenied(egress.reason));
    }
    // IP literals need no resolution, so the DNS allowlist does not apply to them.
    if host.parse::<IpAddr>().is_err() {
        let dns = scope.check_dns(host);
        if !dns.allowed {
            return Err(RefusedReason::DnsDenied(dns.reason));
        }
    }
    Ok(())
}

async fn handle_conn(mut inbound: TcpStream, scope: Arc<FrozenScope>) -> std::io::Result<()> {
    let target = match read_connect_target(&mut inbound).await {
        Ok(t) => t,
        Err(reason) => {
            let msg = format!("{reason:?}");
            tracing::warn!(reason = %msg, "egress: malformed request refused");
            let _ = inbound
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
    };

    let host = host_of(&target);
    if let Err(reason) = decide(&scope, host) {
        tracing::warn!(target = %target, reason = ?reason, "egress: REFUSED (not in scope)");
        let _ = inbound
            .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }

    // The name is in scope; now resolve it once and vet every address it yields.
    // We refuse if *any* resolved address is never-dialable — a record mixing a
    // public and a link-local address is itself an SSRF attempt — and otherwise
    // dial the first vetted address directly, so the name is never re-resolved
    // (closing the DNS-rebinding window between the check and the dial).
    let addrs: Vec<SocketAddr> = match lookup_host(target.as_str()).await {
        Ok(it) => it.collect(),
        Err(e) => {
            tracing::warn!(target = %target, error = %e, "egress: resolve failed");
            let _ = inbound
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
    };
    if let Some(bad) = addrs.iter().find(|a| is_never_dialable(a.ip())) {
        tracing::warn!(
            target = %target,
            reason = ?RefusedReason::BlockedAddress(bad.ip().to_string()),
            "egress: REFUSED (resolved to a blocked address)"
        );
        let _ = inbound
            .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }
    let vetted = match addrs.first() {
        Some(a) => *a,
        None => {
            tracing::warn!(target = %target, "egress: resolve yielded no address");
            let _ = inbound
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
    };

    let upstream = match TcpStream::connect(vetted).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(target = %target, addr = %vetted, error = %e, "egress: upstream dial failed");
            let _ = inbound
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
    };
    tracing::info!(target = %target, addr = %vetted, "egress: tunnel established (in scope)");
    inbound
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;

    let mut inbound = inbound;
    let mut upstream = upstream;
    tokio::io::copy_bidirectional(&mut inbound, &mut upstream)
        .await
        .map(|_| ())
}

/// Read a CONNECT request and return the `host:port` target.
async fn read_connect_target(inbound: &mut TcpStream) -> Result<String, RefusedReason> {
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = inbound
            .read(&mut byte)
            .await
            .map_err(|e| RefusedReason::BadRequest(e.to_string()))?;
        if n == 0 {
            return Err(RefusedReason::BadRequest("connection closed".into()));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(RefusedReason::BadRequest("header too large".into()));
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let first = head
        .lines()
        .next()
        .ok_or_else(|| RefusedReason::BadRequest("empty request".into()))?;
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or_default();
    if !method.eq_ignore_ascii_case("CONNECT") {
        return Err(RefusedReason::BadRequest(format!("method {method}")));
    }
    let target = parts
        .next()
        .ok_or_else(|| RefusedReason::BadRequest("no target".into()))?;
    if !target.contains(':') {
        return Err(RefusedReason::BadRequest("target missing port".into()));
    }
    Ok(target.to_string())
}

/// Host portion of `host:port` (handles bracketed IPv6).
fn host_of(target: &str) -> &str {
    if let Some(end) = target
        .strip_prefix('[')
        .and_then(|r| r.find(']').map(|i| i + 1))
    {
        return &target[1..end];
    }
    match target.rsplit_once(':') {
        Some((h, _)) => h,
        None => target,
    }
}

/// True if `ip` is an address the egress control will never dial — cloud
/// metadata, link-local, unspecified or broadcast space. An in-scope *name* that
/// resolves here is an SSRF attempt (metadata-token theft), not a reachable
/// target. Exposed so an in-process DNS resolver that enforces the same scope for
/// reqwest clients can vet the addresses it hands back exactly as this CONNECT
/// proxy vets the addresses it dials.
pub fn is_blocked_address(ip: IpAddr) -> bool {
    is_never_dialable(ip)
}

#[cfg(test)]
mod addr_tests {
    use super::is_never_dialable;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn metadata_and_link_local_are_never_dialable() {
        // The cloud metadata endpoint and the rest of link-local space: an
        // in-scope name resolving here is metadata-token SSRF, always refused.
        assert!(is_never_dialable(ip("169.254.169.254")));
        assert!(is_never_dialable(ip("169.254.0.1")));
        assert!(is_never_dialable(ip("fe80::1")));
        // Unspecified / broadcast are never a real target either.
        assert!(is_never_dialable(ip("0.0.0.0")));
        assert!(is_never_dialable(ip("255.255.255.255")));
        assert!(is_never_dialable(ip("::")));
        // An IPv4-mapped link-local must not slip past the v6 arm.
        assert!(is_never_dialable(ip("::ffff:169.254.169.254")));
    }

    #[test]
    fn loopback_private_and_public_stay_dialable() {
        // Loopback is allowed: the demo/tests use a loopback canary sink.
        assert!(!is_never_dialable(ip("127.0.0.1")));
        assert!(!is_never_dialable(ip("::1")));
        // RFC1918 stays reachable (scoped internal targets); the firewall is the
        // control for those on the hosted path, not this name-level proxy.
        assert!(!is_never_dialable(ip("10.0.0.5")));
        assert!(!is_never_dialable(ip("192.168.1.1")));
        // Ordinary public addresses are fine.
        assert!(!is_never_dialable(ip("8.8.8.8")));
        assert!(!is_never_dialable(ip("1.1.1.1")));
    }
}
