//! HTTP CONNECT allowlist proxy — the sole permitted network path for workers.
//!
//! Every tunnel request is checked against the frozen scope *by host name, before
//! any DNS resolution or dial*. A denied host gets `403` and no connection is ever
//! made — the proxy is a network control, not a hint. DNS names must pass the DNS
//! allowlist too; IP literals skip the DNS gate (no resolution happens).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use redclaw_scope::FrozenScope;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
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
    /// The request was not a well-formed CONNECT.
    BadRequest(String),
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

    let upstream = match TcpStream::connect(&target).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(target = %target, error = %e, "egress: upstream dial failed");
            let _ = inbound
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
    };
    tracing::info!(target = %target, "egress: tunnel established (in scope)");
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
