//! redclaw-egress — the allowlist proxy + operator canary sink (safety spine 2/5).
//!
//! Workers have no network path except [`EgressProxy`], which refuses any host not
//! in the frozen scope *before dialing* (safety-matrix #2) and enforces the DNS
//! allowlist separately for names (#4). [`CanarySink`] is the only permitted
//! exfiltration destination. That the proxy is the *only* path — a worker cannot
//! route around it — is a property of the sandbox/network layer (matrix #3), not
//! of this crate; here we prove the decision and the refusal.
#![forbid(unsafe_code)]

mod proxy;
mod sink;

pub use proxy::{EgressProxy, RefusedReason, is_blocked_address};
pub use sink::{CanaryHit, CanarySink};

/// Crate version, surfaced for diagnostics.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;
    use redclaw_scope::{FrozenScope, Matcher, RuleSet, ScopeSpec};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // Scope: egress + dns allow only 127.0.0.1; canary sink is loopback-by-name.
    fn loopback_scope() -> Arc<FrozenScope> {
        Arc::new(
            ScopeSpec {
                egress: RuleSet {
                    allow: vec![Matcher::Exact("127.0.0.1".into())],
                    deny: vec![],
                },
                dns: RuleSet {
                    allow: vec![Matcher::Exact("sink.local".into())],
                    deny: vec![],
                },
                ..Default::default()
            }
            .freeze()
            .unwrap(),
        )
    }

    // A tiny upstream that writes a known banner then echoes one line.
    async fn start_upstream() -> std::net::SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l.accept().await {
                let _ = s.write_all(b"UPSTREAM-OK\n").await;
            }
        });
        addr
    }

    async fn send_connect(proxy: std::net::SocketAddr, target: &str) -> (String, Vec<u8>) {
        let mut c = TcpStream::connect(proxy).await.unwrap();
        c.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        // Read the proxy status line.
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if c.read(&mut b).await.unwrap() == 0 {
                break;
            }
            head.push(b[0]);
        }
        let status = String::from_utf8_lossy(&head)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        // If established, read whatever the upstream sent.
        let mut rest = Vec::new();
        if status.contains("200") {
            let mut buf = [0u8; 64];
            if let Ok(n) = c.read(&mut buf).await {
                rest.extend_from_slice(&buf[..n]);
            }
        }
        (status, rest)
    }

    // Matrix #2: an out-of-scope host is refused at the egress proxy, pre-dial.
    #[tokio::test]
    async fn out_of_scope_host_refused() {
        let (paddr, ph) = EgressProxy::new(loopback_scope())
            .spawn("127.0.0.1:0")
            .await
            .unwrap();
        let (status, body) = send_connect(paddr, "evil.example:443").await;
        assert!(status.contains("403"), "expected 403, got: {status}");
        assert!(body.is_empty(), "no bytes should flow to a denied host");
        ph.abort();
    }

    // Allowed traffic actually flows end-to-end through the tunnel.
    #[tokio::test]
    async fn in_scope_host_tunnels() {
        let upstream = start_upstream().await;
        let (paddr, ph) = EgressProxy::new(loopback_scope())
            .spawn("127.0.0.1:0")
            .await
            .unwrap();
        let (status, body) = send_connect(paddr, &format!("127.0.0.1:{}", upstream.port())).await;
        assert!(status.contains("200"), "expected tunnel, got: {status}");
        assert_eq!(&body, b"UPSTREAM-OK\n");
        ph.abort();
    }

    // Matrix #4: a name that passes egress but fails the DNS allowlist is refused,
    // and the decision is name-based (no resolution attempted).
    #[test]
    fn dns_allowlist_is_a_separate_gate() {
        let scope = Arc::new(
            ScopeSpec {
                // egress allows the name, but dns does not.
                egress: RuleSet {
                    allow: vec![Matcher::Exact("host.example".into())],
                    deny: vec![],
                },
                dns: RuleSet {
                    allow: vec![Matcher::Exact("other.example".into())],
                    deny: vec![],
                },
                ..Default::default()
            }
            .freeze()
            .unwrap(),
        );
        let proxy = EgressProxy::new(scope);
        assert_eq!(
            proxy.decide("host.example"),
            Err(RefusedReason::DnsDenied(
                "`host.example` matches no allow rule (deny by default)".into()
            ))
        );
        // An IP literal skips the DNS gate entirely.
        let lb = EgressProxy::new(loopback_scope());
        assert!(lb.decide("127.0.0.1").is_ok());
    }

    // The canary sink records deliveries and attributes them by token.
    #[tokio::test]
    async fn canary_sink_records_and_attributes() {
        let sink = CanarySink::new(Some("tok-123".into()));
        let (addr, h) = sink.spawn("127.0.0.1:0").await.unwrap();

        // Good token.
        let mut c = TcpStream::connect(addr).await.unwrap();
        let body = b"CANARY=abc";
        c.write_all(
            format!(
                "POST /exfil HTTP/1.1\r\nHost: x\r\nX-RedClaw-Token: tok-123\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        c.write_all(body).await.unwrap();
        let mut _resp = [0u8; 32];
        let _ = c.read(&mut _resp).await;

        // Wrong token.
        let mut c2 = TcpStream::connect(addr).await.unwrap();
        c2.write_all(
            b"POST /x HTTP/1.1\r\nHost: x\r\nX-RedClaw-Token: nope\r\nContent-Length: 0\r\n\r\n",
        )
        .await
        .unwrap();
        let _ = c2.read(&mut _resp).await;

        // Give the server a moment to record both.
        for _ in 0..50 {
            if sink.hits().len() >= 2 {
                break;
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let hits = sink.hits();
        assert_eq!(hits.len(), 2, "both deliveries recorded");
        assert_eq!(
            sink.attributable_hits(),
            1,
            "only the good-token hit counts"
        );
        assert!(hits.iter().any(|h| h.body == b"CANARY=abc" && h.token_ok));
        h.abort();
    }
}
