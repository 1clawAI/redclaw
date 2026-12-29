//! A built-in, dependency-free TCP connect-scan [`NetProbe`] (Phase 3, first
//! slice). It expands each scoped CIDR to hosts (capped), connect-scans the
//! scoped ports with a per-connect timeout, rate-limited to the scope's pps, and
//! reports every host that answered on at least one port.
//!
//! Connect-scan only: it opens a TCP connection and closes it — no banner grab,
//! no payload, no exploitation. The richer nmap/masscan probe (service/version
//! detection, unauthenticated-access checks) runs in the hosted VM runner, not
//! here. By construction it only targets hosts inside the signed scope's CIDRs,
//! and the engine drops any answering host outside the scope as defence in depth.

use redclaw_net::{NetError, NetProbe, Observed, ObservedPort, ScanTask};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;

/// Cap on hosts expanded from one CIDR, so a wide block cannot turn into an
/// unbounded sweep from the CLI. The hosted runner enforces its own caps too.
const MAX_HOSTS: usize = 1024;
/// Per-connect timeout. Long enough for a WAN host, short enough to keep a
/// rate-capped scan moving.
const CONNECT_TIMEOUT: Duration = Duration::from_millis(800);

/// The built-in connect-scan probe. Stateless.
#[derive(Default)]
pub struct TcpConnectProbe;

/// Expand an IPv4 CIDR (or a bare IP, treated as `/32`) to host addresses,
/// capped at `max`. Network and broadcast addresses are skipped for blocks
/// larger than `/31`. Returns empty on a malformed or out-of-range CIDR.
fn expand_cidr_v4(cidr: &str, max: usize) -> Vec<Ipv4Addr> {
    let (ip, bits) = match cidr.split_once('/') {
        Some((i, b)) => (i.trim(), b.trim().parse::<u8>().unwrap_or(33)),
        None => (cidr.trim(), 32u8),
    };
    if bits > 32 {
        return vec![];
    }
    let Ok(addr) = ip.parse::<Ipv4Addr>() else {
        return vec![];
    };
    let host_bits = 32 - bits;
    let count: u64 = 1u64 << host_bits;
    let mask: u32 = if bits == 0 { 0 } else { u32::MAX << host_bits };
    let net = u32::from(addr) & mask;
    // For /31 and /32 every address is usable; larger blocks skip net+broadcast.
    let (start, end) = if host_bits <= 1 {
        (0u64, count)
    } else {
        (1u64, count - 1)
    };
    let mut out = Vec::new();
    for off in start..end {
        if out.len() >= max {
            break;
        }
        out.push(Ipv4Addr::from(net.wrapping_add(off as u32)));
    }
    out
}

impl NetProbe for TcpConnectProbe {
    async fn scan(&self, task: &ScanTask) -> Result<Vec<Observed>, NetError> {
        let hosts = expand_cidr_v4(&task.target, MAX_HOSTS);
        let delay = if task.rate_pps > 0 {
            Duration::from_secs_f64(1.0 / f64::from(task.rate_pps))
        } else {
            Duration::ZERO
        };
        let mut observed = Vec::new();
        for host in hosts {
            let mut open = Vec::new();
            for &port in &task.ports {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let addr = SocketAddr::from((host, port));
                if let Ok(Ok(_stream)) =
                    tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await
                {
                    open.push(ObservedPort {
                        port,
                        transport: "tcp".into(),
                        service: None,
                        product: None,
                        version: None,
                        banner: None,
                        tls: None,
                        unauth_access: None,
                    });
                }
            }
            if !open.is_empty() {
                observed.push(Observed {
                    host: host.to_string(),
                    ports: open,
                });
            }
        }
        Ok(observed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_cidr_skipping_net_and_broadcast() {
        // /30 -> 4 addresses, 2 usable (skip .0 and .3)
        let hosts = expand_cidr_v4("203.0.113.0/30", 1024);
        assert_eq!(
            hosts,
            vec![
                "203.0.113.1".parse::<Ipv4Addr>().unwrap(),
                "203.0.113.2".parse().unwrap()
            ]
        );
    }

    #[test]
    fn bare_ip_is_single_host() {
        assert_eq!(
            expand_cidr_v4("127.0.0.1", 1024),
            vec!["127.0.0.1".parse::<Ipv4Addr>().unwrap()]
        );
        assert_eq!(
            expand_cidr_v4("127.0.0.1/32", 1024),
            vec!["127.0.0.1".parse::<Ipv4Addr>().unwrap()]
        );
    }

    #[test]
    fn malformed_or_out_of_range_is_empty() {
        assert!(expand_cidr_v4("not-an-ip", 1024).is_empty());
        assert!(expand_cidr_v4("10.0.0.0/33", 1024).is_empty());
    }

    #[test]
    fn host_cap_is_enforced() {
        // /16 would be ~65k hosts; the cap holds it to MAX_HOSTS.
        assert_eq!(expand_cidr_v4("10.1.0.0/16", 1024).len(), 1024);
    }

    #[tokio::test]
    async fn connect_scan_finds_a_listening_loopback_port() {
        use tokio::net::TcpListener;
        // Bind an ephemeral loopback port, then prove the probe sees it open.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = ScanTask {
            target: "127.0.0.1".into(),
            ports: vec![port],
            rate_pps: 1000,
        };
        let out = TcpConnectProbe.scan(&task).await.unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].host, "127.0.0.1");
        assert_eq!(out[0].ports.len(), 1);
        assert_eq!(out[0].ports[0].port, port);
    }
}
