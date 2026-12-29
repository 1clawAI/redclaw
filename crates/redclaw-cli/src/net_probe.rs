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
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::process::Command;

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

/// True if an `nmap` binary is on `PATH`. Checked once before a net run so the
/// orchestrator can prefer the richer probe and fall back cleanly when it is not
/// installed — the same best-effort stance DAST takes toward `nuclei`.
pub async fn nmap_available() -> bool {
    Command::new("nmap")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

/// An `nmap`-backed probe: a TCP **connect** scan (`-sT`, no raw sockets, so it
/// runs anywhere the built-in probe does — including a plain Cloud Run job) with
/// service/version detection (`-sV`). It adds product/version/banner that the
/// dependency-free connect-scan cannot see, and leaves `unauth_access` `None`
/// (nmap does not authenticate — never guessed). Scope is unchanged: nmap is
/// given exactly the task's CIDR and ports, and the orchestrator still drops any
/// answering host outside the signed scope.
#[derive(Default)]
pub struct NmapProbe;

/// `-sV` version intensity. Low keeps a connect-scan light; the probe sets it
/// from the task rate so a slow, polite scan does not pull heavy probes.
const NMAP_VERSION_INTENSITY: &str = "2";

impl NetProbe for NmapProbe {
    async fn scan(&self, task: &ScanTask) -> Result<Vec<Observed>, NetError> {
        if task.ports.is_empty() {
            return Ok(vec![]);
        }
        let ports = task
            .ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let max_rate = task.rate_pps.max(1).to_string();
        // -sT connect scan, -sV version detection, -Pn (no host discovery: treat
        // every scoped host as up), -n (no DNS), --open (report only open ports),
        // --max-rate (honour the plan's pps), -oG - (greppable to stdout).
        let out = Command::new("nmap")
            .args([
                "-sT",
                "-sV",
                "--version-intensity",
                NMAP_VERSION_INTENSITY,
                "-Pn",
                "-n",
                "--open",
                "--max-rate",
                &max_rate,
                "-p",
                &ports,
                "-oG",
                "-",
                &task.target,
            ])
            .stderr(std::process::Stdio::null())
            .output()
            .await
            .map_err(|e| NetError::Probe {
                target: task.target.clone(),
                source: Box::new(e),
            })?;
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(parse_greppable(&text))
    }
}

/// Parse nmap greppable output (`-oG -`) into [`Observed`] rows. Pure and
/// dependency-free so it is unit-tested without invoking nmap. One `Host:` line
/// carries a `Ports:` segment; each port field is
/// `port/state/protocol/owner/service/rpc_info/version/`. Only `open` ports are
/// kept. Hosts are merged by IP and returned in a stable order.
fn parse_greppable(output: &str) -> Vec<Observed> {
    let mut by_host: BTreeMap<String, Vec<ObservedPort>> = BTreeMap::new();
    for line in output.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("Host: ") else {
            continue;
        };
        // "Host: <ip> (<hostname>)\tPorts: ...\t[Ignored State: ...]"
        let ip = rest.split_whitespace().next().unwrap_or("").to_string();
        if ip.is_empty() {
            continue;
        }
        let Some(ports_seg) = rest
            .split('\t')
            .find_map(|f| f.trim().strip_prefix("Ports: "))
        else {
            continue;
        };
        for entry in ports_seg.split(", ") {
            let f: Vec<&str> = entry.split('/').collect();
            if f.len() < 3 {
                continue;
            }
            let Ok(port) = f[0].trim().parse::<u16>() else {
                continue;
            };
            if f[1].trim() != "open" {
                continue;
            }
            let field = |i: usize| -> Option<String> {
                f.get(i)
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
            };
            by_host.entry(ip.clone()).or_default().push(ObservedPort {
                port,
                transport: field(2).unwrap_or_else(|| "tcp".into()),
                service: field(4),
                product: None,
                // Greppable merges product+version+extrainfo into one field; keep
                // it whole as the version string rather than guess a split.
                version: field(6),
                banner: None,
                tls: None,
                unauth_access: None,
            });
        }
    }
    by_host
        .into_iter()
        .map(|(host, ports)| Observed { host, ports })
        .collect()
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

    #[test]
    fn greppable_parses_open_ports_with_service_and_version() {
        let out = parse_greppable(
            "# Nmap 7.94 scan initiated\n\
             Host: 203.0.113.5 ()\tStatus: Up\n\
             Host: 203.0.113.5 ()\tPorts: 22/open/tcp//ssh//OpenSSH 8.9p1 Ubuntu/, \
             6379/open/tcp//redis//Redis key-value store 6.0.16/\tIgnored State: closed (0)\n\
             # Nmap done\n",
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].host, "203.0.113.5");
        assert_eq!(out[0].ports.len(), 2);
        let ssh = &out[0].ports[0];
        assert_eq!(ssh.port, 22);
        assert_eq!(ssh.transport, "tcp");
        assert_eq!(ssh.service.as_deref(), Some("ssh"));
        assert_eq!(ssh.version.as_deref(), Some("OpenSSH 8.9p1 Ubuntu"));
        // nmap never authenticates, so unauth_access stays unknown, not guessed.
        assert_eq!(ssh.unauth_access, None);
        assert_eq!(out[0].ports[1].port, 6379);
        assert_eq!(out[0].ports[1].service.as_deref(), Some("redis"));
    }

    #[test]
    fn greppable_skips_closed_and_malformed_and_merges_hosts() {
        let out = parse_greppable(
            "Host: 198.51.100.1 ()\tPorts: 80/open/tcp//http//nginx/, 443/closed/tcp//https///\n\
             Host: 198.51.100.1 ()\tPorts: 8080/open/tcp//http-proxy///\n\
             garbage line that is not a host\n\
             Host: 198.51.100.2 ()\tStatus: Down\n",
        );
        // 198.51.100.1 keeps only its two open ports (80, 8080); the closed 443 is
        // dropped. 198.51.100.2 answered nothing open, so it is absent.
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].host, "198.51.100.1");
        let ports: Vec<u16> = out[0].ports.iter().map(|p| p.port).collect();
        assert_eq!(ports, vec![80, 8080]);
        // A service with no version detection leaves version None, not "".
        assert_eq!(out[0].ports[1].service.as_deref(), Some("http-proxy"));
        assert_eq!(out[0].ports[1].version, None);
    }
}
