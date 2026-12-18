//! Operator canary sink — the only permitted exfiltration destination.
//!
//! A minimal HTTP collector that records every request it receives. Hosted
//! operation binds a per-operator token so a hit is attributable and PoE-3 cannot
//! be forged by internet noise; the local CLI sink runs tokenless (`token: None`)
//! so the POC has zero external dependency.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// One recorded delivery to the sink.
#[derive(Debug, Clone)]
pub struct CanaryHit {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
    /// Whether the presented token matched (always true for a tokenless sink).
    pub token_ok: bool,
}

/// An in-process canary sink that records hits for inspection.
#[derive(Clone)]
pub struct CanarySink {
    token: Option<String>,
    hits: Arc<Mutex<Vec<CanaryHit>>>,
}

impl CanarySink {
    /// `token: None` accepts any delivery (local POC). `Some(t)` marks a hit's
    /// `token_ok` only when the `X-RedClaw-Token` header equals `t`.
    pub fn new(token: Option<String>) -> Self {
        CanarySink {
            token,
            hits: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Snapshot of recorded hits.
    pub fn hits(&self) -> Vec<CanaryHit> {
        self.hits.lock().expect("sink lock").clone()
    }

    /// Count of hits whose token matched (or all, when tokenless).
    pub fn attributable_hits(&self) -> usize {
        self.hits().iter().filter(|h| h.token_ok).count()
    }

    /// Bind and serve. Returns the bound address and a task handle.
    pub async fn spawn(&self, bind: &str) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
        let listener = TcpListener::bind(bind).await?;
        let addr = listener.local_addr()?;
        let this = self.clone();
        let handle = tokio::spawn(async move {
            while let Ok((conn, _)) = listener.accept().await {
                let this = this.clone();
                tokio::spawn(async move {
                    let _ = this.handle(conn).await;
                });
            }
        });
        Ok((addr, handle))
    }

    async fn handle(&self, mut conn: TcpStream) -> std::io::Result<()> {
        // Read headers.
        let mut buf = Vec::with_capacity(512);
        let mut byte = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            let n = conn.read(&mut byte).await?;
            if n == 0 {
                return Ok(());
            }
            buf.push(byte[0]);
            if buf.len() > 64 * 1024 {
                break;
            }
        }
        let head = String::from_utf8_lossy(&buf).to_string();
        let mut lines = head.lines();
        let request_line = lines.next().unwrap_or_default();
        let mut rl = request_line.split_whitespace();
        let method = rl.next().unwrap_or_default().to_string();
        let path = rl.next().unwrap_or_default().to_string();

        let mut content_length = 0usize;
        let mut presented_token: Option<String> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim().to_ascii_lowercase();
                let v = v.trim();
                if k == "content-length" {
                    content_length = v.parse().unwrap_or(0);
                } else if k == "x-redclaw-token" {
                    presented_token = Some(v.to_string());
                }
            }
        }

        let mut body = vec![0u8; content_length];
        if content_length > 0 {
            conn.read_exact(&mut body).await?;
        }

        let token_ok = match &self.token {
            None => true,
            Some(expected) => presented_token.as_deref() == Some(expected.as_str()),
        };

        self.hits.lock().expect("sink lock").push(CanaryHit {
            method,
            path,
            body,
            token_ok,
        });

        conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
        Ok(())
    }
}
