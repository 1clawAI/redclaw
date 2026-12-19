//! redclaw-evidence — recorded, replayable exchanges backed by the encrypted,
//! content-addressed store (core-engine 4/4).
//!
//! An attack chain's proof is the set of request/response [`Exchange`]s it
//! produced. [`EvidenceRecorder`] serialises each exchange and stores it as a
//! content-addressed, AES-256-GCM-encrypted blob (via `redclaw-store`), returning
//! a [`redclaw_core::model::Evidence`] handle a finding can reference. [`replay`]
//! reconstructs the exact exchange later — the basis for retest and for the PoE-3
//! evidence the POC exit gate requires.
//!
//! [`replay`]: EvidenceRecorder::replay
//!
//! ## Live capture (seam)
//!
//! Transparent capture of a worker's TLS traffic uses a **per-worker MITM CA**:
//! the worker trusts a throwaway CA, the recording proxy terminates TLS and
//! re-originates it, and plaintext exchanges are fed to [`EvidenceRecorder`]. That
//! TLS-terminating front-end is wired together with the egress proxy; this crate
//! is the capture *sink* and the replay store it feeds, so it is exercised the
//! same whether an exchange arrives from the MITM proxy or is recorded directly by
//! an HTTP worker.
#![forbid(unsafe_code)]

use redclaw_core::model::{Evidence, EvidenceId, EvidenceKind};
use redclaw_store::StorageBackend;
use serde::{Deserialize, Serialize};

/// Crate version, surfaced for diagnostics.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// One side (request or response) of an exchange.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpMessage {
    /// Request line or status line, e.g. `GET /x HTTP/1.1` or `HTTP/1.1 200 OK`.
    pub start_line: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// A recorded request/response pair.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exchange {
    pub host: String,
    pub request: HttpMessage,
    pub response: HttpMessage,
    pub recorded_at: i64,
}

/// Records and replays exchanges against a storage backend.
pub struct EvidenceRecorder<'s, S: StorageBackend> {
    store: &'s S,
}

impl<'s, S: StorageBackend> EvidenceRecorder<'s, S> {
    pub fn new(store: &'s S) -> Self {
        EvidenceRecorder { store }
    }

    /// Persist an exchange; returns an evidence handle referencing its blob.
    pub async fn record(&self, ex: &Exchange, now: i64) -> Result<Evidence, EvidenceError> {
        let bytes = serde_json::to_vec(ex)?;
        let blob_hash = self.store.put_blob(&bytes).await?;
        Ok(Evidence {
            id: EvidenceId::new(),
            kind: EvidenceKind::HttpExchange,
            blob_hash,
            created_at: now,
        })
    }

    /// Reconstruct an exchange from its content address.
    pub async fn replay(&self, blob_hash: &str) -> Result<Option<Exchange>, EvidenceError> {
        match self.store.get_blob(blob_hash).await? {
            Some(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Hard-delete an exchange's blob (evidence `rm`).
    pub async fn forget(&self, blob_hash: &str) -> Result<(), EvidenceError> {
        self.store.delete_blob(blob_hash).await?;
        Ok(())
    }
}

/// Evidence errors.
#[derive(Debug, thiserror::Error)]
pub enum EvidenceError {
    #[error("store error: {0}")]
    Store(#[from] redclaw_store::StoreError),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use redclaw_store::SqliteStore;

    fn sample() -> Exchange {
        Exchange {
            host: "api.1claw.co".into(),
            request: HttpMessage {
                start_line: "GET /v1/vaults HTTP/1.1".into(),
                headers: vec![("host".into(), "api.1claw.co".into())],
                body: vec![],
            },
            response: HttpMessage {
                start_line: "HTTP/1.1 200 OK".into(),
                headers: vec![("content-type".into(), "application/json".into())],
                body: b"{\"ok\":true}".to_vec(),
            },
            recorded_at: 1000,
        }
    }

    #[tokio::test]
    async fn record_replay_roundtrip_dedup_and_forget() {
        let store = SqliteStore::open("sqlite::memory:", &[4u8; 32])
            .await
            .unwrap();
        let rec = EvidenceRecorder::new(&store);
        let ex = sample();

        let e1 = rec.record(&ex, 1000).await.unwrap();
        let e2 = rec.record(&ex, 2000).await.unwrap();
        // Same exchange content -> same content address (dedup), distinct handles.
        assert_eq!(e1.blob_hash, e2.blob_hash);
        assert_ne!(e1.id, e2.id);
        assert_eq!(e1.kind, EvidenceKind::HttpExchange);

        let back = rec.replay(&e1.blob_hash).await.unwrap().unwrap();
        assert_eq!(back, ex, "exchange replays byte-for-byte");

        assert!(rec.replay("deadbeef").await.unwrap().is_none());

        rec.forget(&e1.blob_hash).await.unwrap();
        assert!(rec.replay(&e1.blob_hash).await.unwrap().is_none());
    }
}
