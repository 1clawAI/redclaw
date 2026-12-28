//! redclaw-store — persistence with encrypted, content-addressed evidence.
//!
//! The [`StorageBackend`] trait is the seam between local (SQLite, this crate) and
//! hosted (Postgres + GCS, later). Evidence blobs are **content-addressed by the
//! SHA-256 of their plaintext** (so identical evidence dedups) and stored
//! **AES-256-GCM encrypted at rest**. The store refuses to open without a usable
//! 32-byte key — locally from env/config, in the hosted path from KMS/1Claw, never
//! a plain env var baked into an image.
#![forbid(unsafe_code)]

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand_core::{OsRng, RngCore};
use redclaw_core::model::{Engagement, EngagementId, Finding, Run, RunId};
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqlitePoolOptions, SqliteRow};
use sqlx::{Row, SqlitePool};

/// Crate version, surfaced for diagnostics.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The persistence contract. Implemented here for SQLite; Postgres+GCS later.
#[allow(async_fn_in_trait)]
pub trait StorageBackend {
    /// Store plaintext evidence; returns its content address (hex SHA-256).
    async fn put_blob(&self, plaintext: &[u8]) -> Result<String, StoreError>;
    /// Fetch and decrypt a blob by content address.
    async fn get_blob(&self, hash: &str) -> Result<Option<Vec<u8>>, StoreError>;
    /// Hard-delete a blob (evidence `rm`).
    async fn delete_blob(&self, hash: &str) -> Result<(), StoreError>;

    async fn save_engagement(&self, e: &Engagement) -> Result<(), StoreError>;
    async fn load_engagement(&self, id: &EngagementId) -> Result<Option<Engagement>, StoreError>;

    async fn save_run(&self, r: &Run) -> Result<(), StoreError>;
    async fn load_run(&self, id: &RunId) -> Result<Option<Run>, StoreError>;

    /// Insert or carry-forward a finding, deduped by (engagement, fingerprint).
    async fn upsert_finding(&self, eng: &EngagementId, f: &Finding) -> Result<(), StoreError>;
    async fn findings_for(&self, eng: &EngagementId) -> Result<Vec<Finding>, StoreError>;

    /// Save a run checkpoint (engine state JSON) for resume.
    async fn save_checkpoint(&self, run: &RunId, state_json: &str) -> Result<(), StoreError>;
    async fn load_checkpoint(&self, run: &RunId) -> Result<Option<String>, StoreError>;
}

/// SQLite-backed store with AES-256-GCM evidence encryption.
///
/// Cheap to clone: the pool is reference-counted, so clones share one database
/// (and, for `sqlite::memory:`, the same in-memory data).
#[derive(Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
    cipher: Aes256Gcm,
}

impl SqliteStore {
    /// Open (creating schema). `url` is a SQLite URL, e.g. `sqlite://redclaw.db` or
    /// `sqlite::memory:`. `key` must be exactly 32 bytes.
    pub async fn open(url: &str, key: &[u8]) -> Result<Self, StoreError> {
        if key.len() != 32 {
            return Err(StoreError::BadKey);
        }
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| StoreError::BadKey)?;
        // Keep one connection so an in-memory DB persists for the store's lifetime.
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect(url)
            .await?;
        let s = SqliteStore { pool, cipher };
        s.migrate().await?;
        Ok(s)
    }

    async fn migrate(&self) -> Result<(), StoreError> {
        for ddl in [
            "CREATE TABLE IF NOT EXISTS blobs (hash TEXT PRIMARY KEY, nonce BLOB NOT NULL, ct BLOB NOT NULL)",
            "CREATE TABLE IF NOT EXISTS engagements (id TEXT PRIMARY KEY, json TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, json TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY, engagement_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL, json TEXT NOT NULL,
                UNIQUE(engagement_id, fingerprint))",
            "CREATE TABLE IF NOT EXISTS checkpoints (run_id TEXT PRIMARY KEY, json TEXT NOT NULL)",
        ] {
            sqlx::query(ddl).execute(&self.pool).await?;
        }
        Ok(())
    }
}

fn content_hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

impl StorageBackend for SqliteStore {
    async fn put_blob(&self, plaintext: &[u8]) -> Result<String, StoreError> {
        let hash = content_hash(plaintext);
        // Dedup: identical plaintext is stored once.
        let exists: Option<SqliteRow> = sqlx::query("SELECT 1 FROM blobs WHERE hash = ?")
            .bind(&hash)
            .fetch_optional(&self.pool)
            .await?;
        if exists.is_some() {
            return Ok(hash);
        }
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::try_from(nonce_bytes.as_slice()).map_err(|_| StoreError::Crypto)?;
        let ct = self
            .cipher
            .encrypt(&nonce, plaintext)
            .map_err(|_| StoreError::Crypto)?;
        sqlx::query("INSERT INTO blobs (hash, nonce, ct) VALUES (?, ?, ?)")
            .bind(&hash)
            .bind(nonce_bytes.to_vec())
            .bind(ct)
            .execute(&self.pool)
            .await?;
        Ok(hash)
    }

    async fn get_blob(&self, hash: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let row: Option<SqliteRow> = sqlx::query("SELECT nonce, ct FROM blobs WHERE hash = ?")
            .bind(hash)
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else { return Ok(None) };
        let nonce_bytes: Vec<u8> = row.try_get("nonce")?;
        let ct: Vec<u8> = row.try_get("ct")?;
        let nonce = Nonce::try_from(nonce_bytes.as_slice()).map_err(|_| StoreError::Crypto)?;
        let pt = self
            .cipher
            .decrypt(&nonce, ct.as_ref())
            .map_err(|_| StoreError::Crypto)?;
        Ok(Some(pt))
    }

    async fn delete_blob(&self, hash: &str) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM blobs WHERE hash = ?")
            .bind(hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn save_engagement(&self, e: &Engagement) -> Result<(), StoreError> {
        let json = serde_json::to_string(e)?;
        sqlx::query("INSERT INTO engagements (id, json) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET json = excluded.json")
            .bind(e.id.0.clone())
            .bind(json)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn load_engagement(&self, id: &EngagementId) -> Result<Option<Engagement>, StoreError> {
        let row: Option<SqliteRow> = sqlx::query("SELECT json FROM engagements WHERE id = ?")
            .bind(id.0.clone())
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(serde_json::from_str(
                r.try_get::<String, _>("json")?.as_str(),
            )?)),
            None => Ok(None),
        }
    }

    async fn save_run(&self, r: &Run) -> Result<(), StoreError> {
        let json = serde_json::to_string(r)?;
        sqlx::query("INSERT INTO runs (id, json) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET json = excluded.json")
            .bind(r.id.0.clone())
            .bind(json)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn load_run(&self, id: &RunId) -> Result<Option<Run>, StoreError> {
        let row: Option<SqliteRow> = sqlx::query("SELECT json FROM runs WHERE id = ?")
            .bind(id.0.clone())
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(serde_json::from_str(
                r.try_get::<String, _>("json")?.as_str(),
            )?)),
            None => Ok(None),
        }
    }

    async fn upsert_finding(&self, eng: &EngagementId, f: &Finding) -> Result<(), StoreError> {
        let json = serde_json::to_string(f)?;
        sqlx::query(
            "INSERT INTO findings (id, engagement_id, fingerprint, json) VALUES (?, ?, ?, ?)
             ON CONFLICT(engagement_id, fingerprint) DO UPDATE SET json = excluded.json",
        )
        .bind(f.id.0.clone())
        .bind(eng.0.clone())
        .bind(f.fingerprint.clone())
        .bind(json)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn findings_for(&self, eng: &EngagementId) -> Result<Vec<Finding>, StoreError> {
        let rows =
            sqlx::query("SELECT json FROM findings WHERE engagement_id = ? ORDER BY fingerprint")
                .bind(eng.0.clone())
                .fetch_all(&self.pool)
                .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(serde_json::from_str(
                r.try_get::<String, _>("json")?.as_str(),
            )?);
        }
        Ok(out)
    }

    async fn save_checkpoint(&self, run: &RunId, state_json: &str) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO checkpoints (run_id, json) VALUES (?, ?) ON CONFLICT(run_id) DO UPDATE SET json = excluded.json")
            .bind(run.0.clone())
            .bind(state_json.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn load_checkpoint(&self, run: &RunId) -> Result<Option<String>, StoreError> {
        let row: Option<SqliteRow> = sqlx::query("SELECT json FROM checkpoints WHERE run_id = ?")
            .bind(run.0.clone())
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(r.try_get::<String, _>("json")?)),
            None => Ok(None),
        }
    }
}

/// Store errors.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("at-rest key must be exactly 32 bytes")]
    BadKey,
    #[error("evidence encryption/decryption failed")]
    Crypto,
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use redclaw_core::{PoE, Severity};

    async fn mem_store() -> SqliteStore {
        SqliteStore::open("sqlite::memory:", &[7u8; 32])
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn refuses_a_bad_key() {
        assert!(matches!(
            SqliteStore::open("sqlite::memory:", &[0u8; 16]).await,
            Err(StoreError::BadKey)
        ));
    }

    #[tokio::test]
    async fn blobs_are_content_addressed_encrypted_and_dedup() {
        let s = mem_store().await;
        let h1 = s.put_blob(b"evidence-one").await.unwrap();
        let h2 = s.put_blob(b"evidence-one").await.unwrap();
        assert_eq!(h1, h2, "identical plaintext dedups to one content address");
        assert_eq!(h1, content_hash(b"evidence-one"));
        assert_eq!(
            s.get_blob(&h1).await.unwrap().as_deref(),
            Some(&b"evidence-one"[..])
        );
        assert!(s.get_blob("deadbeef").await.unwrap().is_none());

        // A store opened with the wrong key cannot decrypt the ciphertext.
        let wrong = SqliteStore {
            pool: s.pool.clone(),
            cipher: Aes256Gcm::new_from_slice(&[9u8; 32]).unwrap(),
        };
        assert!(matches!(wrong.get_blob(&h1).await, Err(StoreError::Crypto)));

        s.delete_blob(&h1).await.unwrap();
        assert!(s.get_blob(&h1).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn findings_dedup_by_fingerprint_and_checkpoint_roundtrips() {
        let s = mem_store().await;
        let eng = EngagementId::new();

        let f1 = Finding::new("fp-A", "SSRF", "ssrf", PoE::Reproduced, Severity::High);
        let mut f2 = Finding::new(
            "fp-A",
            "SSRF (re-seen)",
            "ssrf",
            PoE::Reproduced,
            Severity::High,
        );
        f2.title = "SSRF updated".into();
        s.upsert_finding(&eng, &f1).await.unwrap();
        s.upsert_finding(&eng, &f2).await.unwrap();
        let all = s.findings_for(&eng).await.unwrap();
        assert_eq!(all.len(), 1, "same fingerprint dedups");
        assert_eq!(all[0].title, "SSRF updated");

        let run = RunId::new();
        assert!(s.load_checkpoint(&run).await.unwrap().is_none());
        s.save_checkpoint(&run, r#"{"cursor":1}"#).await.unwrap();
        s.save_checkpoint(&run, r#"{"cursor":2}"#).await.unwrap();
        assert_eq!(
            s.load_checkpoint(&run).await.unwrap().as_deref(),
            Some(r#"{"cursor":2}"#)
        );
    }
}
