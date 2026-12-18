//! Signed authorization. A run may create tasks only when it holds an
//! [`Authorization`] whose signature verifies, whose `scope_hash` matches the
//! frozen scope, and whose validity window contains "now". No authorization, no
//! tasks — enforced in [`crate::FrozenScope::authorize`].

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

/// The signed claims. Serialised deterministically (struct field order, no maps)
/// to form the exact bytes that are signed and verified.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthorizationClaims {
    /// Engagement these claims authorize.
    pub engagement_id: String,
    /// Hex SHA-256 of the frozen scope the operator approved.
    pub scope_hash: String,
    /// Hex Ed25519 public key of the authorizing operator.
    pub operator_pubkey: String,
    /// Unix seconds; issuance time.
    pub issued_at: i64,
    /// Unix seconds; hard expiry.
    pub expires_at: i64,
    /// Single-use nonce, binds the authorization to one run.
    pub nonce: String,
}

impl AuthorizationClaims {
    /// Canonical signing bytes.
    fn signing_bytes(&self) -> Vec<u8> {
        // serde_json over a struct is deterministic: fixed field order, no maps.
        serde_json::to_vec(self).expect("claims serialize")
    }
}

/// A signed authorization: claims plus a detached Ed25519 signature over them.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Authorization {
    pub claims: AuthorizationClaims,
    /// Hex-encoded Ed25519 signature over the canonical claim bytes.
    pub signature: String,
}

impl Authorization {
    /// Sign a set of claims with the operator key. Overwrites `operator_pubkey`
    /// so the claims always name the key that actually signed them.
    pub fn sign(mut claims: AuthorizationClaims, key: &SigningKey) -> Self {
        claims.operator_pubkey = hex::encode(key.verifying_key().to_bytes());
        let sig = key.sign(&claims.signing_bytes());
        Authorization {
            claims,
            signature: hex::encode(sig.to_bytes()),
        }
    }

    /// Verify the signature against the public key named in the claims.
    pub fn verify_signature(&self) -> Result<(), AuthzError> {
        let pk_bytes: [u8; 32] = hex::decode(&self.claims.operator_pubkey)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or(AuthzError::MalformedKey)?;
        let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| AuthzError::MalformedKey)?;
        let sig_bytes: [u8; 64] = hex::decode(&self.signature)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or(AuthzError::MalformedSignature)?;
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify(&self.claims.signing_bytes(), &sig)
            .map_err(|_| AuthzError::BadSignature)
    }
}

/// Generate an operator signing key from a 32-byte seed. (Real operators supply
/// their own key material; this keeps the crate free of a RNG dependency at the
/// API surface while remaining deterministic for tests.)
pub fn signing_key_from_seed(seed: [u8; 32]) -> SigningKey {
    SigningKey::from_bytes(&seed)
}

/// Why an authorization was rejected. Any variant means the engine must refuse to
/// create tasks.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuthzError {
    #[error("no authorization presented")]
    Missing,
    #[error("operator public key is malformed")]
    MalformedKey,
    #[error("signature is malformed")]
    MalformedSignature,
    #[error("signature does not verify")]
    BadSignature,
    #[error("authorization is for scope {presented}, run froze scope {expected}")]
    ScopeMismatch { expected: String, presented: String },
    #[error("authorization expired at {expires_at} (now {now})")]
    Expired { expires_at: i64, now: i64 },
    #[error("authorization not yet valid (issued_at {issued_at}, now {now})")]
    NotYetValid { issued_at: i64, now: i64 },
}
