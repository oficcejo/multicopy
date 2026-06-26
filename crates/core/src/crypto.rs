//! End-to-end encryption primitives.
//!
//! Flow (see 规划书 §四):
//! 1. On pairing, both devices run X25519 ECDH to derive a shared secret `K`.
//! 2. HKDF-SHA256 derives `K_msg` (message channel) and `K_file` (file content).
//! 3. Messages/files use AES-256-GCM with per-message nonces.
//! 4. File SHA256 is computed *before* encryption and shipped inside the
//!    encrypted metadata for integrity verification on the receiver.

use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use x25519_dalek::{PublicKey, ReusableSecret};

use crate::error::{CoreError, Result};

const KEY_LEN: usize = 32; // AES-256
const NONCE_LEN: usize = 12; // GCM standard nonce
const INFO_MSG: &[u8] = b"multicopy/msg/v1";
const INFO_FILE: &[u8] = b"multicopy/file/v1";

/// A long-term device identity keypair (Ed25519 would be used for signing;
/// here we expose X25519 for ECDH key agreement). `StaticSecret` is used so the
/// secret may be reused across multiple peer derivations without being consumed.
pub struct DeviceKeypair {
    secret: ReusableSecret,
    public: PublicKey,
}

impl DeviceKeypair {
    /// Generate a fresh keypair for a device identity / pairing session.
    pub fn generate() -> Self {
        let secret = ReusableSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    /// Public key to share with the peer during pairing.
    pub fn public_key(&self) -> PublicKey {
        self.public
    }
}

/// Derived session keys produced after a successful ECDH.
#[derive(Clone)]
pub struct SessionKeys {
    pub msg_key: [u8; KEY_LEN],
    pub file_key: [u8; KEY_LEN],
}

impl SessionKeys {
    /// Derive session keys from the local secret and the peer's public key.
    pub fn derive(local: &DeviceKeypair, peer_public: PublicKey) -> Result<Self> {
        let shared = local.secret.diffie_hellman(&peer_public);
        let ikm = shared.as_bytes();
        let hk = Hkdf::<Sha256>::new(None, ikm);

        let mut msg_key = [0u8; KEY_LEN];
        let mut file_key = [0u8; KEY_LEN];
        hk.expand(INFO_MSG, &mut msg_key)
            .map_err(|e| CoreError::Crypto(format!("hkdf msg: {e}")))?;
        hk.expand(INFO_FILE, &mut file_key)
            .map_err(|e| CoreError::Crypto(format!("hkdf file: {e}")))?;
        Ok(Self { msg_key, file_key })
    }

    fn gcm(key: &[u8; KEY_LEN]) -> Result<Aes256Gcm> {
        Ok(Aes256Gcm::new_from_slice(key)
            .map_err(|e| CoreError::Crypto(format!("aes init: {e}")))?)
    }
}

/// Encrypt a message-channel payload (small text / metadata).
/// Output layout: `nonce(12) || ciphertext`.
pub fn encrypt_message(key: &SessionKeys, plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = SessionKeys::gcm(&key.msg_key)?;
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|e| CoreError::Crypto(format!("encrypt: {e}")))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a message-channel payload produced by [`encrypt_message`].
pub fn decrypt_message(key: &SessionKeys, blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < NONCE_LEN {
        return Err(CoreError::Crypto("ciphertext too short".into()));
    }
    let (nonce_bytes, ct) = blob.split_at(NONCE_LEN);
    let cipher = SessionKeys::gcm(&key.msg_key)?;
    cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ct)
        .map_err(|e| CoreError::Crypto(format!("decrypt: {e}")))
}

/// Encrypt a single file chunk. The `part_index` is used as the GCM nonce
/// (unique per chunk), matching 规划书 §四.
pub fn encrypt_chunk(key: &SessionKeys, part_index: u32, plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = SessionKeys::gcm(&key.file_key)?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes[8..].copy_from_slice(&part_index.to_be_bytes());
    cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|e| CoreError::Crypto(format!("chunk encrypt: {e}")))
}

/// Decrypt a file chunk encrypted by [`encrypt_chunk`].
pub fn decrypt_chunk(key: &SessionKeys, part_index: u32, blob: &[u8]) -> Result<Vec<u8>> {
    let cipher = SessionKeys::gcm(&key.file_key)?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes[8..].copy_from_slice(&part_index.to_be_bytes());
    cipher
        .decrypt(Nonce::from_slice(&nonce_bytes), blob)
        .map_err(|e| CoreError::Crypto(format!("chunk decrypt: {e}")))
}

/// Encode a public key for transport (URL-safe base64, no padding).
pub fn encode_public_key(pk: PublicKey) -> String {
    URL_SAFE_NO_PAD.encode(pk.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdh_roundtrip_and_msg_encrypt() {
        let a = DeviceKeypair::generate();
        let b = DeviceKeypair::generate();
        let ka = SessionKeys::derive(&a, b.public_key()).unwrap();
        let kb = SessionKeys::derive(&b, a.public_key()).unwrap();
        // Both sides derive identical keys.
        assert_eq!(ka.msg_key, kb.msg_key);
        assert_eq!(ka.file_key, kb.file_key);

        let msg = b"hello across the wire";
        let ct = encrypt_message(&ka, msg).unwrap();
        let pt = decrypt_message(&kb, &ct).unwrap();
        assert_eq!(pt, msg);
    }

    #[test]
    fn chunk_roundtrip() {
        let a = DeviceKeypair::generate();
        let b = DeviceKeypair::generate();
        let ka = SessionKeys::derive(&a, b.public_key()).unwrap();
        let kb = SessionKeys::derive(&b, a.public_key()).unwrap();

        let data = b"chunk payload bytes";
        let ct = encrypt_chunk(&ka, 7, data).unwrap();
        let pt = decrypt_chunk(&kb, 7, &ct).unwrap();
        assert_eq!(pt, data);
    }
}
