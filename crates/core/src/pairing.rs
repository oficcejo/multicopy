//! Device pairing primitives.
//!
//! High-level pairing is driven by the coordination service (规划书 §六.1).
//! This module provides the client-side helpers: generating a device identity,
//! building/exchanging [`DeviceInfo`], and persisting a trust entry.

use crate::crypto::{self, DeviceKeypair};
use crate::error::Result;
use crate::proto::DeviceInfo;
use ulid::Ulid;

/// A locally-trusted peer, persisted after a successful pairing.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TrustEntry {
    pub device: DeviceInfo,
    /// Shared session keys derived from ECDH (stored so re-pairing isn't needed).
    pub msg_key_b64: String,
    pub file_key_b64: String,
}

/// Local device identity material.
pub struct DeviceIdentity {
    pub info: DeviceInfo,
    pub session: DeviceKeypair,
}

impl DeviceIdentity {
    /// Create a fresh device identity (called on first launch).
    pub fn new(name: String, platform: String) -> Self {
        let kp = DeviceKeypair::generate();
        let info = DeviceInfo {
            device_id: Ulid::new().to_string(),
            name,
            platform,
            pubkey_b64: crypto::encode_public_key(kp.public_key()),
        };
        Self { info, session: kp }
    }
}

/// Build a [`TrustEntry`] after receiving the peer's [`DeviceInfo`].
/// Derives shared keys from the local session and the peer's public key.
pub fn finalize_trust(local: &DeviceIdentity, peer: DeviceInfo) -> Result<TrustEntry> {
    use base64::{engine::general_purpose::STANDARD, Engine};

    let peer_pk_bytes = STANDARD
        .decode(&peer.pubkey_b64)
        .map_err(|e| crate::error::CoreError::Crypto(format!("peer pubkey decode: {e}")))?;
    let peer_pk = x25519_dalek::PublicKey::from(
        <[u8; 32]>::try_from(peer_pk_bytes.as_slice())
            .map_err(|_| crate::error::CoreError::Crypto("peer pubkey len".into()))?,
    );
    let keys = crypto::SessionKeys::derive(&local.session, peer_pk)?;
    Ok(TrustEntry {
        device: peer,
        msg_key_b64: STANDARD.encode(keys.msg_key),
        file_key_b64: STANDARD.encode(keys.file_key),
    })
}
