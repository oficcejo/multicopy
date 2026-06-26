//! Wire protocol messages (serde JSON, encrypted before transport).
//!
//! These structs are serialized, then encrypted with [`crate::crypto::encrypt_message`]
//! and published to the coordination service's Pub/Sub channel. The server only
//! ever sees opaque ciphertext.

use crate::chunk::FileManifest;

/// A device's self-description exchanged during pairing.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DeviceInfo {
    /// Stable device id (ULID), generated on first launch.
    pub device_id: String,
    /// Human-readable name, e.g. "Alice's MacBook".
    pub name: String,
    /// Platform: "windows" | "macos" | "linux" | "ios" | "android".
    pub platform: String,
    /// X25519 public key (URL-safe base64, no pad) for ECDH.
    pub pubkey_b64: String,
}

/// An envelope wrapping every encrypted channel message.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Envelope {
    /// Sender device id.
    pub from: String,
    /// Monotonic sequence number per sender (anti-replay).
    pub seq: u64,
    /// Unix-millis timestamp (anti-replay window check).
    pub ts: u64,
    /// The payload type discriminator.
    pub kind: PayloadKind,
}

/// Discriminator for the (decrypted) message body.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PayloadKind {
    /// Clipboard text snippet.
    Text,
    /// Clipboard image (carried via file channel).
    Image,
    /// A file is available on R2; receiver should fetch.
    File,
    /// Acknowledgement that a file was received & verified.
    FileAck,
    /// Pairing completed notice.
    Paired,
}

/// Decoded clipboard text payload.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TextPayload {
    pub text: String,
}

/// Decoded file-available payload: the [`FileManifest`] (already encrypted at
/// the envelope level) tells the receiver where and how to fetch.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FilePayload {
    pub manifest: FileManifest,
}

/// File acknowledgement.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FileAckPayload {
    pub r2_prefix: String,
    pub ok: bool,
}

/// Request body to claim a pairing code (sent to the coordination service).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PairClaimRequest {
    pub pair_code: String,
    pub device: DeviceInfo,
}

/// Response from `POST /pair/claim`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PairClaimResponse {
    pub pair_token: String,
    /// The initiator's device info (null if the initiator didn't send one).
    #[serde(default)]
    pub peer: Option<DeviceInfo>,
}

/// Request to init a pairing code (sent to the coordination service).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PairInitResponse {
    pub pair_code: String,
    pub pair_token: String,
}
