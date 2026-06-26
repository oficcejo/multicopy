//! MultiCopy core — platform-agnostic shared library.
//!
//! Provides the building blocks used by every client (desktop / mobile):
//! - [`crypto`]: X25519 key agreement + AES-256-GCM end-to-end encryption
//! - [`chunk`]: file chunking for resumable transfer
//! - [`proto`]: wire protocol messages (serde)
//! - [`r2`]: R2 presigned-URL upload/download client
//! - [`clipboard`]: platform-agnostic clipboard abstraction (trait)
//! - [`pairing`]: device pairing primitives
//! - [`error`]: unified error type

pub mod chunk;
pub mod clipboard;
pub mod crypto;
pub mod error;
pub mod pairing;
pub mod proto;
pub mod r2;
pub mod sync;
pub mod transfer;

pub use error::{CoreError, Result};

/// Maximum file size for a guest (anonymous) user: 10 MiB.
pub const GUEST_MAX_FILE_SIZE: u64 = 10 * 1024 * 1024;
/// Reserved future maximum file size once an identity system exists: 500 MiB.
pub const RESERVED_MAX_FILE_SIZE: u64 = 500 * 1024 * 1024;
/// Default R2 object TTL (seconds): 10 minutes. Used as "burn after read" hint.
pub const DEFAULT_R2_TTL_SECS: u64 = 10 * 60;
/// Size threshold: text larger than this is sent via the file channel.
pub const TEXT_FILE_CHANNEL_THRESHOLD: usize = 64 * 1024;
