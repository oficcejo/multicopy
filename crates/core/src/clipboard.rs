//! Platform-agnostic clipboard abstraction.
//!
//! The trait lives in `core` so the sync engine is platform-independent. Concrete
//! implementations (`arboard` on desktop, native bridges on mobile) are provided
//! by each client crate.

/// A clipboard payload in a normalized intermediate format (规划书 §十: unify
/// `text/plain` + `text/html` + `image/png` across platforms).
#[derive(Debug, Clone)]
pub enum ClipboardPayload {
    /// Plain UTF-8 text.
    Text(String),
    /// PNG image bytes.
    Image(Vec<u8>),
}

/// Read/write access to the system clipboard.
pub trait ClipboardProvider: Send + Sync {
    /// Read the current clipboard contents.
    fn read(&self) -> crate::Result<ClipboardPayload>;

    /// Write a payload to the clipboard.
    fn write(&self, payload: &ClipboardPayload) -> crate::Result<()>;
}

/// A snapshot of the clipboard used for change detection.
///
/// Polling-based watching (规划书 §2.2): the desktop client polls every ~500ms,
/// comparing a cheap hash of the current clipboard to the last-seen value.
/// This avoids platform-specific event hooks and works uniformly across
/// Win/macOS/Linux.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClipboardSnapshot {
    /// SHA256 hex of the payload (text bytes or image bytes).
    pub hash: String,
    /// Size in bytes (for diagnostics).
    pub size: usize,
}

impl ClipboardSnapshot {
    /// Compute a snapshot from a payload.
    pub fn from_payload(payload: &ClipboardPayload) -> Self {
        use sha2::{Digest, Sha256};
        let bytes: &[u8] = match payload {
            ClipboardPayload::Text(t) => t.as_bytes(),
            ClipboardPayload::Image(b) => b,
        };
        let mut h = Sha256::new();
        h.update(bytes);
        let hash = format!("{:x}", h.finalize());
        Self { hash, size: bytes.len() }
    }
}
