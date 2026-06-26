//! File transfer manager — orchestrates chunked, encrypted R2 transfer.
//!
//! Send flow (规划书 §六.3):
//!   1. Build [`FileManifest`] from file bytes (SHA256 + chunk count).
//!   2. For each chunk: encrypt → request presigned PUT URL from coordinator →
//!      upload ciphertext to R2.
//!   3. Publish `{ kind: File, body: FilePayload{manifest} }` envelope so the
//!      receiver knows where to fetch.
//!
//! Receive flow:
//!   1. On inbound `File` envelope, for each chunk: request presigned GET URL →
//!      download → decrypt → collect.
//!   2. Concatenate decrypted chunks, verify SHA256 against manifest.
//!   3. Publish `FileAck`.

use bytes::Bytes;
use tracing::{debug, info};

use crate::chunk::{iter_chunks, FileManifest, DEFAULT_CHUNK_SIZE};
use crate::crypto::{self, SessionKeys};
use crate::error::{CoreError, Result};
use crate::r2::R2Client;

/// Orchestrates encrypted chunked file transfer via R2 presigned URLs.
///
/// `coordinator_url` is the base URL of the Cloudflare Worker (e.g.
/// `https://multicopy.example.com`). It exposes `POST /r2/presign` which
/// returns a SigV4-presigned URL for a given key + method.
pub struct TransferManager {
    r2: R2Client,
    coordinator_url: String,
    http: reqwest::Client,
}

/// Result of a successful send: the manifest to announce to peers.
#[derive(Debug, Clone)]
pub struct SentFile {
    pub manifest: FileManifest,
}

/// Result of a successful receive: the decrypted file bytes.
#[derive(Debug, Clone)]
pub struct ReceivedFile {
    pub manifest: FileManifest,
    pub data: Vec<u8>,
}

impl TransferManager {
    pub fn new(coordinator_url: impl Into<String>) -> Self {
        Self {
            r2: R2Client::default(),
            coordinator_url: coordinator_url.into(),
            http: reqwest::Client::new(),
        }
    }

    /// Encrypt + upload a file to R2. Returns the manifest to announce.
    ///
    /// Enforces the guest size limit (`max_size`) — callers pass
    /// [`crate::GUEST_MAX_FILE_SIZE`].
    pub async fn send(
        &self,
        keys: &SessionKeys,
        data: Vec<u8>,
        name: String,
        mime: String,
        r2_prefix: String,
        max_size: u64,
    ) -> Result<SentFile> {
        let size = data.len() as u64;
        if size > max_size {
            return Err(CoreError::FileTooLarge { size, limit: max_size });
        }

        let manifest = FileManifest::from_bytes(&data, name, mime, &r2_prefix, DEFAULT_CHUNK_SIZE)?;

        // Upload each encrypted chunk.
        for (idx, chunk) in iter_chunks(&data, DEFAULT_CHUNK_SIZE) {
            let ct = crypto::encrypt_chunk(keys, idx, chunk)?;
            let key = format!("{}.part{}", manifest.r2_prefix, idx);
            let presigned = self.presign(&key, "PUT").await?;
            debug!("uploading chunk {}/{} ({} bytes ct)", idx + 1, manifest.parts, ct.len());
            self.r2.put_chunk(&presigned, Bytes::from(ct)).await?;
        }

        info!("sent file `{}` ({} bytes, {} parts)", manifest.name, manifest.size, manifest.parts);
        Ok(SentFile { manifest })
    }

    /// Download + decrypt all chunks for a manifest, verify SHA256.
    pub async fn receive(&self, keys: &SessionKeys, manifest: &FileManifest) -> Result<ReceivedFile> {
        let mut data = Vec::with_capacity(manifest.size as usize);

        for idx in 0..manifest.parts {
            let key = format!("{}.part{}", manifest.r2_prefix, idx);
            let presigned = self.presign(&key, "GET").await?;
            debug!("downloading chunk {}/{}", idx + 1, manifest.parts);
            let ct = self.r2.get_chunk(&presigned).await?;
            let pt = crypto::decrypt_chunk(keys, idx, &ct)?;
            data.extend_from_slice(&pt);
        }

        manifest.verify(&data)?;
        info!(
            "received file `{}` ({} bytes, {} parts, SHA256 ok)",
            manifest.name, manifest.size, manifest.parts
        );
        Ok(ReceivedFile {
            manifest: manifest.clone(),
            data,
        })
    }

    /// Best-effort cleanup of uploaded chunks (TTL is the real guarantee).
    pub async fn cleanup(&self, manifest: &FileManifest) {
        for idx in 0..manifest.parts {
            let key = format!("{}.part{}", manifest.r2_prefix, idx);
            let url = format!("{}/r2/object/GET/{}", self.coordinator_url, urlencoding::encode(&key));
            let _ = self.r2.delete_object(&url).await;
        }
    }

    /// Request a presigned URL from the coordinator.
    async fn presign(&self, key: &str, method: &str) -> Result<String> {
        let resp = self
            .http
            .post(format!("{}/r2/presign", self.coordinator_url))
            .json(&serde_json::json!({ "key": key, "method": method }))
            .send()
            .await
            .map_err(|e| CoreError::Http(format!("presign request: {e}")))?;
        if !resp.status().is_success() {
            return Err(CoreError::Http(format!("presign status {}", resp.status())));
        }
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| CoreError::Http(format!("presign body: {e}")))?;
        body["url"]
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| CoreError::Protocol("presign response missing url".into()))
    }
}

// Minimal URL-encoding for the cleanup path (avoid pulling a crate for one call).
mod urlencoding {
    pub fn encode(s: &str) -> String {
        let mut out = String::new();
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{:02X}", b));
            }
        }
        out
    }
}
