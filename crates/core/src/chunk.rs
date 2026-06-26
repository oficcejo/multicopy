//! File chunking for resumable transfer over R2.
//!
//! A file is split into fixed-size chunks (default 1 MiB). Each chunk is
//! encrypted independently (see [`crate::crypto::encrypt_chunk`]) and uploaded
//! to a presigned R2 URL. The receiver reassembles and verifies SHA256.

use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};

/// Default chunk size: 1 MiB. Tuned so a 10 MiB guest file produces ~10 chunks,
/// keeping per-request overhead low while enabling resumable uploads.
pub const DEFAULT_CHUNK_SIZE: usize = 1024 * 1024;

/// Description of a chunked file, shipped (encrypted) as transfer metadata.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FileManifest {
    /// Original file name (plaintext on disk, encrypted in transit).
    pub name: String,
    /// MIME type, best-effort.
    pub mime: String,
    /// Total file size in bytes.
    pub size: u64,
    /// SHA256 of the *plaintext* file (hex), for end-to-end integrity.
    pub sha256: String,
    /// Number of chunks.
    pub parts: u32,
    /// Chunk size in bytes.
    pub chunk_size: usize,
    /// R2 key prefix; chunk N is stored at `{prefix}.part{N}`.
    pub r2_prefix: String,
}

impl FileManifest {
    /// Build a manifest from raw file bytes: compute SHA256 and chunk count.
    pub fn from_bytes(
        data: &[u8],
        name: impl Into<String>,
        mime: impl Into<String>,
        r2_prefix: impl Into<String>,
        chunk_size: usize,
    ) -> Result<Self> {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let sha = hex_string(&hasher.finalize());
        let parts = data
            .len()
            .div_ceil(chunk_size.max(1))
            .try_into()
            .map_err(|_| CoreError::Protocol("too many chunks".into()))?;
        Ok(Self {
            name: name.into(),
            mime: mime.into(),
            size: data.len() as u64,
            sha256: sha,
            parts,
            chunk_size,
            r2_prefix: r2_prefix.into(),
        })
    }

    /// Byte range (start, end) for chunk `index`.
    pub fn chunk_range(&self, index: u32) -> Option<(usize, usize)> {
        if index >= self.parts {
            return None;
        }
        let start = (index as usize) * self.chunk_size;
        let end = std::cmp::min(start + self.chunk_size, self.size as usize);
        Some((start, end))
    }

    /// Verify a reassembled plaintext against the manifest's SHA256.
    pub fn verify(&self, data: &[u8]) -> Result<()> {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let actual = hex_string(&hasher.finalize());
        if actual == self.sha256 {
            Ok(())
        } else {
            Err(CoreError::IntegrityMismatch {
                expected: self.sha256.clone(),
                actual,
            })
        }
    }
}

/// Iterate over `(index, chunk_bytes)` slices of `data`.
pub fn iter_chunks(data: &[u8], chunk_size: usize) -> impl Iterator<Item = (u32, &[u8])> {
    let chunk_size = chunk_size.max(1);
    data.chunks(chunk_size)
        .enumerate()
        .map(|(i, c)| (i as u32, c))
}

fn hex_string(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_and_verify_ok() {
        let data = b"the quick brown fox jumps over the lazy dog";
        let m = FileManifest::from_bytes(data, "fox.txt", "text/plain", "u/g/p/x", DEFAULT_CHUNK_SIZE).unwrap();
        assert_eq!(m.parts, 1);
        assert!(m.verify(data).is_ok());
        assert!(m.verify(b"tampered").is_err());
    }

    #[test]
    fn chunk_ranges_cover_file() {
        let data = vec![0u8; DEFAULT_CHUNK_SIZE * 2 + 123];
        let m = FileManifest::from_bytes(&data, "blob", "application/octet-stream", "p", DEFAULT_CHUNK_SIZE).unwrap();
        assert_eq!(m.parts, 3);
        let (s0, e0) = m.chunk_range(0).unwrap();
        let (_, e2) = m.chunk_range(2).unwrap();
        assert_eq!(e0 - s0, DEFAULT_CHUNK_SIZE);
        assert_eq!(e2, data.len());
        assert!(m.chunk_range(3).is_none());
    }
}
