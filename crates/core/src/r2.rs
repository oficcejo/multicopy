//! R2 transfer client.
//!
//! Per 规划书 §3.2, the coordination service (Cloudflare Workers) signs
//! presigned S3-compatible URLs. The client never holds R2 credentials — it
//! only PUTs ciphertext chunks to upload URLs and GETs them from download URLs.
//! Objects auto-expire via R2 TTL ("burn after read").

use bytes::Bytes;
use reqwest::Client;

use crate::error::{CoreError, Result};

/// HTTP client that talks to R2 via presigned URLs issued by the coordinator.
#[derive(Clone)]
pub struct R2Client {
    http: Client,
}

impl Default for R2Client {
    fn default() -> Self {
        Self {
            http: Client::builder()
                .build()
                .expect("reqwest client build"),
        }
    }
}

impl R2Client {
    pub fn new(http: Client) -> Self {
        Self { http }
    }

    /// Upload one encrypted chunk to a presigned PUT URL.
    pub async fn put_chunk(&self, presigned_url: &str, body: Bytes) -> Result<()> {
        let resp = self
            .http
            .put(presigned_url)
            .header("Content-Type", "application/octet-stream")
            .body(body)
            .send()
            .await
            .map_err(|e| CoreError::Http(format!("r2 put: {e}")))?;
        if !resp.status().is_success() {
            return Err(CoreError::Http(format!(
                "r2 put status {}",
                resp.status()
            )));
        }
        Ok(())
    }

    /// Download one chunk from a presigned GET URL.
    pub async fn get_chunk(&self, presigned_url: &str) -> Result<Bytes> {
        let resp = self
            .http
            .get(presigned_url)
            .send()
            .await
            .map_err(|e| CoreError::Http(format!("r2 get: {e}")))?;
        if !resp.status().is_success() {
            return Err(CoreError::Http(format!(
                "r2 get status {}",
                resp.status()
            )));
        }
        resp.bytes()
            .await
            .map_err(|e| CoreError::Http(format!("r2 body: {e}")))
    }

    /// Tell the coordinator to delete an object (best-effort; TTL is the guarantee).
    pub async fn delete_object(&self, delete_url: &str) -> Result<()> {
        let _ = self.http.delete(delete_url).send().await;
        Ok(())
    }
}
