//! Realtime sync engine.
//!
//! Connects to the coordination service's RealtimeChannel Durable Object over
//! WebSocket, subscribes to a device-circle channel, and relays encrypted
//! envelopes between the local clipboard/file pipeline and remote peers.
//!
//! Anti-replay (规划书 §七): each envelope carries a sender id + monotonic seq +
//! timestamp. We track the highest seq seen per sender and reject out-of-order
//! or stale (window > 60s) messages.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, Mutex};
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, warn};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use crate::crypto::{self, SessionKeys};
use crate::error::{CoreError, Result};
use crate::proto::Envelope;

/// Replay window in seconds (messages older than this are dropped).
const REPLAY_WINDOW_SECS: i64 = 60;

/// A decoded inbound item delivered to the application layer.
#[derive(Debug, Clone)]
pub enum Inbound {
    /// Decrypted envelope + its plaintext body bytes (caller deserializes further).
    Message { envelope: Envelope, body: Vec<u8> },
    /// Raw ciphertext broadcast that failed decryption (likely wrong key).
    Undecryptable,
    /// The websocket connected successfully.
    Connected,
    /// The websocket closed.
    Disconnected,
}

/// Control commands sent to the engine.
pub enum Control {
    /// Publish an encrypted envelope to the channel (broadcast to all peers).
    Publish { envelope: Envelope, body: Vec<u8> },
    /// Shutdown the engine.
    Shutdown,
}

/// Server->client control frames (mirror of workers/src/realtime.ts ServerMsg).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "lowercase")]
enum ServerFrame {
    Welcome { channel: String, you: String },
    Broadcast { from: String, data: String },
    Peer { from: String, data: String },
}

/// Client->server control frames.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "lowercase")]
enum ClientFrame {
    Broadcast { data: String },
    #[serde(rename = "send")]
    SendTo { to: String, data: String },
}

/// The realtime sync engine. Spawn it with [`SyncEngine::spawn`].
/// The engine handle is mostly a marker; the real work runs in a spawned task
/// that owns the receiver end of the control channel.
pub struct SyncEngine;

impl SyncEngine {
    /// Spawn a sync engine connected to `ws_url`.
    ///
    /// - `session_keys`: shared E2E keys derived at pairing time.
    /// - `local_device_id`: our own device id (to ignore our own broadcasts).
    pub async fn spawn(
        ws_url: String,
        session_keys: SessionKeys,
        local_device_id: String,
    ) -> Result<(Self, mpsc::Receiver<Inbound>, mpsc::Sender<Control>)> {
        let (inbound_tx, inbound_rx) = mpsc::channel(64);
        let (control_tx, control_rx) = mpsc::channel(64);

        let runner = EngineRunner {
            ws_url,
            keys: Arc::new(session_keys),
            local_device_id,
            inbound_tx,
            control_rx,
            seen_seq: Arc::new(Mutex::new(HashMap::new())),
        };
        tokio::spawn(async move { runner.run().await });

        Ok((Self, inbound_rx, control_tx))
    }
}

struct EngineRunner {
    ws_url: String,
    keys: Arc<SessionKeys>,
    local_device_id: String,
    inbound_tx: mpsc::Sender<Inbound>,
    control_rx: mpsc::Receiver<Control>,
    seen_seq: Arc<Mutex<HashMap<String, u64>>>,
}

impl EngineRunner {
    async fn run(mut self) {
        loop {
            match self.connect_and_serve().await {
                Ok(()) => break, // graceful shutdown
                Err(e) => {
                    warn!("sync error: {e}; reconnecting in 3s");
                    let _ = self.inbound_tx.send(Inbound::Disconnected).await;
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                }
            }
        }
    }

    async fn connect_and_serve(&mut self) -> Result<()> {
        debug!("connecting to {}", self.ws_url);
        let (ws, _resp) = tokio_tungstenite::connect_async(&self.ws_url)
            .await
            .map_err(|e| CoreError::Http(format!("ws connect: {e}")))?;
        let _ = self.inbound_tx.send(Inbound::Connected).await;

        let (mut sink, mut stream) = ws.split();

        loop {
            tokio::select! {
                // Inbound websocket frames.
                msg = stream.next() => {
                    let msg = match msg {
                        Some(Ok(Message::Text(t))) => t,
                        Some(Ok(Message::Binary(b))) => String::from_utf8_lossy(&b).into_owned(),
                        Some(Ok(Message::Close(_))) | None => {
                            let _ = self.inbound_tx.send(Inbound::Disconnected).await;
                            return Ok(());
                        }
                        Some(Ok(_)) => continue, // ping/pong/binary ignored
                        Some(Err(e)) => return Err(CoreError::Http(format!("ws read: {e}"))),
                    };
                    self.handle_server_frame(&msg).await?;
                }
                // Outbound control commands from the app.
                cmd = self.control_rx.recv() => {
                    match cmd {
                        Some(Control::Shutdown) => {
                            let _ = sink.close().await;
                            return Ok(());
                        }
                        Some(Control::Publish { envelope, body }) => {
                            let envelope_bytes = serde_json::to_vec(&envelope)?;
                            // payload = envelope_json || ciphertext(body), encrypted together.
                            let mut plaintext = envelope_bytes;
                            plaintext.extend_from_slice(&body);
                            let ct = crypto::encrypt_message(&self.keys, &plaintext)?;
                            let frame = ClientFrame::Broadcast { data: B64.encode(&ct) };
                            let json = serde_json::to_string(&frame)?;
                            sink.send(Message::Text(json)).await
                                .map_err(|e| CoreError::Http(format!("ws send: {e}")))?;
                        }
                        None => return Ok(()),
                    }
                }
            }
        }
    }

    async fn handle_server_frame(&self, raw: &str) -> Result<()> {
        let frame: ServerFrame = match serde_json::from_str(raw) {
            Ok(f) => f,
            Err(_) => return Ok(()),
        };
        let (_from, data) = match frame {
            ServerFrame::Welcome { .. } => return Ok(()),
            ServerFrame::Broadcast { from, data } => (from, data),
            ServerFrame::Peer { from, data } => (from, data),
        };

        // Decode base64 ciphertext -> decrypt.
        let ct = B64
            .decode(&data)
            .map_err(|e| CoreError::Crypto(format!("b64 decode: {e}")))?;
        let plaintext = match crypto::decrypt_message(&self.keys, &ct) {
            Ok(p) => p,
            Err(_) => {
                let _ = self.inbound_tx.send(Inbound::Undecryptable).await;
                return Ok(());
            }
        };

        // Split envelope_json || body at the envelope boundary.
        let envelope: Envelope = match serde_json::from_slice::<Envelope>(&plaintext) {
            Ok(e) => e,
            Err(_) => {
                let _ = self.inbound_tx.send(Inbound::Undecryptable).await;
                return Ok(());
            }
        };
        let env_len = serde_json::to_vec(&envelope)?.len();
        let body = if plaintext.len() > env_len {
            plaintext[env_len..].to_vec()
        } else {
            Vec::new()
        };

        // Anti-replay: ignore own messages, check seq + timestamp window.
        if envelope.from == self.local_device_id {
            return Ok(());
        }
        if !self.check_replay(&envelope).await {
            warn!("replay/out-of-window from {}: seq={}", envelope.from, envelope.seq);
            return Ok(());
        }

        let _ = self
            .inbound_tx
            .send(Inbound::Message { envelope, body })
            .await;
        Ok(())
    }

    /// Returns true if the message is fresh (not replayed / not stale).
    async fn check_replay(&self, env: &Envelope) -> bool {
        // Timestamp window.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        if (now - env.ts as i64).abs() > REPLAY_WINDOW_SECS * 1000 {
            return false;
        }
        // Monotonic seq per sender.
        let mut seen = self.seen_seq.lock().await;
        let prev = seen.entry(env.from.clone()).or_insert(0);
        if env.seq <= *prev {
            return false;
        }
        *prev = env.seq;
        true
    }
}
