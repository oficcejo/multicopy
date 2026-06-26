//! MultiCopy desktop application — M2.
//!
//! M2 additions over M1:
//!  - Clipboard auto-watch: polls every 500ms, detects changes, auto-publishes
//!    to peers. Uses a suppress flag to avoid echoing back content we just
//!    wrote from a remote peer.
//!  - File transfer: `send_file` reads a file, chunks + encrypts + uploads to
//!    R2 via TransferManager, then announces a File envelope. The inbound task
//!    receives File envelopes, downloads + decrypts + verifies, and saves to
//!    the Downloads directory.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use multicopy_core::{
    chunk::{iter_chunks, FileManifest, DEFAULT_CHUNK_SIZE},
    clipboard::ClipboardSnapshot,
    crypto::{self, DeviceKeypair, SessionKeys},
    pairing::{finalize_trust, DeviceIdentity},
    proto::{DeviceInfo, Envelope, FilePayload, PairClaimRequest, PairClaimResponse, PairInitResponse, PayloadKind},
    sync::{Control, Inbound, SyncEngine},
    transfer::TransferManager,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tauri::{Emitter, Manager, State};
use tokio::sync::{mpsc, Mutex};
use tracing_subscriber::EnvFilter;

/// Coordinator base URL (point at your deployed Worker).
const COORDINATOR: &str = "http://127.0.0.1:8787";
/// Clipboard poll interval.
const CLIPBOARD_POLL_MS: u64 = 500;

/// App-wide state shared across commands.
struct AppState {
    identity: Mutex<Option<DeviceIdentity>>,
    control_tx: Mutex<Option<mpsc::Sender<Control>>>,
    session: Mutex<Option<SessionKeys>>,
    /// Monotonic sequence counter (atomic — incremented without async).
    seq: std::sync::atomic::AtomicU64,
    last_sent: Mutex<Option<ClipboardSnapshot>>,
    suppress: AtomicBool,
    watch_cancel: Mutex<Option<tokio::sync::watch::Sender<bool>>>,
}

#[derive(Serialize)]
struct CryptoDemo {
    msg_ciphertext_b64: String,
    decrypted: String,
    manifest_sha256: String,
    parts: u32,
}

#[tauri::command]
fn crypto_demo(text: String) -> Result<CryptoDemo, String> {
    let a = DeviceKeypair::generate();
    let b = DeviceKeypair::generate();
    let ka = SessionKeys::derive(&a, b.public_key()).map_err(|e| e.to_string())?;
    let kb = SessionKeys::derive(&b, a.public_key()).map_err(|e| e.to_string())?;

    let ct = crypto::encrypt_message(&ka, text.as_bytes()).map_err(|e| e.to_string())?;
    let pt = crypto::decrypt_message(&kb, &ct).map_err(|e| e.to_string())?;
    let decrypted = String::from_utf8(pt).map_err(|e| e.to_string())?;

    let manifest = FileManifest::from_bytes(text.as_bytes(), "demo.txt", "text/plain", "demo", DEFAULT_CHUNK_SIZE)
        .map_err(|e| e.to_string())?;
    let _chunks: Vec<_> = iter_chunks(text.as_bytes(), DEFAULT_CHUNK_SIZE).collect();

    Ok(CryptoDemo {
        msg_ciphertext_b64: B64.encode(&ct),
        decrypted,
        manifest_sha256: manifest.sha256.clone(),
        parts: manifest.parts,
    })
}

#[tauri::command]
fn read_clipboard() -> Result<String, String> {
    let mut cb = arboard::Clipboard::new().map_err(|e| e.to_string())?;
    cb.get_text().map_err(|e| e.to_string())
}

#[derive(Serialize)]
struct PairInit {
    pair_code: String,
    device_id: String,
}

#[tauri::command]
async fn pair_init(device_name: String, state: State<'_, AppState>) -> Result<PairInit, String> {
    let platform = std::env::consts::OS.to_string();
    let identity = DeviceIdentity::new(device_name, platform);
    let device_id = identity.info.device_id.clone();

    let client = reqwest::Client::new();
    let resp: PairInitResponse = client
        .post(format!("{COORDINATOR}/pair/init"))
        .json(&serde_json::json!({ "device": identity.info }))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;

    *state.identity.lock().await = Some(identity);
    Ok(PairInit { pair_code: resp.pair_code, device_id })
}

#[tauri::command]
async fn pair_claim(pair_code: String, device_name: String, state: State<'_, AppState>) -> Result<DeviceInfo, String> {
    let platform = std::env::consts::OS.to_string();
    let identity = DeviceIdentity::new(device_name, platform);

    let client = reqwest::Client::new();
    let req = PairClaimRequest { pair_code, device: identity.info.clone() };
    let resp: PairClaimResponse = client
        .post(format!("{COORDINATOR}/pair/claim"))
        .json(&req)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;

    let peer = resp.peer.ok_or("no peer info from initiator")?;
    let trust = finalize_trust(&identity, peer.clone()).map_err(|e| e.to_string())?;
    let (mk, fk) = decode_keys(&trust.msg_key_b64, &trust.file_key_b64)?;

    *state.identity.lock().await = Some(identity);
    *state.session.lock().await = Some(SessionKeys { msg_key: mk, file_key: fk });
    Ok(peer)
}

#[tauri::command]
async fn pair_poll(pair_code: String, _device_name: String, state: State<'_, AppState>) -> Result<DeviceInfo, String> {
    let client = reqwest::Client::new();
    for _ in 0..60 {
        let resp: serde_json::Value = client
            .get(format!("{COORDINATOR}/pair/poll/{pair_code}"))
            .send()
            .await
            .map_err(|e| e.to_string())?
            .json()
            .await
            .map_err(|e| e.to_string())?;
        if resp["claimed"].as_bool() == Some(true) {
            let peer: DeviceInfo = serde_json::from_value(resp["peer"].clone()).map_err(|e| e.to_string())?;
            let identity_guard = state.identity.lock().await;
            let identity = identity_guard.as_ref().ok_or("no local identity; call pair_init first")?;
            let trust = finalize_trust(identity, peer.clone()).map_err(|e| e.to_string())?;
            let (mk, fk) = decode_keys(&trust.msg_key_b64, &trust.file_key_b64)?;
            drop(identity_guard);
            *state.session.lock().await = Some(SessionKeys { msg_key: mk, file_key: fk });
            return Ok(peer);
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    Err("pairing timed out".into())
}

/// Start the realtime sync engine (after pairing) + clipboard auto-watch.
#[tauri::command]
async fn start_sync(channel: String, state: State<'_, AppState>, app: tauri::AppHandle) -> Result<String, String> {
    let session = state.session.lock().await.clone().ok_or("not paired: no session keys")?;
    let device_id = state
        .identity
        .lock()
        .await
        .as_ref()
        .map(|i| i.info.device_id.clone())
        .ok_or("no local identity")?;

    let ws_url = format!("{COORDINATOR}/ws/{channel}").replace("http://", "ws://").replace("https://", "wss://");
    let (_engine, mut inbound_rx, control_tx) = SyncEngine::spawn(ws_url, session.clone(), device_id)
        .await
        .map_err(|e| e.to_string())?;
    *state.control_tx.lock().await = Some(control_tx);

    // Inbound handler: text -> clipboard; file -> download via TransferManager.
    let app_handle = app.clone();
    let session_for_rx = session.clone();
    tokio::spawn(async move {
        let tm = TransferManager::new(COORDINATOR);
        while let Some(msg) = inbound_rx.recv().await {
            match msg {
                Inbound::Connected => { let _ = app_handle.emit("sync-status", "connected"); }
                Inbound::Disconnected => { let _ = app_handle.emit("sync-status", "disconnected"); }
                Inbound::Undecryptable => tracing::warn!("undecryptable inbound message"),
                Inbound::Message { envelope, body } => {
                    match envelope.kind {
                        PayloadKind::Text => {
                            if let Ok(text) = String::from_utf8(body) {
                                write_clipboard_local(&text, app_handle.state::<AppState>().inner());
                                let _ = app_handle.emit("clipboard-received", &text);
                            }
                        }
                        PayloadKind::File => {
                            if let Ok(payload) = serde_json::from_slice::<FilePayload>(&body) {
                                let _ = app_handle.emit("file-incoming", &payload.manifest.name);
                                match tm.receive(&session_for_rx, &payload.manifest).await {
                                    Ok(recv) => {
                                        let path = save_to_downloads(&recv.manifest.name, &recv.data);
                                        let _ = app_handle.emit("file-received", &serde_json::json!({
                                            "name": recv.manifest.name,
                                            "size": recv.manifest.size,
                                            "path": path,
                                        }));
                                    }
                                    Err(e) => {
                                        let _ = app_handle.emit("file-error", &e.to_string());
                                    }
                                }
                            }
                        }
                        PayloadKind::FileAck => {
                            let _ = app_handle.emit("file-ack", String::from_utf8_lossy(&body).into_owned());
                        }
                        _ => {}
                    }
                }
            }
        }
    });

    // Start clipboard auto-watch.
    start_clipboard_watch(app.clone()).await;

    Ok("sync started".into())
}

/// Start (or restart) the background clipboard watcher.
async fn start_clipboard_watch(app: tauri::AppHandle) {
    // Cancel any existing watcher.
    {
        let st = app.state::<AppState>();
        if let Some(tx) = st.watch_cancel.lock().await.take() {
            let _ = tx.send(true);
        }
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        *st.watch_cancel.lock().await = Some(cancel_tx);

        let app2 = app.clone();
        tokio::spawn(async move {
            let mut last: Option<ClipboardSnapshot> = None;
            let mut cancel_rx = cancel_rx;
            loop {
                tokio::select! {
                    _ = cancel_rx.changed() => break,
                    _ = tokio::time::sleep(std::time::Duration::from_millis(CLIPBOARD_POLL_MS)) => {}
                }

                let st = app2.state::<AppState>();
                if st.suppress.swap(false, Ordering::SeqCst) {
                    last = None;
                    continue;
                }

                let text = match arboard::Clipboard::new().and_then(|mut cb| cb.get_text()) {
                    Ok(t) => t,
                    Err(_) => continue,
                };
                let snap = ClipboardSnapshot::from_payload(&multicopy_core::clipboard::ClipboardPayload::Text(text.clone()));
                if last.as_ref() == Some(&snap) {
                    continue;
                }
                last = Some(snap.clone());

                if let Err(e) = publish_text(&st, text.clone()).await {
                    tracing::warn!("clipboard publish failed: {e}");
                }
                *st.last_sent.lock().await = Some(snap);
                let _ = app2.emit("clipboard-sent", &text);
            }
        });
    }
}

/// Write text to the local clipboard, setting the suppress flag so the watcher
/// doesn't immediately re-broadcast it.
fn write_clipboard_local(text: &str, state: &AppState) {
    state.suppress.store(true, Ordering::SeqCst);
    if let Ok(mut cb) = arboard::Clipboard::new() {
        let _ = cb.set_text(text);
    }
}

/// Publish a text envelope to all peers.
async fn publish_text(state: &AppState, text: String) -> Result<(), String> {
    let control_guard = state.control_tx.lock().await;
    let tx = control_guard.as_ref().ok_or("sync not running")?;
    let device_id = state
        .identity
        .lock()
        .await
        .as_ref()
        .map(|i| i.info.device_id.clone())
        .ok_or("no local identity")?;
    let envelope = make_envelope(&state.seq, device_id, PayloadKind::Text);
    tx.send(Control::Publish { envelope, body: text.into_bytes() })
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// Manual push of clipboard text (also used by the UI button).
#[tauri::command]
async fn send_clipboard(state: State<'_, AppState>, text: String) -> Result<(), String> {
    publish_text(state.inner(), text).await
}

/// Send a file: read from disk → chunk+encrypt+upload to R2 → announce File envelope.
#[tauri::command]
async fn send_file(path: String, state: State<'_, AppState>, app: tauri::AppHandle) -> Result<String, String> {
    let session = state.session.lock().await.clone().ok_or("not paired")?;
    let device_id = state.identity.lock().await.as_ref().map(|i| i.info.device_id.clone()).ok_or("no identity")?;
    let control = state.control_tx.lock().await.clone().ok_or("sync not running")?;

    let data = tokio::fs::read(&path).await.map_err(|e| e.to_string())?;
    let name = std::path::Path::new(&path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .to_string();

    let _ = app.emit("file-sending", &serde_json::json!({ "name": &name, "size": data.len() }));

    let r2_prefix = format!("u/guest/{device_id}/{}", ulid_like());
    let tm = TransferManager::new(COORDINATOR);
    let sent = tm
        .send(&session, data, name.clone(), "application/octet-stream".into(), r2_prefix, multicopy_core::GUEST_MAX_FILE_SIZE)
        .await
        .map_err(|e| e.to_string())?;

    // Announce the file via the sync channel.
    let payload = serde_json::to_vec(&FilePayload { manifest: sent.manifest.clone() }).map_err(|e| e.to_string())?;
    let envelope = make_envelope(&state.seq, device_id, PayloadKind::File);
    control.send(Control::Publish { envelope, body: payload }).await.map_err(|e| e.to_string())?;

    let _ = app.emit("file-sent", &serde_json::json!({ "name": name, "sha256": sent.manifest.sha256 }));
    Ok(format!("sent {} ({} bytes)", sent.manifest.name, sent.manifest.size))
}

/// Compute a stable channel id from session keys.
#[tauri::command]
async fn get_channel(state: State<'_, AppState>) -> Result<String, String> {
    let session = state.session.lock().await;
    let s = session.as_ref().ok_or("not paired")?;
    let mut h = Sha256::new();
    h.update(&s.msg_key);
    Ok(format!("{:x}", h.finalize()))
}

// ---------- helpers ----------

fn make_envelope(seq: &std::sync::atomic::AtomicU64, from: String, kind: PayloadKind) -> Envelope {
    let seq_val = seq.fetch_add(1, Ordering::SeqCst) + 1;
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    Envelope { from, seq: seq_val, ts, kind }
}

/// Decode session keys from base64 trust entry fields.
fn decode_keys(msg_b64: &str, file_b64: &str) -> Result<([u8; 32], [u8; 32]), String> {
    let mk_bytes = B64.decode(msg_b64).map_err(|e| e.to_string())?;
    let fk_bytes = B64.decode(file_b64).map_err(|e| e.to_string())?;
    let mut mk = [0u8; 32];
    let mut fk = [0u8; 32];
    mk.copy_from_slice(&mk_bytes);
    fk.copy_from_slice(&fk_bytes);
    Ok((mk, fk))
}

/// Save received file bytes to the OS Downloads directory.
fn save_to_downloads(name: &str, data: &[u8]) -> String {
    let dir = dirs_next::download_dir()
        .or_else(dirs_next::desktop_dir)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let path = dir.join(name);
    let _ = std::fs::write(&path, data);
    path.to_string_lossy().into_owned()
}

/// Generate a short unique id (poor-man's ULID for the r2 prefix).
fn ulid_like() -> String {
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("{ts:x}")
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .manage(AppState {
            identity: Mutex::new(None),
            control_tx: Mutex::new(None),
            session: Mutex::new(None),
            seq: std::sync::atomic::AtomicU64::new(0),
            last_sent: Mutex::new(None),
            suppress: AtomicBool::new(false),
            watch_cancel: Mutex::new(None),
        })
        .invoke_handler(tauri::generate_handler![
            crypto_demo,
            read_clipboard,
            pair_init,
            pair_claim,
            pair_poll,
            start_sync,
            send_clipboard,
            send_file,
            get_channel,
        ])
        .run(tauri::generate_context!())
        .expect("error while running MultiCopy desktop");
}
