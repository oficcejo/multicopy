// MultiCopy desktop frontend — M2.
// Talks to the Rust backend via Tauri's invoke bridge.

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
    invoke<T = unknown>(cmd: string, args?: Record<string, unknown>): Promise<T>;
    __TAURI__?: { event: { listen<T>(ev: string, cb: (e: { payload: T }) => void): Promise<void> } };
  }
}

async function invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  if (typeof window.invoke === "function") return window.invoke<T>(cmd, args);
  return Promise.reject(new Error("Tauri invoke not available outside the app shell"));
}

interface CryptoDemo { msg_ciphertext_b64: string; decrypted: string; manifest_sha256: string; parts: number; }
interface PairInit { pair_code: string; device_id: string; }
interface DeviceInfo { device_id: string; name: string; platform: string; pubkey_b64: string; }

const $ = (id: string) => document.getElementById(id)!;
const setText = (id: string, t: string) => { const e = $(id); if (e) e.textContent = t; };
const bind = (id: string, fn: () => void) => $(id)?.addEventListener("click", fn);
const val = (id: string): string => ($(id) as HTMLInputElement | HTMLTextAreaElement)?.value ?? "";

bind("runDemo", async () => {
  try {
    const r = await invoke<CryptoDemo>("crypto_demo", { text: val("demoText") });
    setText("demoOut", `解密回显: ${r.decrypted}\nSHA256: ${r.manifest_sha256}\n分片数: ${r.parts}`);
  } catch (e) { setText("demoOut", `错误: ${e}`); }
});

bind("btnInit", async () => {
  try {
    const r = await invoke<PairInit>("pair_init", { deviceName: val("deviceName") });
    setText("pairOut", `配对码: ${r.pair_code}\n让对方 60s 内输入此码加入\n本机ID: ${r.device_id}`);
  } catch (e) { setText("pairOut", `错误: ${e}`); }
});

bind("btnClaim", async () => {
  try {
    const peer = await invoke<DeviceInfo>("pair_claim", { pairCode: val("pairCode"), deviceName: val("deviceName") });
    setText("pairOut", `已配对!\n对端: ${peer.name} (${peer.platform})\nID: ${peer.device_id}`);
  } catch (e) { setText("pairOut", `错误: ${e}`); }
});

bind("btnStart", async () => {
  try {
    const channel = await invoke<string>("get_channel");
    const msg = await invoke<string>("start_sync", { channel });
    setText("syncOut", `${msg} | channel: ${channel.slice(0, 16)}…\n剪贴板自动监听已启动`);
  } catch (e) { setText("syncOut", `错误: ${e}`); }
});

bind("btnSend", async () => {
  try {
    await invoke<void>("send_clipboard", { text: val("demoText") });
    setText("syncOut", `已推送: ${val("demoText")}`);
  } catch (e) { setText("syncOut", `错误: ${e}`); }
});

bind("btnRead", async () => {
  try {
    const t = await invoke<string>("read_clipboard");
    setText("syncOut", `本机剪贴板: ${t}`);
  } catch (e) { setText("syncOut", `错误: ${e}`); }
});

bind("btnSendFile", async () => {
  try {
    const r = await invoke<string>("send_file", { path: val("filePath") });
    setText("fileOut", r);
  } catch (e) { setText("fileOut", `错误: ${e}`); }
});

// --- event listeners ---
if (window.__TAURI__?.event) {
  window.__TAURI__.event.listen<string>("sync-status", (e) => {
    setText("syncStatus", e.payload === "connected" ? "已连接 ✓" : "已断开，重连中…");
  });
  window.__TAURI__.event.listen<string>("clipboard-received", (e) => {
    setText("syncOut", `收到远端剪贴板: ${e.payload}`);
  });
  window.__TAURI__.event.listen<string>("clipboard-sent", (e) => {
    console.log("clipboard auto-sent:", e.payload);
  });
  window.__TAURI__.event.listen<string>("file-incoming", (e) => {
    setText("fileOut", `正在接收文件: ${e.payload} …`);
  });
  window.__TAURI__.event.listen<{ name: string; size: number; path: string }>("file-received", (e) => {
    const f = e.payload;
    setText("fileOut", `已接收: ${f.name} (${f.size} bytes)\n保存到: ${f.path}`);
  });
  window.__TAURI__.event.listen<{ name: string; sha256: string }>("file-sent", (e) => {
    setText("fileOut", `已发送: ${e.payload.name}\nSHA256: ${e.payload.sha256}`);
  });
  window.__TAURI__.event.listen<string>("file-error", (e) => {
    setText("fileOut", `接收错误: ${e.payload}`);
  });
}

export {};
