/**
 * RealtimeChannel — Durable Object backing the encrypted Pub/Sub channel.
 *
 * Per 规划书 §六.2/§六.3, all channel messages are end-to-end encrypted by the
 * clients (see multicopy-core `crypto`). This DO only relays opaque ciphertext
 * blobs to every connected websocket in the same channel.
 *
 * Channel id = hash of the device-circle shared key, so only paired devices
 * can compute and subscribe to the same channel. The DO never sees plaintext.
 */

export interface RealtimeEnv {}

// Tagged-union messages over the websocket (JSON, small control frames only;
// actual payload blobs are already-encrypted bytes carried as base64).
export type ServerMsg =
  | { t: "welcome"; channel: string; you: string }
  | { t: "broadcast"; from: string; data: string } // data = base64 ciphertext
  | { t: "peer"; from: string; data: string }; // directed to one connection

export type ClientMsg =
  | { t: "broadcast"; data: string } // relay to all OTHERS in channel
  | { t: "send"; to: string; data: string }; // relay to one connection id

interface Conn {
  id: string;
  ws: WebSocket;
}

export class RealtimeChannel implements DurableObject {
  state: DurableObjectState;
  conns: Map<string, Conn> = new Map();

  constructor(state: DurableObjectState, _env: RealtimeEnv) {
    this.state = state;
  }

  async fetch(req: Request): Promise<Response> {
    const pair = req.headers.get("Upgrade");
    if (pair !== "websocket") {
      return new Response("Expected Upgrade: websocket", { status: 426 });
    }

    const channel = new URL(req.url).pathname.replace(/^\//, "") || "default";
    const id = crypto.randomUUID();
    const { 0: client, 1: server } = new WebSocketPair();

    const conn: Conn = { id, ws: server };
    this.conns.set(id, conn);

    server.accept();
    this.send(server, { t: "welcome", channel, you: id });

    server.addEventListener("message", (ev) => this.onMessage(id, ev));
    server.addEventListener("close", () => this.onClose(id));
    server.addEventListener("error", () => this.onClose(id));

    return new Response(null, { status: 101, webSocket: client });
  }

  private onMessage(senderId: string, ev: MessageEvent) {
    let msg: ClientMsg;
    try {
      msg = JSON.parse(ev.data as string);
    } catch {
      return; // ignore malformed
    }
    if (msg.t === "broadcast") {
      // Relay to everyone EXCEPT the sender.
      for (const [cid, c] of this.conns) {
        if (cid !== senderId) this.send(c.ws, { t: "broadcast", from: senderId, data: msg.data });
      }
    } else if (msg.t === "send") {
      const target = this.conns.get(msg.to);
      if (target) this.send(target.ws, { t: "peer", from: senderId, data: msg.data });
    }
  }

  private onClose(id: string) {
    this.conns.delete(id);
  }

  private send(ws: WebSocket, msg: ServerMsg) {
    try {
      ws.send(JSON.stringify(msg));
    } catch {
      // socket may be closing; ignore
    }
  }
}
