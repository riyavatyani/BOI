/**
 * WebSocket manager for real-time analysis status updates.
 * Clients subscribe by sending: { "subscribe": "<apkId>" }
 */

class WsManager {
  constructor() {
    this.wss = null;
    this.clients = new Map(); // apkId -> Set<WebSocket>
  }

  init(wss) {
    this.wss = wss;

    wss.on('connection', (ws) => {
      ws._subscriptions = new Set();

      ws.on('message', (data) => {
        try {
          const msg = JSON.parse(data.toString());
          if (msg.subscribe) {
            ws._subscriptions.add(msg.subscribe);
            if (!this.clients.has(msg.subscribe)) {
              this.clients.set(msg.subscribe, new Set());
            }
            this.clients.get(msg.subscribe).add(ws);
            ws.send(JSON.stringify({ event: 'subscribed', apkId: msg.subscribe }));
          }
        } catch (_) {
          // ignore malformed messages
        }
      });

      ws.on('close', () => {
        for (const apkId of ws._subscriptions) {
          const set = this.clients.get(apkId);
          if (set) {
            set.delete(ws);
            if (set.size === 0) this.clients.delete(apkId);
          }
        }
      });

      ws.send(JSON.stringify({ event: 'connected', message: 'CyberShield WS ready' }));
    });

    console.log('✅ WebSocket manager initialized');
  }

  broadcast(apkId, payload) {
    const subscribers = this.clients.get(apkId);
    if (!subscribers || subscribers.size === 0) return;

    const message = JSON.stringify({ ...payload, apkId, timestamp: new Date().toISOString() });
    for (const ws of subscribers) {
      if (ws.readyState === 1 /* OPEN */) {
        ws.send(message);
      }
    }
  }
}

const wsManager = new WsManager();
module.exports = { wsManager };