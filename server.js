'use strict';

/**
 * HomeLink VPN — Zero-Knowledge WebSocket Signaling & Encrypted Binary Relay
 *
 * - Never receives or stores private keys
 * - Forwards AES-256-GCM encrypted binary frames untouched
 * - Enforces pairing TTL (<= 5 min), strict ID validation, rate limiting, and heartbeat timeouts
 *
 * Binary Frame Wire Format:
 *   [1 byte frameType (0x01=data, 0x02=keepalive) | 16 bytes peerId (32 hex chars) | N bytes ciphertext]
 */

const http = require('http');
const crypto = require('crypto');
const { WebSocketServer, WebSocket } = require('ws');

const PORT = Number.parseInt(process.env.PORT || '8443', 10);
const HOST = process.env.HOST || '0.0.0.0';
const MAX_PAYLOAD_BYTES = 65536;
const MAX_PAIRING_TTL_MS = 5 * 60 * 1000;
const HEARTBEAT_INTERVAL_MS = 30 * 1000;
const MAX_CLIENTS_HARD_CAP = 15;
const OPTIONAL_SHARED_TOKEN = (process.env.RELAY_SHARED_TOKEN || '').trim();

const DEVICE_ID_RE = /^[a-f0-9]{16,64}$/;
const PAIRING_CODE_RE = /^[A-Z0-9]{8}$/;

const gateways = new Map(); // gatewayId -> { ws, gatewayName, maxClients, clients: Set<string>, registeredAt }
const clients = new Map();  // clientId  -> { ws, gatewayId, connectedAt }
const pairings = new Map(); // code      -> { gatewayId, gatewayName, publicKey, salt, lanIp, udpPort, expiresAtMs }
const ipRateLimits = new Map(); // ip -> { count, windowStart }

function checkRateLimit(ip, maxPerMinute = 30) {
  const now = Date.now();
  const entry = ipRateLimits.get(ip) || { count: 0, windowStart: now };
  if (now - entry.windowStart > 60_000) {
    entry.count = 0;
    entry.windowStart = now;
  }
  entry.count += 1;
  ipRateLimits.set(ip, entry);
  return entry.count <= maxPerMinute;
}

function safeSendJson(ws, obj) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(obj));
  }
}

function hexTo16Bytes(hex) {
  const clean = String(hex || '').replace(/[^a-fA-F0-9]/g, '').padEnd(32, '0').slice(0, 32);
  return Buffer.from(clean, 'hex');
}

function bytes16ToHex(buf, offset) {
  return buf.subarray(offset, offset + 16).toString('hex');
}

function timingSafeTokenMatch(provided, expected) {
  const a = Buffer.from(String(provided || ''), 'utf8');
  const b = Buffer.from(String(expected || ''), 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

const server = http.createServer((req, res) => {
  if (req.method === 'GET' && (req.url === '/health' || req.url === '/')) {
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({
      service: 'homelink-vpn-relay',
      status: 'ok',
      uptimeSec: Math.floor(process.uptime()),
      activeGateways: gateways.size,
      activeClients: clients.size,
      activePairingCodes: pairings.size,
      zeroKnowledge: true
    }));
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('Not Found');
});

const wss = new WebSocketServer({
  server,
  maxPayload: MAX_PAYLOAD_BYTES,
  perMessageDeflate: false // Never compress encrypted binary payloads
});

wss.on('connection', (ws, req) => {
  const remoteIp = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'unknown')
    .split(',')[0]
    .trim();

  if (!checkRateLimit(`conn:${remoteIp}`, 60)) {
    ws.close(1008, 'Rate limit exceeded');
    return;
  }

  if (OPTIONAL_SHARED_TOKEN) {
    const authHeader = req.headers['x-relay-token'] || '';
    if (!timingSafeTokenMatch(authHeader, OPTIONAL_SHARED_TOKEN)) {
      ws.close(1008, 'Unauthorized relay token');
      return;
    }
  }

  ws.isAlive = true;
  ws.role = null;
  ws.peerId = null;
  ws.boundGatewayId = null;

  ws.on('pong', () => {
    ws.isAlive = true;
  });

  ws.on('message', (data, isBinary) => {
    ws.isAlive = true;

    if (isBinary) {
      handleBinaryFrame(ws, Buffer.isBuffer(data) ? data : Buffer.from(data));
      return;
    }

    const text = data.toString('utf8');
    if (text.length > 16384) return;
    let msg;
    try {
      msg = JSON.parse(text);
    } catch {
      return;
    }
    if (!msg || typeof msg.type !== 'string') return;
    handleControlMessage(ws, remoteIp, msg);
  });

  ws.on('close', () => cleanupSocket(ws));
  ws.on('error', () => cleanupSocket(ws));
});

function handleControlMessage(ws, remoteIp, msg) {
  switch (msg.type) {
    case 'ping': {
      safeSendJson(ws, { type: 'pong', ts: Number(msg.ts) || Date.now() });
      return;
    }

    case 'register_gateway': {
      const gatewayId = String(msg.gatewayId || '').toLowerCase().trim();
      if (!DEVICE_ID_RE.test(gatewayId)) {
        safeSendJson(ws, { type: 'error', message: 'Invalid gatewayId' });
        return;
      }
      const existing = gateways.get(gatewayId);
      if (existing && existing.ws !== ws) {
        try { existing.ws.close(1000, 'Replaced by newer session'); } catch {}
      }
      const cap = Math.max(1, Math.min(MAX_CLIENTS_HARD_CAP, Number(msg.maxClients) || MAX_CLIENTS_HARD_CAP));
      ws.role = 'gateway';
      ws.peerId = gatewayId;
      gateways.set(gatewayId, {
        ws,
        gatewayName: String(msg.gatewayName || 'Home Gateway').slice(0, 40),
        maxClients: cap,
        clients: new Set(),
        registeredAt: Date.now()
      });
      safeSendJson(ws, { type: 'gateway_registered', gatewayId, maxClients: cap });
      return;
    }

    case 'publish_pairing': {
      if (ws.role !== 'gateway' || !ws.peerId) return;
      const code = String(msg.code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
      const publicKey = String(msg.publicKey || '').trim();
      const salt = String(msg.salt || '').trim();
      if (!PAIRING_CODE_RE.test(code) || !publicKey || !salt) return;
      if (publicKey.length > 512 || salt.length > 128) return;

      // Remove any older unused code issued by this gateway
      for (const [oldCode, rec] of pairings.entries()) {
        if (rec.gatewayId === ws.peerId) pairings.delete(oldCode);
      }

      const now = Date.now();
      const requestedExp = Number(msg.expiresAtMs) || (now + MAX_PAIRING_TTL_MS);
      const boundedExp = Math.min(requestedExp, now + MAX_PAIRING_TTL_MS);

      pairings.set(code, {
        gatewayId: ws.peerId,
        gatewayName: String(msg.gatewayName || 'Home Gateway').slice(0, 40),
        publicKey,
        salt,
        lanIp: String(msg.lanIp || '').slice(0, 45),
        udpPort: Math.max(1024, Math.min(65535, Number(msg.udpPort) || 51820)),
        expiresAtMs: boundedExp
      });
      safeSendJson(ws, { type: 'pairing_published', code, expiresAtMs: boundedExp });
      return;
    }

    case 'resolve_pairing': {
      if (!checkRateLimit(`pair:${remoteIp}`, 12)) {
        safeSendJson(ws, {
          type: 'pairing_resolved',
          ok: false,
          errorCode: 'DEVICE_AUTH_FAILED',
          message: 'Too many pairing lookups. Wait 60 seconds.'
        });
        return;
      }
      const code = String(msg.code || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
      const rec = pairings.get(code);
      if (!rec) {
        safeSendJson(ws, {
          type: 'pairing_resolved',
          ok: false,
          errorCode: 'PAIRING_CODE_EXPIRED',
          message: 'Pairing code not found or already expired.'
        });
        return;
      }
      if (Date.now() >= rec.expiresAtMs) {
        pairings.delete(code);
        safeSendJson(ws, {
          type: 'pairing_resolved',
          ok: false,
          errorCode: 'PAIRING_CODE_EXPIRED',
          message: 'Pairing code expired.'
        });
        return;
      }
      if (!gateways.has(rec.gatewayId)) {
        safeSendJson(ws, {
          type: 'pairing_resolved',
          ok: false,
          errorCode: 'GATEWAY_OFFLINE',
          message: 'Home Network Gateway is currently offline.'
        });
        return;
      }
      safeSendJson(ws, {
        type: 'pairing_resolved',
        ok: true,
        gatewayId: rec.gatewayId,
        gatewayName: rec.gatewayName,
        publicKey: rec.publicKey,
        salt: rec.salt,
        lanIp: rec.lanIp,
        udpPort: rec.udpPort,
        expiresAtMs: rec.expiresAtMs
      });
      return;
    }

    case 'register_client': {
      const clientId = String(msg.clientId || '').toLowerCase().trim();
      const gatewayId = String(msg.gatewayId || '').toLowerCase().trim();
      if (!DEVICE_ID_RE.test(clientId) || !DEVICE_ID_RE.test(gatewayId)) return;

      const gw = gateways.get(gatewayId);
      if (!gw) {
        safeSendJson(ws, { type: 'gateway_offline', gatewayId });
        return;
      }
      if (gw.clients.size >= gw.maxClients && !gw.clients.has(clientId)) {
        safeSendJson(ws, {
          type: 'auth_response',
          ok: false,
          errorCode: 'DEVICE_AUTH_FAILED',
          message: `Gateway is full (${gw.maxClients}/${gw.maxClients} clients).`
        });
        return;
      }

      ws.role = 'client';
      ws.peerId = clientId;
      ws.boundGatewayId = gatewayId;
      clients.set(clientId, { ws, gatewayId, connectedAt: Date.now() });
      gw.clients.add(clientId);
      return;
    }

    case 'client_auth': {
      if (ws.role !== 'client' || !ws.boundGatewayId) return;
      const gw = gateways.get(ws.boundGatewayId);
      if (!gw) {
        safeSendJson(ws, { type: 'gateway_offline', gatewayId: ws.boundGatewayId });
        return;
      }
      // Forward handshake control JSON to Gateway (Gateway performs HMAC + ECDH verification)
      safeSendJson(gw.ws, { ...msg, clientId: ws.peerId, gatewayId: ws.boundGatewayId });
      return;
    }

    case 'auth_response': {
      if (ws.role !== 'gateway') return;
      const clientId = String(msg.clientId || '').toLowerCase().trim();
      const clientRec = clients.get(clientId);
      if (!clientRec || clientRec.gatewayId !== ws.peerId) return;
      safeSendJson(clientRec.ws, msg);
      return;
    }

    case 'kick_client': {
      if (ws.role !== 'gateway') return;
      const clientId = String(msg.clientId || '').toLowerCase().trim();
      const clientRec = clients.get(clientId);
      if (!clientRec || clientRec.gatewayId !== ws.peerId) return;
      safeSendJson(clientRec.ws, {
        type: 'kicked',
        reason: String(msg.reason || 'Disconnected by gateway owner').slice(0, 120)
      });
      try { clientRec.ws.close(1000, 'kicked'); } catch {}
      clients.delete(clientId);
      gateways.get(ws.peerId)?.clients.delete(clientId);
      return;
    }
  }
}

function handleBinaryFrame(ws, buf) {
  if (buf.length < 18 || !ws.peerId) return;
  const frameType = buf[0];
  if (frameType !== 0x01 && frameType !== 0x02) return;

  const targetHex = bytes16ToHex(buf, 1);

  if (ws.role === 'client') {
    const gw = gateways.get(ws.boundGatewayId);
    if (!gw || gw.ws.readyState !== WebSocket.OPEN) return;
    // Rewrite routing header to identify the authenticated sender clientId
    const out = Buffer.from(buf);
    hexTo16Bytes(ws.peerId).copy(out, 1);
    gw.ws.send(out, { binary: true });
  } else if (ws.role === 'gateway') {
    const clientRec = clients.get(targetHex);
    if (!clientRec || clientRec.gatewayId !== ws.peerId) return;
    if (clientRec.ws.readyState !== WebSocket.OPEN) return;
    const out = Buffer.from(buf);
    hexTo16Bytes(ws.peerId).copy(out, 1);
    clientRec.ws.send(out, { binary: true });
  }
}

function cleanupSocket(ws) {
  if (ws.role === 'gateway' && ws.peerId) {
    const gw = gateways.get(ws.peerId);
    if (gw && gw.ws === ws) {
      for (const cid of gw.clients) {
        const c = clients.get(cid);
        if (c) safeSendJson(c.ws, { type: 'gateway_offline', gatewayId: ws.peerId });
      }
      gateways.delete(ws.peerId);
      for (const [code, rec] of pairings.entries()) {
        if (rec.gatewayId === ws.peerId) pairings.delete(code);
      }
    }
  } else if (ws.role === 'client' && ws.peerId) {
    const c = clients.get(ws.peerId);
    if (c && c.ws === ws) {
      clients.delete(ws.peerId);
      const gw = gateways.get(c.gatewayId);
      if (gw) {
        gw.clients.delete(ws.peerId);
        safeSendJson(gw.ws, { type: 'client_disconnected', clientId: ws.peerId });
      }
    }
  }
}

// Heartbeat & expired pairing / rate-limit janitor
const janitor = setInterval(() => {
  const now = Date.now();
  for (const ws of wss.clients) {
    if (!ws.isAlive) {
      ws.terminate();
      continue;
    }
    ws.isAlive = false;
    ws.ping();
  }
  for (const [code, rec] of pairings.entries()) {
    if (now >= rec.expiresAtMs) pairings.delete(code);
  }
  for (const [key, entry] of ipRateLimits.entries()) {
    if (now - entry.windowStart > 120_000) ipRateLimits.delete(key);
  }
}, HEARTBEAT_INTERVAL_MS);

wss.on('close', () => clearInterval(janitor));

function shutdown() {
  clearInterval(janitor);
  wss.close(() => server.close(() => process.exit(0)));
  setTimeout(() => process.exit(0), 3000).unref();
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

server.listen(PORT, HOST, () => {
  console.log(`[HomeLink Relay] Listening on ws://${HOST}:${PORT} (health: /health)`);
});
