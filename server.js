const express = require("express");
const http = require("http");
const WebSocket = require("ws");
const crypto = require("crypto");

const app = express();
const server = http.createServer(app);

const PORT = process.env.PORT || 3000;
const devices = new Map();

app.get("/", (req, res) => {
  res.json({
    status: "ok",
    service: "Remote WiFi Connect Relay Server"
  });
});

// Health check - App compatibility
app.get("/health", (req, res) => {
  res.status(200).json({
    status: "ok",
    service: "relay-server",
    connectedDevices: devices.size,
    uptime: process.uptime()
  });
});

const wss = new WebSocket.Server({
  server,
  path: "/ws",
  maxPayload: 1024 * 1024
});

wss.on("connection", (ws) => {
  ws.id = crypto.randomUUID();
  ws.deviceId = null;
  ws.isAlive = true;

  console.log("WebSocket connected:", ws.id);

  ws.on("pong", () => {
    ws.isAlive = true;
  });

  ws.on("message", (raw) => {
    try {
      const msg = JSON.parse(raw.toString());

      if (msg.type === "register") {
        const deviceId = String(msg.deviceId || "").trim();

        if (!deviceId || deviceId.length > 128) {
          ws.send(JSON.stringify({
            type: "error",
            message: "Invalid device ID"
          }));
          return;
        }

        if (ws.deviceId) {
          const old = devices.get(ws.deviceId);
          old?.delete(ws);
          if (old?.size === 0) devices.delete(ws.deviceId);
        }

        ws.deviceId = deviceId;

        if (!devices.has(deviceId)) {
          devices.set(deviceId, new Set());
        }

        devices.get(deviceId).add(ws);

        ws.send(JSON.stringify({
          type: "registered",
          status: "ok",
          deviceId
        }));

        return;
      }

      if (msg.type === "relay") {
        if (!ws.deviceId) {
          ws.send(JSON.stringify({
            type: "error",
            message: "Register first"
          }));
          return;
        }

        const targetId = String(msg.targetId || "");
        const targets = devices.get(targetId);

        if (!targets || targets.size === 0) {
          ws.send(JSON.stringify({
            type: "error",
            message: "Target device offline"
          }));
          return;
        }

        const payload = JSON.stringify({
          type: "relay",
          from: ws.deviceId,
          data: msg.data
        });

        let delivered = 0;

        for (const target of targets) {
          if (
            target !== ws &&
            target.readyState === WebSocket.OPEN
          ) {
            target.send(payload);
            delivered++;
          }
        }

        ws.send(JSON.stringify({
          type: "relay_status",
          delivered
        }));

        return;
      }

      if (msg.type === "ping") {
        ws.send(JSON.stringify({ type: "pong" }));
      }

    } catch (error) {
      console.error("Message error:", error.message);

      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({
          type: "error",
          message: "Invalid JSON"
        }));
      }
    }
  });

  ws.on("close", () => {
    if (ws.deviceId && devices.has(ws.deviceId)) {
      const connections = devices.get(ws.deviceId);
      connections.delete(ws);

      if (connections.size === 0) {
        devices.delete(ws.deviceId);
      }
    }

    console.log("Disconnected:", ws.id);
  });

  ws.on("error", (error) => {
    console.error("WebSocket error:", error.message);
  });
});

// WebSocket heartbeat
const heartbeat = setInterval(() => {
  wss.clients.forEach((ws) => {
    if (!ws.isAlive) {
      return ws.terminate();
    }

    ws.isAlive = false;
    ws.ping();
  });
}, 30000);

server.listen(PORT, "0.0.0.0", () => {
  console.log("Relay Server Started");
  console.log("Port:", PORT);
  console.log("WebSocket: /ws");
  console.log("Health: /health");
});

function shutdown() {
  clearInterval(heartbeat);
  wss.close();
  server.close(() => process.exit(0));
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
