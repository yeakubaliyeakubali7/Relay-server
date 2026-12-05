
const express = require("express");
const http = require("http");
const WebSocket = require("ws");
const crypto = require("crypto");

const app = express();
const server = http.createServer(app);

const PORT = process.env.PORT || 3000;
const WS_PATH = "/ws";

// Store connected devices
const devices = new Map();

app.get("/", (req, res) => {
  res.status(200).send("Remote WiFi Connect Relay Server Running");
});

app.get("/health", (req, res) => {
  res.json({
    status: "online",
    connectedDevices: devices.size,
    uptime: process.uptime()
  });
});

const wss = new WebSocket.Server({
  server,
  path: WS_PATH,
  maxPayload: 1024 * 1024
});

wss.on("connection", (ws, req) => {
  const connectionId = crypto.randomUUID();

  ws.id = connectionId;
  ws.deviceId = null;
  ws.isAlive = true;

  console.log("New connection:", connectionId);

  ws.on("pong", () => {
    ws.isAlive = true;
  });

  ws.on("message", (rawData) => {
    try {
      const message = JSON.parse(rawData.toString());

      // Register device
      if (message.type === "register") {
        const deviceId = String(message.deviceId || "").trim();

        if (!deviceId || deviceId.length > 128) {
          ws.send(JSON.stringify({
            type: "error",
            message: "Invalid device ID"
          }));
          return;
        }

        ws.deviceId = deviceId;

        if (!devices.has(deviceId)) {
          devices.set(deviceId, new Set());
        }

        devices.get(deviceId).add(ws);

        ws.send(JSON.stringify({
          type: "registered",
          deviceId,
          connectionId
        }));

        console.log("Device registered:", deviceId);
        return;
      }

      // Forward messages
      if (message.type === "relay") {
        if (!ws.deviceId) {
          ws.send(JSON.stringify({
            type: "error",
            message: "Register device first"
          }));
          return;
        }

        const targetId = String(message.targetId || "");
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
          data: message.data
        });

        let delivered = 0;

        for (const target of targets) {
          if (target !== ws && target.readyState === WebSocket.OPEN) {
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

      // Keep alive
      if (message.type === "ping") {
        ws.send(JSON.stringify({ type: "pong" }));
      }

    } catch (error) {
      console.error("Message error:", error.message);

      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({
          type: "error",
          message: "Invalid message format"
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

    console.log("Disconnected:", connectionId);
  });

  ws.on("error", (error) => {
    console.error("WebSocket error:", error.message);
  });
});

// Heartbeat
const heartbeat = setInterval(() => {
  wss.clients.forEach((ws) => {
    if (!ws.isAlive) {
      ws.terminate();
      return;
    }

    ws.isAlive = false;
    ws.ping();
  });
}, 30000);

server.listen(PORT, "0.0.0.0", () => {
  console.log(`Relay server running on port ${PORT}`);
  console.log(`WebSocket endpoint: /ws`);
});

server.on("close", () => {
  clearInterval(heartbeat);
});

process.on("SIGTERM", () => {
  console.log("Server shutting down...");
  server.close();
});

process.on("SIGINT", () => {
  console.log("Server shutting down...");
  server.close();
});
