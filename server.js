
const http = require("http");
const WebSocket = require("ws");

const PORT = process.env.PORT || 8080;
const WS_PATH = "/ws";

// HTTP server
const server = http.createServer((req, res) => {
  if (req.url === "/health") {
    res.writeHead(200, {
      "Content-Type": "application/json"
    });

    return res.end(JSON.stringify({
      status: "ok",
      server: "relay-server",
      websocket: "/ws",
      clients: wss.clients.size
    }));
  }

  res.writeHead(200, {
    "Content-Type": "text/plain"
  });

  res.end("Relay Server is running");
});

// WebSocket server
const wss = new WebSocket.Server({
  noServer: true,
  maxPayload: 1024 * 1024
});

// Explicit WebSocket upgrade handling
server.on("upgrade", (req, socket, head) => {
  let pathname;

  try {
    pathname = new URL(
      req.url,
      `http://${req.headers.host || "localhost"}`
    ).pathname;
  } catch (error) {
    socket.destroy();
    return;
  }

  if (pathname !== WS_PATH) {
    socket.write(
      "HTTP/1.1 404 Not Found\r\n\r\n"
    );
    socket.destroy();
    return;
  }

  wss.handleUpgrade(req, socket, head, (ws) => {
    wss.emit("connection", ws, req);
  });
});

// Client connection
wss.on("connection", (ws) => {
  console.log("WebSocket client connected");

  ws.isAlive = true;

  ws.on("pong", () => {
    ws.isAlive = true;
  });

  ws.on("message", (message, isBinary) => {
    // Broadcast to connected clients
    wss.clients.forEach((client) => {
      if (client.readyState === WebSocket.OPEN) {
        client.send(message, {
          binary: isBinary
        });
      }
    });
  });

  ws.on("close", () => {
    console.log("WebSocket client disconnected");
  });

  ws.on("error", (error) => {
    console.error("WebSocket error:", error.message);
  });
});

// Check inactive connections
const heartbeat = setInterval(() => {
  wss.clients.forEach((client) => {
    if (!client.isAlive) {
      return client.terminate();
    }

    client.isAlive = false;
    client.ping();
  });
}, 30000);

wss.on("close", () => {
  clearInterval(heartbeat);
});

// Start server
server.listen(PORT, "0.0.0.0", () => {
  console.log(`Relay Server running on port ${PORT}`);
  console.log(`WebSocket endpoint: ${WS_PATH}`);
});

// Graceful shutdown
function shutdown() {
  clearInterval(heartbeat);

  wss.clients.forEach((client) => {
    client.close(1001, "Server shutting down");
  });

  server.close(() => {
    process.exit(0);
  });

  setTimeout(() => process.exit(1), 10000).unref();
}

process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
