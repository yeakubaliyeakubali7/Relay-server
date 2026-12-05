const http = require("http");
const crypto = require("crypto");
const { WebSocketServer } = require("ws");

const PORT = process.env.PORT || 10000;

const server = http.createServer((req, res) => {
  if (req.url === "/health" && req.method === "GET") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        status: "ok",
        service: "relay-server",
        timestamp: Date.now(),
      })
    );
    return;
  }

  res.writeHead(404, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ error: "Not found" }));
});

const wss = new WebSocketServer({ noServer: true });

server.on("upgrade", (req, socket, head) => {
  const pathname = (req.url || "").split("?")[0];

  if (pathname !== "/ws") {
    socket.destroy();
    return;
  }

  wss.handleUpgrade(req, socket, head, (ws) => {
    wss.emit("connection", ws, req);
  });
});

wss.on("connection", (ws) => {
  const challenge = crypto.randomBytes(16).toString("hex");
  let verified = false;

  // কানেক্ট হওয়ার সাথে সাথে Relay challenge পাঠানো হচ্ছে
  ws.send(
    JSON.stringify({
      type: "challenge",
      challenge,
    })
  );

  ws.on("message", (rawData) => {
    let msg;
    try {
      msg = JSON.parse(rawData.toString());
    } catch {
      ws.send(JSON.stringify({ type: "error", message: "Invalid JSON" }));
      return;
    }

    if (msg.type === "challenge_response") {
      if (msg.challenge === challenge) {
        verified = true;
        ws.send(
          JSON.stringify({
            type: "challenge_ok",
            status: "authenticated",
          })
        );
      } else {
        ws.send(
          JSON.stringify({
            type: "challenge_failed",
            message: "Challenge mismatch",
          })
        );
        ws.close(4001, "Challenge failed");
      }
      return;
    }

    if (!verified) {
      ws.send(
        JSON.stringify({
          type: "error",
          message: "Complete relay challenge first",
        })
      );
      return;
    }

    // ভেরিফাইড ক্লায়েন্টের পরবর্তী মেসেজ হ্যান্ডলিং
    ws.send(
      JSON.stringify({
        type: "ack",
        received: msg.type || "message",
      })
    );
  });
});

server.listen(PORT, () => {
  console.log(`Relay server running on port ${PORT}`);
});
