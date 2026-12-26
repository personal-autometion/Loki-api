// FIZONYX Security Standards: Full Code Policy (v1)
// Handles Authentication, Instagram-style DM Messaging (Text/Images), and WebRTC Signaling

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, X-User-Pin",
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...CORS_HEADERS },
  });
}

function resolveUser(pin, env) {
  if (!pin) return null;
  if (pin === (env.LOKESH_PIN || "1122")) return "lokesh";
  if (pin === (env.VENU_PIN || "3344")) return "venu";
  return null;
}

function getPeer(user) {
  return user === "lokesh" ? "venu" : "lokesh";
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname;
    const pin = request.headers.get("X-User-Pin");
    const currentUser = resolveUser(pin, env);

    if (path === "/api/auth" && request.method === "POST") {
      try {
        const body = await request.json();
        const user = resolveUser(String(body.pin || ""), env);
        if (!user) {
          return jsonResponse({ authenticated: false, error: "Invalid PIN" }, 401);
        }
        return jsonResponse({
          authenticated: true,
          user,
          peer: getPeer(user),
        });
      } catch {
        return jsonResponse({ error: "Invalid JSON payload" }, 400);
      }
    }

    if (!currentUser) {
      return jsonResponse({ error: "Unauthorized" }, 401);
    }

    const peer = getPeer(currentUser);

    if (path === "/api/messages" && request.method === "GET") {
      const afterId = parseInt(url.searchParams.get("after") || "0", 10);
      const safeAfterId = Number.isNaN(afterId) ? 0 : afterId;

      const { results } = await env.DB.prepare(
        "SELECT id, sender, receiver, message_type, content, created_at FROM messages WHERE id > ? AND ((sender = ? AND receiver = ?) OR (sender = ? AND receiver = ?)) ORDER BY id ASC LIMIT 100"
      )
        .bind(safeAfterId, currentUser, peer, peer, currentUser)
        .all();

      return jsonResponse({ messages: results || [] });
    }

    if (path === "/api/messages" && request.method === "POST") {
      try {
        const body = await request.json();
        const messageType = body.message_type === "image" ? "image" : "text";
        const content = String(body.content || "").trim();

        if (!content) {
          return jsonResponse({ error: "Empty message content" }, 400);
        }
        if (messageType === "text" && content.length > 4000) {
          return jsonResponse({ error: "Message too long" }, 400);
        }

        const now = Date.now();
        const result = await env.DB.prepare(
          "INSERT INTO messages (sender, receiver, message_type, content, created_at) VALUES (?, ?, ?, ?, ?)"
        )
          .bind(currentUser, peer, messageType, content, now)
          .run();

        return jsonResponse({
          success: true,
          id: result.meta.last_row_id,
          sender: currentUser,
          receiver: peer,
          message_type: messageType,
          content,
          created_at: now,
        });
      } catch {
        return jsonResponse({ error: "Failed to send message" }, 400);
      }
    }

    if (path === "/api/signal" && request.method === "POST") {
      try {
        const body = await request.json();
        const signalType = String(body.signal_type || "");
        const allowedTypes = ["offer", "answer", "ice-candidate", "hangup"];
        if (!allowedTypes.includes(signalType)) {
          return jsonResponse({ error: "Invalid signal type" }, 400);
        }

        const payload = JSON.stringify(body.payload || {});
        const now = Date.now();

        await env.DB.prepare(
          "INSERT INTO signals (sender, receiver, signal_type, payload, created_at) VALUES (?, ?, ?, ?, ?)"
        )
          .bind(currentUser, peer, signalType, payload, now)
          .run();

        return jsonResponse({ success: true });
      } catch {
        return jsonResponse({ error: "Failed to send signal" }, 400);
      }
    }

    if (path === "/api/signal" && request.method === "GET") {
      const { results } = await env.DB.prepare(
        "SELECT id, sender, signal_type, payload, created_at FROM signals WHERE receiver = ? ORDER BY id ASC LIMIT 50"
      )
        .bind(currentUser)
        .all();

      if (results && results.length > 0) {
        const maxId = results[results.length - 1].id;
        await env.DB.prepare(
          "DELETE FROM signals WHERE receiver = ? AND id <= ?"
        )
          .bind(currentUser, maxId)
          .run();
      }

      return jsonResponse({
        signals: (results || []).map((row) => ({
          id: row.id,
          sender: row.sender,
          signal_type: row.signal_type,
          payload: JSON.parse(row.payload),
          created_at: row.created_at,
        })),
      });
    }

    if (path === "/api/messages/clear" && request.method === "DELETE") {
      await env.DB.prepare(
        "DELETE FROM messages WHERE (sender = ? AND receiver = ?) OR (sender = ? AND receiver = ?)"
      )
        .bind(currentUser, peer, peer, currentUser)
        .run();
      return jsonResponse({ success: true });
    }

    return jsonResponse({ error: "Route not found" }, 404);
  },
};
