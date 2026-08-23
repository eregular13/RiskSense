import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixture = JSON.parse(
  fs.readFileSync(path.join(__dirname, "../fixtures/security-onion/events.json"), "utf8"),
);
const PORT = Number(process.env.PORT || 8443);
const CLIENT_ID = process.env.SO_MOCK_CLIENT_ID || "senseready";
const CLIENT_SECRET = process.env.SO_MOCK_CLIENT_SECRET || "lab-secret";

function json(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

function unauthorized(res) {
  json(res, 401, { error: "invalid_client" });
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
  });
}

const tokens = new Map();

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${req.headers.host}`);

  if (req.method === "POST" && url.pathname === "/oauth2/token") {
    const header = req.headers.authorization || "";
    const expected = `Basic ${Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString("base64")}`;
    if (header !== expected) return unauthorized(res);
    const token = `mock_${crypto.randomUUID()}`;
    tokens.set(token, Date.now() + 60 * 60 * 1000);
    return json(res, 200, { access_token: token, expires_in: 3600, token_type: "bearer" });
  }

  const auth = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!tokens.has(auth) || tokens.get(auth) < Date.now()) return unauthorized(res);

  if (req.method === "GET" && url.pathname === "/connect/info") {
    return json(res, 200, {
      product: "Security Onion mock",
      version: "lab",
      mock: true,
      capabilities: ["events/read", "detections/read", "playbooks/read"],
    });
  }

  if (url.pathname === "/connect/events") {
    await readBody(req);
    return json(res, 200, fixture);
  }

  json(res, 404, { error: "not_found" });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`SenseReady mock Security Onion listening on ${PORT}`);
});
