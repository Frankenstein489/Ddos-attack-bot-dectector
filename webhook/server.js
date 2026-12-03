// SIMULATED firewall: records requested rules in memory. It changes nothing on your system.
const http = require("node:http");
const net = require("node:net");

const PORT = Number(process.env.PORT || 4000);
const TOKEN = process.env.WEBHOOK_TOKEN || "";
const TTL_MS = 10 * 60 * 1000;
const rules = new Map();

function reply(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(body));
}

function activeRules() {
  const now = Date.now();
  for (const [ip, rule] of rules) if (rule.expiresAt <= now) rules.delete(ip);
  return [...rules.values()];
}

const server = http.createServer((req, res) => {
  if (TOKEN && req.headers.authorization !== `Bearer ${TOKEN}`) {
    return reply(res, 401, { error: "unauthorized" });
  }
  if (req.method === "GET" && req.url === "/rules") return reply(res, 200, activeRules());
  if (req.method !== "POST" || req.url !== "/mitigate") return reply(res, 404, { error: "not found" });

  let body = "";
  req.on("data", (chunk) => {
    body += chunk;
    if (body.length > 10_000) req.destroy();
  });
  req.on("end", () => {
    let alert;
    try {
      alert = JSON.parse(body);
    } catch {
      return reply(res, 400, { error: "invalid JSON" });
    }
    if (!alert || !net.isIP(String(alert.src_ip)) || !["block", "rate_limit"].includes(alert.action)) {
      return reply(res, 400, { error: "need a valid src_ip and action" });
    }
    const existing = rules.get(alert.src_ip);
    // A block is never downgraded to a rate limit while it is active.
    const action = existing?.action === "block" && existing.expiresAt > Date.now() ? "block" : alert.action;
    const rule = { src_ip: alert.src_ip, action, expiresAt: Date.now() + TTL_MS, simulated: true };
    rules.set(alert.src_ip, rule);
    console.log(`[SIMULATED] ${action} ${alert.src_ip} (${String(alert.attack_type).slice(0, 40)})`);
    reply(res, 200, rule);
  });
});

server.listen(PORT, "127.0.0.1", () => console.log(`Simulated firewall on http://127.0.0.1:${PORT}`));
