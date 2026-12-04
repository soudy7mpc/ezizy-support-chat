import express from "express";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const app = express();
const PORT = process.env.PORT || 3000;
const APP_SECRET = process.env.EZIZY_APP_SECRET || "";
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, "data.json");
const ADMIN_KEY = process.env.ADMIN_KEY || "";

function loadData() {
  try { return JSON.parse(fs.readFileSync(DATA_FILE, "utf8")); }
  catch { return { installs: {}, chats: {} }; }
}
function saveData(data) { fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2)); }

function verifyLaunch(query) {
  if (!APP_SECRET) {
    // Demo mode: allow launch when secret is not configured (set EZIZY_APP_SECRET in production)
    if (query.shop) return { ok: true, insecure: true };
    return { ok: false, reason: "missing_secret" };
  }
  const { hmac, ...rest } = query;
  if (!hmac || !rest.timestamp || !rest.shop) return { ok: false, reason: "missing_params" };
  const ts = Number(rest.timestamp);
  if (!Number.isFinite(ts) || Math.abs(Date.now() / 1000 - ts) > 300) return { ok: false, reason: "stale_timestamp" };
  const msg = Object.keys(rest).sort().map(k => `${encodeURIComponent(k)}=${encodeURIComponent(rest[k])}`).join("&");
  const expected = crypto.createHmac("sha256", APP_SECRET).update(msg).digest("hex");
  const a = Buffer.from(String(hmac), "utf8"), b = Buffer.from(expected, "utf8");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return { ok: false, reason: "bad_hmac" };
  return { ok: true };
}

app.use(express.json());
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Accept");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});
app.use(express.static(path.join(__dirname, "public")));

app.get("/launch", (req, res) => {
  const v = verifyLaunch(req.query);
  if (!v.ok) return res.status(401).send(`Launch verification failed: ${v.reason}`);
  const params = new URLSearchParams();
  for (const k of ["shop", "store_id", "timestamp", "user_id"]) if (req.query[k]) params.set(k, String(req.query[k]));
  params.set("hmac", String(req.query.hmac));
  res.redirect(`/?${params.toString()}`);
});

// Widget APIs (public, per shop)
app.get("/api/widget/config", (req, res) => {
  const shop = String(req.query.shop || "");
  const data = loadData();
  const cfg = data.installs[shop]?.config || { storeName: shop, welcome: "أهلاً! كيف نقدر نساعدك؟", accent: "#1877f2", available: true, offlineMessage: "الدردشة غير متاحة حالياً. اترك رسالتك وسنرد عليك لاحقاً." };
  if (cfg.available === undefined) cfg.available = true;
  if (!cfg.offlineMessage) cfg.offlineMessage = "الدردشة غير متاحة حالياً. اترك رسالتك وسنرد عليك لاحقاً.";
  res.json({ ok: true, config: cfg });
});

app.post("/api/widget/messages", (req, res) => {
  const { shop, visitorId, name, message } = req.body || {};
  if (!shop || !visitorId || !message) return res.status(400).json({ error: "missing_fields" });
  const data = loadData();
  const cfg = data.installs[shop]?.config || {};
  if (cfg.available === false) return res.status(403).json({ error: "chat_unavailable", message: cfg.offlineMessage || "الدردشة غير متاحة حالياً." });
  data.chats[shop] = data.chats[shop] || {};
  data.chats[shop][visitorId] = data.chats[shop][visitorId] || { visitorId, name: name || "زائر", created_at: new Date().toISOString(), messages: [] };
  if (name) data.chats[shop][visitorId].name = name;
  const msg = { id: crypto.randomUUID(), from: "visitor", text: String(message).slice(0, 2000), at: new Date().toISOString() };
  data.chats[shop][visitorId].messages.push(msg);
  data.chats[shop][visitorId].updated_at = msg.at;
  saveData(data);
  res.json({ ok: true, message: msg });
});

app.get("/api/widget/messages", (req, res) => {
  const shop = String(req.query.shop || "");
  const visitorId = String(req.query.visitorId || "");
  if (!shop || !visitorId) return res.status(400).json({ error: "missing_fields" });
  const data = loadData();
  const chat = data.chats?.[shop]?.[visitorId];
  res.json({ ok: true, messages: chat?.messages || [] });
});

// Merchant dashboard APIs (launch-verified)
app.get("/api/chats", (req, res) => {
  const v = verifyLaunch(req.query);
  if (!v.ok) return res.status(401).json({ error: v.reason });
  const shop = String(req.query.shop || "");
  const data = loadData();
  const chats = Object.values(data.chats[shop] || {}).sort((a,b)=>String(b.updated_at||b.created_at).localeCompare(String(a.updated_at||a.created_at)));
  res.json({ ok: true, chats });
});

app.post("/api/chats/reply", (req, res) => {
  const v = verifyLaunch(req.query);
  if (!v.ok) return res.status(401).json({ error: v.reason });
  const shop = String(req.query.shop || "");
  const { visitorId, message } = req.body || {};
  if (!visitorId || !message) return res.status(400).json({ error: "missing_fields" });
  const data = loadData();
  const chat = data.chats?.[shop]?.[visitorId];
  if (!chat) return res.status(404).json({ error: "chat_not_found" });
  const msg = { id: crypto.randomUUID(), from: "merchant", text: String(message).slice(0, 2000), at: new Date().toISOString() };
  chat.messages.push(msg);
  chat.updated_at = msg.at;
  saveData(data);
  res.json({ ok: true, message: msg });
});

app.get("/api/config", (req, res) => {
  const v = verifyLaunch(req.query);
  if (!v.ok) return res.status(401).json({ error: v.reason });
  const shop = String(req.query.shop || "");
  const data = loadData();
  const cfg = data.installs[shop]?.config || { storeName: shop, welcome: "أهلاً! كيف نقدر نساعدك؟", accent: "#1877f2", available: true, offlineMessage: "الدردشة غير متاحة حالياً. اترك رسالتك وسنرد عليك لاحقاً." };
  if (cfg.available === undefined) cfg.available = true;
  res.json({ ok: true, config: cfg });
});

app.post("/api/config", (req, res) => {
  const v = verifyLaunch(req.query);
  if (!v.ok) return res.status(401).json({ error: v.reason });
  const shop = String(req.query.shop || "");
  const { welcome, accent, storeName, available, offlineMessage } = req.body || {};
  const data = loadData();
  data.installs[shop] = data.installs[shop] || {};
  const prev = data.installs[shop].config || {};
  data.installs[shop].config = {
    storeName: String(storeName ?? prev.storeName ?? shop).slice(0, 80),
    welcome: String(welcome ?? prev.welcome ?? "أهلاً! كيف نقدر نساعدك؟").slice(0, 200),
    accent: /^#[0-9a-fA-F]{6}$/.test(accent || prev.accent || "") ? (accent || prev.accent) : "#1877f2",
    available: typeof available === "boolean" ? available : (prev.available !== false),
    offlineMessage: String(offlineMessage ?? prev.offlineMessage ?? "الدردشة غير متاحة حالياً. اترك رسالتك وسنرد عليك لاحقاً.").slice(0, 200)
  };
  saveData(data);
  res.json({ ok: true, config: data.installs[shop].config });
});

app.get("/healthz", (_req, res) => res.json({ ok: true }));
app.listen(PORT, () => console.log(`ezizy-support-chat listening on ${PORT}`));
