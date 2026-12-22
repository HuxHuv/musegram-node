"use strict";
// gram-multi: multi-user (small-circle) skeleton.
// Identity: OAuth providers configured in the admin console (DB);
// the legacy OAUTH_* env config is only a one-time seed into the DB.
// Dev mode: when OAUTH_CLIENT_SECRET is unset (and not production), a
// dev login with fixed test users is offered for local acceptance.
const http = require("http");
const fs = require("fs");
const path = require("path");
// Minimal .env loader (Pterodactyl-style hosts with no env injection):
// KEY=VALUE lines beside index.js, existing env wins, never logged.
try {
  const envFile = [".env", "env.txt"].map((f) => path.join(__dirname, f))
    .find((f) => fs.existsSync(f));
  for (const line of fs.readFileSync(envFile, "utf8").split(/\r?\n/)) {
    const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
    if (m && process.env[m[1]] === undefined)
      process.env[m[1]] = m[2].replace(/^["']|["']$/g, "");
  }
} catch {}
const crypto = require("crypto");
const { openDb } = require("./lib/db");
const { encryptForUser, signCookie, verifyCookie } = require("./lib/crypto");
const { createTelegram } = require("./lib/telegram");
const { createPlatform } = require("./lib/platform");
const { createAdmin } = require("./lib/admin");
const { createNodes } = require("./lib/nodes");
const { createNodeClient, collectLocalHealth } = require("./lib/node-client");
const { createAccount } = require("./lib/account");
const { createBot } = require("./lib/bot");
const { createLeader, holderForNode } = require("./lib/leader");
const { createUserSettings } = require("./lib/user-settings");
const { createBackup } = require("./lib/backup");
const { adImageFile } = require("./lib/ad-images");
const APP_VERSION = "v0.4.0-multi";
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, "data");

const PORT = process.env.PORT || process.env.SERVER_PORT || 27136;
// One-time OAuth seed from env (see platform.seedEnvAuthProvider):
// copied into auth_providers on first boot, then editable/deletable in
// the admin console and never read from env again. Env defaults
// only fill the seed when a secret is present (existing deployments
// set just OAUTH_CLIENT_SECRET); they are not a runtime fallback.
const OAUTH_SEED = {
  name: process.env.OAUTH_PROVIDER_NAME || "",
  issuer: (process.env.OAUTH_ISSUER || "").replace(/\/$/, ""),
  client_id: process.env.OAUTH_CLIENT_ID || "",
  client_secret: process.env.OAUTH_CLIENT_SECRET || "",
};
const SERVER_NAME = process.env.SERVER_NAME || "local-dev";
const PROD = process.env.NODE_ENV === "production";
const DEV_LOGIN = !PROD && (!OAUTH_SEED.client_secret || process.env.DEV_LOGIN === "1");
const DEV_USERS = [
  { id: 9001, username: "alice-dev", nickname: "Alice (dev)" },
  { id: 9002, username: "bob-dev", nickname: "Bob (dev)" },
];

const db = openDb();
const pendingStates = new Map(); // oauth state -> {exp, redirectUri, providerId, linkUserId?}
const IS_PAIRED_NODE = !!process.env.MAIN_URL;
const DB_BACKEND = process.env.DB_BACKEND || "local";
// Full node = serves every API itself against the shared data: the main
// node (no MAIN_URL) always is one, and so is a paired node with
// DB_BACKEND=d1 (MAIN_URL then only drives pairing heartbeat). Only a
// paired node WITHOUT D1 is a legacy carrier limited to accounts main
// hands it. Singleton background work (bot/USDT/scheduled/health/
// takeover sweep) runs on the leader-lease holder among full nodes.
const IS_FULL_NODE = !IS_PAIRED_NODE || DB_BACKEND === "d1";
const NODE_NAME = process.env.NODE_NAME || SERVER_NAME;
const NODE_REGION = process.env.NODE_REGION || "";
const NODE_ADDRESS = process.env.NODE_ADDRESS || "";
// This instance's carrier id: 0 = main, >0 = paired server_nodes.id,
// null = paired but not registered yet (owns nothing until paired).
function selfNodeId() {
  if (!IS_PAIRED_NODE) return 0;
  return nodeClient && nodeClient.state ? nodeClient.state.node_id : null;
}

function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { "Content-Type": "application/json; charset=utf-8" });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve) => {
    let data = "", size = 0;
    req.on("data", (c) => { size += c.length; if (size <= 30 * 1024 * 1024) data += c; });
    req.on("end", () => { try { resolve(JSON.parse(data || "{}")); } catch { resolve({}); } });
    req.on("error", () => resolve({}));
  });
}
function currentUser(req) {
  const cookie = (req.headers.cookie || "").split(";").map((s) => s.trim())
    .find((s) => s.startsWith("gram_session="));
  if (!cookie) return null;
  return verifyCookie(decodeURIComponent(cookie.slice("gram_session=".length)));
}
// Persistent cookie (Max-Age), not a session cookie: iOS PWA drops
// session cookies when the app is closed, which logged users out on
// every reopen even though the signed token itself lasts 30 days.
const SESSION_MAX_AGE = 30 * 24 * 3600; // seconds
function setSessionCookie(res, user) {
  const value = signCookie({ ...user, exp: Date.now() + SESSION_MAX_AGE * 1000 });
  res.setHeader("Set-Cookie",
    `gram_session=${encodeURIComponent(value)}; Path=/; Max-Age=${SESSION_MAX_AGE}; HttpOnly; SameSite=Lax${PROD ? "; Secure" : ""}`);
}
const baseUrlOf = (req) => {
  const host = req.headers["x-forwarded-host"] || req.headers.host || "";
  const proto = req.headers["x-forwarded-proto"] || (host.startsWith("localhost") ? "http" : "https");
  return host ? `${proto}://${host}` : `http://localhost:${PORT}`;
};
// Light per-IP throttle for credential endpoints.
const authHits = new Map();
const clientIp = (req) =>
  String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() ||
  (req.socket && req.socket.remoteAddress) || "unknown";
function authThrottled(req, bucket = "auth", limit = 30) {
  const key = bucket + ":" + clientIp(req);
  const now = Date.now();
  const hits = (authHits.get(key) || []).filter((t) => now - t < 10 * 60 * 1000);
  hits.push(now);
  authHits.set(key, hits);
  return hits.length > limit;
}
// Platform/telegram/admin are created after db.ready (D1 replica load);
// local mode resolves immediately. Handlers only run after listen().
let platform, tg, nodes, admin, nodeClient, account, bot, leader, userSettings, backup;
const ensureProfile = (...a) => platform.ensureProfile(...a);
// Local deep-health snapshot, cached briefly: carriers() consults
// self health on allocation paths and statfs/TG-stats per call
// would be wasteful. Deep ping / heartbeat collect fresh instead.
let localHealthCache = { at: 0, value: null };
function cachedLocalHealth() {
  if (Date.now() - localHealthCache.at > 10000 || !localHealthCache.value)
    localHealthCache = { at: Date.now(),
      value: collectLocalHealth({ db, tg, dataDir: DATA_DIR,
                                  version: APP_VERSION }) };
  return localHealthCache.value;
}

// Auth provider resolution: enabled DB providers only (admin console
// is the source of truth; env was a one-time seed). Edits take effect
// on the next request, no restart.
function resolveProvider(id) {
  const rows = platform.authProviders(true);
  const row = id ? rows.find((r) => r.id === Number(id)) : rows[0];
  if (!row) return null;
  return { id: row.id, name: row.name, issuer: row.issuer.replace(/\/$/, ""),
           client_id: row.client_id, client_secret: platform.providerSecret(row) };
}
const escapeHtml = (t) => String(t).replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
// Generic per-user CRUD with ownership enforcement. `secret` fields are
// encrypted on write and never returned; `mask` fields return presence only.
const RESOURCES = {
  "tg-accounts": {
    table: "tg_accounts",
    fields: ["tg_user_id", "nickname"],
    secret: { session: "session_cipher" },
    view: (r) => ({ id: r.id, tg_user_id: r.tg_user_id, nickname: r.nickname,
                    phone: r.phone || "", username: r.username || "",
                    has_session: !!r.session_cipher,
                    owner_server: r.owner_server, owner_node_id: r.owner_node_id ?? null, heartbeat_at: r.heartbeat_at, created_at: r.created_at }),
  },
};

async function handleApi(req, res, url, user, preBody) {
  const parts = url.pathname.split("/").filter(Boolean); // ["api", ...]
  if (parts[1] === "me" && req.method === "GET") {
    ensureProfile(user.id, user);
    const perms = platform.permissionsFor(user.id);
    return sendJson(res, 200, { user, profile: { ai_enabled: perms.ai_enabled,
      quota: perms.max_tg_accounts, permissions: perms } });
  }
  if (parts[1] === "profile" && req.method === "PATCH") {
    // Permissions are admin-managed (groups/overrides); users cannot self-grant.
    const perms = platform.permissionsFor(user.id);
    return sendJson(res, 200, { ai_enabled: perms.ai_enabled, quota: perms.max_tg_accounts, permissions: perms });
  }
  if (parts[1] === "heartbeat" && req.method === "POST") {
    // Server-pool reservation: claim only UNASSIGNED accounts for the
    // serving node. Assigned accounts keep their owner — node choice
    // (login-page pick / account-management switch) must not be undone
    // by whichever node happens to serve a heartbeat.
    db.run(`UPDATE tg_accounts SET
            owner_server = CASE WHEN owner_node_id IS NULL THEN ? ELSE owner_server END,
            owner_node_id = COALESCE(owner_node_id, ?),
            heartbeat_at = datetime('now') WHERE user_id = ?`,
      [SERVER_NAME, selfNodeId(), user.id]);
    return sendJson(res, 200, { ok: true, server: SERVER_NAME });
  }
  const spec = RESOURCES[parts[1]];
  if (!spec) return sendJson(res, 404, { error: "not found" });
  const id = parts[2] ? Number(parts[2]) : null;

  if (req.method === "GET" && !id) {
    const rows = db.query(`SELECT * FROM ${spec.table} WHERE user_id = ? ORDER BY id`, [user.id]);
    return sendJson(res, 200, rows.map(spec.view));
  }
  if (req.method === "POST" && !id) {
    const body = preBody || {};
    if (spec.table === "tg_accounts") {
      const n = db.query("SELECT COUNT(*) AS n FROM tg_accounts WHERE user_id = ?", [user.id])[0].n;
      const max = platform.permissionsFor(user.id).max_tg_accounts;
      if (n >= max)
        return sendJson(res, 403, { error: `已达账号上限（${max} 个），请先退出一个账号再添加` });
    }
    const cols = ["user_id"], vals = [user.id];
    if (spec.table === "tg_accounts") {
      // Node pick (节点选择): explicit node_id validated (online + VIP
      // group gate); auto = serving node when usable, else least-
      // loaded usable carrier (never a VIP node without permission).
      let nodeId;
      try {
        const groupId = platform.permissionsFor(user.id).group_id;
        if (body.node_id != null && body.node_id !== "")
          nodeId = nodes.validateNodeChoice(groupId, body.node_id).id;
        else if (selfNodeId() != null && nodes.canUseNode(groupId, selfNodeId()))
          nodeId = selfNodeId();
        else {
          const auto = nodes.pickAutoNode(groupId);
          if (!auto) return sendJson(res, 503, { error: "暂无可用节点，请联系管理员" });
          nodeId = auto.id;
        }
      } catch (e) { return sendJson(res, e.status || 400, { error: e.message }); }
      cols.push("owner_node_id", "owner_server");
      vals.push(nodeId, nodeId === 0 ? "main" : `node:${nodeId}`);
    }
    for (const f of spec.fields) { cols.push(f); vals.push(String(body[f] ?? "")); }
    for (const [input, col] of Object.entries(spec.secret)) {
      cols.push(col);
      vals.push(body[input] ? encryptForUser(user.id, body[input]) : "");
    }
    const r = db.run(`INSERT INTO ${spec.table} (${cols.join(",")}) VALUES (${cols.map(() => "?").join(",")})`, vals);
    const row = db.query(`SELECT * FROM ${spec.table} WHERE id = ? AND user_id = ?`, [r.lastInsertRowid, user.id])[0];
    return sendJson(res, 201, spec.view(row));
  }
  if (id && (req.method === "GET" || req.method === "DELETE")) {
    // Ownership check: another user's row is indistinguishable from missing.
    const row = db.query(`SELECT * FROM ${spec.table} WHERE id = ? AND user_id = ?`, [id, user.id])[0];
    if (!row) return sendJson(res, 404, { error: "not found" });
    if (req.method === "DELETE") {
      if (spec.table === "tg_accounts") {
        await tg.onAccountDeleted(user.id, id);
        if (backup) { try { backup.purgeAccount(user.id, id); } catch {} }
      }
      db.run(`DELETE FROM ${spec.table} WHERE id = ? AND user_id = ?`, [id, user.id]);
    }
    return sendJson(res, 200, req.method === "DELETE" ? { ok: true } : spec.view(row));
  }
  return sendJson(res, 405, { error: "method not allowed" });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  try {
    // Front-door / node matching (2026-12-22): when NODE_API_KEY is set,
    // API calls must carry it in the X-Node-Key header. The front-door
    // Worker, admin Worker and peer nodes add it server-side; browsers
    // never see it. Public probes stay open: /api/ping (speed test),
    // /api/site (front-origin lookup), /api/node-latency (anonymous
    // reports), /api/keepalive-targets, /auth/providers.
    const NODE_API_KEY = process.env.NODE_API_KEY || "";
    if (NODE_API_KEY) {
      const p = url.pathname;
      const open = p === "/api/ping" || p === "/api/site" ||
        p === "/api/node-latency" || p === "/api/keepalive-targets" ||
        p === "/auth/providers";
      const guarded = !open && (p.startsWith("/api/") ||
        p.startsWith("/auth/") || p.startsWith("/admin-api/") ||
        p.startsWith("/node-api/"));
      if (guarded && req.headers["x-node-key"] !== NODE_API_KEY)
        return sendJson(res, 403, { ok: false, error: "forbidden" });
    }
    if (url.pathname === "/" || url.pathname === "/index.html") {
      res.writeHead(404, { "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Robots-Tag": "noindex, nofollow, noarchive, nosnippet" });
      return res.end(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow,noarchive,nosnippet">
<title>404 Not Found</title>
<style>
:root{color-scheme:light dark}
*{box-sizing:border-box}
body{margin:0;min-height:100svh;display:flex;align-items:center;justify-content:center;
font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#f7f7f8;color:#1c1e21;padding:24px}
main{text-align:center;max-width:420px}
h1{font-size:64px;line-height:1;margin:0 0 12px;font-weight:700}
p{margin:0;color:#65676b;font-size:16px;line-height:1.6}
@media (prefers-color-scheme:dark){body{background:#0e1621;color:#e6edf3}p{color:#8b9bab}}
</style></head>
<body><main><h1>404</h1><p>页面不存在</p></main></body></html>`);
    }
    if (url.pathname === "/api/ping" && (req.method === "GET" || req.method === "OPTIONS")) {
      // Public speed-test probe for the front door: CORS-open, no auth,
      // no-store so latency measurements are real. node/region identify
      // which full node answered; time is ms epoch. The plain form
      // stays featherweight for speed tests; ?deep=1 is the mutual
      // probe target and reports DB readability, event-loop lag, TG
      // connection counts, disk/memory headroom, D1 write health and
      // the ok|degraded|down tier (503 only when down). Deep fields
      // are credential-gated (2026-12-20): the probing node presents
      // its pairing token (Authorization: Bearer + X-Node-Id), checked
      // against server_nodes.token_hash; without a valid credential
      // ?deep=1 answers with the plain fields only — no error, so
      // external health checks and speed tests are unaffected.
      res.setHeader("Access-Control-Allow-Origin", "*");
      res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
      res.setHeader("Cache-Control", "no-store");
      if (req.method === "OPTIONS") { res.writeHead(204); return res.end(); }
      const data = { node: NODE_NAME, region: NODE_REGION,
                     time: Date.now(), version: APP_VERSION };
      if (url.searchParams.get("deep") !== "1")
        return sendJson(res, 200, { ok: true, ...data, data });
      const bearer = /^Bearer\s+(.+)$/i.exec(req.headers.authorization || "");
      const probeNodeId = Number(req.headers["x-node-id"]);
      const authed = !!(nodes && bearer && Number.isInteger(probeNodeId) &&
        probeNodeId > 0 &&
        nodes.authenticateNode(probeNodeId, bearer[1].trim()));
      if (!authed)
        return sendJson(res, 200, { ok: true, ...data, data });
      const lagStart = Date.now();
      await new Promise((r) => setImmediate(r));
      const deep = collectLocalHealth({ db, tg, dataDir: DATA_DIR,
        version: APP_VERSION, eventLoopLagMs: Date.now() - lagStart });
      const deepData = { ...data, deep: true,
        // Carrier id so mutual probes can verify they reached the
        // intended node, not whichever node a front door routed to.
        node_id: selfNodeId(),
        health: deep.health, health_reasons: deep.health_reasons,
        db_ok: deep.db_ok, event_loop_lag_ms: deep.event_loop_lag_ms,
        tg_connected: deep.tg_connected, tg_expected: deep.tg_expected,
        disk_free_mb: deep.disk_free_mb, disk_total_mb: deep.disk_total_mb,
        mem: deep.mem, mem_free_mb: deep.mem_free_mb,
        mem_total_mb: deep.mem_total_mb,
        d1_write_ok: deep.d1_write_ok, db_write: deep.db_write };
      return sendJson(res, deep.health === "down" ? 503 : 200,
        { ok: deep.health !== "down", ...deepData, data: deepData });
    }
    if (url.pathname === "/api/node-latency" &&
        (req.method === "POST" || req.method === "OPTIONS")) {
      // Anonymous user-side latency reports: browsers post the
      // front-door speed-test results they measured ({reports:
      // [{address, ms}]}, <=20, address must be a known node).
      // Public + CORS-open like /api/ping; per-IP throttled. Feeds
      // the admin node view and sustained-better auto-migration.
      res.setHeader("Access-Control-Allow-Origin", "*");
      res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type");
      res.setHeader("Cache-Control", "no-store");
      if (req.method === "OPTIONS") { res.writeHead(204); return res.end(); }
      if (authThrottled(req, "node-latency", 120))
        return sendJson(res, 429, { ok: false, error: "操作太频繁，请稍后再试" });
      const body = await readBody(req);
      try {
        const result = nodes.recordUserLatency(body.reports);
        return sendJson(res, 200, { ok: true, data: result });
      } catch (e) {
        return sendJson(res, e.status || 400, { ok: false, error: e.message });
      }
    }
    if (url.pathname === "/api/site" && req.method === "GET") {
      const site = platform.siteSettings();
      // Online nodes for the front door (name/region/address; it
      // speed-tests each via /api/ping) + the admin-pinned front
      // origin ('' = automatic). Main has no server_nodes row, so it
      // is listed from env when its address is known and it is online
      // (lease-fresh from a paired node's viewpoint, see nodes.js).
      const nodeList = nodes.publicNodes();
      const mainAddress = process.env.MAIN_ADDRESS ||
        (selfNodeId() === 0 ? NODE_ADDRESS : (process.env.MAIN_URL || ""));
      if (mainAddress && nodes.mainOnline() &&
          !nodeList.some((n) => n.address === mainAddress))
        nodeList.unshift({ id: 0,
          name: process.env.MAIN_NAME || "主站",
          region: process.env.MAIN_REGION || (selfNodeId() === 0 ? NODE_REGION : ""),
          address: mainAddress.replace(/\/+$/, ""),
          health: selfNodeId() === 0 ? cachedLocalHealth().health : "ok",
          vip: nodes.isVipNode(0) });
      return sendJson(res, 200, { site_name: site.site_name, logo_url: site.logo_url,
        announcement: site.announcement, custom_css: site.custom_css,
        custom_js: site.custom_js, footer_text: site.footer_text,
        nodes: nodeList, front_origin: platform.frontOrigin() });
    }
    if (url.pathname === "/api/keepalive-targets" && req.method === "GET") {
      // Public list for the keepalive worker: keepalive-enabled nodes
      // except maintenance (offline nodes still get pinged).
      return sendJson(res, 200, nodes.keepaliveTargets());
    }
    if (url.pathname === "/auth/providers" && req.method === "GET") {
      if (!platform.oauthEnabled())
        return sendJson(res, 200, { providers: [], oauth_enabled: false, dev_login: DEV_LOGIN });
      const list = platform.authProviders(true)
        .map((r) => ({ id: r.id, name: r.name }));
      return sendJson(res, 200, { providers: list, oauth_enabled: true, dev_login: DEV_LOGIN });
    }
    if (url.pathname.startsWith("/node-api/")) {
      const body = await readBody(req);
      if (url.pathname === "/node-api/register" && req.method === "POST") {
        try {
          const { node, token } = nodes.registerNode(body);
          // Assignment is a leader singleton (see lib/nodes.js).
          const moves = (!leader || leader.isLeader())
            ? nodes.assignAccounts() : [];
          return sendJson(res, 200, { ok: true, data: { node_id: node.id, token, moves } });
        } catch (e) { return sendJson(res, e.status || 400, { ok: false, error: e.message }); }
      }
      if (url.pathname === "/node-api/contact-token" && req.method === "POST") {
        // Peer node introducing its scanner to an account owned here:
        // export that account's official temporary profile token.
        // Pairing-token authenticated like heartbeat; the token only
        // lets the holder add that user and expires in minutes.
        const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
        const node = nodes.authenticateNode(body.node_id, token);
        if (!node) return sendJson(res, 401, { ok: false, error: "节点凭证无效" });
        const tgId = String((body && body.tg_user_id) || "");
        if (!/^\d+$/.test(tgId) || !tg || !tg.exportContactTokenForTgId)
          return sendJson(res, 400, { ok: false, error: "缺少 tg_user_id" });
        const ct = await tg.exportContactTokenForTgId(tgId).catch(() => null);
        if (!ct) return sendJson(res, 404, { ok: false, error: "账号不在本节点或不在线" });
        return sendJson(res, 200, { ok: true, data: ct });
      }
      if (url.pathname === "/node-api/contact-import" && req.method === "POST") {
        // Diagnostic (pairing-token authenticated): import a contact
        // token with an account owned here, optionally add as contact.
        const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
        const node = nodes.authenticateNode(body.node_id, token);
        if (!node) return sendJson(res, 401, { ok: false, error: "节点凭证无效" });
        const tgId = String((body && body.tg_user_id) || "");
        const contactToken = String((body && body.contact_token) || "");
        if (!/^\d+$/.test(tgId) || !contactToken || !tg ||
            !tg.importContactTokenForTgId)
          return sendJson(res, 400, { ok: false, error: "缺少 tg_user_id/contact_token" });
        try {
          const out = await tg.importContactTokenForTgId(
            tgId, contactToken, !!(body && body.add));
          if (!out) return sendJson(res, 404,
            { ok: false, error: "账号不在本节点或不在线" });
          return sendJson(res, 200, { ok: true, data: out });
        } catch (e) {
          return sendJson(res, 400, { ok: false,
            error: (e && (e.errorMessage || e.message)) || "import 失败" });
        }
      }
      if (url.pathname === "/node-api/heartbeat" && req.method === "POST") {
        const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
        const node = nodes.authenticateNode(body.node_id, token);
        if (!node) return sendJson(res, 401, { ok: false, error: "节点凭证无效" });
        const payload = nodes.heartbeat(node, body);
        return sendJson(res, 200, { ok: true, data: payload });
      }
      return sendJson(res, 404, { ok: false, error: "not found" });
    }
    // Uploaded banner-ad images (unguessable names, immutable cache).
    const adImg = url.pathname.match(/^\/ad-images\/([^/]+)$/);
    if (adImg && (req.method === "GET" || req.method === "HEAD")) {
      const hit = adImageFile(DATA_DIR, adImg[1]);
      if (!hit || !fs.existsSync(hit.file)) return sendJson(res, 404, { error: "not found" });
      res.writeHead(200, { "Content-Type": hit.mime,
        "Cache-Control": "public, max-age=31536000, immutable" });
      if (req.method === "HEAD") return res.end();
      return fs.createReadStream(hit.file).pipe(res);
    }
    if (url.pathname.startsWith("/admin-api/")) {
      const body = ["POST", "PATCH", "PUT", "DELETE"].includes(req.method)
        ? await readBody(req) : null;
      return await admin.handle(req, res, url, body);
    }
    if (url.pathname === "/auth/login") {
      if (DEV_LOGIN && url.searchParams.get("dev") === "1") {
        res.writeHead(200, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ dev_users: DEV_USERS }));
      }
      if (!platform.oauthEnabled())
        return sendJson(res, 403, { error: "第三方登录已关闭，请使用邮箱登录" });
      const provider = resolveProvider(url.searchParams.get("provider"));
      if (!provider || !provider.client_id) return sendJson(res, 400, { error: "unknown auth provider" });
      const state = crypto.randomBytes(16).toString("hex");
      const host = req.headers["x-forwarded-host"] || req.headers.host || "";
      const proto = req.headers["x-forwarded-proto"] || (host.startsWith("localhost") ? "http" : "https");
      const redirectUri = host ? `${proto}://${host}/auth/callback`
        : `http://localhost:${PORT}/auth/callback`;
      pendingStates.set(state, { exp: Date.now() + 10 * 60 * 1000, redirectUri, providerId: provider.id });
      const q = new URLSearchParams({ response_type: "code", client_id: provider.client_id, redirect_uri: redirectUri, state });
      res.writeHead(302, { Location: `${provider.issuer}/authorize?${q}` });
      return res.end();
    }
    if (url.pathname === "/auth/dev-login" && req.method === "POST") {
      if (!DEV_LOGIN) return sendJson(res, 403, { error: "dev login disabled" });
      const body = await readBody(req);
      const dev = DEV_USERS.find((u) => u.id === Number(body.user_id));
      if (!dev) return sendJson(res, 400, { error: "unknown dev user" });
      const { userId } = platform.resolveIdentity("dev", dev.id, dev);
      const user = { id: userId, username: dev.username, nickname: dev.nickname };
      setSessionCookie(res, user);
      return sendJson(res, 200, { ok: true, user });
    }
    if (url.pathname === "/auth/callback") {
      if (!platform.oauthEnabled())
        return sendJson(res, 403, { error: "第三方登录已关闭，请使用邮箱登录" });
      const code = url.searchParams.get("code");
      const state = url.searchParams.get("state");
      const pending = pendingStates.get(state);
      if (!code || !pending || pending.exp < Date.now())
        return sendJson(res, 400, { error: "invalid callback" });
      pendingStates.delete(state);
      const provider = resolveProvider(pending.providerId);
      if (!provider) return sendJson(res, 400, { error: "unknown auth provider" });
      const tokenRes = await fetch(`${provider.issuer}/token`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ grant_type: "authorization_code", code,
          redirect_uri: pending.redirectUri, client_id: provider.client_id, client_secret: provider.client_secret }),
      });
      const token = await tokenRes.json();
      if (!token.access_token) return sendJson(res, 401, { error: "token exchange failed" });
      const infoRes = await fetch(`${provider.issuer}/userinfo`, { headers: { Authorization: `Bearer ${token.access_token}` } });
      const info = await infoRes.json();
      if (info.sub == null || info.sub === "")
        return sendJson(res, 401, { error: "userinfo missing sub" });
      const profile = { username: info.username || "",
        nickname: info.nickname || info.username || "" };
      // Identity layer: (issuer, sub) -> internal user id. Subs from
      // different providers can never collide; business data hangs off
      // the internal id only.
      let userId;
      if (pending.linkUserId) {
        try {
          platform.linkIdentity(pending.linkUserId, provider.issuer, info.sub, profile);
          userId = pending.linkUserId;
        } catch (e) {
          return sendJson(res, e.status || 409, { error: e.message });
        }
      } else {
        userId = platform.resolveIdentity(provider.issuer, info.sub, profile).userId;
      }
      const user = { id: userId, ...profile };
      if (ensureProfile(user.id, user).disabled)
        return sendJson(res, 403, { error: "账号已被禁用，请联系管理员" });
      setSessionCookie(res, user);
      res.writeHead(302, { Location: pending.linkUserId ? "/?linked=1" : "/" });
      return res.end();
    }
    if (url.pathname === "/auth/register" && req.method === "POST") {
      if (authThrottled(req)) return sendJson(res, 429, { ok: false, error: "操作太频繁，请稍后再试" });
      const body = await readBody(req);
      try {
        const r = await account.register({ ...body, baseUrl: baseUrlOf(req) });
        return sendJson(res, 200, { ok: true, data: r });
      } catch (e) { return sendJson(res, e.status || 400, { ok: false, error: e.message }); }
    }
    if (url.pathname === "/auth/check-email" && req.method === "POST") {
      if (authThrottled(req)) return sendJson(res, 429, { ok: false, error: "操作太频繁，请稍后再试" });
      const body = await readBody(req);
      try {
        return sendJson(res, 200, { ok: true, data: await account.checkEmail(body) });
      } catch (e) { return sendJson(res, e.status || 400, { ok: false, error: e.message }); }
    }
    if (url.pathname === "/auth/email-login" && req.method === "POST") {
      if (authThrottled(req)) return sendJson(res, 429, { ok: false, error: "操作太频繁，请稍后再试" });
      const body = await readBody(req);
      try {
        const user = await account.emailLogin(body);
        setSessionCookie(res, user);
        return sendJson(res, 200, { ok: true, data: { user } });
      } catch (e) { return sendJson(res, e.status || 400, { ok: false, error: e.message }); }
    }
    if (url.pathname === "/auth/forgot-password" && req.method === "POST") {
      if (authThrottled(req)) return sendJson(res, 429, { ok: false, error: "操作太频繁，请稍后再试" });
      const body = await readBody(req);
      try {
        // Always {sent:true}: never reveal whether the email exists.
        const r = await account.forgotPassword({ email: body.email, baseUrl: baseUrlOf(req) });
        return sendJson(res, 200, { ok: true, data: r });
      } catch (e) { return sendJson(res, e.status || 400, { ok: false, error: e.message }); }
    }
    if (url.pathname === "/auth/reset" && req.method === "GET") {
      const token = url.searchParams.get("token") || "";
      return sendJson(res, 200, { ok: true, data: { valid: await account.resetTokenValid(token) } });
    }
    if (url.pathname === "/auth/reset-password" && req.method === "POST") {
      if (authThrottled(req)) return sendJson(res, 429, { ok: false, error: "操作太频繁，请稍后再试" });
      const body = await readBody(req);
      try {
        const r = await account.resetPassword(body);
        return sendJson(res, 200, { ok: true, data: { email: r.email } });
      } catch (e) { return sendJson(res, e.status || 400, { ok: false, error: e.message }); }
    }
    if (url.pathname === "/auth/pin-reset" && req.method === "GET") {
      const token = url.searchParams.get("token") || "";
      return sendJson(res, 200, { ok: true, data: { valid: await userSettings.pinResetTokenValid(token) } });
    }
    if (url.pathname === "/auth/pin-reset" && req.method === "POST") {
      if (authThrottled(req, "pin-reset", 30))
        return sendJson(res, 429, { ok: false, error: "操作太频繁，请稍后再试" });
      const body = await readBody(req);
      try {
        return sendJson(res, 200, { ok: true, data: await userSettings.resetPin(body) });
      } catch (e) { return sendJson(res, e.status || 400, { ok: false, error: e.message }); }
    }
    // Anonymous invite purchase from the gate （获取邀请码）.
    if (url.pathname === "/auth/buy-invite" && req.method === "GET") {
      return sendJson(res, 200, { ok: true, data: account.buyInviteInfo() });
    }
    if (url.pathname === "/auth/buy-invite" && req.method === "POST") {
      if (authThrottled(req, "buy-invite", 10))
        return sendJson(res, 429, { ok: false, error: "操作太频繁，请稍后再试" });
      await readBody(req);
      try {
        return sendJson(res, 200, { ok: true, data: account.createAnonUsdtOrder(clientIp(req)) });
      } catch (e) { return sendJson(res, e.status || 400, { ok: false, error: e.message }); }
    }
    const buyMatch = url.pathname.match(/^\/auth\/buy-invite\/([A-Za-z0-9]+)$/);
    if (buyMatch && req.method === "GET") {
      // Polling budget: the gate polls every 10s while the panel is open.
      if (authThrottled(req, "buy-invite-status", 180))
        return sendJson(res, 429, { ok: false, error: "操作太频繁，请稍后再试" });
      const order = account.anonOrderByToken(buyMatch[1]);
      if (!order) return sendJson(res, 404, { ok: false, error: "订单不存在" });
      return sendJson(res, 200, { ok: true, data: order });
    }
    if (url.pathname === "/auth/verify" && req.method === "GET") {
      try {
        await account.verifyEmail(url.searchParams.get("token"));
        return sendJson(res, 200, { ok: true, data: { verified: true } });
      } catch (e) { return sendJson(res, 400, { ok: false, error: e.message }); }
    }
    if (url.pathname === "/auth/logout" && req.method === "POST") {
      res.setHeader("Set-Cookie", "gram_session=; Path=/; HttpOnly; Max-Age=0");
      return sendJson(res, 200, { ok: true });
    }
    if (url.pathname.startsWith("/api/")) {
      const user = currentUser(req);
      if (!user) return sendJson(res, 401, { ok: false, error: "login required" });
      if (ensureProfile(user.id, user).disabled)
        return sendJson(res, 403, { ok: false, error: "账号已被禁用，请联系管理员" });
      // Sliding renewal: every status poll re-issues the persistent
      // cookie with a fresh 30-day token, so active users never hit
      // expiry (and pre-fix session cookies upgrade in place).
      if (url.pathname === "/api/status" && req.method === "GET")
        setSessionCookie(res, user);
      if (/^\/api\/(api-credentials|ai-configs|ai-faqs)(\/|$)/.test(url.pathname))
        return sendJson(res, 403, { ok: false, error: "该设置由管理员统一管理" });
      const body = ["POST", "PATCH", "PUT", "DELETE"].includes(req.method)
        ? await readBody(req) : null;
      if (url.pathname === "/api/identities" && req.method === "GET") {
        return sendJson(res, 200, { ok: true, data: { identities:
          platform.identitiesOf(user.id).map((i) => ({ id: i.id,
            provider_key: i.provider_key,
            provider_name: (platform.authProviders(false).find((p) => p.issuer.replace(/\/$/, "") === i.provider_key) || {}).name
              || (() => { try { return new URL(i.provider_key).hostname; } catch { return i.provider_key; } })(),
            username: i.username,
            nickname: i.nickname, created_at: i.created_at,
            last_login_at: i.last_login_at })) } });
      }
      if (url.pathname === "/api/identities/link" && req.method === "POST") {
        // Start an OAuth flow whose callback links the resulting identity
        // to the currently logged-in internal user.
        if (!platform.oauthEnabled())
          return sendJson(res, 403, { ok: false, error: "第三方登录已关闭，暂不能绑定" });
        const provider = resolveProvider(body.provider);
        if (!provider || !provider.client_id)
          return sendJson(res, 400, { ok: false, error: "unknown auth provider" });
        const state = crypto.randomBytes(16).toString("hex");
        const host = req.headers["x-forwarded-host"] || req.headers.host || "";
        const proto = req.headers["x-forwarded-proto"] || (host.startsWith("localhost") ? "http" : "https");
        const redirectUri = host ? `${proto}://${host}/auth/callback`
        : `http://localhost:${PORT}/auth/callback`;
        pendingStates.set(state, { exp: Date.now() + 10 * 60 * 1000, redirectUri,
          providerId: provider.id, linkUserId: user.id });
        const q = new URLSearchParams({ response_type: "code",
          client_id: provider.client_id, redirect_uri: redirectUri, state });
        return sendJson(res, 200, { ok: true,
          data: { url: `${provider.issuer}/authorize?${q}` } });
      }
      if (url.pathname.startsWith("/api/account/")) {
        try {
          const sub = url.pathname.slice("/api/account/".length);
          if (sub === "overview" && req.method === "GET") {
            if (db.refresh && Date.now() - (global.__lastOverviewRefreshAt || 0) > 60000) {
              global.__lastOverviewRefreshAt = Date.now();
              await db.refresh().catch(() => {});
            }
            return sendJson(res, 200, { ok: true, data: account.overview(user.id) });
          }
          if (sub === "checkin" && req.method === "POST")
            return sendJson(res, 200, { ok: true, data: account.checkin(user.id) });
          if (sub === "buy-invite-points" && req.method === "POST")
            return sendJson(res, 200, { ok: true, data: account.buyInviteWithPoints(user.id) });
          if (sub === "buy-slot-points" && req.method === "POST")
            return sendJson(res, 200, { ok: true, data: account.buySlotWithPoints(user.id) });
          if (sub === "buy-member-points" && req.method === "POST")
            return sendJson(res, 200, { ok: true,
              data: account.buyMemberWithPoints(user.id, body && body.product_id) });
          if (sub === "buy-adfree-points" && req.method === "POST")
            return sendJson(res, 200, { ok: true, data: account.buyAdFreeWithPoints(user.id) });
          if (sub === "buy-decor-points" && req.method === "POST")
            return sendJson(res, 200, { ok: true,
              data: account.buyDecorWithPoints(user.id, body && body.item,
                !!(body && (body.permanent === true || body.duration === "permanent"))) });
          if (sub === "equip-decor" && req.method === "POST")
            return sendJson(res, 200, { ok: true,
              data: account.equipDecor(user.id, body && body.item) });
          if (sub === "change-password" && req.method === "POST")
            return sendJson(res, 200, { ok: true, data: account.changePassword(user.id, body || {}) });
          if (sub === "set-email" && req.method === "POST")
            return sendJson(res, 200, { ok: true, data: await account.setEmail(user.id,
              { ...(body || {}), baseUrl: baseUrlOf(req) }) });
          if (sub === "bot-bind-code" && req.method === "POST")
            return sendJson(res, 200, { ok: true, data: account.createBindCode(user.id) });
          if (sub === "bot-unbind" && req.method === "POST")
            return sendJson(res, 200, { ok: true, data: account.unbindBot(user.id) });
          if (sub === "usdt-order" && req.method === "POST")
            return sendJson(res, 200, { ok: true, data: account.createUsdtOrder(user.id) });
          if (sub === "usdt-points-order" && req.method === "POST")
            return sendJson(res, 200, { ok: true,
              data: account.createPointsUsdtOrder(user.id, body && body.package_id) });
          const om = sub.match(/^usdt-order\/(\d+)$/);
          if (om && req.method === "GET") {
            const order = account.orderById(om[1], user.id);
            if (!order) return sendJson(res, 404, { ok: false, error: "订单不存在" });
            return sendJson(res, 200, { ok: true, data: order });
          }
          return sendJson(res, 404, { ok: false, error: "not found" });
        } catch (e) { return sendJson(res, e.status || 400, { ok: false, error: e.message }); }
      }
      // Synced user settings + app-lock PIN (lib/user-settings.js).
      if (url.pathname === "/api/settings" || url.pathname.startsWith("/api/settings/")) {
        try {
          if (url.pathname === "/api/settings" && req.method === "GET")
            return sendJson(res, 200, { ok: true, data: userSettings.view(user.id) });
          if (url.pathname === "/api/settings" && req.method === "PUT")
            return sendJson(res, 200, { ok: true,
              data: userSettings.updateSettings(user.id,
                (body && body.settings) || body || {}) });
          if (url.pathname === "/api/settings/pin" && req.method === "POST")
            return sendJson(res, 200, { ok: true,
              data: userSettings.setPin(user.id, body && body.pin) });
          if (url.pathname === "/api/settings/pin" && req.method === "DELETE")
            return sendJson(res, 200, { ok: true, data: userSettings.clearPin(user.id) });
          if (url.pathname === "/api/settings/pin/verify" && req.method === "POST") {
            if (authThrottled(req, "pin-verify", 60))
              return sendJson(res, 429, { ok: false, error: "操作太频繁，请稍后再试" });
            return sendJson(res, 200, { ok: true,
              data: userSettings.verifyPin(user.id, body && body.pin) });
          }
          if (url.pathname === "/api/settings/pin/forgot" && req.method === "POST") {
            if (authThrottled(req, "pin-forgot", 10))
              return sendJson(res, 429, { ok: false, error: "操作太频繁，请稍后再试" });
            return sendJson(res, 200, { ok: true,
              data: await userSettings.forgotPin(user.id, baseUrlOf(req)) });
          }
          return sendJson(res, 404, { ok: false, error: "not found" });
        } catch (e) { return sendJson(res, e.status || 400, { ok: false, error: e.message }); }
      }
      // GramJS chat layer first (self-use frontend shapes); skeleton
      // CRUD (me/profile/heartbeat/tg-accounts/api-credentials/ai-*) after.
      if (await tg.handle(req, res, url, user, body)) return;
      return await handleApi(req, res, url, user, body);
    }
    return sendJson(res, 404, { error: "not found" });
  } catch (e) {
    console.error(e);
    return sendJson(res, 500, { error: "internal error" });
  }
});

(async () => {
  await db.ready; // D1 replica load (local mode: immediate)
  platform = createPlatform({ db });
  // One-time copy of the legacy OAUTH_* env config into the DB; from
  // here on the admin console owns it (edit/disable/delete, no env).
  const seedResult = platform.seedEnvAuthProvider(OAUTH_SEED);
  if (seedResult === "seeded")
    console.log("OAuth env config seeded into auth_providers (admin console now owns it)");
  // Legacy profiles (user_id = old sub) get internal ids + identity rows.
  const legacyIssuer = (platform.authProviders(false)[0] || {}).issuer || OAUTH_SEED.issuer;
  const migrated = platform.migrateLegacyIdentities(legacyIssuer);
  if (migrated) console.log(`migrated ${migrated} legacy profile(s) into identity layer`);
  nodes = createNodes({ db, getSelfNodeId: selfNodeId,
    // Pairing token for mutual deep probes (node.json via node-client,
    // created below; getter reads it live once paired).
    getSelfToken: () =>
      (nodeClient && nodeClient.state ? nodeClient.state.token : null),
    getIsLeader: IS_FULL_NODE ? () => !!(leader && leader.isLeader()) : null,
    // Effective group (membership-expiry aware) for VIP node checks.
    getGroupId: (userId) => platform.permissionsFor(userId).group_id,
    // Heartbeat version check + this instance's own health tier for
    // allocation (main has no server_nodes row to read it from).
    appVersion: APP_VERSION,
    getSelfHealth: () => cachedLocalHealth().health,
    getMainNodeInfo: () => ({
      name: process.env.MAIN_NAME || "主站",
      region: process.env.MAIN_REGION || (selfNodeId() === 0 ? NODE_REGION : ""),
      // MAIN_URL doubles as main's probe/latency address on paired
      // nodes when no explicit MAIN_ADDRESS is configured.
      address: process.env.MAIN_ADDRESS ||
        (selfNodeId() === 0 ? NODE_ADDRESS : (process.env.MAIN_URL || "")),
    }) });
  backup = createBackup({ db });
  tg = createTelegram({ db, ensureProfile, platform, serverName: SERVER_NAME,
    onAccountRemoved: (uid, aid) => backup.purgeAccount(uid, aid),
    dataDir: DATA_DIR, version: APP_VERSION,
    getOwnerNodeId: selfNodeId, nodes,
    getSelfToken: () =>
      (nodeClient && nodeClient.state ? nodeClient.state.token : null),
    // Scheduled-send patrol is a leader singleton on full nodes; a
    // legacy carrier keeps the owner-filtered patrol for its accounts.
    isSingletonLeader: IS_FULL_NODE ? () => !!(leader && leader.isLeader()) : null });
  account = createAccount({ db, platform });
  userSettings = createUserSettings({ db, account });
  bot = createBot({ account });
  admin = createAdmin({ db, platform, nodes, onUserDeleted: tg.onAccountDeleted,
    backup,
    // After a restore, drop stale clients and reconnect the accounts
    // this node owns (other nodes pick theirs up via syncOwnership).
    onBackupRestored: async (accountIds) => {
      for (const id of accountIds) {
        const row = db.query("SELECT user_id, owner_node_id FROM tg_accounts WHERE id = ?", [id])[0];
        if (row) await tg.disconnectAccount(row.user_id, id).catch(() => {});
      }
      const mine = accountIds.filter((id) => {
        const row = db.query("SELECT owner_node_id FROM tg_accounts WHERE id = ?", [id])[0];
        return row && row.owner_node_id === selfNodeId();
      });
      if (mine.length) tg.connectAccounts(mine).catch(() => {});
    },
    checkCredential: tg.checkCredential, resolveAdChannel: tg.resolveAdChannel, account, dataDir: DATA_DIR,
    // Bot polling is a leader singleton: only restart it here when this
    // node holds the lease (the holder reads fresh settings on acquire).
    onAccountSettingsChanged: () =>
      (leader && leader.isLeader()) ? bot.restart() : null });
  nodeClient = createNodeClient({ db, tg, dataDir: DATA_DIR,
    version: APP_VERSION, serverName: SERVER_NAME, fullNode: IS_FULL_NODE });

  // ---- leader-lease singletons (full nodes only) ----
  // Bot polling, USDT chain checks, node health checks and the
  // takeover sweep run only on the lease holder; scheduled sends are
  // gated inside lib/telegram.js by the same lease. Losing the lease
  // stops them all, gaining it (re)starts them — so a surviving node
  // takes over automatically when the holder dies, with no duplicates.
  let sweepTimer = null;
  const runSweep = () => {
    try {
      // Bot token may have been changed via a non-leader node's admin
      // API; the sweep (leader-only) picks it up within one interval.
      if ((account.settings().bot_token || "") !== bot.currentToken())
        bot.restart().catch((e) => console.error("bot restart failed:", e && e.message));
      const moves = nodes.assignAccounts();
      const mine = moves.filter((mv) => mv.to === selfNodeId())
        .map((mv) => mv.account_id);
      if (mine.length) tg.connectAccounts(mine).catch(() => {});
      tg.syncOwnership().catch(() => {});
    } catch (e) { console.error("takeover sweep failed:", e.message); }
  };
  const startSingletons = () => {
    console.log(`leader lease acquired (${holderForNode(selfNodeId())}); starting singleton tasks`);
    bot.restart().catch((e) => console.error("bot start failed:", e && e.message));
    account.startUsdtChecker();
    backup.startDaily(); // session cloud backup, once per Shanghai day
    nodes.startHealthTimer();
    runSweep();
    if (!sweepTimer) {
      // 30s sweep + 90s heartbeat-stale threshold: worst-case
      // takeover ~2 min (double-view probe check included).
      sweepTimer = setInterval(runSweep, Number(process.env.NODE_SWEEP_MS) || 30000);
      sweepTimer.unref?.();
    }
  };
  const stopSingletons = () => {
    console.log("leader lease lost; stopping singleton tasks");
    bot.stop();
    account.stopUsdtChecker();
    backup.stopDaily();
    nodes.stopHealthTimer();
    if (sweepTimer) clearInterval(sweepTimer);
    sweepTimer = null;
  };
  leader = IS_FULL_NODE
    ? createLeader({ db, getHolder: () => holderForNode(selfNodeId()),
                     onAcquire: startSingletons, onLose: stopSingletons })
    : null;
  let leaderStarted = false;
  const maybeStartLeader = () => {
    // LEADER_DISABLED=1: paired test/standby node never claims the
    // lease, so bot/USDT/backup/takeover singletons stay on the
    // current leader (used while old/new databases are split).
    if (process.env.LEADER_DISABLED === "1") return;
    // Wait until pairing gives this node its id, so the lease holder
    // identity is stable (node:<id>@host) for the process lifetime.
    if (!leader || leaderStarted || selfNodeId() == null) return;
    leaderStarted = true;
    leader.start();
  };
  // Full paired node: refresh our own heartbeat row directly in D1, so
  // carriers()/publicNodes() freshness survives main being down (the
  // HTTP heartbeat to main also updates it when main is reachable).
  const selfHeartbeat = () => {
    const self = selfNodeId();
    if (!self || DB_BACKEND !== "d1") return;
    try {
      // Deep report, same tier derivation as a received heartbeat —
      // no more unconditional health=ok.
      const deep = collectLocalHealth({ db, tg, dataDir: DATA_DIR,
                                        version: APP_VERSION });
      nodes.heartbeatSelf({ ...deep, version: APP_VERSION,
        accounts: deep.tg_expected ?? 0,
        load: { mem_free_mb: deep.mem_free_mb,
                mem_total_mb: deep.mem_total_mb } });
    } catch (e) { console.error("self heartbeat failed:", e.message); }
  };

  server.listen(PORT, async () => {
    console.log(`gram-multi ${APP_VERSION} listening on http://localhost:${PORT} (devLogin=${DEV_LOGIN}, oauthProviders=${platform.authProviders(true).length}, server=${SERVER_NAME}, pairedNode=${IS_PAIRED_NODE}, fullNode=${IS_FULL_NODE}, db=${DB_BACKEND})`);
    if (IS_PAIRED_NODE) {
      // Register/heartbeat with main first (bounded wait) so node_id is
      // known before connecting owned accounts / claiming the lease.
      // Legacy carrier: heartbeat payloads drive its accounts, no
      // local connectAll, no lease, no singletons.
      await Promise.race([nodeClient.start(),
        new Promise((r) => setTimeout(r, 8000))]).catch(() => {});
      if (!IS_FULL_NODE) return;
    }
    // Full node: restore live connections for accounts WE own, keep
    // ownership in sync (takeover/migration), and contend for the
    // leader lease that gates the singleton background tasks.
    tg.connectAll().catch((e) => console.error("connectAll failed:", e && e.message));
    selfHeartbeat();
    maybeStartLeader();
    // Mutual deep probes run on every full node (not leader-only);
    // ticks no-op until pairing gives this node its id.
    nodes.startProbeTimer();
    const sync = setInterval(() => {
      tg.syncOwnership().catch(() => {});
      selfHeartbeat();
      maybeStartLeader();
    }, Number(process.env.NODE_SYNC_MS) || 30000);
    sync.unref?.();
  });
})().catch((e) => { console.error("boot failed:", e); process.exit(1); });
