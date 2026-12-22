"use strict";
// Paired-node client: when MAIN_URL is set this instance pairs with a
// main gram-multi server (register + heartbeat). Two modes:
//  - legacy carrier (no D1): main hands it assigned accounts in the
//    heartbeat payload; it carries only those (details below).
//  - full node (DB_BACKEND=d1, opts.fullNode): it connects to the same
//    D1 as main and serves every API itself; MAIN_URL is used ONLY for
//    pairing/heartbeat (so main/admin can see it and ownership can be
//    assigned), the assignment payload is ignored, and accounts are
//    connected from D1 by owner_node_id (lib/telegram.js connectAll /
//    syncOwnership). Applying the payload here would upsert stale rows
//    into the D1 replica and queue them back over newer data.
//  - First boot: MAIN_URL + PAIR_CODE (from admin console, 30 min) ->
//    POST /node-api/register -> long-term token saved to DATA_DIR/node.json
//    (mode 600). PAIR_CODE can then be removed from env.
//  - Every 30s: POST /node-api/heartbeat with load/accounts/version; the
//    response lists accounts this node should carry (rows + pool
//    credentials). They are upserted into the local scratch DB and
//    connected via the telegram layer; accounts no longer assigned are
//    disconnected. Paired nodes never write to D1 — main is single writer.
//  - Without MAIN_URL: no-op, this instance is the main node (id 0).
const fs = require("fs");
const os = require("os");
const path = require("path");
const { computeHealth } = require("./nodes");

const mb = (bytes) => Math.round(bytes / 1048576);

// Local deep-health snapshot shared by the node heartbeat, the full
// node's self-heartbeat row, and GET /api/ping?deep=1: TG connection
// counts (telegram layer), disk headroom on DATA_DIR, memory, D1
// write-path health (local backend counts as ok), DB readability and
// (when the caller measured it) event-loop lag. Health tier rules
// live in lib/nodes.js computeHealth; version is this node's own, so
// the version check only bites when main compares a heartbeat report
// against its APP_VERSION.
function collectLocalHealth({ db, tg, dataDir, version, eventLoopLagMs } = {}) {
  let tg_connected = null, tg_expected = null;
  try {
    const s = tg && tg.stats ? tg.stats() : null;
    if (s) { tg_connected = s.tg_connected; tg_expected = s.tg_expected; }
  } catch {}
  let disk_free_mb = null, disk_total_mb = null;
  try {
    if (dataDir) fs.mkdirSync(dataDir, { recursive: true });
    const st = fs.statfsSync(dataDir || process.cwd());
    disk_free_mb = mb(st.bavail * st.bsize);
    disk_total_mb = mb(st.blocks * st.bsize);
  } catch {}
  const mem = process.memoryUsage();
  const mem_free_mb = mb(os.freemem());
  const mem_total_mb = mb(os.totalmem());
  let db_ok = null;
  try { db.query("SELECT 1 AS one"); db_ok = true; } catch { db_ok = false; }
  const write = db && db.writeStatus ? db.writeStatus()
    : { ok: !(db && db.lastFlushError), backend: "unknown", queue: 0 };
  const report = { tg_connected, tg_expected, disk_free_mb, disk_total_mb,
    mem_free_mb, mem_total_mb, d1_write_ok: write.ok ? 1 : 0,
    db_ok, event_loop_lag_ms: eventLoopLagMs ?? null, version: version || "" };
  const { health, reasons } = computeHealth(report, version || "");
  return { ...report, health, health_reasons: reasons,
           mem: { free_mb: mem_free_mb, total_mb: mem_total_mb,
                  rss_mb: mb(mem.rss), heap_used_mb: mb(mem.heapUsed) },
           db_write: write };
}

function createNodeClient({ db, tg, dataDir, version, serverName, fullNode }) {
  const mainUrl = (process.env.MAIN_URL || "").replace(/\/$/, "");
  const stateFile = path.join(dataDir, "node.json");
  let state = null;
  try { state = JSON.parse(fs.readFileSync(stateFile, "utf8")); } catch {}
  let timer = null;
  const assigned = new Set(); // account ids currently carried

  const saveState = () => {
    fs.mkdirSync(dataDir, { recursive: true });
    fs.writeFileSync(stateFile, JSON.stringify(state), { mode: 0o600 });
  };

  async function register() {
    const pairCode = process.env.PAIR_CODE || "";
    if (!pairCode) throw new Error("MAIN_URL 已设置但缺少 PAIR_CODE（且本地无 node.json）");
    const r = await fetch(`${mainUrl}/node-api/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json",
        ...(process.env.NODE_API_KEY
          ? { "X-Node-Key": process.env.NODE_API_KEY } : {}),
        ...(process.env.NODE_API_KEY
          ? { "X-Node-Key": process.env.NODE_API_KEY } : {}) },
      body: JSON.stringify({ pair_code: pairCode,
        name: process.env.NODE_NAME || serverName || os.hostname(),
        region: process.env.NODE_REGION || "",
        address: process.env.NODE_ADDRESS || "",
        capacity: Number(process.env.NODE_CAPACITY || 0), version }),
      signal: AbortSignal.timeout(15000),
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok || !data.ok) throw new Error(`节点配对失败: ${data.error || r.status}`);
    state = { node_id: data.data.node_id, token: data.data.token, main_url: mainUrl };
    saveState();
    console.log(`paired as node ${state.node_id} with ${mainUrl}`);
    return state;
  }

  // Upsert assignment payload into the local scratch DB so the telegram
  // layer (which reads accounts/credentials from db) can connect them.
  function applyAssignment(payload) {
    for (const cred of payload.credentials || [])
      db.run(`INSERT OR REPLACE INTO global_api_credentials
              (id, name, api_id, api_hash_cipher, enabled, status, use_count)
              VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [cred.id, cred.name, cred.api_id, cred.api_hash_cipher,
         cred.enabled, cred.status || "unknown", cred.use_count || 0]);
    for (const cred of payload.legacy_credentials || [])
      db.run(`INSERT OR REPLACE INTO api_credentials (id, user_id, name, api_id, api_hash_cipher)
              VALUES (?, ?, ?, ?, ?)`,
        [cred.id, cred.user_id, cred.name, cred.api_id, cred.api_hash_cipher]);
    const seen = new Set();
    for (const a of payload.accounts || []) {
      db.run("INSERT OR IGNORE INTO users (id) VALUES (?)", [a.user_id]);
      db.run("INSERT OR IGNORE INTO gram_profiles (user_id) VALUES (?)", [a.user_id]);
      db.run(`INSERT OR REPLACE INTO tg_accounts
              (id, user_id, tg_user_id, nickname, session_cipher, owner_server,
               heartbeat_at, api_ref, global_api_ref, phone, username, owner_node_id)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [a.id, a.user_id, a.tg_user_id, a.nickname, a.session_cipher,
         a.owner_server, a.heartbeat_at, a.api_ref, a.global_api_ref,
         a.phone || "", a.username || "", a.owner_node_id]);
      seen.add(a.id);
    }
    return seen;
  }

  async function heartbeatOnce() {
    if (!state) await register();
    // Deep report: TG connected/expected, disk, memory, D1 write
    // health — main derives the ok/degraded tier from these instead
    // of assuming a heartbeat means healthy.
    const deep = collectLocalHealth({ db, tg, dataDir, version });
    const load = { loadavg: os.loadavg().map((n) => Math.round(n * 100) / 100),
      mem_free_mb: deep.mem_free_mb, mem_total_mb: deep.mem_total_mb };
    const r = await fetch(`${mainUrl}/node-api/heartbeat`, {
      method: "POST",
      headers: { "Content-Type": "application/json",
                 Authorization: `Bearer ${state.token}` },
      body: JSON.stringify({ node_id: state.node_id, version,
        accounts: fullNode ? (deep.tg_expected ?? 0) : assigned.size,
        load, tg_connected: deep.tg_connected, tg_expected: deep.tg_expected,
        disk_free_mb: deep.disk_free_mb, disk_total_mb: deep.disk_total_mb,
        mem_free_mb: deep.mem_free_mb, mem_total_mb: deep.mem_total_mb,
        d1_write_ok: deep.d1_write_ok }),
      signal: AbortSignal.timeout(20000),
    });
    const data = await r.json().catch(() => ({}));
    if (r.status === 401) {
      // Token revoked / node deleted in admin: forget and re-pair if a
      // fresh PAIR_CODE is present in env.
      state = null;
      try { fs.unlinkSync(stateFile); } catch {}
      throw new Error("节点凭证已被主站拒绝（可能已在后台删除），需要重新配对");
    }
    if (!r.ok || !data.ok) throw new Error(`心跳失败: ${data.error || r.status}`);
    if (fullNode) return data.data; // payload ignored: D1 is the truth
    const seen = applyAssignment(data.data);
    // Disconnect accounts taken away, connect newly assigned ones.
    for (const id of [...assigned])
      if (!seen.has(id)) {
        const row = db.query("SELECT user_id FROM tg_accounts WHERE id = ?", [id])[0];
        if (row) await tg.disconnectAccount(row.user_id, id).catch(() => {});
        assigned.delete(id);
      }
    const fresh = [...seen].filter((id) => !assigned.has(id));
    for (const id of seen) assigned.add(id);
    if (fresh.length && tg.connectAccounts)
      tg.connectAccounts(fresh).catch((e) =>
        console.error("node connectAccounts failed:", e && e.message));
    return data.data;
  }

  // Starts the heartbeat loop; resolves after the first attempt so the
  // caller can wait for registration (node_id known) before connecting
  // owned accounts. First-attempt failure is logged, not thrown.
  function start() {
    if (!mainUrl) return Promise.resolve(null);
    const tick = () => heartbeatOnce().catch((e) =>
      console.error("node heartbeat failed:", e && e.message));
    const first = tick();
    if (!timer) {
      timer = setInterval(tick, Number(process.env.NODE_HEARTBEAT_MS) || 30000);
      timer.unref?.();
    }
    return first;
  }

  return { start, heartbeatOnce, isPairedNode: !!mainUrl, fullNode: !!fullNode,
           get state() { return state; }, assigned };
}

module.exports = { createNodeClient, collectLocalHealth };
