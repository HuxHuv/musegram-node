"use strict";
// Server nodes: health checks, keepalive targets, and REAL node pairing.
//
// Pairing model: admin creates a node + one-time pair code (30 min, hash
// stored). The node server (same codebase, MAIN_URL + PAIR_CODE env)
// registers at POST /node-api/register and receives a long-term token
// (hash stored here, plaintext only in the node's DATA_DIR/node.json).
// It heartbeats every ~30s (load / carried accounts / version); the
// heartbeat response carries the accounts it should carry (session cipher
// + global pool credential) for a LEGACY carrier node (no D1). A FULL
// node (DB_BACKEND=d1, even with MAIN_URL set) connects to the same D1
// as main, serves every API itself, and uses MAIN_URL only for this
// pairing heartbeat — it ignores the assignment payload and reads its
// accounts from D1. Full nodes also refresh their own
// server_nodes.last_heartbeat_at directly in D1, so heartbeat freshness
// stays meaningful while main is down.
// Account ownership: tg_accounts.owner_node_id, 0 = main node itself,
// otherwise the owning server_nodes.id. New bindings are owned by the
// node that served the binding. Assignment: accounts with a session
// whose owner is missing/offline move to the least-loaded online
// carrier (capacity-aware, degraded nodes excluded while a healthy
// one exists). Offline is a double-view verdict (2026-12-20): the
// heartbeat must be stale (>90s) AND no recent mutual probe
// (GET <address>/api/ping?deep=1 every NODE_PROBE_MS, one upserted
// node_probes row per pair) may have succeeded — a node that still
// answers deep probes is reachable, so only its heartbeat channel is
// broken and its accounts stay put. Health is three-tier
// (ok|degraded|down): heartbeats carry TG connected/expected, disk,
// memory and D1 write health, and computeHealth() derives degraded
// from those instead of assuming a heartbeat means healthy. Degraded
// nodes keep their accounts but receive no new automatic assignments.
// Sustained-better-node auto-migration: when user-side latency
// reports (node_user_latency) show another eligible node beating the
// owner by >=80ms on average for >=1h, accounts migrate there, at
// most once per account per 24h (decideAutoMigration). Main is NOT assumed
// online unconditionally: from a paired node's viewpoint main counts as
// online only while it holds a fresh leader lease (see carriers()), so
// when main dies the surviving leader's sweep can take over owner=0
// accounts; when main recovers it does not steal migrated accounts back
// (their owner is a heartbeat-fresh node). With no paired nodes
// everything stays on main — single-node behavior unchanged.
//
// Health (external ping) + keepalive targets are retained for unpaired /
// manually registered nodes: periodic GET of address (NODE_HEALTH_MS),
// 2xx/3xx/401/403 alive, maintenance never overridden; keepalive list is
// keepalive_enabled nodes except maintenance (offline included).
//
// Node selection / VIP nodes: users pick a node on the Telegram login
// page (new binding's owner) and can switch an account's node later.
// A node may restrict which user groups may use it
// (server_nodes.allowed_group_ids, comma list; '' = all groups). The
// main site (id 0) is not a node and has no group restriction.
// A restricted node is a VIP node: users without permission still SEE
// it in the picker (greyed, VIP badge) but the server rejects picking
// it, and automatic assignment (auto pick + takeover sweep) never
// lands a no-permission user's account on it.
const crypto = require("crypto");
const { safeEqualStr } = require("./crypto");
const { isMainHolder } = require("./leader");

const ALIVE = (code) => (code >= 200 && code < 400) || code === 401 || code === 403;
const PAIR_TTL_MS = 30 * 60 * 1000;
// 90s = three missed 30s heartbeats. Faster would fight D1 replica
// refresh lag and cross-continent jitter; the sweep runs every 30s,
// so worst-case takeover is ~2 min.
const HEARTBEAT_STALE_MS = Number(process.env.NODE_HEARTBEAT_STALE_MS) || 90 * 1000;
const MAIN_NODE_ID = 0;

const numOrNull = (v) => {
  if (v == null || v === "") return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
};
const intOrNull = (v) => {
  const n = numOrNull(v);
  return n == null ? null : Math.round(n);
};
const normalizeAddress = (a) => String(a || "").trim().replace(/\/+$/, "");

// "v0.4.0-multi" -> [0,4,0]; null when no numeric version is present.
function versionParts(v) {
  const m = String(v || "").match(/(\d+)\.(\d+)(?:\.(\d+))?/);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3] || 0)] : null;
}
// Is `version` behind `appVersion`? Numeric compare when both parse;
// unparseable but different strings also count (a node reporting some
// other build than main's is exactly what degraded should surface).
function versionBehind(version, appVersion) {
  if (!version || !appVersion || version === appVersion) return false;
  const a = versionParts(version), b = versionParts(appVersion);
  if (!a || !b) return true;
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] < b[i];
  }
  return false; // same numeric version, different suffix: not behind
}

// Three-tier health from a deep report (heartbeat or deep ping).
// Missing fields never degrade (old nodes report less); db_ok=false
// is the only self-reported "down" — everything else is degraded:
// the process answers, but something it needs is impaired.
function computeHealth(report = {}, appVersion = "") {
  const reasons = [];
  const tgConnected = numOrNull(report.tg_connected);
  const tgExpected = numOrNull(report.tg_expected);
  if (tgExpected != null && tgExpected > 0 && tgConnected != null &&
      tgConnected / tgExpected < 0.8)
    reasons.push("tg_connection_rate_low");
  const diskFree = numOrNull(report.disk_free_mb);
  const diskTotal = numOrNull(report.disk_total_mb);
  if (diskFree != null &&
      (diskFree < 500 || (diskTotal > 0 && diskFree / diskTotal < 0.05)))
    reasons.push("disk_low");
  const d1Ok = report.d1_write_ok;
  if (d1Ok === 0 || d1Ok === false) reasons.push("d1_write_failed");
  if (versionBehind(report.version, appVersion))
    reasons.push("version_behind");
  const lag = numOrNull(report.event_loop_lag_ms);
  if (lag != null && lag > 1000) reasons.push("event_loop_lag");
  if (report.db_ok === false) reasons.push("db_unreadable");
  const health = report.db_ok === false ? "down"
    : reasons.length ? "degraded" : "ok";
  return { health, reasons };
}

// Pure sustained-better-node decision (injectable now/thresholds, so
// acceptance can time-travel). Input averages are user-side latency
// over the trailing window; state is the account's better_node_id /
// better_since / last_auto_migrated_at bookkeeping. Actions:
//  record  - candidate first seen (or changed): stamp better_since
//  clear   - no longer better: drop the candidate
//  migrate - sustained long enough and cooldown over
//  none    - keep waiting (sustain window or cooldown)
function decideAutoMigration(input = {}) {
  const now = input.now ?? Date.now();
  const minGain = input.minGainMs ?? 80;
  const minSamples = input.minSamples ?? 5;
  const sustainMs = input.sustainMs ?? 3600 * 1000;
  const cooldownMs = input.cooldownMs ?? 24 * 3600 * 1000;
  const { ownerNodeId, bestNodeId } = input;
  const better = input.enabled !== false &&
    ownerNodeId != null && bestNodeId != null && bestNodeId !== ownerNodeId &&
    (input.ownerSamples ?? 0) >= minSamples &&
    (input.bestSamples ?? 0) >= minSamples &&
    input.ownerAvgMs != null && input.bestAvgMs != null &&
    input.ownerAvgMs - input.bestAvgMs >= minGain;
  if (!better)
    return { action: input.betterNodeId != null ? "clear" : "none",
             reason: "not_better" };
  if (input.betterNodeId !== bestNodeId || !input.betterSince)
    return { action: "record", reason: "first_seen", betterNodeId: bestNodeId,
             betterSince: now };
  if (now - input.betterSince < sustainMs)
    return { action: "none", reason: "sustaining" };
  if (input.lastAutoMigratedAt &&
      now - input.lastAutoMigratedAt < cooldownMs)
    return { action: "none", reason: "cooldown" };
  return { action: "migrate", reason: "sustained_better",
           betterNodeId: bestNodeId };
}

const hashSecret = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");

const parseGroupIds = (v) => [...new Set(String(v ?? "")
  .split(",").map((s) => Number(s.trim()))
  .filter((n) => Number.isInteger(n) && n > 0))];

function createNodes({ db, getSelfNodeId, getSelfToken, getIsLeader, getGroupId,
                       getMainNodeInfo, appVersion, getSelfHealth, autoMigrate,
                       probeMs, probeFreshMs, fetchImpl } = {}) {
  // This instance's carrier id: 0 = main, >0 = paired node id, null =
  // paired but not registered yet. Defaults to main (legacy/tests).
  const selfNodeId = () => (getSelfNodeId ? getSelfNodeId() : MAIN_NODE_ID);
  // When a leader lease is wired (full nodes), assignment sweeps only
  // run on the holder; unwired (legacy/tests) assignment always runs.
  const mayAssign = () => !getIsLeader || getIsLeader();
  const doFetch = fetchImpl || fetch;
  const PROBE_MS = probeMs ??
    (process.env.NODE_PROBE_MS === undefined ? 45000
      : Number(process.env.NODE_PROBE_MS));
  // A successful probe this recent proves reachability even when the
  // heartbeat is stale (probes overwrite their pair row each cycle,
  // so a dead node turns its ok rows into failures within ~1 cycle).
  const PROBE_FRESH_MS = probeFreshMs ??
    (Number(process.env.NODE_PROBE_FRESH_MS) || 150 * 1000);
  const envNum = (name, dflt) => {
    const n = Number(process.env[name]);
    return Number.isFinite(n) && process.env[name] !== undefined ? n : dflt;
  };
  const autoCfg = {
    enabled: process.env.AUTO_MIGRATE_ENABLED !== "0",
    minGainMs: envNum("AUTO_MIGRATE_MIN_GAIN_MS", 80),
    minSamples: envNum("AUTO_MIGRATE_MIN_SAMPLES", 5),
    sustainMs: envNum("AUTO_MIGRATE_SUSTAIN_MS", 3600 * 1000),
    cooldownMs: envNum("AUTO_MIGRATE_COOLDOWN_MS", 24 * 3600 * 1000),
    windowMs: envNum("AUTO_MIGRATE_WINDOW_MS", 3600 * 1000),
    maxPerSweep: envNum("AUTO_MIGRATE_MAX_PER_SWEEP", 20),
    ...(autoMigrate || {}),
  };
  // This instance's own health tier (main has no server_nodes row;
  // a paired node's row is written by its heartbeat, but the live
  // value is fresher). Unknown counts as ok for allocation.
  const selfHealth = () => {
    try {
      const h = getSelfHealth && getSelfHealth();
      return h === "degraded" || h === "down" ? h : "ok";
    } catch { return "ok"; }
  };
  const rowHealth = (node) =>
    node && (node.health === "degraded" || node.status === "degraded")
      ? "degraded"
      : node && node.health === "down" ? "down" : "ok";
  // ---------- health / keepalive (pre-existing behavior) ----------
  async function checkNode(node) {
    const address = String(node.address || "").trim();
    const started = Date.now();
    let code = null, health = "down", error = null;
    if (/^https?:\/\//.test(address)) {
      try {
        const r = await doFetch(address, { redirect: "manual",
          signal: AbortSignal.timeout(8000),
          headers: { "User-Agent": "gram-multi-health/1.0" } });
        code = r.status;
        health = ALIVE(code) ? "ok" : "down";
        try { await r.body?.cancel(); } catch {}
      } catch (e) { error = e.message || String(e); }
    } else {
      error = "address 不是 http(s) URL";
    }
    const latency = Date.now() - started;
    // A paired node that is heartbeating (or answering mutual deep
    // probes) is online regardless of the external root ping, and
    // its heartbeat-derived tier (ok/degraded) is not overwritten by
    // this shallow check. Maintenance is never overridden.
    const pairedOnline = isPairedOnline(node);
    let status, finalHealth = health;
    if (node.status === "maintenance") {
      status = "maintenance";
    } else if (pairedOnline) {
      finalHealth = rowHealth(node) === "down"
        ? (health === "ok" ? "ok" : "degraded") : rowHealth(node);
      status = finalHealth === "degraded" ? "degraded" : "online";
    } else {
      status = health === "ok" ? "online" : "offline";
    }
    db.run(`UPDATE server_nodes SET health = ?, last_checked_at = datetime('now'),
            last_status_code = ?, latency_ms = ?, status = ? WHERE id = ?`,
      [finalHealth, code, latency, status, node.id]);
    const row = db.query("SELECT * FROM server_nodes WHERE id = ?", [node.id])[0];
    return { ...row, error };
  }

  async function checkAll() {
    const nodes = db.query("SELECT * FROM server_nodes WHERE address <> '' ORDER BY id");
    const results = [];
    for (const n of nodes) results.push(await checkNode(n));
    refreshPairingStatus();
    return results;
  }

  function keepaliveTargets() {
    try {
      return db.query(`SELECT address FROM server_nodes
                       WHERE keepalive_enabled = 1 AND status <> 'maintenance' AND address <> ''`)
        .map((r) => String(r.address).trim())
        .filter((a) => /^https?:\/\//.test(a))
        .map((a) => (a.endsWith("/") ? a : a + "/"));
    } catch { return []; }
  }

  // Leader-lease singleton: health checks run on the lease holder only
  // (index.js starts/stops this on acquire/lose). Idempotent start.
  let healthTimers = null;
  function startHealthTimer() {
    if (healthTimers) return healthTimers.timer;
    const ms = process.env.NODE_HEALTH_MS === undefined
      ? 5 * 60 * 1000 : Number(process.env.NODE_HEALTH_MS);
    if (!ms || ms <= 0) return null;
    const tick = () => checkAll().catch((e) => console.error("node health check failed:", e && e.message));
    const first = setTimeout(tick, Math.min(ms, 30 * 1000));
    first.unref?.();
    const timer = setInterval(tick, ms);
    timer.unref?.();
    healthTimers = { first, timer };
    return timer;
  }
  function stopHealthTimer() {
    if (!healthTimers) return;
    clearTimeout(healthTimers.first);
    clearInterval(healthTimers.timer);
    healthTimers = null;
  }

  // ---------- pairing ----------
  const nodeById = (id) =>
    db.query("SELECT * FROM server_nodes WHERE id = ?", [Number(id)])[0] || null;

  const heartbeatFresh = (node, now = Date.now()) =>
    !!(node && node.last_heartbeat_at &&
       now - node.last_heartbeat_at <= HEARTBEAT_STALE_MS);

  // Mutual-probe view: some full node got a successful deep ping
  // from this carrier recently. Table may be absent on a pre-migration
  // replica — that reads as "no probe data", never as alive.
  function probeAlive(nodeId, now = Date.now()) {
    try {
      const r = db.query(`SELECT MAX(checked_at) AS at FROM node_probes
                          WHERE to_node_id = ? AND ok = 1`, [nodeId])[0];
      return !!(r && r.at && now - r.at <= PROBE_FRESH_MS);
    } catch { return false; }
  }

  // Online = fresh heartbeat OR recent successful mutual probe
  // (double view). Maintenance is never online for allocation.
  const isPairedOnline = (node, now = Date.now()) =>
    !!(node && node.token_hash && node.status !== "maintenance" &&
       (heartbeatFresh(node, now) || probeAlive(node.id, now)));

  // ---------- VIP node group restriction ----------
  // Allowed group ids for a carrier id. [] = unrestricted. The main
  // site (id 0) is not a node: never VIP-restricted (any legacy
  // main_node_allowed_group_ids setting is ignored).
  function allowedGroupsFor(nodeId) {
    if (Number(nodeId) === MAIN_NODE_ID) return [];
    const row = nodeById(nodeId);
    return row ? parseGroupIds(row.allowed_group_ids) : [];
  }
  const isVipNode = (nodeId) => allowedGroupsFor(nodeId).length > 0;
  // groupId null/unknown only passes unrestricted nodes.
  function canUseNode(groupId, nodeId) {
    const allowed = allowedGroupsFor(nodeId);
    return !allowed.length || (groupId != null && allowed.includes(Number(groupId)));
  }
  // Effective group of a user (membership-expiry aware when the caller
  // wires getGroupId; raw profile group otherwise).
  function groupOfUser(userId) {
    if (getGroupId) { try { return getGroupId(userId); } catch { /* fall through */ } }
    try {
      const p = db.query("SELECT group_id FROM gram_profiles WHERE user_id = ?", [userId])[0];
      return p ? p.group_id : null;
    } catch { return null; }
  }
  const mainNodeInfo = () => {
    const info = (getMainNodeInfo && getMainNodeInfo()) || {};
    return { name: info.name || "主站", region: info.region || "",
             address: info.address || "" };
  };

  // Issue (or re-issue) a one-time pair code for a node row. Plaintext is
  // returned once for the admin to paste into the node's env.
  function issuePairCode(nodeId) {
    const code = "pair-" + crypto.randomBytes(12).toString("hex");
    db.run("UPDATE server_nodes SET pair_code_hash = ?, pair_expires_at = ? WHERE id = ?",
      [hashSecret(code), Date.now() + PAIR_TTL_MS, nodeId]);
    return { pair_code: code, expires_at: Date.now() + PAIR_TTL_MS };
  }

  // Node registration: exchange a valid pair code for a long-term token.
  // Returns {node, token} or throws {status}.
  function registerNode({ pair_code, name, region, address, version, capacity }) {
    if (!pair_code) { const e = new Error("缺少配对码"); e.status = 400; throw e; }
    const hash = hashSecret(pair_code);
    const node = db.query("SELECT * FROM server_nodes WHERE pair_code_hash = ?", [hash])[0];
    if (!node) { const e = new Error("配对码无效"); e.status = 401; throw e; }
    if (!node.pair_expires_at || node.pair_expires_at < Date.now()) {
      db.run("UPDATE server_nodes SET pair_code_hash = NULL, pair_expires_at = NULL WHERE id = ?", [node.id]);
      const e = new Error("配对码已过期，请在后台重新生成"); e.status = 401; throw e;
    }
    const token = "node-" + crypto.randomBytes(24).toString("hex");
    db.run(`UPDATE server_nodes SET pair_code_hash = NULL, pair_expires_at = NULL,
            token_hash = ?, paired_at = datetime('now'), last_heartbeat_at = ?,
            status = CASE WHEN status = 'maintenance' THEN 'maintenance'
                          ELSE 'online' END,
            health = 'ok', health_detail = NULL,
            name = CASE WHEN ? != '' THEN ? ELSE name END,
            region = CASE WHEN ? != '' THEN ? ELSE region END,
            address = CASE WHEN ? != '' THEN ? ELSE address END,
            version = ?, capacity = CASE WHEN ? > 0 THEN ? ELSE capacity END
            WHERE id = ?`,
      [hashSecret(token), Date.now(),
       name || "", name || "", region || "", region || "",
       address || "", address || "", version || "",
       Number(capacity || 0), Number(capacity || 0), node.id]);
    return { node: nodeById(node.id), token };
  }

  function authenticateNode(nodeId, token) {
    const node = nodeById(nodeId);
    if (!node || !node.token_hash || !token) return null;
    return safeEqualStr(hashSecret(token), node.token_hash) ? node : null;
  }

  // Reconcile paired-node status with the double view: heartbeat
  // stale AND no recent successful probe => offline/down (takeover
  // may proceed). Heartbeat stale but probe-alive => degraded: the
  // node answers, only its heartbeat channel is broken, so accounts
  // are NOT taken over. Back to online/degraded-by-report is handled
  // by heartbeat itself. Maintenance is never overridden.
  // Returns ids that went offline.
  function refreshPairingStatus(now = Date.now()) {
    const wentOffline = [];
    for (const node of db.query("SELECT * FROM server_nodes WHERE token_hash IS NOT NULL")) {
      if (node.status === "maintenance") continue;
      if (heartbeatFresh(node, now)) continue;
      if (probeAlive(node.id, now)) {
        if (node.status !== "degraded" || node.health !== "degraded")
          db.run(`UPDATE server_nodes SET status = 'degraded',
                  health = 'degraded', health_detail = ? WHERE id = ?`,
            [JSON.stringify({ reasons: ["heartbeat_stale_probe_ok"],
                              at: now }), node.id]);
        continue;
      }
      if (node.status !== "offline" || node.health !== "down") {
        db.run(`UPDATE server_nodes SET status = 'offline', health = 'down',
                health_detail = ? WHERE id = ?`,
          [JSON.stringify({ reasons: ["heartbeat_stale_probe_failed"],
                            at: now }), node.id]);
        wentOffline.push(node.id);
      }
    }
    return wentOffline;
  }

  // ---------- account assignment / takeover ----------
  const leaseRow = () => {
    try {
      return db.query("SELECT holder, expires_at FROM leader_lease WHERE id = 1")[0] || null;
    } catch { return null; }
  };
  // Is main alive, from this node's viewpoint? If we ARE main, yes.
  // From a paired node, main has no server_nodes row/heartbeat to check,
  // so the leader lease is the liveness signal: main counts as online
  // only while it holds a fresh lease. If the lease is expired or held
  // by another node, main is treated as down — that is what lets a
  // surviving node's sweep take over owner=0 accounts after main dies,
  // and stops a recovered main from being handed orphans while the
  // current leader still holds the lease.
  function mainOnline(now = Date.now()) {
    if (selfNodeId() === MAIN_NODE_ID) return true;
    const lease = leaseRow();
    if (lease && isMainHolder(lease.holder) && lease.expires_at > now)
      return true;
    // Double view for main too: a recent successful deep probe of
    // main's address means it is serving even if its lease lapsed
    // (e.g. lease lost to a peer while main stayed up) — do not
    // take over owner=0 accounts from a reachable main.
    return probeAlive(MAIN_NODE_ID, now);
  }

  // Online carriers: main (id 0, capacity = MAIN_NODE_CAPACITY or ∞,
  // only when mainOnline) plus paired-online nodes. This node itself is
  // always a carrier when it is a paired node — it is demonstrably
  // alive (it is running the sweep) even if its heartbeat row went
  // stale because main, the heartbeat endpoint, is down. Load =
  // accounts currently owned.
  function carriers(now = Date.now()) {
    const counts = new Map();
    for (const r of db.query(
      "SELECT owner_node_id AS n, COUNT(*) AS c FROM tg_accounts WHERE session_cipher <> '' GROUP BY owner_node_id"))
      counts.set(r.n == null ? MAIN_NODE_ID : r.n, r.c);
    const list = [];
    if (mainOnline(now)) {
      const mainCap = Number(process.env.MAIN_NODE_CAPACITY) || 0;
      list.push({ id: MAIN_NODE_ID, capacity: mainCap, ...mainNodeInfo(),
                  allowed_groups: allowedGroupsFor(MAIN_NODE_ID),
                  // Only the main instance itself knows its deep
                  // health; peers assume ok (main has no row).
                  health: selfNodeId() === MAIN_NODE_ID ? selfHealth() : "ok",
                  load: counts.get(MAIN_NODE_ID) || 0, main: true });
    }
    const self = selfNodeId();
    const seen = new Set(list.map((c) => c.id));
    for (const node of db.query("SELECT * FROM server_nodes WHERE token_hash IS NOT NULL ORDER BY id")) {
      if (seen.has(node.id)) continue;
      if (isPairedOnline(node, now) || node.id === self) {
        list.push({ id: node.id, capacity: node.capacity || 0,
                    name: node.name, region: node.region || "",
                    address: node.address || "",
                    allowed_groups: parseGroupIds(node.allowed_group_ids),
                    health: node.id === self ? selfHealth() : rowHealth(node),
                    status: node.status,
                    load: counts.get(node.id) || 0, self: node.id === self });
        seen.add(node.id);
      }
    }
    if (self && !seen.has(self)) {
      // Paired full node whose row is missing/stale in this replica:
      // still a carrier (see above), capacity from env.
      list.push({ id: self, capacity: Number(process.env.NODE_CAPACITY) || 0,
                  name: "", region: "", address: "",
                  allowed_groups: allowedGroupsFor(self),
                  health: selfHealth(),
                  load: counts.get(self) || 0, self: true });
    }
    return list;
  }

  // Public online-node list for GET /api/site (front door speed-tests
  // each address via /api/ping): paired nodes need a fresh heartbeat,
  // unpaired manually-registered nodes need status='online'; maintenance
  // is always excluded. Only name/region/address leave the server.
  function publicNodes(now = Date.now()) {
    const out = [];
    for (const node of db.query("SELECT * FROM server_nodes ORDER BY id")) {
      if (!node.address || node.status === "maintenance") continue;
      const online = node.token_hash
        ? isPairedOnline(node, now) || node.id === selfNodeId()
        : node.status === "online";
      if (online)
        out.push({ id: node.id, name: node.name, region: node.region || "",
                   address: node.address, health: rowHealth(node),
                   vip: parseGroupIds(node.allowed_group_ids).length > 0 });
    }
    return out;
  }

  // Online carriers a user may pick from (login-page 节点选择 /
  // account-management switch): main (id 0) + paired-online nodes.
  // Unpaired registry rows are NOT carriers and never appear here.
  // VIP nodes the user's group cannot use stay listed with
  // allowed=false so the UI can grey them out with a VIP badge.
  function selectableNodes(groupId, now = Date.now()) {
    return carriers(now).map((c) => ({
      id: c.id, name: c.name || (c.main ? "主站" : `节点 ${c.id}`),
      region: c.region || "", address: c.address || "",
      vip: (c.allowed_groups || []).length > 0,
      allowed: canUseNode(groupId, c.id),
      // health lets the picker grey/mark degraded nodes; picking one
      // explicitly is still allowed (validateNodeChoice), only
      // automatic allocation avoids them.
      health: c.health || "ok",
      load: c.load, capacity: c.capacity || 0,
      self: !!c.self, main: !!c.main,
    }));
  }

  // Validate an explicit node pick. Returns the carrier; throws
  // {status} with a user-facing message otherwise. This is the
  // server-side VIP gate — the greyed UI is only cosmetic.
  function validateNodeChoice(groupId, nodeId, now = Date.now()) {
    const id = Number(nodeId);
    if (!Number.isInteger(id) || id < 0) {
      const e = new Error("所选节点不存在"); e.status = 400; throw e;
    }
    if (id !== MAIN_NODE_ID && !nodeById(id)) {
      const e = new Error("所选节点不存在"); e.status = 400; throw e;
    }
    const carrier = carriers(now).find((c) => c.id === id);
    if (!carrier) {
      const e = new Error("所选节点当前离线，请换一个节点或选自动"); e.status = 400; throw e;
    }
    if (!canUseNode(groupId, id)) {
      const e = new Error("该节点为 VIP 节点，当前用户组无权使用"); e.status = 403; throw e;
    }
    return carrier;
  }

  // Automatic target among usable carriers, least-loaded first, with
  // degraded nodes excluded while any healthy alternative exists
  // (degraded = stop new allocations, keep existing accounts). If
  // every usable carrier is degraded, fall back to the least-loaded
  // degraded one rather than leaving the account nowhere. Capacity
  // ranks inside each tier: healthy-with-room, degraded-with-room,
  // healthy-full, degraded-full.
  function pickTarget(usable) {
    if (!usable.length) return null;
    const tier = (c) =>
      (c.health === "degraded" ? 1 : 0) +
      (c.capacity && c.load >= c.capacity ? 2 : 0);
    return [...usable].sort((a, b) =>
      tier(a) - tier(b) || a.load - b.load || a.id - b.id)[0];
  }

  // Automatic assignment: least-loaded online carrier the group may
  // use (capacity-aware, degraded-avoiding). VIP nodes are skipped
  // for groups without permission. Returns carrier or null.
  function pickAutoNode(groupId, now = Date.now()) {
    return pickTarget(carriers(now).filter((c) => canUseNode(groupId, c.id)));
  }

  // Reassign accounts whose owner is gone (unassigned, unknown node, or
  // heartbeat-stale) to the least-loaded online carrier the owner's
  // group may use — automatic assignment never lands a no-permission
  // user on a VIP node. Accounts sitting on a VIP node their group can
  // no longer use (restriction added / membership expired) are moved
  // off the same way. Accounts already on a usable online carrier stay
  // put (no flapping). Returns moves made.
  function assignAccounts(now = Date.now()) {
    refreshPairingStatus(now);
    const online = carriers(now);
    if (!online.length) return [];
    const onlineIds = new Set(online.map((c) => c.id));
    const accounts = db.query(
      `SELECT id, user_id, owner_node_id, better_node_id, better_since,
              last_auto_migrated_at
       FROM tg_accounts WHERE session_cipher <> '' ORDER BY id`);
    // Orphans: unassigned, owner offline by the double view, or owner
    // is a VIP node the group may no longer use. A degraded-but-online
    // owner keeps its accounts (degraded only stops new allocations).
    const orphans = accounts.filter((a) =>
      a.owner_node_id == null || !onlineIds.has(a.owner_node_id) ||
      !canUseNode(groupOfUser(a.user_id), a.owner_node_id));
    const moves = [];
    const movedIds = new Set();
    for (const acct of orphans) {
      const usable = online.filter((c) => canUseNode(groupOfUser(acct.user_id), c.id));
      if (!usable.length) continue; // nowhere allowed: leave as-is
      const target = pickTarget(usable);
      if (target.id === acct.owner_node_id) continue;
      db.run(`UPDATE tg_accounts SET owner_node_id = ?,
              owner_server = ?, heartbeat_at = datetime('now'),
              better_node_id = NULL, better_since = NULL WHERE id = ?`,
        [target.id, target.id === MAIN_NODE_ID ? "main" : `node:${target.id}`, acct.id]);
      target.load += 1;
      movedIds.add(acct.id);
      moves.push({ account_id: acct.id, from: acct.owner_node_id,
                   to: target.id, reason: "takeover" });
    }
    moves.push(...autoMigrateAccounts(now, online, accounts, movedIds));
    return moves;
  }

  // Trailing-window user-side latency per node: {nodeId: {avg_ms,
  // samples}}. Aggregate across users (reports are anonymous), so it
  // answers "which node is faster for users in general", not for one
  // account — hence the conservative gain/sustain/cooldown gates.
  function latencyAverages(now, windowMs) {
    const out = new Map();
    try {
      for (const r of db.query(
        `SELECT node_id, AVG(latency_ms) AS avg_ms, COUNT(*) AS n
         FROM node_user_latency WHERE created_at >= ? GROUP BY node_id`,
        [now - windowMs]))
        out.set(r.node_id, { avg_ms: r.avg_ms, samples: r.n });
    } catch { /* table absent on pre-migration replica */ }
    return out;
  }

  // Sustained-better-node migration, run inside the leader sweep
  // (assignAccounts). Candidate = eligible carrier (group may use
  // it, not degraded, has capacity) with enough latency samples and
  // the lowest average; the pure decideAutoMigration() gates on
  // gain/samples/sustain/cooldown. Bookkeeping writes only happen
  // when the candidate state actually changes.
  function autoMigrateAccounts(now, online, accounts, movedIds) {
    if (!autoCfg.enabled) return [];
    const averages = latencyAverages(now, autoCfg.windowMs);
    if (!averages.size) return [];
    const byId = new Map(online.map((c) => [c.id, c]));
    const moves = [];
    for (const acct of accounts) {
      if (moves.length >= autoCfg.maxPerSweep) break;
      if (movedIds.has(acct.id) || acct.owner_node_id == null ||
          !byId.has(acct.owner_node_id)) continue;
      const ownerAvg = averages.get(acct.owner_node_id);
      const groupId = groupOfUser(acct.user_id);
      let best = null;
      for (const c of online) {
        if (c.id === acct.owner_node_id || c.health === "degraded") continue;
        if (!canUseNode(groupId, c.id)) continue;
        if (c.capacity && c.load >= c.capacity) continue;
        const avg = averages.get(c.id);
        if (!avg || avg.samples < autoCfg.minSamples) continue;
        if (!best || avg.avg_ms < best.avg.avg_ms) best = { carrier: c, avg };
      }
      const decision = decideAutoMigration({
        now, enabled: autoCfg.enabled,
        ownerNodeId: acct.owner_node_id,
        ownerAvgMs: ownerAvg ? ownerAvg.avg_ms : null,
        ownerSamples: ownerAvg ? ownerAvg.samples : 0,
        bestNodeId: best ? best.carrier.id : null,
        bestAvgMs: best ? best.avg.avg_ms : null,
        bestSamples: best ? best.avg.samples : 0,
        betterNodeId: acct.better_node_id, betterSince: acct.better_since,
        lastAutoMigratedAt: acct.last_auto_migrated_at,
        minGainMs: autoCfg.minGainMs, minSamples: autoCfg.minSamples,
        sustainMs: autoCfg.sustainMs, cooldownMs: autoCfg.cooldownMs,
      });
      if (decision.action === "record") {
        db.run(`UPDATE tg_accounts SET better_node_id = ?, better_since = ?
                WHERE id = ?`,
          [decision.betterNodeId, decision.betterSince, acct.id]);
      } else if (decision.action === "clear") {
        db.run(`UPDATE tg_accounts SET better_node_id = NULL,
                better_since = NULL WHERE id = ?`, [acct.id]);
      } else if (decision.action === "migrate" && best) {
        db.run(`UPDATE tg_accounts SET owner_node_id = ?,
                owner_server = ?, heartbeat_at = datetime('now'),
                better_node_id = NULL, better_since = NULL,
                last_auto_migrated_at = ? WHERE id = ?`,
          [best.carrier.id,
           best.carrier.id === MAIN_NODE_ID ? "main" : `node:${best.carrier.id}`,
           now, acct.id]);
        best.carrier.load += 1;
        moves.push({ account_id: acct.id, from: acct.owner_node_id,
                     to: best.carrier.id, reason: "auto_latency" });
      }
    }
    return moves;
  }

  // Payload a node needs to carry its accounts: account rows (session
  // cipher included — transport is HTTPS + node token) and the global
  // pool credentials they reference (api_hash still cipher text; the node
  // shares MASTER_KEY via env to decrypt, same as main).
  function assignmentPayload(nodeId) {
    const accounts = db.query(
      "SELECT * FROM tg_accounts WHERE owner_node_id = ? AND session_cipher <> '' ORDER BY id",
      [nodeId]);
    const credIds = [...new Set(accounts.map((a) => a.global_api_ref).filter(Boolean))];
    const credentials = credIds.length
      ? db.query(`SELECT * FROM global_api_credentials WHERE id IN (${credIds.map(() => "?").join(",")})`, credIds)
      : [];
    const legacyIds = [...new Set(accounts.map((a) => a.api_ref).filter(Boolean))];
    const legacyCredentials = legacyIds.length
      ? db.query(`SELECT * FROM api_credentials WHERE id IN (${legacyIds.map(() => "?").join(",")})`, legacyIds)
      : [];
    return { accounts, credentials, legacy_credentials: legacyCredentials };
  }

  // Persist a deep heartbeat report and derive the tier. Fields the
  // node did not report keep their previous values (COALESCE), so an
  // old-build node heartbeating without deep fields does not wipe
  // the last known state — but its tier is then computed from what
  // it did report (version included). Maintenance status is never
  // overridden by a heartbeat. Returns {health, status, reasons}.
  function applyHeartbeatReport(nodeId, report = {}, now = Date.now()) {
    const load = report.load || {};
    const fields = {
      tg_connected: intOrNull(report.tg_connected),
      tg_expected: intOrNull(report.tg_expected),
      disk_free_mb: intOrNull(report.disk_free_mb),
      disk_total_mb: intOrNull(report.disk_total_mb),
      mem_free_mb: intOrNull(report.mem_free_mb ?? load.mem_free_mb),
      mem_total_mb: intOrNull(report.mem_total_mb ?? load.mem_total_mb),
      d1_write_ok: report.d1_write_ok == null ? null
        : (report.d1_write_ok === false || report.d1_write_ok === 0 ? 0 : 1),
    };
    const { health, reasons } = computeHealth(
      { ...fields, version: report.version || "" }, appVersion || "");
    const status = health === "degraded" ? "degraded" : "online";
    db.run(`UPDATE server_nodes SET last_heartbeat_at = ?,
            status = CASE WHEN status = 'maintenance' THEN 'maintenance'
                          ELSE ? END,
            health = ?, health_detail = ?,
            reported_accounts = COALESCE(?, reported_accounts),
            reported_load = COALESCE(?, reported_load),
            version = CASE WHEN ? != '' THEN ? ELSE version END,
            tg_connected = COALESCE(?, tg_connected),
            tg_expected = COALESCE(?, tg_expected),
            disk_free_mb = COALESCE(?, disk_free_mb),
            disk_total_mb = COALESCE(?, disk_total_mb),
            mem_free_mb = COALESCE(?, mem_free_mb),
            mem_total_mb = COALESCE(?, mem_total_mb),
            d1_write_ok = COALESCE(?, d1_write_ok)
            WHERE id = ?`,
      [now, status, health,
       JSON.stringify({ reasons, at: now }),
       report.accounts ?? null,
       report.load ? JSON.stringify(report.load) : null,
       report.version || "", report.version || "",
       fields.tg_connected, fields.tg_expected,
       fields.disk_free_mb, fields.disk_total_mb,
       fields.mem_free_mb, fields.mem_total_mb, fields.d1_write_ok,
       nodeId]);
    const row = nodeById(nodeId);
    return { health, status: row ? row.status : status, reasons };
  }

  // Heartbeat: record report, run assignment (takeover), return payload.
  function heartbeat(node, report = {}, now = Date.now()) {
    const applied = applyHeartbeatReport(node.id, report, now);
    // Assignment is a leader singleton: a non-leader full node answering
    // a heartbeat must not reshuffle ownership. Legacy/main-unwired
    // behavior (always assign) is preserved via mayAssign().
    const moves = mayAssign() ? assignAccounts(now) : [];
    return { moves, health: applied.health, status: applied.status,
             ...assignmentPayload(node.id) };
  }

  // Full paired node refreshing its own row directly in D1 (main may
  // be down; the HTTP heartbeat to main also lands here when main is
  // reachable). Same tier derivation as a received heartbeat. Main
  // (id 0) has no row and is a no-op.
  function heartbeatSelf(report = {}, now = Date.now()) {
    const self = selfNodeId();
    if (!self) return null;
    return applyHeartbeatReport(self, report, now);
  }

  // ---------- mutual deep probes ----------
  // Targets: every other paired node with an address (stale/offline
  // included — probing them is the second view; maintenance skipped)
  // plus main (id 0) when we are not main and its address is known
  // via getMainNodeInfo (MAIN_ADDRESS / MAIN_URL). Without a known
  // main address main simply is not probed and its liveness stays
  // lease-based. Self is never probed.
  function probeTargets() {
    const self = selfNodeId();
    const targets = [];
    if (self !== MAIN_NODE_ID) {
      const addr = normalizeAddress(mainNodeInfo().address);
      if (/^https?:\/\//.test(addr))
        targets.push({ id: MAIN_NODE_ID, address: addr });
    }
    for (const node of db.query(
      "SELECT * FROM server_nodes WHERE token_hash IS NOT NULL ORDER BY id")) {
      if (node.id === self || node.status === "maintenance") continue;
      const addr = normalizeAddress(node.address);
      if (/^https?:\/\//.test(addr))
        targets.push({ id: node.id, address: addr });
    }
    return targets;
  }

  function recordProbe({ from_node_id, to_node_id, ok, latency_ms,
                         checked_at, error }) {
    db.run(`INSERT INTO node_probes
              (from_node_id, to_node_id, ok, latency_ms, checked_at, error)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(from_node_id, to_node_id) DO UPDATE SET
              ok = excluded.ok, latency_ms = excluded.latency_ms,
              checked_at = excluded.checked_at, error = excluded.error`,
      [from_node_id, to_node_id, ok ? 1 : 0,
       latency_ms ?? null, checked_at ?? Date.now(),
       error ? String(error).slice(0, 300) : null]);
  }

  // One mutual-probe round: deep-ping every target, upsert one row
  // per pair (bounded D1 write amplification). A degraded answer is
  // still alive (ok=1); down / non-200 / unreachable is ok=0.
  async function probePeers(now = Date.now()) {
    const self = selfNodeId();
    if (self == null) return []; // paired but unregistered yet
    const results = [];
    for (const target of probeTargets()) {
      const started = Date.now();
      let ok = false, error = null;
      try {
        // Deep fields are credential-gated on the receiving side
        // (2026-12-20): present this node's pairing token so the
        // peer answers with the deep snapshot + node_id identity.
        // Main (id 0) has no token; its probes get the plain reply,
        // which still proves liveness (ok + HTTP 200).
        const selfToken = getSelfToken ? getSelfToken() : null;
        const headers = { "User-Agent": "gram-multi-probe/1.0",
                          "X-Node-Id": String(self) };
        if (selfToken) headers.Authorization = `Bearer ${selfToken}`;
        const r = await doFetch(`${target.address}/api/ping?deep=1`, {
          redirect: "manual",
          signal: AbortSignal.timeout(
            Number(process.env.NODE_PROBE_TIMEOUT_MS) || 8000),
          headers });
        const body = await r.json().catch(() => null);
        const health = body && (body.health ||
          (body.data && body.data.health));
        // Identity check: an address may sit behind the front door
        // (e.g. MAIN_URL), which can route to a different node. A
        // deep answer naming another carrier id proves nothing about
        // the target. Old builds without node_id are accepted.
        const answeredId = body && (body.node_id ??
          (body.data && body.data.node_id));
        const wrongNode = answeredId != null &&
          Number(answeredId) !== target.id;
        ok = r.status === 200 && health !== "down" && !wrongNode &&
          !(body && body.ok === false);
        if (!ok) error = wrongNode
          ? `wrong_node:${answeredId}`
          : `HTTP ${r.status}${health ? " " + health : ""}`;
      } catch (e) { error = e.message || String(e); }
      const row = { from_node_id: self, to_node_id: target.id, ok,
                    latency_ms: Date.now() - started,
                    checked_at: now, error };
      try { recordProbe(row); } catch (e) {
        console.error("probe record failed:", e && e.message);
      }
      results.push(row);
    }
    return results;
  }

  // Probe rows touching a node: incoming = peers probing it,
  // outgoing = it probing peers. For the admin node view.
  function probesFor(nodeId) {
    const view = (r) => ({ from_node_id: r.from_node_id,
      to_node_id: r.to_node_id, ok: !!r.ok,
      latency_ms: r.latency_ms ?? null, checked_at: r.checked_at,
      error: r.error || null });
    try {
      return {
        incoming: db.query(
          "SELECT * FROM node_probes WHERE to_node_id = ? ORDER BY from_node_id",
          [nodeId]).map(view),
        outgoing: db.query(
          "SELECT * FROM node_probes WHERE from_node_id = ? ORDER BY to_node_id",
          [nodeId]).map(view),
      };
    } catch { return { incoming: [], outgoing: [] }; }
  }

  // Every full node probes (not leader-only — mutual means mutual).
  // index.js starts this on full nodes only; legacy carriers have a
  // scratch DB and skip it. Idempotent start, unref'd timers.
  let probeTimers = null;
  function startProbeTimer() {
    if (probeTimers) return probeTimers.timer;
    if (!PROBE_MS || PROBE_MS <= 0) return null;
    const tick = () => probePeers().catch((e) =>
      console.error("node probe failed:", e && e.message));
    const first = setTimeout(tick, Math.min(PROBE_MS, 10000));
    first.unref?.();
    const timer = setInterval(tick, PROBE_MS);
    timer.unref?.();
    probeTimers = { first, timer };
    return timer;
  }
  function stopProbeTimer() {
    if (!probeTimers) return;
    clearTimeout(probeTimers.first);
    clearInterval(probeTimers.timer);
    probeTimers = null;
  }

  // ---------- anonymous user-side latency reports ----------
  // Address whitelist: main (when its address is known) + every
  // registered node address. Reports for anything else are dropped,
  // so the endpoint cannot be used to write arbitrary rows.
  function knownNodeAddresses() {
    const map = new Map();
    const mainAddr = normalizeAddress(mainNodeInfo().address);
    if (mainAddr) map.set(mainAddr, MAIN_NODE_ID);
    for (const node of db.query(
      "SELECT id, address FROM server_nodes WHERE address <> '' ORDER BY id")) {
      const addr = normalizeAddress(node.address);
      if (addr && !map.has(addr)) map.set(addr, node.id);
    }
    return map;
  }

  // Validate + store a batch (<=20). Invalid entries are counted as
  // rejected, not fatal; an oversized/non-array batch throws 400.
  // Prunes rows older than 7 days on every accepted write.
  function recordUserLatency(reports, now = Date.now()) {
    if (!Array.isArray(reports) || reports.length > 20) {
      const e = new Error("reports 需为数组且每请求不超过 20 条");
      e.status = 400; throw e;
    }
    const known = knownNodeAddresses();
    let accepted = 0, rejected = 0;
    for (const rep of reports) {
      const ms = rep ? numOrNull(rep.ms ?? rep.latency_ms) : null;
      const nodeId = rep ? known.get(normalizeAddress(rep.address)) : undefined;
      if (nodeId === undefined || ms == null || ms < 0 || ms > 10000) {
        rejected++;
        continue;
      }
      db.run(`INSERT INTO node_user_latency (node_id, latency_ms, created_at)
              VALUES (?, ?, ?)`, [nodeId, Math.round(ms), now]);
      accepted++;
    }
    if (accepted)
      db.run("DELETE FROM node_user_latency WHERE created_at < ?",
        [now - 7 * 24 * 3600 * 1000]);
    return { accepted, rejected };
  }

  function userLatencyStats(nodeId, now = Date.now(),
                            windowMs = 24 * 3600 * 1000) {
    try {
      const r = db.query(
        `SELECT AVG(latency_ms) AS avg_ms, COUNT(*) AS n
         FROM node_user_latency WHERE node_id = ? AND created_at >= ?`,
        [nodeId, now - windowMs])[0];
      if (!r || !r.n) return { avg_ms: null, samples: 0 };
      return { avg_ms: Math.round(r.avg_ms * 10) / 10, samples: r.n };
    } catch { return { avg_ms: null, samples: 0 }; }
  }

  return { checkNode, checkAll, keepaliveTargets, startHealthTimer, stopHealthTimer,
           carriers, mainOnline, leaseRow, publicNodes, selfNodeId,
           selectableNodes, validateNodeChoice, pickAutoNode, pickTarget,
           allowedGroupsFor, isVipNode, canUseNode, groupOfUser, mainNodeInfo,
           nodeById, isPairedOnline, heartbeatFresh, probeAlive,
           issuePairCode, registerNode,
           authenticateNode, refreshPairingStatus, assignAccounts,
           assignmentPayload, heartbeat, heartbeatSelf, applyHeartbeatReport,
           probeTargets, probePeers, recordProbe, probesFor,
           startProbeTimer, stopProbeTimer,
           knownNodeAddresses, recordUserLatency, userLatencyStats,
           latencyAverages, autoMigrateConfig: autoCfg,
           MAIN_NODE_ID, PAIR_TTL_MS, HEARTBEAT_STALE_MS,
           PROBE_MS, PROBE_FRESH_MS };
}

module.exports = { createNodes, MAIN_NODE_ID, parseGroupIds,
                   computeHealth, decideAutoMigration, versionBehind,
                   HEARTBEAT_STALE_MS };
