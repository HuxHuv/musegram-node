"use strict";
// Singleton-task leader lease (multi-node full service).
//
// Exactly one full node may run the background singletons — Telegram bot
// long-polling, USDT chain checks, scheduled-message patrol, node health
// checks and the account takeover sweep — otherwise users get duplicate
// bot replies / double credits / double scheduled sends. The lease is
// the single row of leader_lease (id=1): holder + expires_at (ms epoch).
//
// Claim/renew/release are CONDITIONAL updates:
//   claim:   UPDATE ... SET holder=?, expires_at=? WHERE id=1
//              AND (holder=? OR expires_at<=now)
//   renew:   UPDATE ... SET expires_at=? WHERE id=1 AND holder=?
//   release: UPDATE ... SET holder='', expires_at=0 WHERE id=1 AND holder=?
// With DB_BACKEND=d1 they are sent DIRECTLY to D1 (db.remote), bypassing
// the replica write queue: D1 serializes them, so two nodes racing to
// claim an expired lease cannot both see changes=1. The result is then
// mirrored into the local replica via db.localRun (not queued, so no
// stale echo can clobber a newer holder later). With a local DB the same
// conditional UPDATE runs against the file (atomic in SQLite).
//
// Holder identity: 'main@<hostname>' for the main node,
// 'node:<server_nodes.id>@<hostname>' for a paired full node (see
// holderFor in index.js; LEADER_HOLDER env overrides). TTL default 90s
// (LEADER_TTL_MS); the tick (LEADER_TICK_MS, default 15s) renews while
// leader and retries claiming while not, so a dead leader's singletons
// resume on another node within TTL + one tick, and a node that loses
// the lease (renew affects 0 rows, or expiry passes unconfirmed) stops
// its singletons via onLose. Gaining fires onAcquire.
const os = require("os");

const DEFAULT_TTL_MS = 90 * 1000;

function holderForNode(selfNodeId) {
  if (process.env.LEADER_HOLDER) return process.env.LEADER_HOLDER;
  const host = os.hostname();
  if (selfNodeId == null) return `node:unpaired@${host}`;
  return selfNodeId ? `node:${selfNodeId}@${host}` : `main@${host}`;
}
// Is this lease holder the main node? ('main', 'main@host', 'main:...')
const isMainHolder = (holder) =>
  !!holder && (holder === "main" || holder.startsWith("main@") ||
               holder.startsWith("main:"));

function createLeader({ db, getHolder, holder, ttlMs, tickMs,
                        onAcquire, onLose } = {}) {
  const ttl = ttlMs ?? (Number(process.env.LEADER_TTL_MS) || DEFAULT_TTL_MS);
  const tick = tickMs ?? (Number(process.env.LEADER_TICK_MS) || 15000);
  const myHolder = () => (getHolder ? getHolder() : holder) || holderForNode(0);
  const remote = typeof db.remote === "function";
  let leader = false;
  let expiresAt = 0;       // last confirmed expiry while leader
  let timer = null;
  let ticking = null;

  // One conditional write; returns affected-row count. D1 path goes
  // straight to D1 and mirrors into the replica only on success.
  async function conditionalWrite(sql, params) {
    if (!remote) return db.run(sql, params).changes;
    const [res] = await db.remote([{ sql, params }]);
    const changes = Number(res && res.meta && res.meta.changes) || 0;
    if (changes > 0 && db.localRun) {
      try { db.localRun(sql, params); } catch { /* refresh reconciles */ }
    }
    return changes;
  }
  async function ensureRow() {
    const sql = "INSERT OR IGNORE INTO leader_lease (id, holder, expires_at) VALUES (1, '', 0)";
    if (!remote) { db.run(sql); return; }
    await db.remote([{ sql }]);
    if (db.localRun) { try { db.localRun(sql); } catch {} }
  }

  // Current lease row as this node sees it (replica; may be one refresh
  // interval stale on D1 — claim decisions never rely on it, they rely
  // on the conditional update's changes count).
  function current() {
    try {
      return db.query("SELECT holder, expires_at, updated_at FROM leader_lease WHERE id = 1")[0] || null;
    } catch { return null; }
  }
  const isLeader = () => leader;

  function setLeader(next, exp) {
    if (next) expiresAt = exp || Date.now() + ttl;
    if (leader === next) return;
    leader = next;
    try {
      const r = next ? (onAcquire && onAcquire()) : (onLose && onLose());
      if (r && r.catch) r.catch((e) =>
        console.error(`leader ${next ? "acquire" : "lose"} hook failed:`, e && e.message));
    } catch (e) {
      console.error(`leader ${next ? "acquire" : "lose"} hook failed:`, e && e.message);
    }
  }

  // Try to become (or remain, if already holder) the leader.
  // Resolves true iff this node holds the lease afterwards.
  async function claim(now = Date.now()) {
    const me = myHolder();
    const exp = now + ttl;
    const sql = `UPDATE leader_lease SET holder = ?, expires_at = ?, updated_at = ?
                 WHERE id = 1 AND (holder = ? OR expires_at <= ?)`;
    let changes = await conditionalWrite(sql, [me, exp, now, me, now]);
    if (!changes) {
      // Either another node holds a fresh lease, or the row does not
      // exist yet (fresh DB). Ensure the row, then retry once — the
      // conditional still fences out a live holder.
      await ensureRow();
      changes = await conditionalWrite(sql, [me, exp, now, me, now]);
    }
    if (changes > 0) { setLeader(true, exp); return true; }
    if (leader) setLeader(false); // someone else holds it now
    return false;
  }

  // Extend our lease. False (and onLose) if we no longer hold it.
  async function renew(now = Date.now()) {
    const me = myHolder();
    const exp = now + ttl;
    const changes = await conditionalWrite(
      `UPDATE leader_lease SET expires_at = ?, updated_at = ?
       WHERE id = 1 AND holder = ?`, [exp, now, me]);
    if (changes > 0) { setLeader(true, exp); return true; }
    setLeader(false);
    return false;
  }

  async function release() {
    const me = myHolder();
    try {
      await conditionalWrite(
        `UPDATE leader_lease SET holder = '', expires_at = 0, updated_at = ?
         WHERE id = 1 AND holder = ?`, [Date.now(), me]);
    } finally { setLeader(false); }
  }

  // One lease tick: renew if leader, claim if not. Network errors keep
  // the current state until the last confirmed expiry passes — after
  // that another node may legitimately claim, so we must step down
  // rather than run singletons on an unconfirmed lease.
  async function tickOnce() {
    try {
      return leader ? await renew() : await claim();
    } catch (e) {
      console.error("leader lease tick failed:", e && e.message);
      if (leader && Date.now() >= expiresAt) setLeader(false);
      return leader;
    }
  }

  function start() {
    if (timer) return timer;
    const run = () => {
      if (ticking) return;
      ticking = tickOnce().catch(() => {}).finally(() => { ticking = null; });
    };
    run();
    timer = setInterval(run, Math.max(1000, tick));
    timer.unref?.();
    return timer;
  }
  async function stop({ releaseLease = true } = {}) {
    if (timer) clearInterval(timer);
    timer = null;
    if (leader && releaseLease) await release().catch(() => setLeader(false));
    else setLeader(false);
  }

  return { claim, renew, release, tickOnce, start, stop,
           isLeader, current, holder: myHolder, ttlMs: ttl };
}

module.exports = { createLeader, holderForNode, isMainHolder, DEFAULT_TTL_MS };
