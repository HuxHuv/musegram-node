"use strict";
// Data layer. Business code only uses query(sql, params) / run(sql, params)
// (synchronous) with SQLite/D1 dialect SQL.
//
// Backends:
//  - local (default): node:sqlite file, for development/tests.
//  - d1: independent Cloudflare D1 (gram-db) via the CF REST query endpoint.
//    Architecture (multi-node full service): EVERY full node connects to
//    the same D1. At boot a node loads a full in-memory SQLite replica
//    from D1, serves all reads/writes synchronously from the replica
//    (behavior identical to local mode), write-through flushes every
//    mutation to D1 through an ordered async queue (batched per tick,
//    retried with backoff), and periodically refreshes the replica from
//    D1 (D1_REFRESH_MS, default 1800000 (30 min, to spare D1 free read quota); 0 disables) so other nodes' writes
//    become visible. Durability window is the flush lag (normally <1s);
//    a crash can lose only writes still in the queue. A legacy paired
//    carrier node (MAIN_URL set, no D1) still never touches D1 — the
//    main node hands it assigned accounts over /node-api/*.
//    Env: DB_BACKEND=d1, CF_ACCOUNT_ID, D1_DATABASE_ID, CF_API_TOKEN
//    (token needs D1 edit on the account). Optional D1_API_BASE override
//    (tests / stub), D1_FLUSH_MS queue coalescing window,
//    D1_REFRESH_MS replica refresh interval.
//
// Conflict model (multi-writer): D1 itself serializes statements, and
// each node's queue preserves that node's statement order, but there is
// no cross-node transaction or locking for ordinary writes. Reads can
// be stale by up to one refresh interval; concurrent writes to the same
// row from two nodes resolve last-writer-wins in D1 arrival order, and
// a conditional UPDATE (WHERE balance >= ?, WHERE status='pending', ...)
// is evaluated against the writer's replica first, so two nodes can both
// locally "succeed" a guarded write that D1 then applies sequentially —
// the next refresh reconciles replicas to D1's outcome. Likewise
// AUTOINCREMENT ids are allocated by each replica; the queued INSERT
// carries no id, D1 assigns its own, and refresh reconciles — so
// concurrent inserts on two nodes inside one refresh window can briefly
// disagree about the new row's id. In practice the front door routes
// users to one node at a time and singleton/background work is fenced
// by the leader lease (lib/leader.js, claimed with conditional UPDATEs
// sent directly to D1, bypassing the queue), which keeps the dangerous
// duplicates (bot polling, USDT crediting, scheduled sends, takeover)
// single-runner. Refresh never overwrites unflushed local writes: it
// flushes first, then discards its snapshot if any local write landed
// while the snapshot was being fetched (writeSeq guard in refresh()).
const fs = require("fs");
const path = require("path");

const SCHEMA = fs.readFileSync(path.join(__dirname, "..", "schema.sql"), "utf8");

// Column additions for tables created by earlier schema versions
// (SQLite/D1 lack ADD COLUMN IF NOT EXISTS). Fresh installs get these
// columns here too, so schema.sql base CREATEs stay stable.
const ADDITIONS = {
  gram_profiles: [["active_account_id", "INTEGER"], ["cache_limit_mb", "INTEGER NOT NULL DEFAULT 500"],
    ["group_id", "INTEGER"], ["username", "TEXT NOT NULL DEFAULT ''"], ["nickname", "TEXT NOT NULL DEFAULT ''"],
    ["disabled", "INTEGER NOT NULL DEFAULT 0"],
    ["override_max_tg_accounts", "INTEGER"], ["override_ai_enabled", "INTEGER"],
    ["override_scheduled_enabled", "INTEGER"], ["override_anti_revoke_enabled", "INTEGER"],
    // Points center: permanent extra TG login slots bought with points,
    // and time-boxed membership (points -> member group until expiry,
    // then back to member_prev_group_id; see platform.permissionsFor).
    ["extra_tg_slots", "INTEGER NOT NULL DEFAULT 0"],
    ["member_group_id", "INTEGER"], ["member_until", "INTEGER"],
    ["member_prev_group_id", "INTEGER"],
    // Points-bought ad-free window (ms epoch); combined with the group's
    // ad_free flag in platform.permissionsFor.
    ["ad_free_until", "INTEGER"],
    // Decorations （装扮， lib/decor.js): purchased windows (ms epoch) for
    // neon avatar frame / gold name / gradient row background. Active
    // membership gifts all three; expiry revokes the gift on read.
    ["decor_frame_until", "INTEGER"], ["decor_name_until", "INTEGER"],
    ["decor_bg_until", "INTEGER"],
    // 装扮商城多款式：decor_owned JSON {itemKey: untilMs}，
    // decor_<cat>_style 当前装备款式（lib/decor.js）。
    ["decor_owned", "TEXT"], ["decor_frame_style", "TEXT"],
    ["decor_name_style", "TEXT"], ["decor_bg_style", "TEXT"]],
  tg_accounts: [["api_ref", "INTEGER"], ["global_api_ref", "INTEGER"], ["phone", "TEXT NOT NULL DEFAULT ''"],
    ["username", "TEXT NOT NULL DEFAULT ''"],
    // Real node pairing: which server node owns the live connection.
    // 0 = main node itself; NULL = unassigned. owner_server (text) is the
    // legacy label, kept for display/back-compat.
    ["owner_node_id", "INTEGER"],
    // Self access_hash (from getMe) so a signed Musegram add-friend
    // link can resolve this account for another Musegram user even
    // without username / with phone privacy on (lib/telegram.js).
    ["access_hash", "TEXT NOT NULL DEFAULT ''"],
    // Sustained-better-node auto-migration bookkeeping (lib/nodes.js):
    // candidate node first seen better at better_since (ms epoch);
    // last_auto_migrated_at enforces the 24h cooldown.
    ["better_node_id", "INTEGER"], ["better_since", "INTEGER"],
    ["last_auto_migrated_at", "INTEGER"]],
  api_credentials: [["last_checked_at", "INTEGER"], ["last_status", "TEXT"], ["last_error", "TEXT"]],
  server_nodes: [["keepalive_enabled", "INTEGER NOT NULL DEFAULT 1"],
    ["health", "TEXT NOT NULL DEFAULT 'unknown'"], ["last_checked_at", "TEXT"],
    ["last_status_code", "INTEGER"], ["latency_ms", "INTEGER"],
    // Pairing: one-time pair code (hash only, 30min), long-term node token
    // (hash only), real heartbeat reporting.
    ["pair_code_hash", "TEXT"], ["pair_expires_at", "INTEGER"],
    ["token_hash", "TEXT"], ["paired_at", "TEXT"],
    ["last_heartbeat_at", "INTEGER"], ["reported_accounts", "INTEGER"],
    ["reported_load", "TEXT"], ["version", "TEXT NOT NULL DEFAULT ''"],
    // VIP nodes: comma-separated user_groups ids allowed to use this
    // node; '' = every group. (The main site is not a node.)
    ["allowed_group_ids", "TEXT NOT NULL DEFAULT ''"],
    // Deep heartbeat report (2026-12-20 health tiers): TG connection
    // counts, disk/memory headroom, D1 write health, and the JSON
    // detail behind health ok|degraded|down (reasons etc.).
    ["tg_connected", "INTEGER"], ["tg_expected", "INTEGER"],
    ["disk_free_mb", "INTEGER"], ["disk_total_mb", "INTEGER"],
    ["mem_free_mb", "INTEGER"], ["mem_total_mb", "INTEGER"],
    ["d1_write_ok", "INTEGER"], ["health_detail", "TEXT"]],
  // Forgot-password reset token (also activates unverified email).
  email_accounts: [["reset_token_hash", "TEXT"], ["reset_expires_at", "INTEGER"]],
  // Ad-free user groups (ads table itself is in schema.sql).
  user_groups: [["ad_free", "INTEGER NOT NULL DEFAULT 0"],
    ["badge_color", "TEXT NOT NULL DEFAULT ''"]],
  // OAuth providers: 'env-seed' for the one-time bootstrap row copied
  // from OAUTH_* env, 'admin' for rows created in the console.
  auth_providers: [["source", "TEXT NOT NULL DEFAULT 'admin'"]],
  // Anonymous gate invite purchase: browser-held order token + creator IP.
  // type/points: USDT orders also sell points packages (type='points'
  // grants `points` on payment; legacy rows are invite orders).
  usdt_orders: [["anon_token_hash", "TEXT"], ["anon_ip", "TEXT"],
    ["type", "TEXT NOT NULL DEFAULT 'invite'"],
    ["points", "INTEGER NOT NULL DEFAULT 0"]],
};

function applyAdditionsLocal(sqlite) {
  for (const [table, cols] of Object.entries(ADDITIONS)) {
    const have = new Set(sqlite.prepare(`PRAGMA table_info(${table})`).all().map((r) => r.name));
    for (const [name, type] of cols)
      if (!have.has(name)) sqlite.exec(`ALTER TABLE ${table} ADD COLUMN ${name} ${type}`);
  }
}

class LocalDb {
  constructor(file) {
    const { DatabaseSync } = require("node:sqlite");
    if (file !== ":memory:") fs.mkdirSync(path.dirname(file), { recursive: true });
    this.db = new DatabaseSync(file);
    this.db.exec(SCHEMA);
    applyAdditionsLocal(this.db);
    this.lastFlushError = null; // parity with D1Db (never set locally)
    this.queue = [];
    this.ready = Promise.resolve(this);
  }
  query(sql, params = []) { return this.db.prepare(sql).all(...params); }
  run(sql, params = []) {
    const r = this.db.prepare(sql).run(...params);
    return { lastInsertRowid: Number(r.lastInsertRowid), changes: Number(r.changes) };
  }
  async flush() {}
  async flushWait() { return true; }
  // Interface parity with D1Db: local file is already the truth, so
  // the write path is always healthy (heartbeat d1_write_ok = 1).
  writeStatus() {
    return { ok: true, backend: "local", queue: 0, last_error: null,
             last_flush_ok_at: null };
  }
  async refresh() { return { ok: true, local: true }; }
  // Parity with D1Db.queryFresh: local file is already the truth.
  async queryFresh(sql, params = []) { return this.query(sql, params); }
  localRun(sql, params = []) { return this.run(sql, params); }
  close() { try { this.db.close(); } catch {} }
}

// Split schema.sql into statements for the D1 REST endpoint (which takes
// one statement per call in a batch). Naive split is fine: our DDL has no
// semicolons inside string literals except comments, stripped first.
function schemaStatements() {
  return SCHEMA.split("\n")
    .map((l) => l.replace(/--.*$/, "")) // strip comments (may contain ;)
    .join("\n")
    .split(";").map((s) => s.trim()).filter(Boolean);
}

class D1Db {
  constructor(opts = {}) {
    this.accountId = opts.accountId || process.env.CF_ACCOUNT_ID || "";
    this.databaseId = opts.databaseId || process.env.D1_DATABASE_ID || "";
    this.token = opts.token || process.env.CF_API_TOKEN || "";
    this.apiBase = (opts.apiBase || process.env.D1_API_BASE ||
      "https://api.cloudflare.com/client/v4").replace(/\/$/, "");
    this.fetchImpl = opts.fetchImpl || fetch;
    this.flushMs = opts.flushMs ?? (Number(process.env.D1_FLUSH_MS) || 50);
    this.refreshMs = opts.refreshMs ??
      (process.env.D1_REFRESH_MS === undefined ? 1800000 : Number(process.env.D1_REFRESH_MS));
    if (!this.accountId || !this.databaseId || !this.token)
      throw new Error("DB_BACKEND=d1 requires CF_ACCOUNT_ID, D1_DATABASE_ID, CF_API_TOKEN");
    const { DatabaseSync } = require("node:sqlite");
    this.db = new DatabaseSync(":memory:");
    this.db.exec(SCHEMA);
    applyAdditionsLocal(this.db);
    this.queue = [];          // pending writes [{sql, params}]
    this.flushing = null;     // in-flight flush promise
    this.flushTimer = null;
    this.lastFlushError = null;
    this.lastFlushOkAt = null; // ms epoch of last successful D1 flush
    this.writeSeq = 0;        // bumped by every local write (refresh guard)
    this.refreshing = null;   // in-flight refresh promise
    this.refreshTimer = null;
    this.lastRefreshAt = null;
    this.lastRefreshError = null;
    this.ready = this.init().then((self) => { this.startRefreshTimer(); return self; });
  }

  endpoint() {
    return `${this.apiBase}/accounts/${this.accountId}/d1/database/${this.databaseId}/query`;
  }

  // One REST call. statements: [{sql, params}] -> array of result objects
  // ({results, meta:{last_row_id, changes}}). Uses the batch form; falls
  // back to one call per statement if the endpoint rejects batch.
  async remote(statements) {
    const call = async (body) => {
      const r = await this.fetchImpl(this.endpoint(), {
        method: "POST",
        headers: { "Content-Type": "application/json",
                   Authorization: `Bearer ${this.token}` },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(30000),
      });
      const data = await r.json().catch(() => ({}));
      if (!r.ok || data.success === false) {
        const msg = (data.errors || []).map((e) => e.message).join("; ") ||
          `D1 HTTP ${r.status}`;
        const err = new Error(msg); err.status = r.status; throw err;
      }
      return data.result;
    };
    if (statements.length === 1)
      return [await call({ sql: statements[0].sql, params: statements[0].params || [] })
        .then((r) => (Array.isArray(r) ? r[0] : r))];
    try {
      const r = await call({ batch: statements.map((s) => ({ sql: s.sql, params: s.params || [] })) });
      return Array.isArray(r) ? r : [r];
    } catch (e) {
      if (e.status && e.status >= 500) throw e; // transient: let queue retry whole batch
      const out = [];
      for (const s of statements)
        out.push(await call({ sql: s.sql, params: s.params || [] })
          .then((r) => (Array.isArray(r) ? r[0] : r)));
      return out;
    }
  }

  async init() {
    // Idempotent DDL on D1, then column additions, then replica load.
    await this.remote(schemaStatements().map((sql) => ({ sql })));
    for (const [table, cols] of Object.entries(ADDITIONS)) {
      const [info] = await this.remote([{ sql: `PRAGMA table_info(${table})` }]);
      const have = new Set((info.results || []).map((r) => r.name));
      const missing = cols.filter(([name]) => !have.has(name));
      if (missing.length) {
        try {
          await this.remote(missing.map(([name, type]) =>
            ({ sql: `ALTER TABLE ${table} ADD COLUMN ${name} ${type}` })));
        } catch (e) {
          // Two full nodes booting together can race the same ALTER:
          // the loser gets "duplicate column name", which is success
          // (the column now exists). Retry individually, ignoring
          // duplicates; anything else is a real error.
          if (!/duplicate column/i.test(e.message || "")) throw e;
          for (const [name, type] of missing) {
            try {
              await this.remote([{ sql: `ALTER TABLE ${table} ADD COLUMN ${name} ${type}` }]);
            } catch (e2) {
              if (!/duplicate column/i.test(e2.message || "")) throw e2;
            }
          }
        }
      }
    }
    await this.loadReplica();
    return this;
  }

  replicaTables() {
    return this.db.prepare(
      "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
      .all().map((r) => r.name);
  }

  // Fetch a full snapshot from D1 (one batch). Returns {table: rows}
  // plus AUTOINCREMENT sequences; nothing is applied here.
  async fetchSnapshot() {
    const tables = this.replicaTables();
    const results = await this.remote(
      [...tables.map((t) => ({ sql: `SELECT * FROM ${t}` })),
       { sql: "SELECT name, seq FROM sqlite_sequence" }]);
    const snapshot = {};
    tables.forEach((t, i) => { snapshot[t] = (results[i] && results[i].results) || []; });
    const seqs = (results[tables.length] && results[tables.length].results) || [];
    return { snapshot, seqs };
  }

  // Replace replica contents with a snapshot, atomically (one local
  // transaction; a failure rolls back to the previous replica state).
  applySnapshot({ snapshot, seqs }) {
    this.db.exec("BEGIN");
    try {
      for (const [table, rows] of Object.entries(snapshot)) {
        this.db.exec(`DELETE FROM ${table}`);
        if (!rows.length) continue;
        const cols = Object.keys(rows[0]);
        const stmt = this.db.prepare(
          `INSERT OR REPLACE INTO ${table} (${cols.join(",")}) VALUES (${cols.map(() => "?").join(",")})`);
        for (const row of rows) stmt.run(...cols.map((c) => row[c] ?? null));
      }
      // Keep AUTOINCREMENT sequences ahead of loaded ids.
      // (sqlite_sequence has no UNIQUE(name), so no ON CONFLICT upsert.)
      const upd = this.db.prepare(
        "UPDATE sqlite_sequence SET seq = MAX(seq, ?) WHERE name = ?");
      const ins = this.db.prepare(
        "INSERT INTO sqlite_sequence (name, seq) VALUES (?, ?)");
      for (const r of seqs || [])
        if (!upd.run(r.seq, r.name).changes) ins.run(r.name, r.seq);
      this.db.exec("COMMIT");
    } catch (e) {
      try { this.db.exec("ROLLBACK"); } catch {}
      throw e;
    }
  }

  async loadReplica() {
    this.applySnapshot(await this.fetchSnapshot());
  }

  // Periodic replica refresh: pull other nodes' writes from D1.
  // Unflushed local writes are never overwritten: queued writes are
  // flushed first, and if any local write lands while the snapshot is
  // being fetched (writeSeq changed / queue non-empty) the snapshot is
  // discarded and the next tick retries. Returns a result object
  // ({ok} / {skipped, reason}) instead of throwing on transient errors,
  // so the timer tick and tests can observe it. Safe to call directly.
  async refresh() {
    if (this.refreshing) return this.refreshing;
    const work = (async () => {
      try {
        if (this.queue.length || this.flushing) await this.flush();
        if (this.queue.length) return { skipped: true, reason: "unflushed-writes" };
        const seqAtStart = this.writeSeq;
        const snap = await this.fetchSnapshot();
        if (this.writeSeq !== seqAtStart || this.queue.length)
          return { skipped: true, reason: "local-write-during-refresh" };
        // Applying is synchronous, so no local write can interleave
        // between the guard above and the snapshot landing.
        this.applySnapshot(snap);
        this.lastRefreshAt = Date.now();
        this.lastRefreshError = null;
        return { ok: true, at: this.lastRefreshAt };
      } catch (e) {
        this.lastRefreshError = e;
        return { skipped: true, reason: "error", error: e.message || String(e) };
      }
    })();
    this.refreshing = work;
    try { return await work; } finally { this.refreshing = null; }
  }

  startRefreshTimer() {
    if (!this.refreshMs || this.refreshMs <= 0 || this.refreshTimer) return null;
    this.refreshTimer = setInterval(() => { this.refresh().catch(() => {}); },
      this.refreshMs);
    this.refreshTimer.unref?.();
    return this.refreshTimer;
  }
  stopRefreshTimer() {
    if (this.refreshTimer) clearInterval(this.refreshTimer);
    this.refreshTimer = null;
  }

  query(sql, params = []) { return this.db.prepare(sql).all(...params); }

  // Read straight from D1, bypassing the (up to 30 min stale) replica.
  // For small, latency-sensitive lookups where another node's write
  // must be visible immediately (push subscriptions: the subscribe
  // request lands on whichever node the front door picked, while the
  // sending node is the account's owner — a stale replica there means
  // pushes go only to an old, possibly dead endpoint). One indexed
  // query per call; do NOT use for bulk/table scans (read quota).
  async queryFresh(sql, params = []) {
    const [r] = await this.remote([{ sql, params }]);
    return (r && r.results) || [];
  }

  run(sql, params = []) {
    const r = this.db.prepare(sql).run(...params);
    this.writeSeq++;
    this.queue.push({ sql, params: [...params] });
    this.scheduleFlush();
    return { lastInsertRowid: Number(r.lastInsertRowid), changes: Number(r.changes) };
  }

  // Replica-only write, NOT queued to D1. For state already committed
  // directly against D1 (leader lease claim/renew/release), so the
  // local replica reflects it immediately without a queued echo that
  // could land later and clobber another node's newer lease.
  localRun(sql, params = []) {
    const r = this.db.prepare(sql).run(...params);
    this.writeSeq++;
    return { lastInsertRowid: Number(r.lastInsertRowid), changes: Number(r.changes) };
  }

  scheduleFlush() {
    if (this.flushTimer || this.flushing) return;
    this.flushTimer = setTimeout(() => {
      this.flushTimer = null;
      this.flush().catch(() => {});
    }, this.flushMs);
    this.flushTimer.unref?.();
  }

  // Flush queued writes to D1 in order; retries with backoff. Resolves
  // when the queue is empty (used by tests and graceful shutdown).
  async flush() {
    if (this.flushing) return this.flushing;
    const work = (async () => {
      let delay = 500;
      while (this.queue.length) {
        const batch = this.queue.splice(0, this.queue.length);
        try {
          await this.remote(batch);
          this.lastFlushError = null;
          this.lastFlushOkAt = Date.now();
          delay = 500;
        } catch (e) {
          this.lastFlushError = e;
          this.queue.unshift(...batch); // preserve order, retry
          console.error(`D1 flush failed (${batch.length} writes queued):`, e.message);
          await new Promise((r) => setTimeout(r, delay));
          delay = Math.min(delay * 2, 30000);
        }
      }
    })();
    this.flushing = work;
    try { await work; } finally { this.flushing = null; }
  }

  // flush() with a deadline: auth flows wait for their writes to land
  // in D1 before mailing a link / answering, but a D1 outage must not
  // hang the request (the queue keeps retrying in the background).
  async flushWait(ms = 3000) {
    if (!this.queue.length && !this.flushing) return true;
    return Promise.race([
      this.flush().then(() => true),
      new Promise((r) => setTimeout(() => r(false), ms)),
    ]);
  }

  // Write-path health for heartbeat / deep ping: ok while the ordered
  // flush queue is succeeding. A non-empty queue alone is normal
  // (coalescing window); a recorded flush error means D1 writes are
  // currently failing and being retried with backoff.
  writeStatus() {
    return { ok: !this.lastFlushError, backend: "d1",
             queue: this.queue.length,
             last_error: this.lastFlushError
               ? String(this.lastFlushError.message || this.lastFlushError) : null,
             last_flush_ok_at: this.lastFlushOkAt,
             last_refresh_at: this.lastRefreshAt,
             last_refresh_error: this.lastRefreshError
               ? String(this.lastRefreshError.message || this.lastRefreshError) : null };
  }

  close() {
    this.stopRefreshTimer();
    if (this.flushTimer) clearTimeout(this.flushTimer);
    try { this.db.close(); } catch {}
  }
}

function openDb(opts = {}) {
  const backend = opts.backend || process.env.DB_BACKEND || "local";
  if (backend === "d1") return new D1Db(opts);
  const file = opts.file || process.env.DB_FILE ||
    path.join(__dirname, "..", "data", "gram-multi.db");
  return new LocalDb(file);
}

module.exports = { openDb, LocalDb, D1Db, ADDITIONS, schemaStatements };
