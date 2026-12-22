"use strict";
// Cloud backup (admin console 云备份 page): two separate backups.
 //  - User backup tgYYMMDDHHMM.enc (auto period configurable in
 //    the console, default every 1 day): user accounts + TG
 //    sessions + personal settings; D1 latest only + Drive history.
 //  - Site backup siteYYMMDDHHMM.enc (auto period configurable,
 //    default every 30 days ≈ monthly): points / groups / invites /
 //    site settings / nodes / credential pool; Drive only.
//
// Two tiers, per the owner's design (2026-12-20):
//  - D1 keeps only the LATEST snapshot (session_backups id=1), so a
//    node/data loss can be rolled back immediately. One small row;
//    the daily write is negligible against the D1 free quota.
//  - Google Drive keeps the full history: <root>/<YYYY>/<MM>/
//    tgYYMMDDHHMM.enc (Asia/Shanghai), one file per backup run.
//    The file is a JSON envelope carrying its own timestamp; the
//    payload inside is AES-256-GCM encrypted (encryptGlobal), and
//    each session inside is additionally the per-user ciphertext
//    already stored in tg_accounts.session_cipher — plaintext
//    sessions never leave the server.
//
// What a backup can and cannot do: it protects against node loss /
// accidental deletion. A session Telegram has revoked
// (AUTH_KEY_DUPLICATED etc.) stays revoked after restore — the
// account must log in again; restore cannot resurrect it.
//
// 退出账号 (user logs a TG account out / deletes it, or admin
// deletes the user) must delete that account's backup: the account
// is recorded in session_backup_exclusions, scrubbed from the D1
// latest snapshot immediately, and filtered out of any older Drive
// snapshot at restore time, so history files can never bring an
// exited account back. A later re-login creates a new account id,
// which the exclusion (keyed by old id) does not block.
//
// Drive auth: OAuth2 refresh-token flow. The admin fills client_id /
// client_secret / refresh_token in the console (secrets stored
// encryptGlobal-encrypted in site_settings, never echoed). Scope
// drive.file is enough (the app only sees files it created). Until
// Drive is configured, the D1 tier works on its own and Drive
// upload/list simply report "not configured".
//
// Auto runs are a leader singleton (index.js startSingletons),
// checked on a timer: a backup is due when the configured period
// (site_settings backup_user_interval_days /
// backup_site_interval_days, 0 = auto off) has elapsed since the
// last run. Manual 立即备份 resets the clock for that backup.
const { encryptGlobal, decryptGlobal } = require("./crypto");

const ENVELOPE_MAGIC = "musegram-session-backup";
const SITE_MAGIC = "musegram-site-backup";
const FILE_RE = /^tg\d{10}\.enc$/;
const SITE_FILE_RE = /^site\d{10}\.enc$/;
const TZ = "Asia/Shanghai";

const httpErr = (msg, status = 400) => {
  const e = new Error(msg); e.status = status; return e;
};

// Asia/Shanghai wall-clock parts for filenames/folders/daily checks.
function shanghaiParts(now = Date.now()) {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: TZ, year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", hourCycle: "h23",
  }).formatToParts(new Date(now));
  const get = (t) => parts.find((p) => p.type === t).value;
  return { year: get("year"), month: get("month"), day: get("day"),
           hour: get("hour"), minute: get("minute") };
}
function backupFilename(now = Date.now()) {
  const p = shanghaiParts(now);
  return `tg${p.year.slice(2)}${p.month}${p.day}${p.hour}${p.minute}.enc`;
}
function siteBackupFilename(now = Date.now()) {
  const p = shanghaiParts(now);
  return `site${p.year.slice(2)}${p.month}${p.day}${p.hour}${p.minute}.enc`;
}


function createBackup({ db, fetchImpl, driveApiBase, tokenUrl } = {}) {
  const doFetch = fetchImpl || fetch;
  const apiBase = (driveApiBase || process.env.DRIVE_API_BASE ||
    "https://www.googleapis.com").replace(/\/$/, "");
  const oauthTokenUrl = tokenUrl || process.env.DRIVE_TOKEN_URL ||
    "https://oauth2.googleapis.com/token";
  let running = null;      // in-flight backup promise (per-process guard)
  let dailyTimer = null;
  let accessToken = null;  // {value, expiresAt}

  // ---- settings (site_settings; secrets encrypted, never echoed) ----
  const getSetting = (key) => {
    const r = db.query("SELECT value FROM site_settings WHERE key = ?", [key])[0];
    return r ? r.value : "";
  };
  const setSetting = (key, value) =>
    db.run(`INSERT INTO site_settings (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
      [key, String(value)]);
  const secretSetting = (key) => {
    const cipher = getSetting(key);
    if (!cipher) return "";
    try { return decryptGlobal(cipher); } catch { return ""; }
  };

  function driveConfig() {
    return {
      client_id: getSetting("drive_client_id"),
      client_secret: secretSetting("drive_client_secret_cipher"),
      refresh_token: secretSetting("drive_refresh_token_cipher"),
      folder_id: getSetting("drive_folder_id"),
      root_folder_name: getSetting("drive_root_folder_name") || "musegram-backup",
    };
  }
  const driveConfigured = () => {
    const c = driveConfig();
    return !!(c.client_id && c.client_secret && c.refresh_token);
  };
  function driveConfigView() {
    const c = driveConfig();
    return { configured: driveConfigured(), client_id: c.client_id,
      has_client_secret: !!c.client_secret,
      has_refresh_token: !!c.refresh_token,
      folder_id: c.folder_id, root_folder_name: c.root_folder_name };
  }
  function updateDriveConfig(b = {}) {
    if (typeof b.client_id === "string")
      setSetting("drive_client_id", b.client_id.trim());
    if (typeof b.client_secret === "string" && b.client_secret.trim())
      setSetting("drive_client_secret_cipher",
        encryptGlobal(b.client_secret.trim()));
    else if (b.clear_client_secret === true)
      setSetting("drive_client_secret_cipher", "");
    if (typeof b.refresh_token === "string" && b.refresh_token.trim())
      setSetting("drive_refresh_token_cipher",
        encryptGlobal(b.refresh_token.trim()));
    else if (b.clear_refresh_token === true)
      setSetting("drive_refresh_token_cipher", "");
    if (typeof b.folder_id === "string")
      setSetting("drive_folder_id", b.folder_id.trim());
    if (typeof b.root_folder_name === "string" && b.root_folder_name.trim())
      setSetting("drive_root_folder_name",
        b.root_folder_name.trim().replace(/[/\\]/g, "-").slice(0, 64));
    accessToken = null; // credentials may have changed
    return driveConfigView();
  }

  // ---- snapshot build / envelope ----
  const excludedIds = () => new Set(
    db.query("SELECT account_id FROM session_backup_exclusions")
      .map((r) => r.account_id));

  function collectAccounts() {
    const excluded = excludedIds();
    return db.query(
      `SELECT id, user_id, tg_user_id, nickname, phone, username,
              session_cipher, api_ref, global_api_ref,
              owner_node_id, owner_server
       FROM tg_accounts WHERE session_cipher != '' ORDER BY id`)
      .filter((r) => !excluded.has(r.id));
  }
  // ---- generic table dump / upsert (user + site backups) ----
  const tableCols = (table) => {
    try {
      return db.query(`PRAGMA table_info(${table})`).map((r) => r.name);
    } catch { return []; }
  };
  function dumpTable(table, strip = [], nullify = []) {
    const cols = tableCols(table).filter((c) => !strip.includes(c));
    if (!cols.length) return [];
    return db.query(`SELECT ${cols.join(", ")} FROM ${table}`)
      .map((r) => {
        const o = { ...r };
        for (const c of nullify) if (c in o) o[c] = null;
        return o;
      });
  }
  function upsertRows(table, rows, pk, transform) {
    const cols = new Set(tableCols(table));
    const out = { restored: 0, skipped: 0 };
    for (const raw of rows || []) {
      if (!raw || typeof raw !== "object") { out.skipped++; continue; }
      const row = transform ? transform({ ...raw }) : { ...raw };
      if (!row) { out.skipped++; continue; }
      const keys = Object.keys(row).filter((k) => cols.has(k));
      if (!keys.length) { out.skipped++; continue; }
      const updates = keys.filter((k) => !pk.split(",").map((x) => x.trim()).includes(k));
      const sql = `INSERT INTO ${table} (${keys.join(", ")})
        VALUES (${keys.map(() => "?").join(", ")})
        ON CONFLICT(${pk}) DO ` +
        (updates.length
          ? `UPDATE SET ${updates.map((k) => `${k} = excluded.${k}`).join(", ")}`
          : "NOTHING");
      try {
        db.run(sql, keys.map((k) => row[k] === undefined ? null : row[k]));
        out.restored++;
      } catch { out.skipped++; }
    }
    return out;
  }
  const excludedUserIds = () => {
    try {
      return new Set(db.query(
        "SELECT user_id FROM user_backup_exclusions").map((r) => r.user_id));
    } catch { return new Set(); }
  };
  // User backup scope (owner design 2026-12-20): user accounts +
  // TG sessions + personal settings (wallpaper/sounds/font size in
  // user_settings). Points/groups/invites/site config live in the
  // separate monthly site backup below.
  function collectUserData() {
    const excludedUsers = excludedUserIds();
    const keep = (rows, key = "user_id") =>
      rows.filter((r) => !excludedUsers.has(r[key]));
    return {
      users: keep(dumpTable("users"), "id"),
      profiles: keep(dumpTable("gram_profiles")),
      identities: keep(dumpTable("identities")),
      email_accounts: keep(dumpTable("email_accounts", [],
        ["verify_token_hash", "verify_expires_at",
         "reset_token_hash", "reset_expires_at"])),
      user_settings: keep(dumpTable("user_settings", [],
        ["pin_reset_token_hash", "pin_reset_expires_at"])),
      api_credentials: keep(dumpTable("api_credentials")),
    };
  }
  function buildEnvelope(now = Date.now()) {
    const accounts = collectAccounts()
      .filter((a) => !excludedUserIds().has(a.user_id));
    const userData = collectUserData();
    const payload = { version: 2, kind: "user", created_at: now,
      created_at_iso: new Date(now).toISOString(), accounts, ...userData };
    return { magic: ENVELOPE_MAGIC, version: 2, kind: "user",
      created_at: now, created_at_iso: payload.created_at_iso,
      filename: backupFilename(now), account_count: accounts.length,
      user_count: userData.users.length,
      cipher: encryptGlobal(JSON.stringify(payload)) };
  }
  // Site backup scope: points / groups / invites / site settings /
  // nodes / credential pool etc. Monthly, Drive only (never D1 —
  // only last-run metadata keys live in site_settings so the monthly
  // check survives restarts). Node pair/token hashes and health
  // fields are stripped: restoring them would break live pairing.
  const SITE_TABLES = [
    ["user_groups", "id"], ["invite_codes", "id"],
    ["user_points", "user_id"], ["point_ledger", "id"],
    ["checkins", "user_id, date"], ["auth_providers", "id"],
    ["global_api_credentials", "id"], ["ai_global_config", "id"],
    ["ads", "id"], ["usdt_orders", "id"],
  ];
  function collectSiteData() {
    const tables = {};
    for (const [table] of SITE_TABLES) tables[table] = dumpTable(table);
    tables.site_settings = dumpTable("site_settings")
      .filter((r) => !String(r.key).startsWith("site_backup_"));
    tables.server_nodes = dumpTable("server_nodes",
      ["pair_code_hash", "pair_expires_at", "token_hash",
       "last_heartbeat_at", "reported_accounts", "reported_load",
       "health", "last_checked_at", "last_status_code", "latency_ms",
       "tg_connected", "tg_expected", "disk_free_mb", "disk_total_mb",
       "mem_free_mb", "mem_total_mb", "d1_write_ok", "health_detail"]);
    return tables;
  }
  function buildSiteEnvelope(now = Date.now()) {
    const tables = collectSiteData();
    const counts = {};
    for (const [t, rows] of Object.entries(tables)) counts[t] = rows.length;
    const payload = { version: 1, kind: "site", created_at: now,
      created_at_iso: new Date(now).toISOString(), tables };
    return { magic: SITE_MAGIC, version: 1, kind: "site",
      created_at: now, created_at_iso: payload.created_at_iso,
      filename: siteBackupFilename(now), counts,
      cipher: encryptGlobal(JSON.stringify(payload)) };
  }
  function parseAnyEnvelope(text, magic, label) {
    let env;
    try { env = JSON.parse(String(text || "")); } catch {
      throw httpErr("备份文件不是有效的 .enc 文件");
    }
    if (!env || env.magic !== magic || !env.cipher)
      throw httpErr(`备份文件格式不正确（不是 Musegram ${label}备份）`);
    let payload;
    try { payload = JSON.parse(decryptGlobal(env.cipher)); }
    catch { throw httpErr("备份解密失败（MASTER_KEY 不一致或文件损坏）"); }
    if (!payload || typeof payload !== "object")
      throw httpErr("备份内容损坏");
    return { envelope: env, payload };
  }
  function parseEnvelope(text) {
    const { envelope, payload } =
      parseAnyEnvelope(text, ENVELOPE_MAGIC, "用户");
    if (!Array.isArray(payload.accounts)) throw httpErr("备份内容损坏");
    return { envelope, payload };
  }
  function parseSiteEnvelope(text) {
    const { envelope, payload } =
      parseAnyEnvelope(text, SITE_MAGIC, "网站设置");
    if (!payload.tables || typeof payload.tables !== "object")
      throw httpErr("备份内容损坏");
    return { envelope, payload };
  }

  const latestRow = () =>
    db.query("SELECT * FROM session_backups WHERE id = 1")[0] || null;

  // ---- auto-backup periods (console-configurable) ----
  // Stored in site_settings so every node/leader sees the same
  // setting via D1; 0 turns that auto backup off (manual runs
  // still work). Defaults preserve the original cadence: user
  // backup every 1 day, site backup every 30 days (≈ monthly).
  const DAY_MS = 24 * 3600 * 1000;
  const USER_INTERVAL_MAX = 90, SITE_INTERVAL_MAX = 365;
  function intervalDays(key, def, max) {
    const raw = getSetting(key);
    if (raw === "") return def;
    const n = Number(raw);
    return Number.isInteger(n) && n >= 0 && n <= max ? n : def;
  }
  const schedule = () => ({
    user_interval_days: intervalDays(
      "backup_user_interval_days", 1, USER_INTERVAL_MAX),
    site_interval_days: intervalDays(
      "backup_site_interval_days", 30, SITE_INTERVAL_MAX),
  });
  const periodText = (days) => !days ? "自动备份已关闭"
    : days === 1 ? "每天自动备份一次"
    : days === 30 ? "每月自动备份一次（每 30 天）"
    : `每 ${days} 天自动备份一次`;
  function scheduleView(now = Date.now()) {
    const s = schedule();
    const row = latestRow();
    const siteAt = Number(getSetting("site_backup_last_at")) || null;
    const nextDue = (days, lastAt) => !days ? null
      : lastAt ? lastAt + days * DAY_MS : now;
    return { ...s,
      user_period_text: periodText(s.user_interval_days),
      site_period_text: periodText(s.site_interval_days),
      user_next_due_at: nextDue(s.user_interval_days,
        row ? row.created_at : null),
      site_next_due_at: nextDue(s.site_interval_days, siteAt) };
  }
  function updateSchedule(b = {}) {
    const check = (value, max, label) => {
      const n = Number(value);
      if (!Number.isInteger(n) || n < 0 || n > max)
        throw httpErr(`${label}周期须为 0–${max} 的整数天数（0 = 关闭自动备份）`);
      return n;
    };
    if (b.user_interval_days !== undefined)
      setSetting("backup_user_interval_days",
        check(b.user_interval_days, USER_INTERVAL_MAX, "用户备份"));
    if (b.site_interval_days !== undefined)
      setSetting("backup_site_interval_days",
        check(b.site_interval_days, SITE_INTERVAL_MAX, "网站设置备份"));
    return scheduleView();
  }

  function siteStatus() {
    const at = Number(getSetting("site_backup_last_at")) || null;
    return { filename: getSetting("site_backup_last_filename") || null,
      created_at: at,
      created_at_iso: at ? new Date(at).toISOString() : null,
      drive_file_id: getSetting("site_backup_last_file_id") || null,
      drive_status: getSetting("site_backup_last_status") || "",
      last_error: getSetting("site_backup_last_error") || null,
      schedule: periodText(schedule().site_interval_days) + "，只存 Drive" };
  }

  function status() {
    const row = latestRow();
    return {
      latest: row ? { filename: row.filename,
        created_at: row.created_at,
        created_at_iso: new Date(row.created_at).toISOString(),
        account_count: row.account_count,
        drive_file_id: row.drive_file_id || null,
        drive_status: row.drive_status || "",
        last_error: row.last_error || null } : null,
      drive: driveConfigView(),
      schedule: scheduleView(),
      site: siteStatus(),
      excluded_accounts: excludedIds().size,
      note: "备份防节点丢失/误删；已被 Telegram 作废的 session 恢复后仍无效，需重新登录。退出账号会删除其备份，旧历史恢复时也会跳过。",
    };
  }

  // ---- Google Drive (refresh-token OAuth, drive.file scope) ----
  async function getAccessToken() {
    if (accessToken && accessToken.expiresAt > Date.now() + 60000)
      return accessToken.value;
    const c = driveConfig();
    if (!driveConfigured())
      throw httpErr("Google Drive 未授权：先在云备份页填写 OAuth 配置", 503);
    const r = await doFetch(oauthTokenUrl, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ client_id: c.client_id,
        client_secret: c.client_secret, refresh_token: c.refresh_token,
        grant_type: "refresh_token" }).toString(),
      signal: AbortSignal.timeout(20000),
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok || !data.access_token)
      throw httpErr(`Drive 授权失败：${data.error_description || data.error || ("HTTP " + r.status)}`, 502);
    accessToken = { value: data.access_token,
      expiresAt: Date.now() + (Number(data.expires_in) || 3600) * 1000 };
    return accessToken.value;
  }
  async function driveFetch(pathname, opts = {}) {
    const token = await getAccessToken();
    const r = await doFetch(apiBase + pathname, {
      ...opts,
      headers: { Authorization: `Bearer ${token}`, ...(opts.headers || {}) },
      signal: opts.signal || AbortSignal.timeout(30000),
    });
    if (!r.ok) {
      const data = await r.json().catch(() => ({}));
      const msg = (data.error && (data.error.message || data.error)) ||
        `Drive HTTP ${r.status}`;
      throw httpErr(`Google Drive 请求失败：${msg}`, 502);
    }
    return r;
  }
  const driveJson = async (pathname, opts) =>
    (await driveFetch(pathname, opts)).json();

  async function findOrCreateFolder(name, parentId) {
    const esc = String(name).replace(/\\/g, "\\\\").replace(/'/g, "\\'");
    const q = `name = '${esc}' and mimeType = 'application/vnd.google-apps.folder'` +
      ` and trashed = false` +
      (parentId ? ` and '${parentId}' in parents` : "");
    const found = await driveJson(
      `/drive/v3/files?q=${encodeURIComponent(q)}&fields=files(id,name)&pageSize=10`);
    if (found.files && found.files[0]) return found.files[0].id;
    const created = await driveJson("/drive/v3/files?fields=id", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name,
        mimeType: "application/vnd.google-apps.folder",
        ...(parentId ? { parents: [parentId] } : {}) }),
    });
    return created.id;
  }
  // <root>/<YYYY>/<MM>/ for the backup's Shanghai date. A configured
  // folder_id is used as the root instead of the named folder.
  async function monthFolderId(now) {
    const c = driveConfig();
    const p = shanghaiParts(now);
    const rootId = c.folder_id ||
      await findOrCreateFolder(c.root_folder_name, null);
    const yearId = await findOrCreateFolder(p.year, rootId);
    return findOrCreateFolder(p.month, yearId);
  }
  async function uploadToDrive(envelope) {
    const parent = await monthFolderId(envelope.created_at);
    const boundary = "musegram-backup-" +
      Math.random().toString(16).slice(2) + Date.now().toString(16);
    const metadata = JSON.stringify({ name: envelope.filename,
      parents: [parent], mimeType: "application/octet-stream" });
    const body =
      `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n` +
      `${metadata}\r\n--${boundary}\r\nContent-Type: application/octet-stream\r\n\r\n` +
      `${JSON.stringify(envelope)}\r\n--${boundary}--\r\n`;
    const file = await driveJson("/upload/drive/v3/files?uploadType=multipart&fields=id,name", {
      method: "POST",
      headers: { "Content-Type": `multipart/related; boundary=${boundary}` },
      body,
    });
    return file.id;
  }
  async function listDrive() {
    if (!driveConfigured())
      return { configured: false, files: [] };
    const q = "name contains '.enc' and trashed = false";
    const data = await driveJson(
      `/drive/v3/files?q=${encodeURIComponent(q)}` +
      `&fields=files(id,name,createdTime,modifiedTime,size)` +
      `&orderBy=createdTime desc&pageSize=100`);
    const files = (data.files || [])
      .filter((f) => FILE_RE.test(f.name || "") ||
                     SITE_FILE_RE.test(f.name || ""))
      .map((f) => ({ id: f.id, name: f.name,
        kind: SITE_FILE_RE.test(f.name || "") ? "site" : "user",
        created_time: f.createdTime || null,
        modified_time: f.modifiedTime || null,
        size: f.size ? Number(f.size) : null }));
    return { configured: true, files };
  }
  async function downloadDrive(fileId) {
    const id = String(fileId || "").trim();
    if (!/^[\w-]+$/.test(id)) throw httpErr("Drive 文件 ID 无效");
    const r = await driveFetch(
      `/drive/v3/files/${encodeURIComponent(id)}?alt=media`);
    return r.text();
  }
  async function testDrive() {
    // Cheapest authenticated call that also proves list access.
    const data = await driveJson(
      "/drive/v3/files?pageSize=1&fields=files(id,name)");
    return { ok: true, files_visible: (data.files || []).length };
  }

  // ---- backup run (D1 always; Drive when configured) ----
  async function runBackup({ drive = true, now = Date.now() } = {}) {
    if (running) return running;
    const work = (async () => {
      const envelope = buildEnvelope(now);
      let driveFileId = null, driveStatus = "not_configured", lastError = null;
      if (drive && driveConfigured()) {
        try {
          driveFileId = await uploadToDrive(envelope);
          driveStatus = "uploaded";
        } catch (e) {
          // D1 tier must still land; surface the Drive error in status.
          driveStatus = "failed";
          lastError = e.message || String(e);
          console.error("session backup Drive upload failed:", lastError);
        }
      } else if (drive) {
        driveStatus = "not_configured";
      } else {
        driveStatus = "skipped";
      }
      db.run(`INSERT INTO session_backups
                (id, filename, envelope, account_count, created_at,
                 drive_file_id, drive_status, last_error, updated_at)
              VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
              ON CONFLICT(id) DO UPDATE SET filename = excluded.filename,
                envelope = excluded.envelope,
                account_count = excluded.account_count,
                created_at = excluded.created_at,
                drive_file_id = excluded.drive_file_id,
                drive_status = excluded.drive_status,
                last_error = excluded.last_error,
                updated_at = excluded.updated_at`,
        [envelope.filename, JSON.stringify(envelope),
         envelope.account_count, envelope.created_at,
         driveFileId, driveStatus, lastError, Date.now()]);
      return { filename: envelope.filename,
        created_at: envelope.created_at,
        account_count: envelope.account_count,
        drive_file_id: driveFileId, drive_status: driveStatus,
        drive_error: lastError };
    })();
    running = work;
    try { return await work; } finally { running = null; }
  }

  // Auto user backup: due once the configured period (default
  // 1 day, 0 = off) has elapsed since the latest snapshot.
  async function maybeDailyBackup(now = Date.now()) {
    if (process.env.BACKUP_DAILY === "0") return { skipped: "disabled" };
    const days = schedule().user_interval_days;
    if (!days) return { skipped: "off" };
    const row = latestRow();
    if (row && now - row.created_at < days * DAY_MS)
      return { skipped: "not-due",
        next_due_at: row.created_at + days * DAY_MS };
    return runBackup({ now });
  }
  // ---- site backup run (Drive only, monthly) ----
  let runningSite = null;
  async function runSiteBackup({ now = Date.now() } = {}) {
    if (runningSite) return runningSite;
    if (!driveConfigured())
      throw httpErr("Google Drive 未授权：网站设置备份只存 Drive，先填写 OAuth 配置", 503);
    const work = (async () => {
      const envelope = buildSiteEnvelope(now);
      try {
        const fileId = await uploadToDrive(envelope);
        setSetting("site_backup_last_at", String(envelope.created_at));
        setSetting("site_backup_last_filename", envelope.filename);
        setSetting("site_backup_last_file_id", fileId);
        setSetting("site_backup_last_status", "uploaded");
        setSetting("site_backup_last_error", "");
        return { filename: envelope.filename,
          created_at: envelope.created_at, counts: envelope.counts,
          drive_file_id: fileId, drive_status: "uploaded" };
      } catch (e) {
        setSetting("site_backup_last_status", "failed");
        setSetting("site_backup_last_error", e.message || String(e));
        throw e;
      }
    })();
    runningSite = work;
    try { return await work; } finally { runningSite = null; }
  }
  // Auto site backup: due once the configured period (default
  // 30 days ≈ monthly, 0 = off) has elapsed since the last run.
  async function maybeMonthlySiteBackup(now = Date.now()) {
    if (process.env.BACKUP_MONTHLY === "0") return { skipped: "disabled" };
    const days = schedule().site_interval_days;
    if (!days) return { skipped: "off" };
    if (!driveConfigured()) return { skipped: "not_configured" };
    const at = Number(getSetting("site_backup_last_at")) || 0;
    if (at && now - at < days * DAY_MS)
      return { skipped: "not-due", next_due_at: at + days * DAY_MS };
    return runSiteBackup({ now });
  }
  function startDaily() {
    if (dailyTimer) return dailyTimer;
    const tick = () => {
      maybeDailyBackup()
        .catch((e) => console.error("daily session backup failed:", e.message));
      maybeMonthlySiteBackup()
        .catch((e) => console.error("monthly site backup failed:", e.message));
    };
    tick();
    dailyTimer = setInterval(tick,
      Number(process.env.BACKUP_CHECK_MS) || 15 * 60 * 1000);
    dailyTimer.unref?.();
    return dailyTimer;
  }
  function stopDaily() {
    if (dailyTimer) clearInterval(dailyTimer);
    dailyTimer = null;
  }

  // ---- 退出账号: delete that account's backup ----
  // Record exclusion + scrub the D1 latest snapshot in place. Drive
  // history files are immutable snapshots; the exclusion makes
  // restore skip the account, which is what "删其备份" must guarantee.
  function scrubLatest(mutator) {
    const row = latestRow();
    if (!row) return 0;
    let parsed;
    try { parsed = parseEnvelope(row.envelope); } catch { return 0; }
    const removed = mutator(parsed.payload) || 0;
    if (!removed) return 0;
    const envelope = { ...parsed.envelope,
      account_count: parsed.payload.accounts.length,
      user_count: (parsed.payload.users || []).length,
      cipher: encryptGlobal(JSON.stringify(parsed.payload)) };
    db.run(`UPDATE session_backups SET envelope = ?, account_count = ?,
            updated_at = ? WHERE id = 1`,
      [JSON.stringify(envelope), envelope.account_count, Date.now()]);
    return removed;
  }
  const scrubAccounts = (predicate) => scrubLatest((payload) => {
    const before = payload.accounts.length;
    payload.accounts = payload.accounts.filter((a) => !predicate(a));
    return before - payload.accounts.length;
  });
  function purgeAccount(userId, accountId) {
    db.run(`INSERT OR IGNORE INTO session_backup_exclusions
              (account_id, user_id, deleted_at) VALUES (?, ?, ?)`,
      [Number(accountId), Number(userId), Date.now()]);
    return scrubAccounts((a) => a.id === Number(accountId));
  }
  function purgeUser(userId, accountIds = []) {
    const ids = new Set(accountIds.map(Number));
    for (const r of db.query(
      "SELECT id FROM tg_accounts WHERE user_id = ?", [Number(userId)]))
      ids.add(r.id);
    // Also catch ids that only exist inside the latest snapshot.
    const row = latestRow();
    if (row) {
      try {
        for (const a of parseEnvelope(row.envelope).payload.accounts)
          if (a.user_id === Number(userId)) ids.add(a.id);
      } catch {}
    }
    for (const id of ids)
      db.run(`INSERT OR IGNORE INTO session_backup_exclusions
                (account_id, user_id, deleted_at) VALUES (?, ?, ?)`,
        [id, Number(userId), Date.now()]);
    try {
      db.run(`INSERT OR IGNORE INTO user_backup_exclusions
                (user_id, deleted_at) VALUES (?, ?)`,
        [Number(userId), Date.now()]);
    } catch {}
    return scrubLatest((payload) => {
      let removed = 0;
      const drop = (key, pred) => {
        if (!Array.isArray(payload[key])) return;
        const before = payload[key].length;
        payload[key] = payload[key].filter((r) => !pred(r));
        removed += before - payload[key].length;
      };
      drop("accounts",
        (a) => a.user_id === Number(userId) || ids.has(a.id));
      drop("users", (r) => r.id === Number(userId));
      for (const k of ["profiles", "identities", "email_accounts",
                       "user_settings", "api_credentials"])
        drop(k, (r) => r.user_id === Number(userId));
      return removed;
    });
  }

  // ---- restore ----
  function restorePayload(payload) {
    const excluded = excludedIds();
    const excludedUsers = excludedUserIds();
    const result = { restored: 0, recreated: 0, skipped_excluded: 0,
      skipped_missing_user: 0, skipped_conflict: 0, account_ids: [],
      users_restored: 0, settings_restored: 0 };
    // User accounts + personal settings first (v2 payloads; v1
    // session-only snapshots simply have none of these arrays).
    const keepUser = (r) => r && !excludedUsers.has(
      r.user_id !== undefined ? r.user_id : r.id) ? r : null;
    result.users_restored =
      upsertRows("users", payload.users, "id", keepUser).restored;
    upsertRows("gram_profiles", payload.profiles, "user_id", keepUser);
    upsertRows("identities", payload.identities, "id", keepUser);
    upsertRows("email_accounts", payload.email_accounts, "user_id",
      (r) => { const k = keepUser(r); if (!k) return null;
        k.verify_token_hash = null; k.verify_expires_at = null;
        k.reset_token_hash = null; k.reset_expires_at = null; return k; });
    result.settings_restored = upsertRows(
      "user_settings", payload.user_settings, "user_id",
      (r) => { const k = keepUser(r); if (!k) return null;
        k.pin_reset_token_hash = null; k.pin_reset_expires_at = null;
        return k; }).restored;
    upsertRows("api_credentials", payload.api_credentials, "id", keepUser);
    for (const a of payload.accounts) {
      if (!a || !a.id || !a.user_id || !a.session_cipher) continue;
      if (excluded.has(a.id) || excludedUsers.has(a.user_id)) {
        result.skipped_excluded++; continue; }
      const userExists = db.query(
        "SELECT user_id FROM gram_profiles WHERE user_id = ?",
        [a.user_id])[0] ||
        db.query("SELECT id FROM users WHERE id = ?", [a.user_id])[0];
      if (!userExists) { result.skipped_missing_user++; continue; }
      const existing = db.query(
        "SELECT id, user_id FROM tg_accounts WHERE id = ?", [a.id])[0];
      if (existing && existing.user_id !== a.user_id) {
        result.skipped_conflict++; continue;
      }
      // Credential / node refs may have been deleted since the
      // snapshot; restore the session anyway, refs nulled if gone
      // (account can be rebound / reassigned by the sweep).
      const globalRef = a.global_api_ref && db.query(
        "SELECT id FROM global_api_credentials WHERE id = ?",
        [a.global_api_ref])[0] ? a.global_api_ref : null;
      const apiRef = a.api_ref && db.query(
        "SELECT id FROM api_credentials WHERE id = ? AND user_id = ?",
        [a.api_ref, a.user_id])[0] ? a.api_ref : null;
      const ownerNode = a.owner_node_id == null || a.owner_node_id === 0 ||
        db.query("SELECT id FROM server_nodes WHERE id = ?",
          [a.owner_node_id])[0] ? a.owner_node_id : null;
      if (existing) {
        db.run(`UPDATE tg_accounts SET session_cipher = ?,
                  tg_user_id = CASE WHEN ? != '' THEN ? ELSE tg_user_id END,
                  global_api_ref = COALESCE(?, global_api_ref),
                  api_ref = COALESCE(?, api_ref)
                WHERE id = ? AND user_id = ?`,
          [a.session_cipher, a.tg_user_id || "", a.tg_user_id || "",
           globalRef, apiRef, a.id, a.user_id]);
        result.restored++;
      } else {
        db.run(`INSERT INTO tg_accounts
                  (id, user_id, tg_user_id, nickname, phone, username,
                   session_cipher, api_ref, global_api_ref,
                   owner_node_id, owner_server)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [a.id, a.user_id, a.tg_user_id || "", a.nickname || "",
           a.phone || "", a.username || "", a.session_cipher,
           apiRef, globalRef, ownerNode, a.owner_server || ""]);
        result.recreated++;
      }
      result.account_ids.push(a.id);
    }
    result.note =
      "已恢复 session 并重连归属本节点的账号；已被 Telegram 作废的 session 恢复后仍无效，需重新登录。";
    return result;
  }
  async function restore({ source, file_id } = {}) {
    let text;
    if (source === "drive") {
      text = await downloadDrive(file_id);
    } else {
      const row = latestRow();
      if (!row) throw httpErr("还没有 D1 备份，先立即备份一次", 404);
      text = row.envelope;
    }
    const { envelope, payload } = parseEnvelope(text);
    const result = restorePayload(payload);
    return { source: source === "drive" ? "drive" : "d1",
      filename: envelope.filename || null,
      backup_created_at: envelope.created_at || payload.created_at || null,
      ...result };
  }

  async function restoreSite({ file_id } = {}) {
    const text = await downloadDrive(file_id);
    const { envelope, payload } = parseSiteEnvelope(text);
    const tables = {};
    for (const [table, pk] of SITE_TABLES)
      tables[table] = upsertRows(table, payload.tables[table], pk);
    tables.site_settings = upsertRows(
      "site_settings", payload.tables.site_settings, "key",
      (r) => String(r.key).startsWith("site_backup_") ? null : r);
    tables.server_nodes = upsertRows(
      "server_nodes", payload.tables.server_nodes, "id",
      (r) => { r.status = "unknown"; r.health = "unknown"; return r; });
    return { kind: "site", filename: envelope.filename || null,
      backup_created_at: envelope.created_at || payload.created_at || null,
      tables,
      note: "网站设置已恢复（积分/用户组/邀请码/站点配置/节点/凭证池）；节点配对 token 未恢复，现有节点不受影响。" };
  }

  return { status, runBackup, maybeDailyBackup, startDaily, stopDaily,
    runSiteBackup, maybeMonthlySiteBackup, restoreSite,
    schedule, scheduleView, updateSchedule,
    driveConfigView, updateDriveConfig, driveConfigured,
    listDrive, downloadDrive, testDrive, restore,
    purgeAccount, purgeUser, buildEnvelope, parseEnvelope,
    buildSiteEnvelope, parseSiteEnvelope };
}

module.exports = { createBackup, backupFilename, siteBackupFilename, shanghaiParts };
