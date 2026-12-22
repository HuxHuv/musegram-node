"use strict";
// Per-user synced settings + app-lock PIN (user_settings table).
//
// Settings: a small whitelist of UI preference keys, merged key-by-key
// (PUT /api/settings {settings:{...}}); unknown keys are ignored, known
// keys are type/length validated. Stored as JSON so the frontend can
// evolve values without schema changes; every full node reads the same
// row from the shared D1 (replica refresh makes cross-node edits
// visible within D1_REFRESH_MS).
//
// PIN: 4-6 digits, stored ONLY as a scrypt hash (lib/crypto
// hashPassword, same as account passwords) plus its length for the
// lock-screen dots. Verify is rate-limited per user (5 failures in
// 10 minutes -> 429 until the window slides). Forgot-PIN mails a
// one-time reset link (/auth/pin-reset?token=, sha256 at rest, 1h)
// through the existing mail channel (lib/account.js sendMail) to the
// user's bound email; with no bound email or mail unconfigured it
// refuses with 503 暂未开放 instead of pretending a mail went out.
const crypto = require("crypto");
const { hashPassword, verifyPassword } = require("./crypto");

const PROD = process.env.NODE_ENV === "production";
const sha256 = (t) => crypto.createHash("sha256").update(String(t)).digest("hex");
const err = (message, status = 400) => { const e = new Error(message); e.status = status; return e; };

// Whitelisted keys and their validators. Values are deliberately
// permissive about representation (the frontend owns the enums) but
// bounded in type and size so the JSON blob can't be abused as storage.
// A null value deletes the key (reset to frontend default).
const STRING_KEYS = { theme: 64, chatBg: 64, iconStyle: 64, mediaStrategy: 64 };
const SOUND_KEYS = ["sendSound", "receiveSound", "notifySound"]; // string id or bool
const SETTING_KEYS = [...Object.keys(STRING_KEYS), ...SOUND_KEYS,
  "chatFontSize", "phonePrivacy", "lockDelay", "antiDelete"];

function validateSetting(key, value) {
  if (value === null) return { ok: true, value: null };
  if (key in STRING_KEYS)
    return typeof value === "string" && value.length <= STRING_KEYS[key]
      ? { ok: true, value } : { ok: false };
  if (SOUND_KEYS.includes(key))
    return (typeof value === "string" && value.length <= 64) ||
           typeof value === "boolean"
      ? { ok: true, value } : { ok: false };
  if (key === "chatFontSize") {
    const n = Number(value);
    return Number.isFinite(n) && n >= 8 && n <= 40
      ? { ok: true, value: n } : { ok: false };
  }
  if (key === "lockDelay") { // seconds or ms, frontend-defined; bounded
    const n = Number(value);
    return Number.isFinite(n) && n >= 0 && n <= 7 * 24 * 3600 * 1000
      ? { ok: true, value: n } : { ok: false };
  }
  if (key === "phonePrivacy")
    return typeof value === "boolean" ||
           (typeof value === "string" && value.length <= 32)
      ? { ok: true, value } : { ok: false };
  if (key === "antiDelete")
    return typeof value === "boolean" ? { ok: true, value }
      : value === 0 || value === 1 ? { ok: true, value: !!value }
      : { ok: false };
  return { ok: false };
}

const validPin = (pin) =>
  typeof pin === "string" ? /^\d{4,6}$/.test(pin)
  : Number.isInteger(pin) && /^\d{4,6}$/.test(String(pin));
const normPin = (pin) => String(pin);

function createUserSettings({ db, account }) {
  const rowOf = (userId) =>
    db.query("SELECT * FROM user_settings WHERE user_id = ?", [userId])[0] || null;
  function parseSettings(row) {
    if (!row || !row.settings_json) return {};
    try {
      const obj = JSON.parse(row.settings_json);
      return obj && typeof obj === "object" && !Array.isArray(obj) ? obj : {};
    } catch { return {}; }
  }
  const view = (userId) => {
    const row = rowOf(userId);
    return { settings: parseSettings(row),
             pin_set: !!(row && row.pin_hash),
             pin_len: row && row.pin_hash ? row.pin_len : null };
  };

  // Merge whitelisted keys into the stored settings. Unknown keys are
  // dropped silently; a known key with a bad value rejects the whole
  // update (nothing written) so the client notices its bug.
  function updateSettings(userId, incoming) {
    if (!incoming || typeof incoming !== "object" || Array.isArray(incoming))
      throw err("settings 需为对象");
    const merged = { ...parseSettings(rowOf(userId)) };
    for (const key of SETTING_KEYS) {
      if (!(key in incoming)) continue;
      const v = validateSetting(key, incoming[key]);
      if (!v.ok) throw err(`设置项 ${key} 的值不正确`);
      if (v.value === null) delete merged[key];
      else merged[key] = v.value;
    }
    db.run(`INSERT INTO user_settings (user_id, settings_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
              settings_json = excluded.settings_json,
              updated_at = excluded.updated_at`,
      [userId, JSON.stringify(merged), Date.now()]);
    return view(userId);
  }

  function setPin(userId, pin) {
    if (!validPin(pin)) throw err("PIN 需为 4–6 位数字");
    const p = normPin(pin);
    db.run(`INSERT INTO user_settings (user_id, pin_hash, pin_len, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
              pin_hash = excluded.pin_hash, pin_len = excluded.pin_len,
              pin_reset_token_hash = NULL, pin_reset_expires_at = NULL,
              updated_at = excluded.updated_at`,
      [userId, hashPassword(p), p.length, Date.now()]);
    pinFails.delete(userId);
    return view(userId);
  }
  function clearPin(userId) {
    db.run(`UPDATE user_settings SET pin_hash = NULL, pin_len = NULL,
            pin_reset_token_hash = NULL, pin_reset_expires_at = NULL,
            updated_at = ? WHERE user_id = ?`, [Date.now(), userId]);
    pinFails.delete(userId);
    return view(userId);
  }

  // Verify rate limit: 5 failures within 10 minutes locks further
  // attempts (even correct ones) until failures age out of the window.
  const pinFails = new Map(); // userId -> [fail timestamps]
  const PIN_FAIL_LIMIT = 5, PIN_FAIL_WINDOW_MS = 10 * 60 * 1000;
  function verifyPin(userId, pin) {
    const now = Date.now();
    const fails = (pinFails.get(userId) || [])
      .filter((t) => now - t < PIN_FAIL_WINDOW_MS);
    pinFails.set(userId, fails);
    if (fails.length >= PIN_FAIL_LIMIT)
      throw err("PIN 尝试次数过多，请稍后再试", 429);
    const row = rowOf(userId);
    if (!row || !row.pin_hash) throw err("尚未设置 PIN", 404);
    if (!validPin(pin) || !verifyPassword(normPin(pin), row.pin_hash)) {
      fails.push(now);
      throw err("PIN 不正确", 401);
    }
    pinFails.delete(userId);
    return { verified: true };
  }

  // Forgot PIN: mail a reset link to the bound email via the existing
  // mail channel. No email / mail unconfigured -> 503 暂未开放 (the
  // frontend shows that verbatim; nothing is issued).
  async function forgotPin(userId, baseUrl) {
    const emailRow = account && account.emailOfUser
      ? account.emailOfUser(userId) : null;
    const mailReady = account && account.mailConfigured && account.sendMail &&
      account.mailConfigured();
    if (!emailRow || !emailRow.email || !mailReady)
      throw err("PIN 重置暂未开放：未绑定邮箱或邮件服务未配置", 503);
    const token = crypto.randomBytes(32).toString("hex");
    db.run(`INSERT INTO user_settings
              (user_id, pin_reset_token_hash, pin_reset_expires_at, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
              pin_reset_token_hash = excluded.pin_reset_token_hash,
              pin_reset_expires_at = excluded.pin_reset_expires_at,
              updated_at = excluded.updated_at`,
      [userId, sha256(token), Date.now() + 3600 * 1000, Date.now()]);
    const link = `${baseUrl}/auth/pin-reset?token=${token}`;
    // Token must reach D1 before mailing: the link may land on a node
    // whose replica is up to 30 min stale.
    try { if (db.flushWait) await db.flushWait(5000); } catch {}
    const mail = await account.sendMail(account.settings(), {
      to: emailRow.email,
      subject: "重置你的 Musegram 应用锁 PIN",
      html: `<p>点击下面的链接设置新的应用锁 PIN（1 小时内有效）：</p>` +
            `<p><a href="${link}">${link}</a></p>` +
            `<p>如果不是你本人操作，请忽略这封邮件。</p>`,
      text: `打开下面的链接设置新的应用锁 PIN（1 小时内有效）：\n${link}\n如果不是你本人操作，请忽略这封邮件。`,
      btnText: "重置 PIN", btnUrl: link, badge: "PIN 重置",
      note: "链接 1 小时内有效，如非本人操作请忽略。" });
    if (!mail.sent) throw err(mail.error || "重置邮件发送失败", 502);
    return { sent: true, ...(PROD ? {} : { dev_pin_reset_token: token }) };
  }

  // Fresh D1 read (replica may be 30 min stale; see lib/account.js).
  const resetRow = async (token) => {
    if (!token) return null;
    try {
      if (db.flushWait) await db.flushWait(3000);
      if (db.queryFresh)
        return (await db.queryFresh(
          "SELECT * FROM user_settings WHERE pin_reset_token_hash = ?",
          [sha256(token)]))[0] || null;
    } catch {}
    return db.query("SELECT * FROM user_settings WHERE pin_reset_token_hash = ?",
      [sha256(token)])[0] || null;
  };
  async function pinResetTokenValid(token) {
    const row = await resetRow(token);
    return !!row && !(row.pin_reset_expires_at &&
                      row.pin_reset_expires_at < Date.now());
  }
  async function resetPin({ token, pin }) {
    if (!validPin(pin)) throw err("PIN 需为 4–6 位数字");
    const row = await resetRow(token);
    if (!row) throw err("重置链接无效或已使用，请重新申请");
    if (row.pin_reset_expires_at && row.pin_reset_expires_at < Date.now())
      throw err("重置链接已过期，请重新申请");
    const p = normPin(pin);
    db.run(`UPDATE user_settings SET pin_hash = ?, pin_len = ?,
            pin_reset_token_hash = NULL, pin_reset_expires_at = NULL,
            updated_at = ? WHERE user_id = ?`,
      [hashPassword(p), p.length, Date.now(), row.user_id]);
    try { if (db.flushWait) await db.flushWait(5000); } catch {}
    pinFails.delete(row.user_id);
    return { reset: true, pin_len: p.length };
  }

  return { view, updateSettings, setPin, clearPin, verifyPin,
           forgotPin, pinResetTokenValid, resetPin, SETTING_KEYS };
}

module.exports = { createUserSettings, SETTING_KEYS, validateSetting };
