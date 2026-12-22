"use strict";
// Account layer: email registration/login, invite codes, points/check-in,
// Telegram-bot binding, USDT (TRC20) invite purchases. Shared by the web
// frontend (index.js routes), the admin console (lib/admin.js) and the
// Telegram bot (lib/bot.js) so the rules live in exactly one place.
//
// Settings (mail provider Resend/domain-mail, bot token, USDT) live in
// site_settings; secrets are encryptGlobal()-encrypted and never returned
// in plaintext (admin view exposes has_* flags only). platform.siteSettings
// whitelists its own keys, so these never leak to the public site payload.
const crypto = require("crypto");
const { encryptGlobal, decryptGlobal, hashPassword, verifyPassword } = require("./crypto");
const { createDecor } = require("./decor");

const INVITE_POINTS_COST = 100;
const CHECKIN_POINTS = 1;
// Points-center prices (admin-adjustable in site_settings; these are the
// fallbacks when a key was never saved). member_group_id 0 = membership
// exchange not open yet.
const POINTS_DEFAULTS = { checkin_points: 1, invite_points_cost: 100,
  slot_points_cost: 50, member_points_cost: 200, member_days: 30,
  member_group_id: 0, adfree_points_cost: 10, adfree_days: 7,
  // Decorations （装扮）: per-item price, one shared duration (lib/decor.js).
  decor_frame_points_cost: 50, decor_name_points_cost: 40,
  decor_bg_points_cost: 50, decor_days: 30 };
const USDT_CONTRACT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"; // USDT TRC20
// USDT points packages (admin-editable tiers in site_settings; these
// are the defaults until the admin saves their own list — saving an
// empty list closes points purchase).
const POINTS_PACKAGES_DEFAULT = [
  { id: "p20", points: 20, price: "1" },
  { id: "p50", points: 50, price: "2" },
  { id: "p100", points: 100, price: "4" },
  { id: "p200", points: 200, price: "8" }];
const ORDER_TTL_MS = 30 * 60 * 1000;
const PROD = process.env.NODE_ENV === "production";
// Domain-mail API sits behind a bot filter: requests
// without a browser User-Agent are rejected (Error 1010).
const BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
const DOMAIN_MAIL_DEFAULT_BASE = "";

const sha256 = (t) => crypto.createHash("sha256").update(String(t)).digest("hex");
const err = (message, status = 400) => { const e = new Error(message); e.status = status; return e; };
const normEmail = (v) => String(v || "").trim().toLowerCase();
const validEmail = (v) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v) && v.length <= 254;

// Asia/Shanghai calendar date (YYYY-MM-DD) for daily check-in.
function shanghaiDate(now = new Date()) {
  return new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Shanghai",
    year: "numeric", month: "2-digit", day: "2-digit" }).format(now);
}
// "10" / "10.5" USDT -> micro units (integer, 6 decimals). Null if invalid.
function parseUsdtToMicro(v) {
  const m = String(v ?? "").trim().match(/^(\d+)(?:\.(\d{1,6}))?$/);
  if (!m) return null;
  const micro = Number(m[1]) * 1e6 + Number((m[2] || "").padEnd(6, "0"));
  return micro > 0 ? micro : null;
}
const microToUsdt = (micro) => {
  const s = (Number(micro) / 1e6).toFixed(6).replace(/0+$/, "").replace(/\.$/, "");
  return s || "0";
};

function createAccount({ db, platform }) {
  const decor = createDecor({ db });
  // ---------------------------------------------------------- settings
  const getSetting = (key) => {
    const r = db.query("SELECT value FROM site_settings WHERE key = ?", [key])[0];
    return r ? r.value : "";
  };
  const setSetting = (key, value) =>
    db.run(`INSERT INTO site_settings (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value`, [key, String(value ?? "")]);
  const secretSetting = (key) => {
    const v = getSetting(key);
    if (!v) return "";
    try { return decryptGlobal(v); } catch { return ""; }
  };

  function settings() {
    return {
      // "resend" (default, back-compat) or "domain" (域名邮箱 API).
      mail_provider: getSetting("mail_provider") === "domain" ? "domain" : "resend",
      resend_from: getSetting("resend_from"),
      resend_api_key: secretSetting("resend_api_key_cipher"),
      domain_mail_base_url: (getSetting("domain_mail_base_url") || DOMAIN_MAIL_DEFAULT_BASE)
        .replace(/\/+$/, ""),
      domain_mail_api_key: secretSetting("domain_mail_api_key_cipher"),
      domain_mail_prefix: getSetting("domain_mail_prefix"),
      domain_mail_from_name: getSetting("domain_mail_from_name"),
      bot_token: secretSetting("bot_token_cipher"),
      bot_username: getSetting("bot_username"),
      usdt_address: getSetting("usdt_address"),
      usdt_price: getSetting("usdt_price"),
      ...pointsSettings(),
    };
  }
  // Points prices from site_settings, falling back to POINTS_DEFAULTS.
  // Stored values are validated on write; a corrupt/legacy value here
  // just falls back instead of breaking check-in/exchange.
  function pointsSettings() {
    const out = {};
    for (const [k, dflt] of Object.entries(POINTS_DEFAULTS)) {
      const n = Number(getSetting(k));
      out[k] = getSetting(k) !== "" && Number.isInteger(n) && n >= 0 ? n : dflt;
    }
    return out;
  }
  // Membership products: multiple tiers, each {id, name, group_id, days,
  // cost}, stored as JSON in site_settings.member_products. Legacy
  // single-tier config (member_group_id/cost/days keys) migrates in as
  // the first tier when no products were ever saved; saving products
  // also mirrors the first tier back into the legacy keys so older
  // readers (overview member_* fields) stay consistent.
  function memberProducts() {
    const raw = getSetting("member_products");
    if (raw) {
      try {
        const arr = JSON.parse(raw);
        if (Array.isArray(arr))
          return arr.filter((t) => t && typeof t === "object").map((t) => ({
            id: String(t.id || ""), name: String(t.name || "会员"),
            group_id: Number(t.group_id) || 0,
            days: Number(t.days) || 0, cost: Number(t.cost) || 0 }));
      } catch { /* corrupt value: fall through to legacy */ }
    }
    const ps = pointsSettings();
    if (!ps.member_group_id) return [];
    const g = db.query("SELECT name FROM user_groups WHERE id = ?",
      [ps.member_group_id])[0];
    return [{ id: "legacy", name: g ? g.name : "会员",
      group_id: ps.member_group_id, days: ps.member_days,
      cost: ps.member_points_cost }];
  }
  // Validate + normalize an admin-submitted tier list. Throws on the
  // first bad tier; nothing is written by the caller until this returns.
  function validateMemberProducts(list) {
    if (!Array.isArray(list)) throw err("会员商品格式不正确");
    if (list.length > 20) throw err("会员商品最多 20 档");
    const seen = new Set();
    return list.map((t, i) => {
      const name = String((t && t.name) || "").trim();
      if (!name || name.length > 50) throw err(`第 ${i + 1} 档会员名称需为 1–50 字`);
      const gid = Number(t.group_id);
      const g = Number.isInteger(gid) && gid > 0
        ? db.query("SELECT * FROM user_groups WHERE id = ?", [gid])[0] : null;
      if (!g) throw err(`「${name}」的会员组不存在`);
      if (g.is_default) throw err(`「${name}」的会员组不能是默认组`);
      const days = Number(t.days), cost = Number(t.cost);
      if (!Number.isInteger(days) || days < 1 || days > 3650)
        throw err(`「${name}」天数需为 1–3650 的整数`);
      if (!Number.isInteger(cost) || cost < 1 || cost > 1000000)
        throw err(`「${name}」价格需为 1–1000000 的整数`);
      let id = String(t.id || "").trim().slice(0, 40);
      if (!id || seen.has(id)) id = crypto.randomBytes(6).toString("hex");
      seen.add(id);
      return { id, name, group_id: gid, days, cost };
    });
  }
  // USDT points packages: [{id, points, price(USDT string)}] as JSON in
  // site_settings.points_packages. Never saved -> defaults; saved
  // empty list -> purchase closed; corrupt value -> defaults.
  function pointsPackages() {
    const raw = getSetting("points_packages");
    if (raw) {
      try {
        const arr = JSON.parse(raw);
        if (Array.isArray(arr))
          return arr.filter((t) => t && typeof t === "object" &&
            Number.isInteger(Number(t.points)) && Number(t.points) > 0 &&
            parseUsdtToMicro(t.price)).map((t) => ({
            id: String(t.id || ""), points: Number(t.points),
            price: microToUsdt(parseUsdtToMicro(t.price)) }));
      } catch { /* corrupt value: fall through to defaults */ }
    }
    return POINTS_PACKAGES_DEFAULT.map((t) => ({ ...t }));
  }
  function validatePointsPackages(list) {
    if (!Array.isArray(list)) throw err("积分包格式不正确");
    if (list.length > 20) throw err("积分包最多 20 档");
    const seen = new Set();
    return list.map((t, i) => {
      const points = Number(t && t.points);
      if (!Number.isInteger(points) || points < 1 || points > 1000000)
        throw err(`第 ${i + 1} 档积分需为 1–1000000 的整数`);
      const priceMicro = parseUsdtToMicro(t && t.price);
      if (!priceMicro) throw err(`第 ${i + 1} 档价格（USDT）不正确`);
      let id = String((t && t.id) || "").trim().slice(0, 40);
      if (!id || seen.has(id)) id = crypto.randomBytes(6).toString("hex");
      seen.add(id);
      return { id, points, price: microToUsdt(priceMicro) };
    });
  }
  // Admin-facing view: secrets reduced to presence flags.
  function settingsView() {
    const s = settings();
    return { mail_provider: s.mail_provider,
      resend_from: s.resend_from, has_resend_key: !!s.resend_api_key,
      domain_mail_base_url: s.domain_mail_base_url,
      has_domain_mail_key: !!s.domain_mail_api_key,
      domain_mail_prefix: s.domain_mail_prefix,
      domain_mail_from_name: s.domain_mail_from_name,
      has_bot_token: !!s.bot_token, bot_username: s.bot_username,
      usdt_address: s.usdt_address, usdt_price: s.usdt_price,
      checkin_points: s.checkin_points, invite_points_cost: s.invite_points_cost,
      slot_points_cost: s.slot_points_cost, member_points_cost: s.member_points_cost,
      member_days: s.member_days, member_group_id: s.member_group_id,
      adfree_points_cost: s.adfree_points_cost, adfree_days: s.adfree_days,
      decor_frame_points_cost: s.decor_frame_points_cost,
      decor_name_points_cost: s.decor_name_points_cost,
      decor_bg_points_cost: s.decor_bg_points_cost, decor_days: s.decor_days,
      member_products: memberProducts(), points_packages: pointsPackages(),
      decor_shop: decor.adminView() };
  }
  // Partial update. Secret fields: non-empty string replaces, null clears,
  // absent/empty keeps the stored value (so the form can stay blank).
  function updateSettings(b = {}) {
    // Points-center prices: integers within sane bounds, validated as a
    // batch before any write so a bad field can't half-apply.
    const POINTS_RANGES = { checkin_points: [0, 10000, "签到积分"],
      invite_points_cost: [1, 1000000, "邀请码价格"],
      slot_points_cost: [1, 1000000, "登录名额价格"],
      member_points_cost: [1, 1000000, "会员价格"],
      member_days: [1, 3650, "会员天数"],
      adfree_points_cost: [1, 1000000, "免广告价格"],
      adfree_days: [1, 3650, "免广告天数"],
      decor_frame_points_cost: [1, 1000000, "头像框价格（每款）"],
      decor_name_points_cost: [1, 1000000, "鎏金名字价格"],
      decor_bg_points_cost: [1, 1000000, "背景条价格（每款）"],
      decor_days: [1, 3650, "装扮天数"] };
    const pointsWrites = [];
    for (const [k, [lo, hi, label]] of Object.entries(POINTS_RANGES)) {
      if (b[k] === undefined || b[k] === null || b[k] === "") continue;
      const n = Number(b[k]);
      if (!Number.isInteger(n) || n < lo || n > hi)
        throw err(`${label}需为 ${lo}–${hi} 的整数`);
      pointsWrites.push([k, n]);
    }
    if (b.member_group_id !== undefined && b.member_group_id !== null && b.member_group_id !== "") {
      const gid = Number(b.member_group_id);
      if (!Number.isInteger(gid) || gid < 0) throw err("会员组不正确");
      if (gid > 0) {
        const g = db.query("SELECT * FROM user_groups WHERE id = ?", [gid])[0];
        if (!g) throw err("会员组不存在");
        if (g.is_default) throw err("会员组不能是默认组，请先建一个会员组（如 VIP）再选");
      }
      pointsWrites.push(["member_group_id", gid]);
    }
    // Multi-tier membership products (validated as a batch, like prices).
    const products = b.member_products !== undefined
      ? validateMemberProducts(b.member_products) : null;
    const packages = b.points_packages !== undefined
      ? validatePointsPackages(b.points_packages) : null;
    // Decor shop: per-item 30-day price (permanent = 10x auto) +
    // designated member gift per slot.
    // Validated as a batch before any write.
    let decorPrices = null, decorGift = null, decorGiftByGroup = null;
    if (b.decor_prices !== undefined) {
      if (!b.decor_prices || typeof b.decor_prices !== "object" ||
          Array.isArray(b.decor_prices)) throw err("装扮商品价格格式不正确");
      decorPrices = {};
      for (const [key, v] of Object.entries(b.decor_prices)) {
        const item = decor.itemByKey(key);
        if (!item || item.key !== key) throw err(`装扮商品不存在：${key}`);
        const cost = Number(v && v.cost);
        if (!Number.isInteger(cost) || cost < 0 || cost > 1000000)
          throw err(`「${item.name}」30天价格需为 0–1000000 的整数`);
        decorPrices[key] = { cost };
      }
    }
    if (b.decor_member_gift !== undefined) {
      if (!b.decor_member_gift || typeof b.decor_member_gift !== "object" ||
          Array.isArray(b.decor_member_gift)) throw err("会员赠送装扮格式不正确");
      decorGift = {};
      for (const cat of ["frame", "name", "bg"]) {
        const key = String(b.decor_member_gift[cat] || "");
        if (!key) { decorGift[cat] = ""; continue; }
        const item = decor.itemByKey(key);
        if (!item || item.cat !== cat)
          throw err("会员赠送装扮与槽位不匹配");
        decorGift[cat] = item.key;
      }
    }
    if (b.decor_member_gift_by_group !== undefined) {
      const raw = b.decor_member_gift_by_group;
      if (!raw || typeof raw !== "object" || Array.isArray(raw))
        throw err("分级会员赠送装扮格式不正确");
      decorGiftByGroup = {};
      for (const [gidRaw, set] of Object.entries(raw)) {
        const gid = Number(gidRaw);
        if (!Number.isInteger(gid) || gid <= 0 ||
            !db.query("SELECT id FROM user_groups WHERE id = ?", [gid])[0])
          throw err("分级会员赠送装扮的用户组不存在");
        if (!set || typeof set !== "object" || Array.isArray(set))
          throw err("分级会员赠送装扮格式不正确");
        const clean = {};
        for (const cat of ["frame", "name", "bg"]) {
          const key = String(set[cat] ?? decor.FOLLOW);
          if (key === decor.FOLLOW || key === "") { clean[cat] = key; continue; }
          const item = decor.itemByKey(key);
          if (!item || item.cat !== cat || item.key !== key)
            throw err("分级会员赠送装扮与槽位不匹配");
          clean[cat] = item.key;
        }
        // All-follow = no tier override; drop so the group follows global.
        if (Object.values(clean).some((v) => v !== decor.FOLLOW))
          decorGiftByGroup[String(gid)] = clean;
      }
    }
    for (const [k, n] of pointsWrites) setSetting(k, n);
    if (decorPrices) setSetting("decor_prices", JSON.stringify(decorPrices));
    if (decorGift) setSetting("decor_member_gift", JSON.stringify(decorGift));
    if (decorGiftByGroup)
      setSetting("decor_member_gift_by_group", JSON.stringify(decorGiftByGroup));
    if (packages) setSetting("points_packages", JSON.stringify(packages));
    if (products) {
      setSetting("member_products", JSON.stringify(products));
      // Mirror tier 1 into the legacy keys (or clear them when empty).
      const first = products[0];
      setSetting("member_group_id", first ? first.group_id : 0);
      if (first) {
        setSetting("member_points_cost", first.cost);
        setSetting("member_days", first.days);
      }
    } else if (pointsWrites.some(([k]) => k.startsWith("member_")) &&
               getSetting("member_products")) {
      // Legacy single-tier fields edited while products exist: fold the
      // change into tier 1 so the two views can't drift apart.
      const tiers = memberProducts();
      const ps = pointsSettings();
      if (!ps.member_group_id) setSetting("member_products", "[]");
      else {
        const g = db.query("SELECT name FROM user_groups WHERE id = ?",
          [ps.member_group_id])[0];
        tiers[0] = { id: tiers[0] ? tiers[0].id : "legacy",
          name: tiers[0] ? tiers[0].name : (g ? g.name : "会员"),
          group_id: ps.member_group_id, days: ps.member_days,
          cost: ps.member_points_cost };
        setSetting("member_products", JSON.stringify(tiers));
      }
    }
    if (b.mail_provider === "resend" || b.mail_provider === "domain")
      setSetting("mail_provider", b.mail_provider);
    if (typeof b.resend_from === "string") setSetting("resend_from", b.resend_from.trim());
    if (typeof b.domain_mail_base_url === "string")
      setSetting("domain_mail_base_url",
        b.domain_mail_base_url.trim().replace(/\/+$/, "") || DOMAIN_MAIL_DEFAULT_BASE);
    if (typeof b.domain_mail_prefix === "string")
      setSetting("domain_mail_prefix", b.domain_mail_prefix.trim());
    if (typeof b.domain_mail_from_name === "string")
      setSetting("domain_mail_from_name", b.domain_mail_from_name.trim());
    if (b.domain_mail_api_key === null) setSetting("domain_mail_api_key_cipher", "");
    else if (typeof b.domain_mail_api_key === "string" && b.domain_mail_api_key.trim())
      setSetting("domain_mail_api_key_cipher", encryptGlobal(b.domain_mail_api_key.trim()));
    if (typeof b.usdt_address === "string") setSetting("usdt_address", b.usdt_address.trim());
    if (typeof b.usdt_price === "string" || typeof b.usdt_price === "number")
      setSetting("usdt_price", String(b.usdt_price).trim());
    if (b.resend_api_key === null) setSetting("resend_api_key_cipher", "");
    else if (typeof b.resend_api_key === "string" && b.resend_api_key.trim())
      setSetting("resend_api_key_cipher", encryptGlobal(b.resend_api_key.trim()));
    if (b.bot_token === null) { setSetting("bot_token_cipher", ""); setSetting("bot_username", ""); }
    else if (typeof b.bot_token === "string" && b.bot_token.trim())
      setSetting("bot_token_cipher", encryptGlobal(b.bot_token.trim()));
    return settingsView();
  }

  // ---------------------------------------------------------- invite codes
  const CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"; // no 0/O/1/I/L
  function genCode() {
    const pick = () => CODE_ALPHABET[crypto.randomInt(CODE_ALPHABET.length)];
    const group = () => Array.from({ length: 4 }, pick).join("");
    return `${group()}-${group()}-${group()}`;
  }
  function createInvite(source, ownerUserId) {
    for (let i = 0; i < 20; i++) {
      const code = genCode();
      try {
        const r = db.run(`INSERT INTO invite_codes (code, source, owner_user_id)
                          VALUES (?, ?, ?)`, [code, source, ownerUserId || null]);
        return db.query("SELECT * FROM invite_codes WHERE id = ?", [r.lastInsertRowid])[0];
      } catch (e) { if (!/UNIQUE|unique/.test(e.message)) throw e; }
    }
    throw err("邀请码生成失败，请重试", 500);
  }
  const inviteView = (r) => r && ({ id: r.id, code: r.code, source: r.source,
    owner_user_id: r.owner_user_id, status: r.status, used_by: r.used_by,
    used_at: r.used_at, created_at: r.created_at });
  function generateInvites(count) {
    const n = Math.min(100, Math.max(1, Number(count) || 1));
    const out = [];
    for (let i = 0; i < n; i++) out.push(inviteView(createInvite("admin", null)));
    return out;
  }
  const listInvites = (limit = 200) =>
    db.query("SELECT * FROM invite_codes ORDER BY id DESC LIMIT ?", [limit]).map(inviteView);
  const myInvites = (userId) =>
    db.query("SELECT * FROM invite_codes WHERE owner_user_id = ? ORDER BY id DESC", [userId])
      .map(inviteView);
  function disableInvite(id) {
    const r = db.run("UPDATE invite_codes SET status = 'disabled' WHERE id = ? AND status = 'unused'",
      [Number(id)]);
    if (!r.changes) throw err("邀请码不存在或已被使用");
    return inviteView(db.query("SELECT * FROM invite_codes WHERE id = ?", [Number(id)])[0]);
  }
  // Atomically consume an unused code for a new user.
  async function consumeInvite(code, userId) {
    const norm = String(code || "").trim().toUpperCase();
    if (!norm) throw err("邀请码必填");
    const r = db.run(`UPDATE invite_codes SET status = 'used', used_by = ?,
                      used_at = datetime('now') WHERE code = ? AND status = 'unused'`,
      [userId, norm]);
    if (!r.changes) {
      // Row may simply be absent from this node's stale replica; the
      // queued UPDATE still applies in D1. Only refuse when D1 says
      // the code is really gone/used.
      const row = (await freshQuery(
        "SELECT status FROM invite_codes WHERE code = ?", [norm]))[0];
      if (!row || row.status !== "unused")
        throw err("邀请码无效或已被使用");
    }
  }
  const inviteUsable = (code) => !!db.query(
    "SELECT id FROM invite_codes WHERE code = ? AND status = 'unused'",
    [String(code || "").trim().toUpperCase()])[0];

  // ---------------------------------------------------------- email accounts
  const emailRow = (email) =>
    db.query("SELECT * FROM email_accounts WHERE email = ?", [normEmail(email)])[0] || null;
  const emailOfUser = (userId) =>
    db.query("SELECT * FROM email_accounts WHERE user_id = ?", [userId])[0] || null;

  // Auth reads must bypass the replica: it refreshes only every
  // 30 min, so a verify/reset token issued on node A is invisible to
  // node B when the mailed link lands there ("链接无效"). Flush local
  // writes first (so same-node issuance is included), read D1
  // directly, and fall back to the replica if D1 is unreachable.
  async function freshQuery(sql, params = []) {
    try {
      if (db.flushWait) await db.flushWait(3000);
      if (db.queryFresh) return await db.queryFresh(sql, params);
    } catch {}
    return db.query(sql, params);
  }
  const emailRowFresh = async (email) =>
    (await freshQuery("SELECT * FROM email_accounts WHERE email = ?",
      [normEmail(email)]))[0] || null;
  // Wait (bounded) for queued writes to reach D1 before mailing a
  // link or answering, so the next request on any node sees them.
  async function flushWrites() {
    try { if (db.flushWait) await db.flushWait(5000); } catch {}
  }

  // Selected mail channel fully configured? Registration refuses up
  // front in production when not, so invites are never burned.
  function mailConfigured(s = settings()) {
    return s.mail_provider === "domain"
      ? !!(s.domain_mail_api_key && s.domain_mail_prefix)
      : !!(s.resend_api_key && s.resend_from);
  }
  const mailUnconfiguredError = (s) => s.mail_provider === "domain"
    ? "邮件服务未配置（后台需设置域名邮箱密钥和发件前缀）"
    : "邮件服务未配置（后台需设置 Resend API Key 和发件地址）";

  // Domain-mail API call: Bearer key + browser UA (1010).
  async function domainMailFetch(s, path_, opts = {}) {
    const r = await fetch(`${s.domain_mail_base_url}${path_}`, {
      ...opts,
      headers: { "Content-Type": "application/json", "User-Agent": BROWSER_UA,
        Authorization: `Bearer ${s.domain_mail_api_key}`, ...(opts.headers || {}) },
      signal: AbortSignal.timeout(15000),
    });
    const j = await r.json().catch(() => ({}));
    return { r, j };
  }

  // Send one mail via the selected channel. Domain channel uses the
  // built-in template (tpl:1) when a button is given.
  async function sendMail(s, { to, subject, text, html, btnText, btnUrl, badge, note }) {
    if (!mailConfigured(s)) return { sent: false, error: mailUnconfiguredError(s) };
    try {
      if (s.mail_provider === "domain") {
        const body = { prefix: s.domain_mail_prefix,
          name: s.domain_mail_from_name || "Musegram", to, subject, text };
        if (btnUrl) Object.assign(body, { tpl: 1, btnText: btnText || "打开链接",
          btnUrl, ...(badge ? { badge } : {}), ...(note ? { note } : {}) });
        const { r, j } = await domainMailFetch(s, "/api/send",
          { method: "POST", body: JSON.stringify(body) });
        if (!r.ok || j.ok === false)
          return { sent: false,
            error: `邮件发送失败：${j.error || ("域名邮箱 HTTP " + r.status)}` };
        return { sent: true };
      }
      const r = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: { "Content-Type": "application/json",
          Authorization: `Bearer ${s.resend_api_key}` },
        body: JSON.stringify({ from: s.resend_from, to: [to], subject,
          ...(html ? { html } : {}), text }),
        signal: AbortSignal.timeout(15000),
      });
      if (!r.ok) {
        const j = await r.json().catch(() => ({}));
        return { sent: false, error: `邮件发送失败：${j.message || ("Resend HTTP " + r.status)}` };
      }
      return { sent: true };
    } catch (e) { return { sent: false, error: `邮件发送失败：${e.message || e}` }; }
  }

  async function sendVerifyMail(email, token, baseUrl) {
    const link = `${baseUrl}/auth/verify?token=${token}`;
    const mail = await sendMail(settings(), { to: email,
      subject: "验证你的 Musegram 账号",
      html: `<p>欢迎加入 Musegram，点击下面的链接完成邮箱验证（24 小时内有效）：</p>` +
            `<p><a href="${link}">${link}</a></p>` +
            `<p>如果不是你本人注册，请忽略这封邮件。</p>`,
      text: `欢迎加入 Musegram，打开下面的链接完成邮箱验证（24 小时内有效）：\n${link}\n如果不是你本人注册，请忽略这封邮件。`,
      btnText: "验证邮箱", btnUrl: link, badge: "邮箱验证",
      note: "链接 24 小时内有效，如非本人注册请忽略。" });
    return mail.sent ? mail
      : { sent: false, error: mail.error.replace(/^邮件发送失败/, "验证邮件发送失败") };
  }

  // Admin test: ping (domain channel: GET /api/ping) or send a test
  // mail. Form values may override saved settings transiently (a typed
  // but unsaved key can be tested; it is never stored by this call).
  async function testMail(b = {}) {
    const s = settings();
    if (b.mail_provider === "resend" || b.mail_provider === "domain")
      s.mail_provider = b.mail_provider;
    for (const k of ["resend_from", "domain_mail_prefix", "domain_mail_from_name"])
      if (typeof b[k] === "string" && b[k].trim()) s[k] = b[k].trim();
    if (typeof b.domain_mail_base_url === "string" && b.domain_mail_base_url.trim())
      s.domain_mail_base_url = b.domain_mail_base_url.trim().replace(/\/+$/, "");
    if (typeof b.resend_api_key === "string" && b.resend_api_key.trim())
      s.resend_api_key = b.resend_api_key.trim();
    if (typeof b.domain_mail_api_key === "string" && b.domain_mail_api_key.trim())
      s.domain_mail_api_key = b.domain_mail_api_key.trim();
    if (b.action === "send") {
      const to = normEmail(b.to);
      if (!validEmail(to)) throw err("测试收件邮箱格式不正确");
      const mail = await sendMail(s, { to, subject: "Musegram 邮件通道测试",
        text: "这是一封测试邮件，收到说明发件通道配置正常。",
        html: "<p>这是一封测试邮件，收到说明发件通道配置正常。</p>" });
      if (!mail.sent) throw err(mail.error, 502);
      return { provider: s.mail_provider, sent: true, to };
    }
    // ping
    if (s.mail_provider !== "domain")
      return { provider: "resend", configured: mailConfigured(s),
        note: "Resend 无 ping 接口，已配置状态见 configured" };
    if (!s.domain_mail_api_key) throw err("域名邮箱密钥未设置");
    let out;
    try { out = await domainMailFetch(s, "/api/ping", { method: "GET" }); }
    catch (e) { throw err(`连接域名邮箱失败：${e.message || e}`, 502); }
    const { r, j } = out;
    if (!r.ok || j.ok === false)
      throw err(`域名邮箱 ping 失败：${j.error || ("HTTP " + r.status)}`, 502);
    return { provider: "domain", ok: true, key_name: j.key_name || null,
      domain: j.domain || null, send_enabled: !!j.send_enabled,
      can_send: !!j.can_send };
  }

  function issueVerifyToken(userId) {
    const token = crypto.randomBytes(32).toString("hex");
    db.run(`UPDATE email_accounts SET verify_token_hash = ?, verify_expires_at = ?
            WHERE user_id = ?`, [sha256(token), Date.now() + 24 * 3600 * 1000, userId]);
    return token;
  }

  // Register: invite code required (small-circle). Creates the internal
  // user + email account, consumes the invite, sends the verify mail.
  // In production without the selected mail channel configured we refuse
  // up front so an invite is never burned on an account that can never verify; in dev
  // the token is returned so local testing needs no mailbox.
  async function register({ email, password, confirm, invite_code, baseUrl }) {
    email = normEmail(email);
    if (!validEmail(email)) throw err("邮箱格式不正确");
    if (!password || String(password).length < 8) throw err("密码至少 8 位");
    if (confirm != null && String(confirm) !== String(password)) throw err("两次输入的密码不一致");
    if (!String(invite_code || "").trim()) throw err("邀请码必填");
    if (await emailRowFresh(email)) throw err("该邮箱已注册，请直接登录；未激活或忘了密码可用「忘记密码」");
    const inviteRow = (await freshQuery(
      "SELECT status FROM invite_codes WHERE code = ?",
      [String(invite_code).trim().toUpperCase()]))[0];
    if (!inviteRow || inviteRow.status !== "unused")
      throw err("邀请码无效或已被使用");
    if (PROD && !mailConfigured())
      throw err("注册暂未开放：邮件服务未配置，请联系管理员", 503);
    const r = db.run("INSERT INTO users DEFAULT VALUES");
    const userId = r.lastInsertRowid;
    try {
      db.run(`INSERT INTO email_accounts (user_id, email, password_hash) VALUES (?, ?, ?)`,
        [userId, email, hashPassword(password)]);
      await consumeInvite(invite_code, userId);
    } catch (e) {
      db.run("DELETE FROM email_accounts WHERE user_id = ?", [userId]);
      db.run("DELETE FROM users WHERE id = ?", [userId]);
      throw e;
    }
    platform.ensureProfile(userId, { username: email, nickname: email.split("@")[0] });
    const token = issueVerifyToken(userId);
    await flushWrites(); // token must be in D1 before the link is mailed
    const mail = await sendVerifyMail(email, token, baseUrl);
    return { user_id: userId, email, mail_sent: mail.sent,
      mail_error: mail.sent ? null : mail.error,
      ...(PROD ? {} : { dev_verify_token: token }) };
  }

  // Forgot password (also the activation path for unverified accounts:
  // resetting marks the email verified, so no separate resend-verify
  // entry is needed). Always reports success so the endpoint cannot be
  // used to enumerate registered emails; mail failures are swallowed
  // for the same reason. Dev returns the token for local testing.
  async function forgotPassword({ email, baseUrl }) {
    const row = validEmail(normEmail(email)) ? await emailRowFresh(email) : null;
    if (!row) return { sent: true };
    const token = crypto.randomBytes(32).toString("hex");
    db.run(`UPDATE email_accounts SET reset_token_hash = ?, reset_expires_at = ?
            WHERE user_id = ?`, [sha256(token), Date.now() + 3600 * 1000, row.user_id]);
    const link = `${baseUrl}/auth/reset?token=${token}`;
    await flushWrites(); // token must be in D1 before the link is mailed
    await sendMail(settings(), { to: row.email,
      subject: "重置你的 Musegram 密码",
      html: `<p>点击下面的链接设置新密码（1 小时内有效）：</p>` +
            `<p><a href="${link}">${link}</a></p>` +
            `<p>如果账号还没激活，重置后会一并激活。如果不是你本人操作，请忽略这封邮件。</p>`,
      text: `打开下面的链接设置新密码（1 小时内有效）：\n${link}\n如果账号还没激活，重置后会一并激活。如果不是你本人操作，请忽略这封邮件。`,
      btnText: "重置密码", btnUrl: link, badge: "密码重置",
      note: "链接 1 小时内有效，如非本人操作请忽略。" });
    return { sent: true, ...(PROD ? {} : { dev_reset_token: token }) };
  }

  const resetRow = async (token) => token
    ? (await freshQuery("SELECT * FROM email_accounts WHERE reset_token_hash = ?",
        [sha256(token)]))[0] || null
    : null;
  async function resetTokenValid(token) {
    const row = await resetRow(token);
    return !!row && !(row.reset_expires_at && row.reset_expires_at < Date.now());
  }
  async function resetPassword({ token, password, confirm }) {
    if (!password || String(password).length < 8) throw err("密码至少 8 位");
    if (confirm != null && String(confirm) !== String(password))
      throw err("两次输入的密码不一致");
    const row = await resetRow(token);
    if (!row) throw err("重置链接无效或已使用，请重新申请");
    if (row.reset_expires_at && row.reset_expires_at < Date.now())
      throw err("重置链接已过期，请重新申请");
    // Setting a new password via the emailed link proves mailbox
    // ownership, so it also activates an unverified account.
    db.run(`UPDATE email_accounts SET password_hash = ?,
            verified_at = COALESCE(verified_at, datetime('now')),
            verify_token_hash = NULL, verify_expires_at = NULL,
            reset_token_hash = NULL, reset_expires_at = NULL
            WHERE user_id = ?`, [hashPassword(password), row.user_id]);
    await flushWrites(); // new password visible to login on any node
    return { email: row.email, user_id: row.user_id };
  }

  async function verifyEmail(token) {
    if (!token) throw err("验证链接无效");
    const row = (await freshQuery(
      "SELECT * FROM email_accounts WHERE verify_token_hash = ?",
      [sha256(token)]))[0];
    if (!row) throw err("验证链接无效或已使用");
    // 幂等：邮箱安全扫描预取链接先验证后，用户再点不能报失效；
    // 令牌保留到过期，重复打开仍显示成功。
    if (!row.verified_at &&
        row.verify_expires_at && row.verify_expires_at < Date.now())
      throw err("验证链接已过期，请用「忘记密码」重新激活");
    db.run(`UPDATE email_accounts
            SET verified_at = COALESCE(verified_at, datetime('now'))
            WHERE user_id = ?`,
      [row.user_id]);
    await flushWrites(); // activation visible to login on any node
    return { email: row.email, user_id: row.user_id };
  }

  // Smart gate: does this email already have an account? Drives the
  // merged login/register form (exists -> login, else register).
  async function checkEmail({ email }) {
    email = normEmail(email);
    if (!validEmail(email)) throw err("邮箱格式不正确");
    return { exists: !!(await emailRowFresh(email)) };
  }

  async function emailLogin({ email, password }) {
    const row = await emailRowFresh(email);
    if (!row || !verifyPassword(String(password || ""), row.password_hash))
      throw err("邮箱或密码不正确", 401);
    if (!row.verified_at) throw err("邮箱尚未验证，请打开验证邮件里的链接，或用「忘记密码」激活", 403);
    const user = { id: row.user_id, username: row.email, nickname: row.email.split("@")[0] };
    // Disabled flag straight from D1: the local profile may not exist
    // yet on this node (just registered/verified on another node).
    const prof = (await freshQuery(
      "SELECT disabled FROM gram_profiles WHERE user_id = ?", [user.id]))[0];
    if ((prof && prof.disabled) ||
        platform.ensureProfile(user.id, user).disabled)
      throw err("账号已被禁用，请联系管理员", 403);
    return user;
  }

  function changePassword(userId, { old_password, new_password, confirm }) {
    const row = emailOfUser(userId);
    if (!row) throw err("当前账号没有邮箱密码，请先绑定邮箱");
    if (!verifyPassword(String(old_password || ""), row.password_hash))
      throw err("原密码不正确", 401);
    if (!new_password || String(new_password).length < 8) throw err("新密码至少 8 位");
    if (confirm != null && String(confirm) !== String(new_password))
      throw err("两次输入的密码不一致");
    db.run("UPDATE email_accounts SET password_hash = ? WHERE user_id = ?",
      [hashPassword(new_password), userId]);
    return { changed: true };
  }

  // OAuth-first users can attach an email+password; email login works
  // after the verification link is clicked, same as registration.
  async function setEmail(userId, { email, password, confirm, baseUrl }) {
    if (emailOfUser(userId)) throw err("当前账号已绑定邮箱");
    email = normEmail(email);
    if (!validEmail(email)) throw err("邮箱格式不正确");
    if (!password || String(password).length < 8) throw err("密码至少 8 位");
    if (confirm != null && String(confirm) !== String(password)) throw err("两次输入的密码不一致");
    if (await emailRowFresh(email)) throw err("该邮箱已被其他账号使用");
    db.run(`INSERT INTO email_accounts (user_id, email, password_hash) VALUES (?, ?, ?)`,
      [userId, email, hashPassword(password)]);
    const token = issueVerifyToken(userId);
    await flushWrites();
    const mail = await sendVerifyMail(email, token, baseUrl);
    return { email, mail_sent: mail.sent, mail_error: mail.sent ? null : mail.error,
      ...(PROD ? {} : { dev_verify_token: token }) };
  }

  // ---------------------------------------------------------- admin edits
  // Admin console editing a user (e.g. attaching email+password to an
  // OAuth-first account so email login reaches the same internal user_id
  // and its TG sessions). Admin-set email counts as verified immediately.
  function adminSetEmail(userId, email) {
    email = normEmail(email);
    if (!validEmail(email)) throw err("邮箱格式不正确");
    const owner = emailRow(email);
    if (owner && owner.user_id !== userId)
      throw err("该邮箱已被其他用户使用", 409);
    const mine = emailOfUser(userId);
    if (mine) {
      db.run(`UPDATE email_accounts SET email = ?, verified_at = datetime('now'),
              verify_token_hash = NULL, verify_expires_at = NULL WHERE user_id = ?`,
        [email, userId]);
    } else {
      // No password yet: store a random unusable hash until the admin
      // (or the user) sets one; email login stays impossible meanwhile.
      db.run(`INSERT INTO email_accounts (user_id, email, password_hash, verified_at)
              VALUES (?, ?, ?, datetime('now'))`,
        [userId, email, hashPassword(crypto.randomBytes(32).toString("hex"))]);
    }
    return emailOfUser(userId);
  }
  function adminResetPassword(userId, password) {
    if (!emailOfUser(userId)) throw err("该用户还没有绑定邮箱，请先填写邮箱再设密码");
    if (!password || String(password).length < 8) throw err("密码至少 8 位");
    db.run("UPDATE email_accounts SET password_hash = ? WHERE user_id = ?",
      [hashPassword(password), userId]);
    return { changed: true };
  }
  // Set absolute balance (or apply a delta); ledger records source=admin.
  function adminSetPoints(userId, target) {
    const bal = Number(target);
    if (!Number.isInteger(bal) || bal < 0) throw err("积分余额需为不小于 0 的整数");
    const delta = bal - pointsBalance(userId);
    if (delta) addPoints(userId, delta, "admin", "admin_set_balance");
    return pointsBalance(userId);
  }
  function adminAdjustPoints(userId, delta) {
    const d = Number(delta);
    if (!Number.isInteger(d)) throw err("积分增减需为整数");
    if (pointsBalance(userId) + d < 0) throw err("积分余额不能为负数");
    if (d) addPoints(userId, d, "admin", "admin_adjust");
    return pointsBalance(userId);
  }

  // ---------------------------------------------------------- points / check-in
  function pointsBalance(userId) {
    const r = db.query("SELECT balance FROM user_points WHERE user_id = ?", [userId])[0];
    return r ? r.balance : 0;
  }
  function addPoints(userId, delta, reason, ref = "") {
    db.run(`INSERT INTO user_points (user_id, balance, updated_at) VALUES (?, ?, datetime('now'))
            ON CONFLICT(user_id) DO UPDATE SET balance = balance + excluded.balance,
              updated_at = excluded.updated_at`, [userId, delta]);
    db.run("INSERT INTO point_ledger (user_id, delta, reason, ref) VALUES (?, ?, ?, ?)",
      [userId, delta, reason, String(ref)]);
    return pointsBalance(userId);
  }
  function checkin(userId) {
    const date = shanghaiDate();
    const gained = pointsSettings().checkin_points;
    const r = db.run("INSERT OR IGNORE INTO checkins (user_id, date) VALUES (?, ?)",
      [userId, date]);
    if (!r.changes)
      return { checked: false, already: true, date, balance: pointsBalance(userId) };
    const balance = addPoints(userId, gained, "checkin", date);
    return { checked: true, already: false, date, gained, balance };
  }
  const checkedInToday = (userId) => !!db.query(
    "SELECT 1 AS x FROM checkins WHERE user_id = ? AND date = ?",
    [userId, shanghaiDate()])[0];

  // Atomic conditional deduct + ledger row, shared by every points
  // exchange so a double-click can never overspend. Throws on shortage
  // (nothing written); on success the caller grants the goods.
  function spendPoints(userId, cost, reason, ref = "") {
    db.run("INSERT OR IGNORE INTO user_points (user_id, balance) VALUES (?, 0)", [userId]);
    const r = db.run(`UPDATE user_points SET balance = balance - ?,
                      updated_at = datetime('now')
                      WHERE user_id = ? AND balance >= ?`,
      [cost, userId, cost]);
    if (!r.changes)
      throw err(`积分不足：需要 ${cost} 积分，当前 ${pointsBalance(userId)} 积分`);
    db.run("INSERT INTO point_ledger (user_id, delta, reason, ref) VALUES (?, ?, ?, ?)",
      [userId, -cost, reason, String(ref)]);
    return pointsBalance(userId);
  }

  function buyInviteWithPoints(userId) {
    const cost = pointsSettings().invite_points_cost;
    // Create the code first only to reference it in the ledger; if the
    // deduct then fails the unused code is removed again.
    const invite = createInvite("points", userId);
    try {
      const balance = spendPoints(userId, cost, "buy_invite", invite.code);
      return { invite: inviteView(invite), balance, cost };
    } catch (e) {
      db.run("DELETE FROM invite_codes WHERE id = ?", [invite.id]);
      throw e;
    }
  }

  // Permanent +1 TG login slot: cap = base (override/group) + extra.
  function buySlotWithPoints(userId) {
    const cost = pointsSettings().slot_points_cost;
    platform.ensureProfile(userId);
    const balance = spendPoints(userId, cost, "buy_slot", "");
    db.run(`UPDATE gram_profiles SET extra_tg_slots = COALESCE(extra_tg_slots, 0) + 1
            WHERE user_id = ?`, [userId]);
    const perms = platform.permissionsFor(userId);
    return { balance, cost, extra_tg_slots: perms.extra_tg_slots,
      max_tg_accounts: perms.max_tg_accounts };
  }

  // Time-boxed membership: switch to the configured member group until
  // member_until; platform.permissionsFor drops the user back to their
  // pre-membership group after expiry. Renewing while active extends
  // from the current expiry (same group) instead of restarting the clock.
  // Tiers whose group still exists and isn't the default group.
  function memberTiers() {
    return memberProducts().map((t) => {
      const g = t.group_id
        ? db.query("SELECT * FROM user_groups WHERE id = ?", [t.group_id])[0]
        : null;
      return { ...t, group: g || null, enabled: !!(g && !g.is_default) };
    });
  }
  // Legacy single-tier view = first enabled tier (overview member_*).
  function memberConfig() {
    const t = memberTiers().find((x) => x.enabled);
    return t
      ? { enabled: true, group: t.group, cost: t.cost, days: t.days, tier: t }
      : { enabled: false, group: null,
          cost: pointsSettings().member_points_cost,
          days: pointsSettings().member_days, tier: null };
  }
  function buyMemberWithPoints(userId, productId) {
    const tiers = memberTiers().filter((t) => t.enabled);
    if (!tiers.length)
      throw err("会员兑换暂未开放（管理员未设置会员组）", 503);
    const cfg = productId
      ? tiers.find((t) => t.id === String(productId)) : tiers[0];
    if (!cfg) throw err("该会员商品不存在或已下架", 404);
    // Settle any expired membership first so prev-group bookkeeping is
    // based on the group the user is really in now.
    const p = platform.expireMembership(platform.ensureProfile(userId));
    const balance = spendPoints(userId, cfg.cost, "buy_member",
      `${cfg.name}/${cfg.group.name}/${cfg.days}d`);
    const now = Date.now();
    const activeSame = platform.memberActive(p) && p.member_group_id === cfg.group.id;
    const until = (activeSame ? p.member_until : now) + cfg.days * 86400000;
    const prevGroupId = platform.memberActive(p)
      ? p.member_prev_group_id : (p.group_id || null);
    db.run(`UPDATE gram_profiles SET group_id = ?, member_group_id = ?,
            member_until = ?, member_prev_group_id = ? WHERE user_id = ?`,
      [cfg.group.id, cfg.group.id, until, prevGroupId, userId]);
    return { balance, cost: cfg.cost, days: cfg.days, product_id: cfg.id,
      name: cfg.name, group_id: cfg.group.id, group_name: cfg.group.name,
      member_until: until };
  }

  // Time-boxed ad-free window bought with points. Independent of the
  // group's ad_free flag — either one hides ads (platform.permissionsFor
  // ORs them); expiry needs no cleanup, the timestamp just passes.
  // Renewing while active extends from the current expiry.
  function buyAdFreeWithPoints(userId) {
    const ps = pointsSettings();
    const p = platform.ensureProfile(userId);
    const balance = spendPoints(userId, ps.adfree_points_cost, "buy_adfree",
      `${ps.adfree_days}d`);
    const now = Date.now();
    const until = (p.ad_free_until && p.ad_free_until > now
      ? p.ad_free_until : now) + ps.adfree_days * 86400000;
    db.run("UPDATE gram_profiles SET ad_free_until = ? WHERE user_id = ?",
      [until, userId]);
    return { balance, cost: ps.adfree_points_cost, days: ps.adfree_days,
      ad_free_until: until };
  }

  // Decoration （装扮） bought with points: 30 days at the item price,
  // or permanent at exactly 10x (auto). Renewing 30d while live extends
  // from expiry; buying while membership gifts this item still stacks
  // a purchased window, so it survives membership expiry. Already
  // permanent: refuse (no wasted points). State computed in lib/decor.js.
  function buyDecorWithPoints(userId, itemKey, permanent = false) {
    const item = decor.itemByKey(String(itemKey || ""));
    if (!item) throw err("该装扮不存在或已下架", 404);
    const p = platform.ensureProfile(userId);
    const owned = decor.ownedMap(p);
    if (decor.isPermanent(owned[item.key]))
      throw err("该装扮已永久拥有，无需再兑换");
    const cost = permanent ? decor.permanentCostOf(item) : decor.costOf(item);
    const itemDays = decor.daysOf(item);
    const balance = spendPoints(userId, cost, "buy_decor",
      permanent ? `${item.key}/permanent` : `${item.key}/${itemDays}d`);
    const now = Date.now();
    const until = permanent ? decor.PERMANENT_UNTIL
      : (owned[item.key] && owned[item.key] > now
        ? owned[item.key] : now) + itemDays * 86400000;
    owned[item.key] = until;
    const legacyUntil = Math.max(p[`decor_${item.cat}_until`] || 0, until);
    db.run(`UPDATE gram_profiles SET decor_owned = ?,
      decor_${item.cat}_until = ?, decor_${item.cat}_style = ?
      WHERE user_id = ?`,
      [JSON.stringify(owned), legacyUntil, item.style, userId]);
    return { balance, cost, days: permanent ? null : itemDays,
      permanent: !!permanent, item: item.key,
      name: item.name, purchased_until: until,
      decor: decor.shopView(userId) };
  }
  // Equip an owned (or member-gifted) style for free.
  function equipDecor(userId, itemKey) {
    const item = decor.itemByKey(String(itemKey || ""));
    if (!item) throw err("该装扮不存在或已下架", 404);
    platform.ensureProfile(userId);
    const state = decor.decorForUser(userId);
    if (!state.items[item.key].active)
      throw err("尚未拥有该装扮，先兑换再使用", 403);
    db.run(`UPDATE gram_profiles SET decor_${item.cat}_style = ?
      WHERE user_id = ?`, [item.style, userId]);
    return { item: item.key, name: item.name, decor: decor.shopView(userId) };
  }

  // ---------------------------------------------------------- bot binding
  function createBindCode(userId) {
    const code = genCode().replace(/-/g, "").slice(0, 8);
    db.run("DELETE FROM bot_bind_codes WHERE user_id = ?", [userId]);
    db.run("INSERT INTO bot_bind_codes (code_hash, user_id, expires_at) VALUES (?, ?, ?)",
      [sha256(code), userId, Date.now() + 10 * 60 * 1000]);
    return { code, expires_in: 600, bot_username: settings().bot_username || null };
  }
  function bindBot(code, tgUser) {
    const norm = String(code || "").trim().toUpperCase().replace(/-/g, "");
    if (!norm) throw err("绑定码不能为空");
    const row = db.query("SELECT * FROM bot_bind_codes WHERE code_hash = ?",
      [sha256(norm)])[0];
    if (!row || row.expires_at < Date.now()) throw err("绑定码无效或已过期，请在网页重新生成");
    const other = db.query("SELECT user_id FROM bot_bindings WHERE tg_user_id = ?",
      [String(tgUser.id)])[0];
    if (other && other.user_id !== row.user_id)
      throw err("这个 Telegram 账号已绑定其他 Musegram 账号");
    db.run(`INSERT INTO bot_bindings (user_id, tg_user_id, tg_username) VALUES (?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET tg_user_id = excluded.tg_user_id,
              tg_username = excluded.tg_username, bound_at = datetime('now')`,
      [row.user_id, String(tgUser.id), tgUser.username || ""]);
    db.run("DELETE FROM bot_bind_codes WHERE code_hash = ?", [sha256(norm)]);
    return { user_id: row.user_id };
  }
  const botBindingOf = (userId) =>
    db.query("SELECT * FROM bot_bindings WHERE user_id = ?", [userId])[0] || null;
  const userByTgId = (tgUserId) => {
    const r = db.query("SELECT user_id FROM bot_bindings WHERE tg_user_id = ?",
      [String(tgUserId)])[0];
    return r ? r.user_id : null;
  };
  function unbindBot(userId) {
    db.run("DELETE FROM bot_bindings WHERE user_id = ?", [userId]);
    return { unbound: true };
  }

  // ---------------------------------------------------------- USDT orders
  const orderView = (r) => r && ({ id: r.id, user_id: r.user_id,
    type: r.type || "invite", points: r.points || 0, address: r.address,
    amount: microToUsdt(r.amount_micro), amount_micro: r.amount_micro,
    status: r.status, tx_id: r.tx_id,
    invite_code: r.invite_code_id
      ? (db.query("SELECT code FROM invite_codes WHERE id = ?", [r.invite_code_id])[0] || {}).code || null
      : null,
    created_at: r.created_at, expires_at: r.expires_at, paid_at: r.paid_at });

  function usdtConfig() {
    const s = settings();
    const priceMicro = parseUsdtToMicro(s.usdt_price);
    return { address: s.usdt_address, price: s.usdt_price || null,
      priceMicro, enabled: !!(s.usdt_address && priceMicro),
      // Points purchase needs only the receiving address (package
      // prices carry their own amounts, unlike the invite price).
      pointsEnabled: !!(s.usdt_address && pointsPackages().length) };
  }
  // Public gate panel state (no account needed): open or not + price.
  function buyInviteInfo() {
    const c = usdtConfig();
    return { enabled: c.enabled, price: c.enabled ? c.price : null };
  }
  function insertUsdtOrder(userId, extra = {}) {
    const c = usdtConfig();
    const type = extra.type === "points" ? "points" : "invite";
    const baseMicro = type === "points" ? extra.priceMicro : c.priceMicro;
    if (!c.address || !baseMicro)
      throw err(type === "points"
        ? "暂未开放（管理员未设置 USDT 收款地址）"
        : "USDT 购买未开放（管理员未设置收款地址或价格）", 503);
    expireOrders();
    // Random 4-decimal tail distinguishes orders paying the same address.
    for (let i = 0; i < 50; i++) {
      const amountMicro = baseMicro + crypto.randomInt(1, 1000) * 100;
      const clash = db.query(`SELECT id FROM usdt_orders WHERE address = ?
        AND amount_micro = ? AND status = 'pending'`, [c.address, amountMicro])[0];
      if (clash) continue;
      const now = Date.now();
      const r = db.run(`INSERT INTO usdt_orders
        (user_id, type, points, address, amount_micro, created_at, expires_at,
         anon_token_hash, anon_ip)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [userId, type, type === "points" ? extra.points : 0,
         c.address, amountMicro, now, now + ORDER_TTL_MS,
         extra.anonTokenHash || null, extra.anonIp || null]);
      return db.query("SELECT * FROM usdt_orders WHERE id = ?", [r.lastInsertRowid])[0];
    }
    throw err("订单创建失败，请稍后再试", 500);
  }
  function createUsdtOrder(userId) {
    return orderView(insertUsdtOrder(userId));
  }
  // Buy a points package with USDT. The package (points + price) is
  // snapshotted onto the order, so later admin price edits never
  // change what a pending order grants.
  function createPointsUsdtOrder(userId, packageId) {
    const packs = pointsPackages();
    if (!usdtConfig().address || !packs.length)
      throw err("暂未开放（管理员未设置 USDT 收款地址）", 503);
    const pack = packageId
      ? packs.find((t) => t.id === String(packageId)) : packs[0];
    if (!pack) throw err("该积分包不存在或已下架", 404);
    return orderView(insertUsdtOrder(userId, { type: "points",
      points: pack.points, priceMicro: parseUsdtToMicro(pack.price) }));
  }
  // Anonymous gate purchase （获取邀请码）: buyer has no account yet, so
  // the order hangs off user_id 0 and a browser-held token (hash at
  // rest). Whoever holds the token can read the order and, once paid,
  // the invite code — losing it loses the code. Caps keep one IP (or
  // the whole gate) from flooding pending orders / amount tails.
  const ANON_PENDING_PER_IP = 3;
  const ANON_PENDING_TOTAL = 50;
  function createAnonUsdtOrder(ip) {
    if (!usdtConfig().enabled) throw err("暂未开放", 503);
    expireOrders();
    const pendingAnon = (where, params) => db.query(
      `SELECT COUNT(*) AS n FROM usdt_orders
       WHERE status = 'pending' AND anon_token_hash IS NOT NULL ${where}`, params)[0].n;
    if (ip && pendingAnon("AND anon_ip = ?", [ip]) >= ANON_PENDING_PER_IP)
      throw err("待付款订单太多了，请先完成或等订单过期", 429);
    if (pendingAnon("", []) >= ANON_PENDING_TOTAL)
      throw err("当前订单较多，请稍后再试", 429);
    const token = crypto.randomBytes(32).toString("hex");
    const row = insertUsdtOrder(0, { anonTokenHash: sha256(token), anonIp: ip || "" });
    return { ...anonOrderView(row), token };
  }
  const anonOrderView = (r) => r && ({ address: r.address,
    amount: microToUsdt(r.amount_micro), status: r.status,
    invite_code: r.status === "paid" && r.invite_code_id
      ? (db.query("SELECT code FROM invite_codes WHERE id = ?", [r.invite_code_id])[0] || {}).code || null
      : null,
    created_at: r.created_at, expires_at: r.expires_at, paid_at: r.paid_at });
  function anonOrderByToken(token) {
    if (!token) return null;
    expireOrders();
    return anonOrderView(db.query(
      "SELECT * FROM usdt_orders WHERE anon_token_hash = ?", [sha256(token)])[0]);
  }
  function expireOrders() {
    db.run(`UPDATE usdt_orders SET status = 'expired'
            WHERE status = 'pending' AND expires_at < ?`, [Date.now()]);
  }
  const pendingOrders = () =>
    db.query("SELECT * FROM usdt_orders WHERE status = 'pending' ORDER BY id");
  const orderById = (id, userId) => orderView(db.query(
    "SELECT * FROM usdt_orders WHERE id = ? AND user_id = ?", [Number(id), userId])[0]);

  let onOrderPaid = null; // bot registers a notifier
  const setOrderPaidNotifier = (fn) => { onOrderPaid = fn; };

  // One TronGrid sweep over pending orders. Returns paid order views.
  // fetchImpl injectable for tests. Only called when pending orders exist
  // (checker below), at most once per interval (>=30s) to respect the
  // keyless TronGrid rate limit.
  async function checkUsdtOrders(fetchImpl = fetch) {
    expireOrders();
    const pending = pendingOrders();
    if (!pending.length) return [];
    const byAddress = new Map();
    for (const o of pending) {
      if (!byAddress.has(o.address)) byAddress.set(o.address, []);
      byAddress.get(o.address).push(o);
    }
    const paid = [];
    for (const [address, orders] of byAddress) {
      const url = `https://api.trongrid.io/v1/accounts/${encodeURIComponent(address)}` +
        `/transactions/trc20?only_to=true&limit=50&contract_address=${USDT_CONTRACT}`;
      let txs = [];
      try {
        const r = await fetchImpl(url, { signal: AbortSignal.timeout(20000) });
        if (!r.ok) continue;
        txs = (await r.json()).data || [];
      } catch { continue; }
      for (const tx of txs) {
        const contract = tx.token_info && tx.token_info.address;
        if (contract && contract !== USDT_CONTRACT) continue;
        if (String(tx.to || "").toLowerCase() !== address.toLowerCase()) continue;
        const valueMicro = Number(tx.value);
        if (!Number.isFinite(valueMicro)) continue;
        const ts = Number(tx.block_timestamp || 0);
        const order = orders.find((o) => o.amount_micro === valueMicro &&
          ts >= o.created_at - 120000 && ts <= o.expires_at + 600000);
        if (!order) continue;
        if (db.query("SELECT id FROM usdt_orders WHERE tx_id = ?", [tx.transaction_id])[0])
          continue; // a tx settles at most one order
        // Claim the order first (pending guard) so a second tx with
        // the same amount can never grant twice, then deliver by type.
        const r = db.run(`UPDATE usdt_orders SET status = 'paid', tx_id = ?,
          paid_at = ? WHERE id = ? AND status = 'pending'`,
          [tx.transaction_id, Date.now(), order.id]);
        if (!r.changes) continue;
        if (order.type === "points") {
          addPoints(order.user_id, order.points || 0, "usdt_buy_points",
            String(order.id));
        } else {
          const invite = createInvite("usdt", order.user_id || null); // 0 = anonymous gate order
          db.run("UPDATE usdt_orders SET invite_code_id = ? WHERE id = ?",
            [invite.id, order.id]);
        }
        const view = orderView(db.query("SELECT * FROM usdt_orders WHERE id = ?",
          [order.id])[0]);
        paid.push(view);
        if (onOrderPaid) { try { await onOrderPaid(view); } catch {} }
      }
    }
    return paid;
  }
  let checkerTimer = null;
  // Leader-lease singleton (index.js): only the lease holder runs the
  // chain checker, so an order can never be credited twice by two nodes.
  function startUsdtChecker(intervalMs = 35000) {
    if (checkerTimer) return checkerTimer;
    checkerTimer = setInterval(() => {
      if (!pendingOrders().length) { expireOrders(); return; }
      checkUsdtOrders().catch((e) => console.error("usdt check failed:", e.message));
    }, Math.max(30000, intervalMs));
    checkerTimer.unref?.();
    return checkerTimer;
  }
  function stopUsdtChecker() {
    if (checkerTimer) clearInterval(checkerTimer);
    checkerTimer = null;
  }

  // ---------------------------------------------------------- overview (web/bot)
  function overview(userId) {
    const email = emailOfUser(userId);
    const binding = botBindingOf(userId);
    const s = settings();
    const profile = platform.ensureProfile(userId);
    const ps = pointsSettings();
    const perms = platform.permissionsFor(userId);
    const member = memberConfig();
    return {
      user_id: userId,
      email: email ? email.email : null,
      email_verified: email ? !!email.verified_at : false,
      points: pointsBalance(userId),
      points_ledger: db.query(
        "SELECT delta, reason, created_at FROM point_ledger WHERE user_id = ? ORDER BY id DESC LIMIT 30",
        [userId]),
      checked_in_today: checkedInToday(userId),
      checkin_points: ps.checkin_points,
      invite_cost_points: ps.invite_points_cost,
      slot_cost_points: ps.slot_points_cost,
      extra_tg_slots: perms.extra_tg_slots,
      max_tg_accounts: perms.max_tg_accounts,
      base_max_tg_accounts: perms.base_max_tg_accounts,
      member_enabled: member.enabled,
      member_cost_points: member.cost,
      member_days: member.days,
      member_group_name: member.group ? member.group.name : null,
      member_products: memberTiers().filter((t) => t.enabled).map((t) => ({
        id: t.id, name: t.name, group_id: t.group_id,
        group_name: t.group.name, days: t.days, cost: t.cost })),
      member_active: perms.member_active,
      member_until: perms.member_until,
      member_current_group_name: perms.member_group_name,
      adfree_cost_points: ps.adfree_points_cost,
      adfree_days: ps.adfree_days,
      ad_free: perms.ad_free,
      ad_free_until: perms.ad_free_until,
      decor: decor.shopView(userId),
      my_invites: myInvites(userId),
      bot_bound: !!binding,
      bot_tg_username: binding ? binding.tg_username : null,
      bot_username: s.bot_username || null,
      usdt_enabled: !!(s.usdt_address && parseUsdtToMicro(s.usdt_price)),
      usdt_price: s.usdt_price || null,
      points_packages: pointsPackages(),
      usdt_points_enabled: usdtConfig().pointsEnabled,
      tg_accounts: db.query("SELECT COUNT(*) AS n FROM tg_accounts WHERE user_id = ?",
        [userId])[0].n,
      disabled: !!profile.disabled,
      group_name: perms.group_name,
    };
  }

  return { settings, settingsView, updateSettings, setSetting,
    generateInvites, listInvites, disableInvite, myInvites,
    register, forgotPassword, resetTokenValid, resetPassword, verifyEmail, testMail, mailConfigured, checkEmail, emailLogin, changePassword, setEmail,
    adminSetEmail, adminResetPassword, adminSetPoints, adminAdjustPoints,
    emailOfUser, pointsBalance, addPoints, checkin, checkedInToday,
    pointsSettings, spendPoints, buyInviteWithPoints, buySlotWithPoints,
    buyMemberWithPoints, memberConfig, memberProducts, buyAdFreeWithPoints,
    buyDecorWithPoints, equipDecor, decor,
    createBindCode, bindBot, botBindingOf, userByTgId, unbindBot,
    createUsdtOrder, createPointsUsdtOrder, pointsPackages, orderById,
    buyInviteInfo, createAnonUsdtOrder, anonOrderByToken,
    checkUsdtOrders, startUsdtChecker, stopUsdtChecker, sendMail,
    setOrderPaidNotifier, overview,
    INVITE_POINTS_COST, USDT_CONTRACT, shanghaiDate, parseUsdtToMicro, microToUsdt };
}

module.exports = { createAccount, shanghaiDate, parseUsdtToMicro, microToUsdt };
