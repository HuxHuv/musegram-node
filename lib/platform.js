"use strict";
// Platform layer: user groups/permissions, site settings, auth providers,
// global API credential pool. Admin API lives in lib/admin.js.
const { encryptGlobal, decryptGlobal } = require("./crypto");

const DEFAULT_PERMS = { max_tg_accounts: 2, ai_enabled: false, scheduled_enabled: true, anti_revoke_enabled: true, ad_free: false };

function createPlatform({ db }) {
  // Seed default group once.
  const existing = db.query("SELECT id FROM user_groups WHERE is_default = 1 ORDER BY id LIMIT 1")[0];
  if (!existing) {
    const named = db.query("SELECT id FROM user_groups WHERE name = ?", ["普通用户"])[0];
    if (named) db.run("UPDATE user_groups SET is_default = 1 WHERE id = ?", [named.id]);
    else db.run(`INSERT INTO user_groups (name, max_tg_accounts, ai_enabled, scheduled_enabled, anti_revoke_enabled, is_default)
                 VALUES ('普通用户', 2, 0, 1, 1, 1)`);
  }
  const defaultGroup = () =>
    db.query("SELECT * FROM user_groups WHERE is_default = 1 ORDER BY id LIMIT 1")[0] ||
    db.query("SELECT * FROM user_groups ORDER BY id LIMIT 1")[0];

  function ensureProfile(userId, user) {
    db.run("INSERT OR IGNORE INTO gram_profiles (user_id) VALUES (?)", [userId]);
    let p = db.query("SELECT * FROM gram_profiles WHERE user_id = ?", [userId])[0];
    const dg = defaultGroup();
    if (dg && !p.group_id) {
      // Conditional: on a stale-replica node the profile may exist in
      // D1 with a real group already; the queued UPDATE must not
      // clobber it back to the default group when it lands.
      db.run("UPDATE gram_profiles SET group_id = ? WHERE user_id = ? AND group_id IS NULL",
        [dg.id, userId]);
      p = db.query("SELECT * FROM gram_profiles WHERE user_id = ?", [userId])[0];
    }
    // Fill username/nickname from the login identity only when empty, so
    // an admin-edited profile is not overwritten on the next login.
    if (user && ((user.username && !p.username) || (user.nickname && !p.nickname))) {
      db.run(`UPDATE gram_profiles SET
                username = CASE WHEN username = '' THEN ? ELSE username END,
                nickname = CASE WHEN nickname = '' THEN ? ELSE nickname END
              WHERE user_id = ?`,
        [user.username || "", user.nickname || "", userId]);
      p = db.query("SELECT * FROM gram_profiles WHERE user_id = ?", [userId])[0];
    }
    return p;
  }

  // Membership bought with points is time-boxed: gram_profiles carries
  // member_group_id / member_until (ms) / member_prev_group_id. Expiry is
  // enforced lazily here (every permission read, i.e. effectively every
  // login/status/quota check): once past member_until the user drops back
  // to the pre-membership group. If an admin moved the user to yet another
  // group meanwhile, that assignment wins — only the member fields clear.
  function expireMembership(p) {
    if (!p.member_until || p.member_until > Date.now()) return p;
    const dg = defaultGroup();
    const backTo = (p.group_id === p.member_group_id)
      ? (p.member_prev_group_id || (dg && dg.id) || null)
      : p.group_id;
    db.run(`UPDATE gram_profiles SET group_id = ?, member_group_id = NULL,
            member_until = NULL, member_prev_group_id = NULL WHERE user_id = ?`,
      [backTo, p.user_id]);
    return db.query("SELECT * FROM gram_profiles WHERE user_id = ?", [p.user_id])[0];
  }
  const memberActive = (p) => !!(p && p.member_until && p.member_until > Date.now());

  // Effective permissions: personal override > group > defaults, plus
  // permanent extra TG slots bought with points on top of the base cap.
  function permissionsFor(userId) {
    const p = expireMembership(ensureProfile(userId));
    const g = p.group_id
      ? db.query("SELECT * FROM user_groups WHERE id = ?", [p.group_id])[0] : null;
    const pick = (override, groupVal, dflt, isBool) => {
      if (override != null) return isBool ? !!override : Number(override);
      if (g && groupVal != null) return isBool ? !!groupVal : Number(groupVal);
      return dflt;
    };
    const baseMax = pick(p.override_max_tg_accounts, g && g.max_tg_accounts, DEFAULT_PERMS.max_tg_accounts, false);
    const extraSlots = Math.max(0, Number(p.extra_tg_slots) || 0);
    const mg = memberActive(p) && p.member_group_id
      ? db.query("SELECT name FROM user_groups WHERE id = ?", [p.member_group_id])[0] : null;
    return {
      max_tg_accounts: baseMax + extraSlots,
      base_max_tg_accounts: baseMax,
      extra_tg_slots: extraSlots,
      ai_enabled: pick(p.override_ai_enabled, g && g.ai_enabled, DEFAULT_PERMS.ai_enabled, true),
      scheduled_enabled: pick(p.override_scheduled_enabled, g && g.scheduled_enabled, DEFAULT_PERMS.scheduled_enabled, true),
      anti_revoke_enabled: pick(p.override_anti_revoke_enabled, g && g.anti_revoke_enabled, DEFAULT_PERMS.anti_revoke_enabled, true),
      // Ad-free if the group grants it OR a points-bought window is live.
      ad_free: pick(null, g && g.ad_free, DEFAULT_PERMS.ad_free, true) ||
        !!(p.ad_free_until && p.ad_free_until > Date.now()),
      ad_free_until: p.ad_free_until && p.ad_free_until > Date.now()
        ? p.ad_free_until : null,
      group_id: p.group_id || null,
      group_name: g ? g.name : null,
      member_active: memberActive(p),
      member_group_id: memberActive(p) ? p.member_group_id : null,
      member_group_name: mg ? mg.name : null,
      member_until: memberActive(p) ? p.member_until : null,
      disabled: !!p.disabled,
    };
  }

  // ---- site settings ----
  const SITE_KEYS = ["site_name", "logo_url", "announcement", "custom_css", "custom_js", "footer_text", "front_origin"];
  function siteSettings() {
    const out = { site_name: "Musegram", logo_url: "", announcement: "", custom_css: "", custom_js: "", footer_text: "小圈子 Telegram 定制版", front_origin: "" };
    for (const r of db.query("SELECT key, value FROM site_settings"))
      if (SITE_KEYS.includes(r.key)) out[r.key] = r.value;
    return out;
  }
  function setSiteSettings(obj) {
    for (const k of SITE_KEYS)
      if (obj && typeof obj[k] === "string")
        db.run(`INSERT INTO site_settings (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value`, [k, obj[k]]);
    return siteSettings();
  }

  // ---- front-door origin pin (multi-node) ----
  // site_settings.front_origin: '' = automatic (front door picks the
  // fastest /api/ping node); otherwise the pinned node address (origin)
  // the front door should route to. Set from the admin node page
  // (POST /admin-api/server-nodes/front-origin); exposed publicly via
  // GET /api/site so the front door can read it from any node.
  function frontOrigin() {
    const r = db.query("SELECT value FROM site_settings WHERE key = 'front_origin'")[0];
    return r ? r.value : "";
  }
  function setFrontOrigin(value) {
    let v = String(value || "").trim().replace(/\/+$/, "");
    if (v === "auto") v = ""; // admin UI sends "auto" for automatic
    if (v) {
      let u;
      try { u = new URL(v); } catch {
        const e = new Error("front_origin 需为 http(s) 地址或留空（自动）");
        e.status = 400; throw e;
      }
      if (u.protocol !== "http:" && u.protocol !== "https:") {
        const e = new Error("front_origin 需为 http(s) 地址或留空（自动）");
        e.status = 400; throw e;
      }
    }
    db.run(`INSERT INTO site_settings (key, value) VALUES ('front_origin', ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value`, [v]);
    return v;
  }

  // ---- third-party (OAuth) login master switch ----
  // site_settings.oauth_enabled; absent = enabled (legacy behavior).
  // Only an explicit "0"/"false" turns it off. Existing sessions and
  // email login are unaffected.
  function oauthEnabled() {
    const r = db.query("SELECT value FROM site_settings WHERE key = 'oauth_enabled'")[0];
    return !(r && (r.value === "0" || r.value === "false"));
  }
  function setOauthEnabled(enabled) {
    db.run(`INSERT INTO site_settings (key, value) VALUES ('oauth_enabled', ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
      [enabled ? "1" : "0"]);
    return oauthEnabled();
  }

  // ---- auth providers (DB is the only source of truth) ----
  // The legacy OAUTH_* env config is copied into auth_providers ONCE
  // (first boot with a complete env and no enabled DB provider), then
  // never consulted again: the row shows in the admin console, can be
  // edited/disabled/deleted there, and deleting it does not resurrect
  // it on restart (site_settings.oauth_env_seeded is the tombstone).
  // After that first seed the OAUTH_* env vars can be removed.
  const authProviders = (enabledOnly) =>
    db.query(`SELECT * FROM auth_providers ${enabledOnly ? "WHERE enabled = 1" : ""}
              ORDER BY sort_order, id`);
  function providerSecret(row) {
    if (!row || !row.client_secret_cipher) return "";
    try { return decryptGlobal(row.client_secret_cipher); } catch { return ""; }
  }
  const oauthEnvSeeded = () =>
    !!db.query("SELECT value FROM site_settings WHERE key = 'oauth_env_seeded'")[0];
  function markOauthEnvSeeded() {
    db.run(`INSERT INTO site_settings (key, value) VALUES ('oauth_env_seeded', '1')
            ON CONFLICT(key) DO UPDATE SET value = '1'`);
  }
  // seed = {name, issuer, client_id, client_secret} from env (index.js).
  // Returns "seeded" | "already" | "skipped" (incomplete env: no marker
  // is written, so another node that still has the env can seed).
  function seedEnvAuthProvider(seed) {
    if (oauthEnvSeeded()) return "already";
    if (authProviders(true).length) { markOauthEnvSeeded(); return "already"; }
    const issuer = String((seed && seed.issuer) || "").trim().replace(/\/+$/, "");
    const clientId = String((seed && seed.client_id) || "").trim();
    const secret = String((seed && seed.client_secret) || "");
    if (!issuer || !clientId || !secret) return "skipped";
    const name = String((seed && seed.name) || "").trim() || "oauth";
    // Fixed id + OR IGNORE: two full nodes booting together against the
    // shared D1 both try to seed; D1 applies one insert and ignores the
    // other instead of creating duplicate providers.
    const r = db.run(`INSERT OR IGNORE INTO auth_providers
      (id, name, issuer, client_id, client_secret_cipher, enabled, sort_order, source)
      VALUES (1, ?, ?, ?, ?, 1, 0, 'env-seed')`,
      [name, issuer, clientId, encryptGlobal(secret)]);
    if (!r.changes && !authProviders(true).length)
      // id 1 is taken by a disabled row: seed as a normal new row so
      // the previously env-backed login keeps working.
      db.run(`INSERT INTO auth_providers
        (name, issuer, client_id, client_secret_cipher, enabled, sort_order, source)
        VALUES (?, ?, ?, ?, 1, 0, 'env-seed')`,
        [name, issuer, clientId, encryptGlobal(secret)]);
    markOauthEnvSeeded();
    return "seeded";
  }

  // ---- global API credential pool ----
  const poolList = () => db.query("SELECT * FROM global_api_credentials ORDER BY id");
  const poolEnabledCount = () =>
    db.query("SELECT COUNT(*) AS n FROM global_api_credentials WHERE enabled = 1")[0].n;
  function pickPoolCredential(specificId) {
    if (specificId) {
      const row = db.query("SELECT * FROM global_api_credentials WHERE id = ? AND enabled = 1",
        [Number(specificId)])[0] || null;
      if (row) db.run(`UPDATE global_api_credentials
                       SET use_count = use_count + 1, last_used_at = datetime('now') WHERE id = ?`, [row.id]);
      return row;
    }
    // Least-used enabled credential (rotation by use_count).
    const row = db.query(`SELECT * FROM global_api_credentials WHERE enabled = 1
                          ORDER BY use_count ASC, id ASC LIMIT 1`)[0] || null;
    if (row) db.run(`UPDATE global_api_credentials
                     SET use_count = use_count + 1, last_used_at = datetime('now') WHERE id = ?`, [row.id]);
    return row;
  }
  const poolById = (id) =>
    db.query("SELECT * FROM global_api_credentials WHERE id = ?", [Number(id)])[0] || null;
  function poolConfig(row) {
    let apiHash = "";
    try { apiHash = row.api_hash_cipher ? decryptGlobal(row.api_hash_cipher) : ""; } catch {}
    return { apiId: Number(row.api_id), apiHash };
  }

  // ---- multi-Auth identity layer ----
  // Internal user ids are issued here; business data hangs off them, never
  // a provider sub. identities maps (provider_key=issuer, sub) -> user_id,
  // so identical subs from different providers cannot collide, and one
  // person can link several providers to the same internal user.
  const identityRow = (providerKey, sub) =>
    db.query("SELECT * FROM identities WHERE provider_key = ? AND sub = ?",
      [providerKey, String(sub)])[0] || null;
  const identitiesOf = (userId) =>
    db.query("SELECT * FROM identities WHERE user_id = ? ORDER BY id", [userId]);

  // Resolve a login to an internal user, creating user+identity on first
  // sight. Returns { userId, created }.
  function resolveIdentity(providerKey, sub, profile = {}) {
    const existing = identityRow(providerKey, sub);
    if (existing) {
      db.run(`UPDATE identities SET username = ?, nickname = ?,
              last_login_at = datetime('now') WHERE id = ?`,
        [profile.username || existing.username || "",
         profile.nickname || existing.nickname || "", existing.id]);
      ensureProfile(existing.user_id, profile);
      return { userId: existing.user_id, created: false };
    }
    const r = db.run("INSERT INTO users DEFAULT VALUES");
    const userId = r.lastInsertRowid;
    db.run(`INSERT INTO identities (provider_key, sub, user_id, username, nickname, last_login_at)
            VALUES (?, ?, ?, ?, ?, datetime('now'))`,
      [providerKey, String(sub), userId, profile.username || "", profile.nickname || ""]);
    ensureProfile(userId, profile);
    return { userId, created: true };
  }

  // Link an additional provider identity to an existing internal user.
  // Throws {status:409} if that identity already belongs to someone else.
  function linkIdentity(userId, providerKey, sub, profile = {}) {
    const existing = identityRow(providerKey, sub);
    if (existing) {
      if (existing.user_id !== userId) {
        const e = new Error("该 Auth 身份已绑定其他账号");
        e.status = 409; throw e;
      }
      return { linked: false, identity: existing };
    }
    const r = db.run(`INSERT INTO identities (provider_key, sub, user_id, username, nickname, last_login_at)
                      VALUES (?, ?, ?, ?, ?, datetime('now'))`,
      [providerKey, String(sub), userId, profile.username || "", profile.nickname || ""]);
    return { linked: true,
      identity: db.query("SELECT * FROM identities WHERE id = ?", [r.lastInsertRowid])[0] };
  }

  // One-time legacy migration: profiles created before the identity layer
  // have user_id = the old provider's sub. Give each an internal users row
  // WITH THE SAME id (preserves every FK and per-user encryption key) plus
  // an identity mapping under the legacy provider. Idempotent.
  function migrateLegacyIdentities(legacyProviderKey) {
    const orphans = db.query(`SELECT p.user_id, p.username, p.nickname FROM gram_profiles p
      WHERE NOT EXISTS (SELECT 1 FROM identities i WHERE i.user_id = p.user_id)`);
    let migrated = 0;
    for (const p of orphans) {
      db.run("INSERT OR IGNORE INTO users (id) VALUES (?)", [p.user_id]);
      db.run(`INSERT OR IGNORE INTO identities (provider_key, sub, user_id, username, nickname)
              VALUES (?, ?, ?, ?, ?)`,
        [legacyProviderKey, String(p.user_id), p.user_id, p.username || "", p.nickname || ""]);
      migrated++;
    }
    return migrated;
  }

  return { ensureProfile, permissionsFor, expireMembership, memberActive, defaultGroup, siteSettings, setSiteSettings, frontOrigin, setFrontOrigin,
           SITE_KEYS, oauthEnabled, setOauthEnabled, authProviders, providerSecret,
           oauthEnvSeeded, seedEnvAuthProvider,
           poolList, poolEnabledCount, pickPoolCredential, poolById, poolConfig,
           identityRow, identitiesOf, resolveIdentity, linkIdentity, migrateLegacyIdentities };
}

module.exports = { createPlatform, DEFAULT_PERMS };
