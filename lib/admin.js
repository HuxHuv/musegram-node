"use strict";
// Admin API (/admin-api/*) for the separate admin shell.
// Auth: password only (no account, no OAuth). Env ADMIN_PASSWORD is always
// valid; a password set in the console is stored scrypt-hashed in admin_auth
// and is valid in parallel (dual password). Bearer token = signed cookie
// payload (stateless), so the cross-origin shell can use Authorization.
// TOTP is reserved (admin_auth.totp_* fields), not enforced this phase.
const fs = require("fs");
const path = require("path");
const { encryptGlobal, decryptGlobal, hashPassword, verifyPassword, safeEqualStr,
        signCookie, verifyCookie } = require("./crypto");
const { parseAdImageUpload, saveAdImage, deleteAdImage, adImageFile } =
  require("./ad-images");
const { parseGroupIds } = require("./nodes");
const { cleanBadgeColor, cleanCertifications } = require("./decor");

const MAX_FAILS = 5;
const LOCK_MS = Number(process.env.ADMIN_LOCK_MS) || 15 * 60 * 1000;

function createAdmin({ db, platform, nodes, onUserDeleted, checkCredential, account, onAccountSettingsChanged, resolveAdChannel, dataDir, backup, onBackupRestored }) {
  const adDataDir = dataDir || process.env.DATA_DIR || path.join(__dirname, "..", "data");
  const fails = new Map(); // ip -> {n, lockedUntil}

  function corsOrigin(req) {
    const origin = req.headers.origin || "";
    if (!origin) return null;
    const extra = (process.env.ADMIN_ORIGINS || "")
      .split(",").map((s) => s.trim()).filter(Boolean);
    if (extra.includes(origin)) return origin;
    if (/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin)) return origin;
    return null;
  }
  function applyCors(req, res) {
    const o = corsOrigin(req);
    if (o) {
      res.setHeader("Access-Control-Allow-Origin", o);
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS");
    }
  }
  const send = (res, code, obj) => {
    res.writeHead(code, { "Content-Type": "application/json; charset=utf-8" });
    res.end(JSON.stringify(obj));
    return true;
  };
  const ok = (res, data) => send(res, 200, { ok: true, data });
  const fail = (res, code, error) => send(res, code, { ok: false, error });

  function adminRow() {
    return db.query("SELECT * FROM admin_auth WHERE id = 1")[0] || null;
  }
  function passwordValid(pw) {
    if (!pw) return false;
    const envPw = process.env.ADMIN_PASSWORD || "";
    if (envPw && safeEqualStr(pw, envPw)) return true;
    const row = adminRow();
    if (row && row.password_hash && verifyPassword(pw, row.password_hash)) return true;
    return false;
  }
  function isAdmin(req) {
    const auth = req.headers.authorization || "";
    if (auth.startsWith("Bearer ")) {
      const payload = verifyCookie(auth.slice(7));
      if (payload && payload.admin === true) return true;
    }
    const cookie = (req.headers.cookie || "").split(";").map((s) => s.trim())
      .find((s) => s.startsWith("gram_admin="));
    if (cookie) {
      const payload = verifyCookie(decodeURIComponent(cookie.slice("gram_admin=".length)));
      if (payload && payload.admin === true) return true;
    }
    return false;
  }
  const clientIp = (req) =>
    String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() ||
    (req.socket && req.socket.remoteAddress) || "unknown";

  const groupView = (g) => g && ({ id: g.id, name: g.name,
    max_tg_accounts: g.max_tg_accounts, ai_enabled: !!g.ai_enabled,
    scheduled_enabled: !!g.scheduled_enabled, anti_revoke_enabled: !!g.anti_revoke_enabled,
    ad_free: !!g.ad_free, badge_color: g.badge_color || "",
    is_default: !!g.is_default,
    user_count: db.query("SELECT COUNT(*) AS n FROM gram_profiles WHERE group_id = ?", [g.id])[0].n,
    created_at: g.created_at });
  const providerView = (r) => ({ id: r.id, name: r.name, issuer: r.issuer,
    client_id: r.client_id, has_secret: !!r.client_secret_cipher,
    enabled: !!r.enabled, sort_order: r.sort_order,
    source: r.source || "admin", created_at: r.created_at });
  // Issuer must be an http(s) URL; stored without trailing slash so it
  // matches identities.provider_key exactly.
  const cleanIssuer = (v) => {
    const issuer = String(v || "").trim().replace(/\/+$/, "");
    let u;
    try { u = new URL(issuer); } catch { return null; }
    return (u.protocol === "http:" || u.protocol === "https:") ? issuer : null;
  };
  const poolView = (r) => ({ id: r.id, name: r.name, api_id: r.api_id,
    has_hash: !!r.api_hash_cipher, enabled: !!r.enabled, status: r.status,
    last_error: r.last_error, last_checked_at: r.last_checked_at,
    use_count: r.use_count, last_used_at: r.last_used_at,
    referenced_by: db.query("SELECT COUNT(*) AS n FROM tg_accounts WHERE global_api_ref = ?", [r.id])[0].n,
    created_at: r.created_at });
  const nodeView = (r) => ({ id: r.id, name: r.name, region: r.region, address: r.address,
    status: r.status, capacity: r.capacity, note: r.note,
    keepalive_enabled: r.keepalive_enabled == null ? true : !!r.keepalive_enabled,
    // Three-tier health (ok|degraded|down|unknown) + why.
    health: r.health || "unknown",
    health_detail: (() => {
      try { return r.health_detail ? JSON.parse(r.health_detail) : null; }
      catch { return null; }
    })(),
    last_checked_at: r.last_checked_at || null,
    last_status_code: r.last_status_code ?? null, latency_ms: r.latency_ms ?? null,
    paired: !!r.token_hash, paired_at: r.paired_at || null,
    pair_pending: !!(r.pair_code_hash && r.pair_expires_at > Date.now()),
    pair_expires_at: r.pair_expires_at || null,
    last_heartbeat_at: r.last_heartbeat_at || null,
    heartbeat_age_ms: r.last_heartbeat_at
      ? Math.max(0, Date.now() - r.last_heartbeat_at) : null,
    heartbeat_fresh: nodes ? nodes.heartbeatFresh(r) : false,
    // Reachable by mutual deep probe even if heartbeat is stale.
    probe_alive: nodes ? nodes.probeAlive(r.id) : false,
    reported_accounts: r.reported_accounts ?? null,
    reported_load: r.reported_load ? JSON.parse(r.reported_load) : null,
    version: r.version || "",
    // Deep heartbeat state.
    tg_connected: r.tg_connected ?? null,
    tg_expected: r.tg_expected ?? null,
    disk_free_mb: r.disk_free_mb ?? null,
    disk_total_mb: r.disk_total_mb ?? null,
    mem_free_mb: r.mem_free_mb ?? null,
    mem_total_mb: r.mem_total_mb ?? null,
    mem: { free_mb: r.mem_free_mb ?? null, total_mb: r.mem_total_mb ?? null },
    d1_write_ok: r.d1_write_ok == null ? null : !!r.d1_write_ok,
    // Mutual probes touching this node + user-side latency (24h).
    probes: nodes ? nodes.probesFor(r.id)
      : { incoming: [], outgoing: [] },
    user_latency: nodes ? nodes.userLatencyStats(r.id)
      : { avg_ms: null, samples: 0 },
    carried_accounts: db.query(
      "SELECT COUNT(*) AS n FROM tg_accounts WHERE owner_node_id = ?", [r.id])[0].n,
    // VIP restriction: [] = all groups may use this node.
    allowed_group_ids: parseGroupIds(r.allowed_group_ids),
    vip: parseGroupIds(r.allowed_group_ids).length > 0,
    created_at: r.created_at });
  // Validate an allowed_group_ids payload (array or comma string):
  // returns {ids} or {error}. Empty = unrestricted.
  const parseAllowedGroups = (v) => {
    const ids = parseGroupIds(Array.isArray(v) ? v.join(",") : v);
    for (const id of ids)
      if (!db.query("SELECT id FROM user_groups WHERE id = ?", [id])[0])
        return { error: `用户组 ${id} 不存在` };
    return { ids };
  };
  // Node edit validation: name required, address (if given) must be an
  // http(s) URL (stored without trailing slash), status whitelisted,
  // capacity a non-negative integer. Returns {fields} or {error}.
  const NODE_STATUSES = ["online", "degraded", "offline", "maintenance", "unknown"];
  const cleanNodeFields = (b, { partial = true } = {}) => {
    const f = {};
    if (b.name !== undefined || !partial) {
      const name = String(b.name || "").trim();
      if (!name) return { error: "节点名称不能为空" };
      f.name = name;
    }
    for (const k of ["region", "note"])
      if (b[k] !== undefined) f[k] = String(b[k] || "").trim();
    if (b.address !== undefined) {
      const address = String(b.address || "").trim().replace(/\/+$/, "");
      if (address) {
        let u;
        try { u = new URL(address); } catch { return { error: "节点地址需为 http(s) 地址或留空" }; }
        if (u.protocol !== "http:" && u.protocol !== "https:")
          return { error: "节点地址需为 http(s) 地址或留空" };
      }
      f.address = address;
    }
    if (b.status !== undefined) {
      if (!NODE_STATUSES.includes(b.status))
        return { error: "节点状态无效（online/degraded/offline/maintenance/unknown）" };
      f.status = b.status;
    }
    if (b.capacity != null) {
      const capacity = Number(b.capacity);
      if (!Number.isFinite(capacity) || capacity < 0)
        return { error: "节点容量需为不小于 0 的数字" };
      f.capacity = Math.floor(capacity);
    }
    if (typeof b.keepalive_enabled === "boolean")
      f.keepalive_enabled = b.keepalive_enabled ? 1 : 0;
    return { fields: f };
  };
  const originOfUrl = (v) => {
    try { return new URL(String(v || "").trim()).origin; } catch { return ""; }
  };

  function userView(p) {
    const perms = platform.permissionsFor(p.user_id);
    return { user_id: p.user_id, username: p.username || "", nickname: p.nickname || "",
      group_id: p.group_id || null, group_name: perms.group_name,
      disabled: !!p.disabled, created_at: p.created_at,
      tg_accounts: db.query("SELECT COUNT(*) AS n FROM tg_accounts WHERE user_id = ?", [p.user_id])[0].n,
      email: account && account.emailOfUser(p.user_id) ? account.emailOfUser(p.user_id).email : null,
      email_verified: account && account.emailOfUser(p.user_id) ? !!account.emailOfUser(p.user_id).verified_at : false,
      points: account ? account.pointsBalance(p.user_id) : 0,
      extra_tg_slots: perms.extra_tg_slots,
      member_active: perms.member_active,
      member_group_id: perms.member_group_id,
      member_group_name: perms.member_group_name,
      member_until: perms.member_until,
      ad_free_until: perms.ad_free_until,
      identities: platform.identitiesOf(p.user_id).map((i) => ({
        provider_key: i.provider_key, sub: i.sub, username: i.username,
        nickname: i.nickname, last_login_at: i.last_login_at })),
      overrides: { max_tg_accounts: p.override_max_tg_accounts,
        ai_enabled: p.override_ai_enabled, scheduled_enabled: p.override_scheduled_enabled,
        anti_revoke_enabled: p.override_anti_revoke_enabled },
      permissions: perms };
  }

  // Returns true when handled. body is pre-parsed JSON (or null).
  async function handle(req, res, url, body) {
    if (!url.pathname.startsWith("/admin-api/")) return false;
    applyCors(req, res);
    if (req.method === "OPTIONS") { res.writeHead(204); res.end(); return true; }
    const m = req.method, path_ = url.pathname;
    const b = body || {};
    let mm;

    if (m === "POST" && path_ === "/admin-api/login") {
      const ip = clientIp(req);
      const rec = fails.get(ip) || { n: 0, lockedUntil: 0 };
      if (rec.lockedUntil > Date.now())
        return fail(res, 429, "登录失败次数过多，请稍后再试");
      if (!passwordValid(String(b.password || ""))) {
        rec.n += 1;
        if (rec.n >= MAX_FAILS) { rec.lockedUntil = Date.now() + LOCK_MS; rec.n = 0; }
        fails.set(ip, rec);
        return fail(res, 401, "密码不正确");
      }
      fails.delete(ip);
      const token = signCookie({ admin: true, exp: Date.now() + 12 * 3600 * 1000 });
      res.setHeader("Set-Cookie",
        `gram_admin=${encodeURIComponent(token)}; Path=/; Max-Age=${12 * 3600}; HttpOnly; SameSite=Lax${process.env.NODE_ENV === "production" ? "; Secure" : ""}`);
      return ok(res, { token, totp_required: false });
    }

    if (!isAdmin(req)) return fail(res, 401, "需要管理员登录");

    if (m === "GET" && path_ === "/admin-api/me")
      return ok(res, { admin: true, has_env_password: !!process.env.ADMIN_PASSWORD,
        has_db_password: !!(adminRow() && adminRow().password_hash),
        totp_enabled: !!(adminRow() && adminRow().totp_enabled) });
    if (m === "POST" && path_ === "/admin-api/logout") {
      res.setHeader("Set-Cookie", "gram_admin=; Path=/; HttpOnly; Max-Age=0");
      return ok(res, { logged_out: true });
    }
    if (m === "POST" && path_ === "/admin-api/password") {
      const pw = String(b.new_password || "");
      if (pw.length < 8) return fail(res, 400, "新密码至少 8 位");
      db.run(`INSERT INTO admin_auth (id, password_hash, updated_at) VALUES (1, ?, datetime('now'))
              ON CONFLICT(id) DO UPDATE SET password_hash = excluded.password_hash, updated_at = excluded.updated_at`,
        [hashPassword(pw)]);
      return ok(res, { changed: true, note: "环境变量密码仍然有效" });
    }
    if (m === "GET" && path_ === "/admin-api/overview") {
      const n = (sql) => db.query(sql)[0].n;
      return ok(res, { users: n("SELECT COUNT(*) AS n FROM gram_profiles"),
        tg_accounts: n("SELECT COUNT(*) AS n FROM tg_accounts"),
        groups: n("SELECT COUNT(*) AS n FROM user_groups"),
        pool_enabled: platform.poolEnabledCount(),
        auth_providers_enabled: platform.authProviders(true).length,
        server_nodes: n("SELECT COUNT(*) AS n FROM server_nodes"),
        nodes_ok: n("SELECT COUNT(*) AS n FROM server_nodes WHERE health = 'ok'"),
        nodes_degraded: n("SELECT COUNT(*) AS n FROM server_nodes WHERE health = 'degraded'"),
        nodes_down: n("SELECT COUNT(*) AS n FROM server_nodes WHERE health = 'down'"),
        nodes_unknown: n("SELECT COUNT(*) AS n FROM server_nodes WHERE health = 'unknown' OR health IS NULL"),
        nodes_paired: n("SELECT COUNT(*) AS n FROM server_nodes WHERE token_hash IS NOT NULL") });
    }

    // ---- user groups
    if (m === "GET" && path_ === "/admin-api/groups")
      return ok(res, { groups: db.query("SELECT * FROM user_groups ORDER BY id").map(groupView) });
    if (m === "POST" && path_ === "/admin-api/groups") {
      const name = String(b.name || "").trim();
      if (!name) return fail(res, 400, "组名不能为空");
      if (db.query("SELECT id FROM user_groups WHERE name = ?", [name])[0])
        return fail(res, 400, "组名已存在");
      const badgeColor = cleanBadgeColor(b.badge_color);
      if (badgeColor === null) return fail(res, 400, "角标颜色无效");
      const r = db.run(`INSERT INTO user_groups (name, max_tg_accounts, ai_enabled, scheduled_enabled, anti_revoke_enabled, ad_free, badge_color)
                        VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [name, Math.max(0, Number(b.max_tg_accounts ?? 2)),
         b.ai_enabled ? 1 : 0, b.scheduled_enabled === false ? 0 : 1,
         b.anti_revoke_enabled === false ? 0 : 1, b.ad_free ? 1 : 0, badgeColor]);
      return ok(res, { group: groupView(db.query("SELECT * FROM user_groups WHERE id = ?", [r.lastInsertRowid])[0]) });
    }
    if ((mm = path_.match(/^\/admin-api\/groups\/(\d+)$/)) && (m === "PATCH" || m === "DELETE")) {
      const g = db.query("SELECT * FROM user_groups WHERE id = ?", [Number(mm[1])])[0];
      if (!g) return fail(res, 404, "用户组不存在");
      if (m === "DELETE") {
        if (g.is_default) return fail(res, 400, "默认组不能删除");
        const dg = platform.defaultGroup();
        db.run("UPDATE gram_profiles SET group_id = ? WHERE group_id = ?", [dg.id, g.id]);
        // Membership pointing at the deleted group ends now; a deleted
        // pre-membership group falls back to the default group on expiry.
        db.run(`UPDATE gram_profiles SET member_group_id = NULL, member_until = NULL,
                member_prev_group_id = NULL WHERE member_group_id = ?`, [g.id]);
        db.run("UPDATE gram_profiles SET member_prev_group_id = ? WHERE member_prev_group_id = ?",
          [dg.id, g.id]);
        // Drop the group from VIP node restrictions (a dangling id
        // would lock the node to nobody).
        for (const n of db.query("SELECT id, allowed_group_ids FROM server_nodes"))
          if (parseGroupIds(n.allowed_group_ids).includes(g.id))
            db.run("UPDATE server_nodes SET allowed_group_ids = ? WHERE id = ?",
              [parseGroupIds(n.allowed_group_ids).filter((x) => x !== g.id).join(","), n.id]);
        db.run("DELETE FROM user_groups WHERE id = ?", [g.id]);
        return ok(res, { deleted: true });
      }
      const sets = [], vals = [];
      if (b.name !== undefined) {
        const name = typeof b.name === "string" ? b.name.trim() : "";
        if (!name) return fail(res, 400, "组名不能为空");
        if (db.query("SELECT id FROM user_groups WHERE name = ? AND id != ?", [name, g.id])[0])
          return fail(res, 409, "组名已存在");
        sets.push("name = ?"); vals.push(name);
      }
      if (b.max_tg_accounts != null) { sets.push("max_tg_accounts = ?"); vals.push(Math.max(0, Number(b.max_tg_accounts))); }
      for (const k of ["ai_enabled", "scheduled_enabled", "anti_revoke_enabled", "ad_free"])
        if (typeof b[k] === "boolean") { sets.push(`${k} = ?`); vals.push(b[k] ? 1 : 0); }
      if (b.badge_color !== undefined) {
        const badgeColor = cleanBadgeColor(b.badge_color);
        if (badgeColor === null) return fail(res, 400, "角标颜色无效");
        sets.push("badge_color = ?"); vals.push(badgeColor);
      }
      if (b.is_default === true) {
        db.run("UPDATE user_groups SET is_default = 0");
        sets.push("is_default = 1");
      }
      if (sets.length) db.run(`UPDATE user_groups SET ${sets.join(", ")} WHERE id = ?`, [...vals, g.id]);
      return ok(res, { group: groupView(db.query("SELECT * FROM user_groups WHERE id = ?", [g.id])[0]) });
    }

    // ---- users
    if (m === "GET" && path_ === "/admin-api/users")
      return ok(res, { users: db.query("SELECT * FROM gram_profiles ORDER BY user_id").map(userView) });
    if ((mm = path_.match(/^\/admin-api\/users\/(\d+)$/)) && (m === "PATCH" || m === "DELETE")) {
      const uid = Number(mm[1]);
      const p = db.query("SELECT * FROM gram_profiles WHERE user_id = ?", [uid])[0];
      if (!p) return fail(res, 404, "用户不存在");
      if (m === "DELETE") {
        if (!(b.confirm === true || url.searchParams.get("confirm") === "1"))
          return fail(res, 400, "删除用户数据需要 confirm=true");
        const accts = db.query("SELECT id FROM tg_accounts WHERE user_id = ?", [uid]);
        if (onUserDeleted) for (const a of accts) await onUserDeleted(uid, a.id).catch(() => {});
        // Deleting the user deletes their session backups too
        // (exclusions + scrub latest; Drive history filtered on restore).
        if (backup) { try { backup.purgeUser(uid, accts.map((a) => a.id)); } catch {} }
        for (const t of ["tg_accounts", "scheduled_messages", "archived_messages",
                         "api_credentials", "ai_configs", "ai_faqs", "email_accounts",
                         "user_points", "point_ledger", "checkins", "bot_bindings",
                         "bot_bind_codes", "usdt_orders", "push_subscriptions",
                         "user_settings"])
          db.run(`DELETE FROM ${t} WHERE user_id = ?`, [uid]);
        db.run("DELETE FROM gram_profiles WHERE user_id = ?", [uid]);
        db.run("DELETE FROM identities WHERE user_id = ?", [uid]);
        db.run("DELETE FROM users WHERE id = ?", [uid]);
        return ok(res, { deleted: true });
      }
      // ---- edit user (nickname/username/email/password/points) ----
      // Validate everything before writing so a bad field can't leave a
      // half-applied edit. Empty email/password = leave unchanged.
      const editEmail = typeof b.email === "string" && b.email.trim() ? b.email.trim() : null;
      const editPassword = typeof b.new_password === "string" && b.new_password
        ? b.new_password : null;
      if ((editEmail || editPassword || b.points != null || b.points_delta != null) && !account)
        return fail(res, 500, "账号模块未就绪");
      if (editPassword && editPassword.length < 8)
        return fail(res, 400, "密码至少 8 位");
      if (editPassword && !editEmail && !account.emailOfUser(uid))
        return fail(res, 400, "该用户还没有绑定邮箱，请先填写邮箱再设密码");
      if (b.points != null && (!Number.isInteger(Number(b.points)) || Number(b.points) < 0))
        return fail(res, 400, "积分余额需为不小于 0 的整数");
      if (b.points_delta != null && !Number.isInteger(Number(b.points_delta)))
        return fail(res, 400, "积分增减需为整数");
      if (b.points_delta != null && account.pointsBalance(uid) + Number(b.points_delta) < 0)
        return fail(res, 400, "积分余额不能为负数");
      for (const k of ["nickname", "username"])
        if (b[k] != null && typeof b[k] !== "string")
          return fail(res, 400, `${k} 需为文本`);
      const sets = [], vals = [];
      if (b.group_id != null) {
        if (!db.query("SELECT id FROM user_groups WHERE id = ?", [Number(b.group_id)])[0])
          return fail(res, 400, "用户组不存在");
        sets.push("group_id = ?"); vals.push(Number(b.group_id));
      }
      if (typeof b.disabled === "boolean") { sets.push("disabled = ?"); vals.push(b.disabled ? 1 : 0); }
      if (typeof b.nickname === "string") { sets.push("nickname = ?"); vals.push(b.nickname.trim().slice(0, 64)); }
      if (typeof b.username === "string") { sets.push("username = ?"); vals.push(b.username.trim().replace(/^@/, "").slice(0, 64)); }
      const ov = b.overrides || {};
      const ovMap = { max_tg_accounts: "override_max_tg_accounts", ai_enabled: "override_ai_enabled",
        scheduled_enabled: "override_scheduled_enabled", anti_revoke_enabled: "override_anti_revoke_enabled" };
      for (const [k, col] of Object.entries(ovMap)) {
        if (!(k in ov)) continue;
        sets.push(`${col} = ?`);
        vals.push(ov[k] == null ? null : k === "max_tg_accounts" ? Math.max(0, Number(ov[k])) : ov[k] ? 1 : 0);
      }
      // Email first: a conflict/format error aborts before other writes.
      // Binding email + setting password in one request works (same uid,
      // TG sessions untouched); admin-set email is verified immediately.
      try {
        if (editEmail) account.adminSetEmail(uid, editEmail);
        if (editPassword) account.adminResetPassword(uid, editPassword);
      } catch (e) { return fail(res, e.status || 400, e.message); }
      if (sets.length) db.run(`UPDATE gram_profiles SET ${sets.join(", ")} WHERE user_id = ?`, [...vals, uid]);
      try {
        if (b.points != null) account.adminSetPoints(uid, Number(b.points));
        if (b.points_delta != null) account.adminAdjustPoints(uid, Number(b.points_delta));
      } catch (e) { return fail(res, e.status || 400, e.message); }
      return ok(res, { user: userView(db.query("SELECT * FROM gram_profiles WHERE user_id = ?", [uid])[0]) });
    }

    // ---- auth providers
    if (m === "GET" && path_ === "/admin-api/auth-providers")
      return ok(res, { providers: platform.authProviders(false).map(providerView),
        oauth_enabled: platform.oauthEnabled(),
        // DB is the source of truth; env was a one-time seed (see
        // platform.seedEnvAuthProvider). No env fallback any more.
        env_seeded: platform.oauthEnvSeeded ? platform.oauthEnvSeeded() : false });
    if (m === "PUT" && path_ === "/admin-api/auth-providers/oauth-enabled") {
      if (typeof b.enabled !== "boolean") return fail(res, 400, "enabled 必须是布尔值");
      return ok(res, { oauth_enabled: platform.setOauthEnabled(b.enabled) });
    }
    if (m === "POST" && path_ === "/admin-api/auth-providers") {
      const name = String(b.name || "").trim(), issuer = cleanIssuer(b.issuer);
      const clientId = String(b.client_id || "").trim();
      if (!name || !clientId) return fail(res, 400, "名称、client_id 都要填");
      if (!issuer) return fail(res, 400, "issuer 需为 http(s) 地址，如 https://auth.example.com");
      const r = db.run(`INSERT INTO auth_providers (name, issuer, client_id, client_secret_cipher, enabled, sort_order, source)
                        VALUES (?, ?, ?, ?, ?, ?, 'admin')`,
        [name, issuer, clientId, b.client_secret ? encryptGlobal(b.client_secret) : "",
         b.enabled === false ? 0 : 1, Number(b.sort_order || 0)]);
      return ok(res, { provider: providerView(db.query("SELECT * FROM auth_providers WHERE id = ?", [r.lastInsertRowid])[0]) });
    }
    if ((mm = path_.match(/^\/admin-api\/auth-providers\/(\d+)(\/test)?$/))) {
      const row = db.query("SELECT * FROM auth_providers WHERE id = ?", [Number(mm[1])])[0];
      if (!row) return fail(res, 404, "Auth 提供方不存在");
      if (mm[2] === "/test" && m === "POST") {
        try {
          const r = await fetch(`${row.issuer}/.well-known/openid-configuration`,
            { signal: AbortSignal.timeout(8000) });
          if (!r.ok) return ok(res, { reachable: false, error: `discovery HTTP ${r.status}` });
          const doc = await r.json();
          const missing = ["authorization_endpoint", "token_endpoint", "userinfo_endpoint"]
            .filter((k) => !doc[k]);
          return ok(res, { reachable: true, issuer: doc.issuer || null,
            authorization_endpoint: doc.authorization_endpoint || null,
            token_endpoint: doc.token_endpoint || null,
            userinfo_endpoint: doc.userinfo_endpoint || null,
            valid: missing.length === 0, missing });
        } catch (e) { return ok(res, { reachable: false, error: e.message || String(e) }); }
      }
      if (m === "DELETE") { db.run("DELETE FROM auth_providers WHERE id = ?", [row.id]); return ok(res, { deleted: true }); }
      if (m === "PATCH") {
        const sets = [], vals = [];
        if (b.name !== undefined) {
          if (typeof b.name !== "string" || !b.name.trim())
            return fail(res, 400, "名称不能为空");
          sets.push("name = ?"); vals.push(b.name.trim());
        }
        if (b.issuer !== undefined) {
          const issuer = cleanIssuer(b.issuer);
          if (!issuer) return fail(res, 400, "issuer 需为 http(s) 地址，如 https://auth.example.com");
          sets.push("issuer = ?"); vals.push(issuer);
        }
        if (b.client_id !== undefined) {
          if (typeof b.client_id !== "string" || !b.client_id.trim())
            return fail(res, 400, "client_id 不能为空");
          sets.push("client_id = ?"); vals.push(b.client_id.trim());
        }
        // Secret: non-empty replaces, blank/absent keeps, clear_secret wipes.
        if (typeof b.client_secret === "string" && b.client_secret) {
          sets.push("client_secret_cipher = ?"); vals.push(encryptGlobal(b.client_secret));
        } else if (b.clear_secret === true) {
          sets.push("client_secret_cipher = ?"); vals.push("");
        }
        if (typeof b.enabled === "boolean") { sets.push("enabled = ?"); vals.push(b.enabled ? 1 : 0); }
        if (b.sort_order != null) { sets.push("sort_order = ?"); vals.push(Number(b.sort_order)); }
        if (sets.length) db.run(`UPDATE auth_providers SET ${sets.join(", ")} WHERE id = ?`, [...vals, row.id]);
        return ok(res, { provider: providerView(db.query("SELECT * FROM auth_providers WHERE id = ?", [row.id])[0]) });
      }
    }

    // ---- global API credential pool
    if (m === "GET" && path_ === "/admin-api/api-pool")
      return ok(res, { pool: platform.poolList().map(poolView) });
    if (m === "POST" && path_ === "/admin-api/api-pool") {
      const apiId = Number(b.api_id), apiHash = String(b.api_hash || "").trim();
      if (!apiId || !apiHash) return fail(res, 400, "api_id 和 api_hash 都要填");
      const r = db.run(`INSERT INTO global_api_credentials (name, api_id, api_hash_cipher, enabled, status)
                        VALUES (?, ?, ?, ?, 'checking')`,
        [String(b.name || "").trim() || String(apiId), String(apiId),
         encryptGlobal(apiHash), b.enabled === false ? 0 : 1]);
      const id = r.lastInsertRowid;
      if (checkCredential) checkCredential(apiId, apiHash).then((c) => {
        db.run("UPDATE global_api_credentials SET status = ?, last_error = ? WHERE id = ?",
          [c.ok ? "alive" : "dead", c.ok ? "" : (c.error || ""), id]);
      }).catch(() => {});
      return ok(res, { credential: poolView(platform.poolById(id)) });
    }
    if ((mm = path_.match(/^\/admin-api\/api-pool\/(\d+)\/check$/)) && m === "POST") {
      const row = platform.poolById(mm[1]);
      if (!row) return fail(res, 404, "凭证不存在");
      if (!checkCredential) return fail(res, 500, "检测模块未就绪");
      db.run("UPDATE global_api_credentials SET status = 'checking' WHERE id = ?", [row.id]);
      const c = await checkCredential(row.api_id, decryptGlobal(row.api_hash_cipher));
      db.run("UPDATE global_api_credentials SET status = ?, last_error = ? WHERE id = ?",
        [c.ok ? "alive" : "dead", c.ok ? "" : (c.error || ""), row.id]);
      return ok(res, { credential: poolView(platform.poolById(row.id)) });
    }
    if ((mm = path_.match(/^\/admin-api\/api-pool\/(\d+)$/)) && (m === "PATCH" || m === "DELETE")) {
      const row = platform.poolById(mm[1]);
      if (!row) return fail(res, 404, "凭证不存在");
      if (m === "DELETE") {
        const used = db.query("SELECT COUNT(*) AS n FROM tg_accounts WHERE global_api_ref = ?", [row.id])[0].n;
        if (used) return fail(res, 400, `还有 ${used} 个账号在用这个凭证，先停用或等账号删除`);
        db.run("DELETE FROM global_api_credentials WHERE id = ?", [row.id]);
        return ok(res, { deleted: true });
      }
      const sets = [], vals = [];
      if (typeof b.name === "string" && b.name.trim()) { sets.push("name = ?"); vals.push(b.name.trim()); }
      if (b.api_id != null && Number(b.api_id)) { sets.push("api_id = ?"); vals.push(String(Number(b.api_id))); }
      if (typeof b.api_hash === "string" && b.api_hash.trim()) {
        sets.push("api_hash_cipher = ?"); vals.push(encryptGlobal(b.api_hash.trim()));
      }
      if (typeof b.enabled === "boolean") { sets.push("enabled = ?"); vals.push(b.enabled ? 1 : 0); }
      if (typeof b.status === "string") { sets.push("status = ?"); vals.push(b.status); }
      if (sets.length) db.run(`UPDATE global_api_credentials SET ${sets.join(", ")} WHERE id = ?`, [...vals, row.id]);
      return ok(res, { credential: poolView(platform.poolById(row.id)) });
    }

    // ---- certification V （认证标）: admin-only assignment
    if (path_ === "/admin-api/certifications" && (m === "GET" || m === "PUT")) {
      const get = (k) => { const r = db.query(
        "SELECT value FROM site_settings WHERE key = ?", [k])[0];
        return r ? r.value : ""; };
      if (m === "PUT") {
        const cleaned = cleanCertifications(b.certifications);
        if (!cleaned) return fail(res, 400,
          "认证列表不合法：每条需 TG 数字 id 或 @用户名，类型为 official/merchant/personal");
        db.run(`INSERT INTO site_settings (key, value) VALUES ('certifications', ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
          [JSON.stringify(cleaned)]);
      }
      let list = [];
      try { list = JSON.parse(get("certifications") || "[]"); } catch {}
      return ok(res, { certifications: Array.isArray(list) ? list : [],
        bot_username: get("bot_username") || null });
    }

    // ---- site settings / AI global config / server nodes (config only)
    if (m === "GET" && path_ === "/admin-api/site-settings")
      return ok(res, { settings: platform.siteSettings() });
    if (m === "PUT" && path_ === "/admin-api/site-settings")
      return ok(res, { settings: platform.setSiteSettings(b) });
    if (path_ === "/admin-api/ai-config" && (m === "GET" || m === "PUT")) {
      if (m === "PUT") {
        const cur = db.query("SELECT * FROM ai_global_config WHERE id = 1")[0] || {};
        db.run(`INSERT INTO ai_global_config (id, enabled, provider, base_url, model, api_key_cipher, extra_json, updated_at)
                VALUES (1, ?, ?, ?, ?, ?, ?, datetime('now'))
                ON CONFLICT(id) DO UPDATE SET enabled = excluded.enabled, provider = excluded.provider,
                  base_url = excluded.base_url, model = excluded.model,
                  api_key_cipher = excluded.api_key_cipher, extra_json = excluded.extra_json,
                  updated_at = excluded.updated_at`,
          [b.enabled ? 1 : 0, String(b.provider ?? cur.provider ?? ""),
           String(b.base_url ?? cur.base_url ?? ""), String(b.model ?? cur.model ?? ""),
           b.api_key ? encryptGlobal(b.api_key) : (cur.api_key_cipher || ""),
           typeof b.extra_json === "string" ? b.extra_json : (cur.extra_json || "{}")]);
      }
      const row = db.query("SELECT * FROM ai_global_config WHERE id = 1")[0] ||
        { enabled: 0, provider: "", base_url: "", model: "", api_key_cipher: "", extra_json: "{}" };
      return ok(res, { config: { enabled: !!row.enabled, provider: row.provider,
        base_url: row.base_url, model: row.model, has_api_key: !!row.api_key_cipher,
        extra_json: row.extra_json, note: "本期仅配置存储，未接真实 AI 运行" } });
    }
    if (m === "GET" && path_ === "/admin-api/server-nodes")
      return ok(res, { nodes: db.query("SELECT * FROM server_nodes ORDER BY id").map(nodeView),
        // Front-door pin: '' = automatic (fastest /api/ping wins),
        // otherwise the pinned node address. See platform.frontOrigin.
        front_origin: platform.frontOrigin ? platform.frontOrigin() : "",
        // VIP node config: group list for the per-node checkboxes.
        // The main site is not a node, so it has no group restriction.
        groups: db.query("SELECT id, name FROM user_groups ORDER BY id") });
    // Manual front-door switch from the admin node page: pin routing to
    // one node's address, or clear (''/null) back to automatic.
    if (m === "POST" && (path_ === "/admin-api/server-nodes/front-origin" ||
                         path_ === "/admin-api/front-origin")) {
      const value = b.front_origin ?? b.address ?? b.origin ?? "";
      try {
        return ok(res, { front_origin: platform.setFrontOrigin(value) });
      } catch (e) { return fail(res, e.status || 400, e.message); }
    }
    if (m === "POST" && path_ === "/admin-api/server-nodes") {
      const clean = cleanNodeFields(
        { status: "unknown", capacity: 0, ...b }, { partial: false });
      if (clean.error) return fail(res, 400, clean.error);
      const f = clean.fields, name = f.name;
      const allowed = parseAllowedGroups(b.allowed_group_ids ?? []);
      if (allowed.error) return fail(res, 400, allowed.error);
      const r = db.run(`INSERT INTO server_nodes (name, region, address, status, capacity, note, keepalive_enabled, allowed_group_ids)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [name, f.region || "", f.address || "",
         f.status || "unknown", f.capacity || 0, f.note || "",
         b.keepalive_enabled === false ? 0 : 1, allowed.ids.join(",")]);
      const out = { node: nodeView(db.query("SELECT * FROM server_nodes WHERE id = ?", [r.lastInsertRowid])[0]) };
      if (b.pair === true && nodes) Object.assign(out, nodes.issuePairCode(r.lastInsertRowid));
      return ok(res, out);
    }
    if ((mm = path_.match(/^\/admin-api\/server-nodes\/(\d+)(\/check|\/pair-code)?$/)) &&
        (m === "PATCH" || m === "DELETE" || (mm[2] && m === "POST"))) {
      const row = db.query("SELECT * FROM server_nodes WHERE id = ?", [Number(mm[1])])[0];
      if (!row) return fail(res, 404, "节点不存在");
      if (mm[2] === "/pair-code") {
        if (!nodes) return fail(res, 500, "节点模块未就绪");
        return ok(res, { node: nodeView(row), ...nodes.issuePairCode(row.id) });
      }
      if (mm[2] === "/check") {
        const checked = await nodes.checkNode(row);
        return ok(res, { node: nodeView(checked), error: checked.error || null });
      }
      if (m === "DELETE") { db.run("DELETE FROM server_nodes WHERE id = ?", [row.id]); return ok(res, { deleted: true }); }
      const clean = cleanNodeFields(b);
      if (clean.error) return fail(res, 400, clean.error);
      const sets = [], vals = [];
      for (const [k, v] of Object.entries(clean.fields)) {
        sets.push(`${k} = ?`); vals.push(v);
      }
      if (b.allowed_group_ids !== undefined) {
        const allowed = parseAllowedGroups(b.allowed_group_ids);
        if (allowed.error) return fail(res, 400, allowed.error);
        sets.push("allowed_group_ids = ?"); vals.push(allowed.ids.join(","));
      }
      if (sets.length) db.run(`UPDATE server_nodes SET ${sets.join(", ")} WHERE id = ?`, [...vals, row.id]);
      // If the front door was pinned to this node's old address, follow
      // the edit so the front door doesn't keep pointing at a stale origin.
      let front_origin = platform.frontOrigin ? platform.frontOrigin() : "";
      if (clean.fields.address !== undefined &&
          originOfUrl(row.address) &&
          originOfUrl(front_origin) === originOfUrl(row.address) &&
          originOfUrl(clean.fields.address) !== originOfUrl(row.address)) {
        front_origin = platform.setFrontOrigin(originOfUrl(clean.fields.address));
      }
      return ok(res, { node: nodeView(db.query("SELECT * FROM server_nodes WHERE id = ?", [row.id])[0]),
        front_origin });
    }

    // ---- account settings (mail provider / bot / USDT) + invite codes
    if (account && path_ === "/admin-api/account-settings" && (m === "GET" || m === "PUT")) {
      if (m === "PUT") {
        try { account.updateSettings(b); }
        catch (e) { return fail(res, e.status || 400, e.message); }
        if (onAccountSettingsChanged) {
          try { await onAccountSettingsChanged(); } catch {}
        }
      }
      return ok(res, { settings: account.settingsView() });
    }
    if (account && m === "POST" && path_ === "/admin-api/account-settings/mail-test") {
      try { return ok(res, { result: await account.testMail(b) }); }
      catch (e) { return fail(res, e.status || 400, e.message); }
    }
    if (account && m === "GET" && path_ === "/admin-api/invite-codes")
      return ok(res, { invites: account.listInvites() });
    if (account && m === "POST" && path_ === "/admin-api/invite-codes")
      return ok(res, { invites: account.generateInvites(b.count) });
    if (account && (mm = path_.match(/^\/admin-api\/invite-codes\/(\d+)\/disable$/)) && m === "POST") {
      try { return ok(res, { invite: account.disableInvite(mm[1]) }); }
      catch (e) { return fail(res, e.status || 400, e.message); }
    }

    // ---- ads (chat-list promotion rows / banners)
    const adView = (r) => ({ id: r.id, type: r.type, title: r.title,
      subtitle: r.subtitle, avatar_url: r.avatar_url, image_url: r.image_url,
      link: r.link, show_label: !!r.show_label, enabled: !!r.enabled,
      sort: r.sort, created_at: r.created_at });
    const adFields = (b, cur) => {
      const type = b.type !== undefined ? String(b.type) : (cur ? cur.type : "chat");
      if (!["chat", "banner"].includes(type)) return { error: "广告类型不正确" };
      const str = (k, max) => b[k] !== undefined ? String(b[k] || "").trim().slice(0, max)
        : (cur ? cur[k] : "");
      const avatarRaw = b.avatar_url !== undefined ? String(b.avatar_url || "").trim()
        : (cur ? cur.avatar_url : "");
      const out = { type, title: str("title", 120), subtitle: str("subtitle", 200),
        avatar_url: avatarRaw.startsWith("data:image/") ? avatarRaw.slice(0, 220000)
          : avatarRaw.slice(0, 500),
        image_url: str("image_url", 500),
        link: str("link", 500),
        show_label: b.show_label !== undefined ? (b.show_label ? 1 : 0) : (cur ? cur.show_label : 1),
        enabled: b.enabled !== undefined ? (b.enabled ? 1 : 0) : (cur ? cur.enabled : 1),
        sort: b.sort !== undefined ? Math.trunc(Number(b.sort) || 0) : (cur ? cur.sort : 0) };
      if (type !== "banner") out.image_url = ""; // chat rows have no banner image
      if (!out.link) return { error: "链接不能为空（频道 @用户名 / t.me 链接 / 网址）" };
      if (type === "chat" && !out.title) return { error: "仿会话广告标题不能为空" };
      if (type === "banner" && !out.title && !out.image_url && !b.image_upload)
        return { error: "横幅广告至少填标题或图片" };
      return { fields: out };
    };
    if (m === "POST" && path_ === "/admin-api/ads/resolve") {
      if (!resolveAdChannel) return fail(res, 500, "读取模块未就绪");
      if (!String(b.link || "").trim())
        return fail(res, 400, "先填频道 @用户名 或 t.me 链接再读取");
      try { return ok(res, { channel: await resolveAdChannel(b.link) }); }
      catch (e) { return fail(res, e.status || 400, e.message); }
    }
    if (m === "GET" && path_ === "/admin-api/ads")
      return ok(res, { ads: db.query("SELECT * FROM ads ORDER BY sort, id").map(adView) });
    // Uploaded banner image preview for the admin shell (its worker only
    // proxies /admin-api/*, so the public /ad-images/* URL won't load
    // there). Cookie/Bearer admin auth already checked above.
    if (m === "GET" && (mm = path_.match(/^\/admin-api\/ads\/image\/([^/]+)$/))) {
      const hit = adImageFile(adDataDir, mm[1]);
      if (!hit || !fs.existsSync(hit.file)) return fail(res, 404, "图片不存在");
      res.writeHead(200, { "Content-Type": hit.mime,
        "Cache-Control": "private, max-age=86400" });
      fs.createReadStream(hit.file).pipe(res);
      return true;
    }
    // Banner image upload: the admin UI sends image_upload as a data URL
    // already cropped to the standard banner size and WebP-encoded; we
    // validate + store the file and keep only its URL in ads.image_url.
    const takeUpload = (type) => {
      if (!b.image_upload) return { url: null };
      if (type !== "banner") return { error: "只有图文横幅广告可上传图片" };
      try { return { url: saveAdImage(adDataDir, parseAdImageUpload(b.image_upload)).url }; }
      catch (e) { return { error: e.message }; }
    };
    if (m === "POST" && path_ === "/admin-api/ads") {
      const { fields, error } = adFields(b, null);
      if (error) return fail(res, 400, error);
      const up = takeUpload(fields.type);
      if (up.error) return fail(res, 400, up.error);
      if (up.url) fields.image_url = up.url;
      let r;
      try {
        r = db.run(`INSERT INTO ads (type, title, subtitle, avatar_url, image_url, link, show_label, enabled, sort)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [fields.type, fields.title, fields.subtitle, fields.avatar_url,
           fields.image_url, fields.link, fields.show_label, fields.enabled, fields.sort]);
      } catch (e) { if (up.url) deleteAdImage(adDataDir, up.url); throw e; }
      return ok(res, { ad: adView(db.query("SELECT * FROM ads WHERE id = ?", [r.lastInsertRowid])[0]) });
    }
    if ((mm = path_.match(/^\/admin-api\/ads\/(\d+)$/)) && (m === "PATCH" || m === "DELETE")) {
      const row = db.query("SELECT * FROM ads WHERE id = ?", [Number(mm[1])])[0];
      if (!row) return fail(res, 404, "广告不存在");
      if (m === "DELETE") {
        db.run("DELETE FROM ads WHERE id = ?", [row.id]);
        // Attachment cleanup: only our uploaded file, never external URLs.
        const imageDeleted = deleteAdImage(adDataDir, row.image_url);
        return ok(res, { deleted: true, image_deleted: imageDeleted });
      }
      const { fields, error } = adFields(b, row);
      if (error) return fail(res, 400, error);
      const up = takeUpload(fields.type);
      if (up.error) return fail(res, 400, up.error);
      if (up.url) fields.image_url = up.url;
      try {
        db.run(`UPDATE ads SET type = ?, title = ?, subtitle = ?, avatar_url = ?,
              image_url = ?, link = ?, show_label = ?, enabled = ?, sort = ? WHERE id = ?`,
          [fields.type, fields.title, fields.subtitle, fields.avatar_url,
           fields.image_url, fields.link, fields.show_label, fields.enabled, fields.sort, row.id]);
      } catch (e) { if (up.url) deleteAdImage(adDataDir, up.url); throw e; }
      // Replaced/cleared uploaded image: remove the old attachment.
      if (row.image_url && row.image_url !== fields.image_url)
        deleteAdImage(adDataDir, row.image_url);
      return ok(res, { ad: adView(db.query("SELECT * FROM ads WHERE id = ?", [row.id])[0]) });
    }

    // ---- session cloud backup (D1 latest + Google Drive history) ----
    if (path_ === "/admin-api/backup" || path_.startsWith("/admin-api/backup/")) {
      if (!backup) return fail(res, 500, "备份模块未就绪");
      try {
        if (m === "GET" && path_ === "/admin-api/backup")
          return ok(res, backup.status());
        if (m === "POST" && path_ === "/admin-api/backup/site-run")
          return ok(res, { result: await backup.runSiteBackup(),
            status: backup.status() });
        if (m === "POST" && path_ === "/admin-api/backup/site-restore") {
          const result = await backup.restoreSite({ file_id: b.file_id });
          return ok(res, { result, status: backup.status() });
        }
        if (m === "POST" && path_ === "/admin-api/backup/run")
          return ok(res, { result: await backup.runBackup(
            { drive: b.drive !== false }), status: backup.status() });
        if (m === "PUT" && path_ === "/admin-api/backup/schedule")
          return ok(res, { schedule: backup.updateSchedule(b),
            status: backup.status() });
        if (m === "PUT" && path_ === "/admin-api/backup/drive-config")
          return ok(res, { drive: backup.updateDriveConfig(b) });
        if (m === "POST" && path_ === "/admin-api/backup/drive-test")
          return ok(res, { result: await backup.testDrive() });
        if (m === "GET" && path_ === "/admin-api/backup/drive-list")
          return ok(res, await backup.listDrive());
        if (m === "GET" &&
            (mm = path_.match(/^\/admin-api\/backup\/drive\/([\w-]+)\/download$/))) {
          const text = await backup.downloadDrive(mm[1]);
          let name = "backup.enc";
          try { name = JSON.parse(text).filename || name; } catch {}
          if (!/^(tg|site)\d{10}\.enc$/.test(name)) name = "backup.enc";
          res.writeHead(200, {
            "Content-Type": "application/octet-stream",
            "Content-Disposition": `attachment; filename="${name}"` });
          res.end(text);
          return true;
        }
        if (m === "POST" && path_ === "/admin-api/backup/restore") {
          const result = await backup.restore(
            { source: b.source, file_id: b.file_id });
          if (onBackupRestored && result.account_ids.length) {
            try { await onBackupRestored(result.account_ids); } catch {}
          }
          return ok(res, { result, status: backup.status() });
        }
      } catch (e) { return fail(res, e.status || 400, e.message); }
      return fail(res, 404, "not found");
    }

    return fail(res, 404, "not found");
  }

  return { handle };
}

module.exports = { createAdmin };
