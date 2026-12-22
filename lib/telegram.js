"use strict";
/*
 * Multi-user GramJS layer, migrated from the self-use client
 * (~/workspace/solare-telegram/index.js) and re-scoped per platform user:
 *  - every account/credential/scheduled/archive/cache row carries user_id
 *    and every endpoint resolves accounts strictly within the caller's
 *    rows (another user's account id is indistinguishable from missing: 404)
 *  - TG sessions live encrypted in tg_accounts.session_cipher
 *    (AES-256-GCM, per-user HKDF key, see lib/crypto.js); api_hash likewise
 *  - client pool keyed by `${user_id}:${account_id}`; SSE streams are
 *    per-user, broadcasts never cross users
 *  - media/avatar cache under DATA_DIR/users/<user_id>/cache/
 *  - anti-delete archive + scheduled sends in DB tables (schema.sql)
 * Not migrated this phase: AI customer service, Web Push, backup export/import.
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { encryptForUser, decryptForUser, signCookie, verifyCookie } = require("./crypto");
const { createDecor } = require("./decor");
let webpush = null;
try { webpush = require("web-push"); } catch {}
const VAPID_PUBLIC = process.env.VAPID_PUBLIC || "";
const VAPID_PRIVATE = process.env.VAPID_PRIVATE || "";
if (webpush && VAPID_PUBLIC && VAPID_PRIVATE) {
  try { webpush.setVapidDetails(process.env.VAPID_SUBJECT || "mailto:admin@example.com", VAPID_PUBLIC, VAPID_PRIVATE); } catch {}
}

let TelegramClient = null, Api = null, StringSession = null, CustomFile = null;
let NewMessage = null, DeletedMessage = null, RawEvent = null, strippedPhotoToJpg = null;
try {
  ({ TelegramClient, Api } = require("telegram"));
  ({ StringSession } = require("telegram/sessions"));
  ({ CustomFile } = require("telegram/client/uploads"));
  ({ NewMessage } = require("telegram/events"));
  try { RawEvent = require("telegram/events/Raw").Raw || null; } catch {}
  try { DeletedMessage = require("telegram/events/DeletedMessage").DeletedMessage || null; } catch {}
  if (!DeletedMessage) { try { DeletedMessage = require("telegram/events").DeletedMessage || null; } catch {} }
  try { strippedPhotoToJpg = require("telegram/Utils").strippedPhotoToJpg || null; } catch {}
} catch { /* telegram package missing: endpoints report it, server still runs */ }

const MAX_MEDIA_DOWNLOAD_BYTES = 100 * 1024 * 1024;
const MAX_SEND_FILE_BYTES = 20 * 1024 * 1024;
const ARCHIVE_MAX_RECORDS = 5000;
const ARCHIVE_MAX_AGE_MS = 30 * 24 * 3600e3;
const AVATAR_TTL_DAYS = 7, MEDIA_TTL_DAYS = 15;

function httpErr(message, status = 400) { const e = new Error(message); e.status = status; return e; }

function createTelegram({ db, ensureProfile, platform, serverName, dataDir, version, getOwnerNodeId, isSingletonLeader, nodes, onAccountRemoved, getSelfToken }) {
  // Decorations （装扮）: flags for TG users who are Musegram users,
  // attached to dialogs / contacts / profile so friends see the effect.
  const decor = createDecor({ db });
  // This node's carrier id (0 = main, >0 = paired node, null = paired
  // but not registered yet). Accounts are owned via tg_accounts.
  // owner_node_id; connectAll/syncOwnership only touch our own, so two
  // full nodes sharing one D1 never both hold the same TG session.
  const ownerNodeId = () => (getOwnerNodeId ? getOwnerNodeId() : 0);
  const AUTOCONNECT = process.env.TG_AUTOCONNECT !== "0";
  const pool = new Map();       // `${userId}:${accountId}` -> entry
  const sseClients = new Map(); // userId -> Set<res>
  const avatarMiss = new Map(); // `${userId}:${accountId}:${chatId}` -> ts
  let lastMissRefreshAt = 0; // throttle replica refresh on account miss
  let lastNodesRefreshAt = 0;

  // ---------------------------------------------------------- db helpers
  const accountsOf = (userId) =>
    db.query("SELECT * FROM tg_accounts WHERE user_id = ? ORDER BY id", [userId]);
  const accountOwned = (userId, id) =>
    db.query("SELECT * FROM tg_accounts WHERE id = ? AND user_id = ?", [Number(id), userId])[0] || null;
  const credsOf = (userId) =>
    db.query("SELECT * FROM api_credentials WHERE user_id = ? ORDER BY id", [userId]);
  const credOwned = (userId, id) =>
    db.query("SELECT * FROM api_credentials WHERE id = ? AND user_id = ?", [Number(id), userId])[0] || null;
  // Global pool credential (admin-managed) wins; legacy per-user credential
  // is only a compatibility fallback for accounts bound before the pool.
  const globalCredFor = (p) => (p && p.global_api_ref && platform ? platform.poolById(p.global_api_ref) : null);
  const credFor = (p) => globalCredFor(p) || (p && p.api_ref ? credOwned(p.user_id, p.api_ref) : null);
  const hasCred = (p) => !!credFor(p);
  function assignPoolCredential(p) {
    if (hasCred(p)) return credFor(p);
    const cred = platform ? platform.pickPoolCredential() : null;
    if (!cred) throw httpErr("暂无可用 API 凭证，请联系管理员", 503);
    db.run("UPDATE tg_accounts SET global_api_ref = ? WHERE id = ? AND user_id = ?",
      [cred.id, p.id, p.user_id]);
    return cred;
  }
  const freshAccount = (p) => accountOwned(p.user_id, p.id) || p;

  function configFor(p) {
    const g = globalCredFor(p);
    if (g) return platform.poolConfig(g);
    const cred = p && p.api_ref ? credOwned(p.user_id, p.api_ref) : null;
    if (!cred) throw httpErr("暂无可用 API 凭证，请联系管理员", 503);
    let apiHash = "";
    try { apiHash = cred.api_hash_cipher ? decryptForUser(p.user_id, cred.api_hash_cipher) : ""; } catch {}
    return { apiId: Number(cred.api_id), apiHash };
  }
  function sessionPlain(p) {
    if (!p.session_cipher) return "";
    try { return decryptForUser(p.user_id, p.session_cipher); } catch { return ""; }
  }
  const hasSession = (p) => !!p.session_cipher;

  function entryFor(p) {
    const key = `${p.user_id}:${p.id}`;
    let e = pool.get(key);
    if (!e) {
      e = { client: null, state: "offline", user: null, last_error: null,
            connecting: null, authState: null, entityCache: new Map(),
            mutedChats: new Set(), unread_total: null, unreadRefreshing: false,
            retries: 0, reconnectTimer: null, presenceUntil: 0, lastPresenceAt: 0 };
      pool.set(key, e);
    }
    return e;
  }
  function accountUser(p) {
    const e = pool.get(`${p.user_id}:${p.id}`);
    if (e && e.user) return e.user;
    if (p.tg_user_id) return { id: String(p.tg_user_id), firstName: p.nickname || "",
      lastName: "", username: p.username || null, phone: p.phone || null,
      access_hash: p.access_hash || null };
    return null;
  }
  const accountPhone = (p) => (accountUser(p) || {}).phone || p.phone || null;
  function displayName(p) {
    const u = accountUser(p);
    if (u) {
      const n = [u.firstName, u.lastName].filter(Boolean).join(" ");
      if (n) return n;
      if (u.username) return "@" + u.username;
    }
    const phone = accountPhone(p);
    if (phone) return "+" + String(phone).replace(/^\+/, "");
    return "未登录账号";
  }
  function rememberUser(p, user) {
    if (!user) return;
    db.run(`UPDATE tg_accounts SET tg_user_id = ?, nickname = ?, username = ?,
            phone = CASE WHEN ? != '' THEN ? ELSE phone END,
            access_hash = CASE WHEN ? != '' THEN ? ELSE access_hash END
            WHERE id = ? AND user_id = ?`,
      [String(user.id), [user.firstName, user.lastName].filter(Boolean).join(" "),
       user.username || "", user.phone || "", user.phone || "",
       user.access_hash || "", user.access_hash || "", p.id, p.user_id]);
  }
  function saveSession(p) {
    const e = entryFor(p);
    if (!e.client) return;
    try {
      const plain = e.client.session.save();
      // Ownership is claimed only when unassigned: connecting an
      // account owned by another node (e.g. the leader sending a
      // scheduled message for it, or a user hitting this node through
      // the front door) must not steal ownership — takeover is the
      // sweep's job, and a recovered main must not grab migrated
      // accounts back just by touching them.
      if (plain) db.run(`UPDATE tg_accounts SET session_cipher = ?,
                         owner_server = CASE WHEN owner_node_id IS NULL THEN ? ELSE owner_server END,
                         owner_node_id = COALESCE(owner_node_id, ?),
                         heartbeat_at = datetime('now') WHERE id = ? AND user_id = ?`,
        [encryptForUser(p.user_id, plain), serverName,
         ownerNodeId(), p.id, p.user_id]);
    } catch (err) { console.error("save session failed:", err.message); }
  }

  // ---------------------------------------------------------- SSE (per user)
  function broadcast(userId, obj) {
    const set = sseClients.get(userId);
    if (!set) return;
    const line = `data: ${JSON.stringify(obj)}\n\n`;
    for (const res of set) { try { res.write(line); } catch { set.delete(res); } }
  }
  function setState(p, e, state) {
    if (e.state === state) return;
    e.state = state;
    broadcast(p.user_id, { type: "account_state", account_id: p.id, profile_id: p.id, state });
  }

  // ---------------------------------------------------------- anti-delete archive (DB)
  function markedChatId(m) {
    if (!m) return null;
    if (m.chatId != null) return String(m.chatId);
    const peer = m.peerId || m;
    const cn = peer.className || "";
    if (cn === "PeerUser" && peer.userId != null) return String(peer.userId);
    if (cn === "PeerChat" && peer.chatId != null) return String(-Number(peer.chatId));
    if (cn === "PeerChannel" && peer.channelId != null)
      return String(-(1000000000000 + Number(peer.channelId)));
    if (peer.id != null && peer.className) {
      if (cn === "User") return String(peer.id);
      if (cn === "Chat") return String(-Number(peer.id));
      if (cn === "Channel") return String(-(1000000000000 + Number(peer.id)));
    }
    return null;
  }
  function archiveMessage(p, m) {
    try {
      if (platform && !platform.permissionsFor(p.user_id).anti_revoke_enabled) return null;
      const chatId = markedChatId(m);
      if (!chatId || m.id == null) return null;
      const sender = m.sender;
      const info = mediaInfo(m);
      const record = {
        chat_id: chatId, message_id: m.id,
        sender_id: m.senderId != null ? String(m.senderId) : null,
        sender_name: m.out ? "我" : sender
          ? [sender.firstName, sender.lastName].filter(Boolean).join(" ") || sender.title || sender.username || null
          : null,
        text: m.message || "", media_type: info ? info.type : null,
        media_size: info ? info.size : null,
        date: m.date ? m.date * 1000 : Date.now(), out: !!m.out,
      };
      db.run(`INSERT OR IGNORE INTO archived_messages
              (user_id, account_id, chat_id, message_id, sender_id, sender_name, text, media_type, media_size, date, out)
              VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
        [p.user_id, p.id, record.chat_id, record.message_id, record.sender_id,
         record.sender_name, record.text, record.media_type, record.media_size,
         record.date, record.out ? 1 : 0]);
      return record;
    } catch (e) { console.error("archive message failed:", e && e.message); return null; }
  }
  function pruneArchive(p) {
    try {
      const cutoff = Date.now() - ARCHIVE_MAX_AGE_MS;
      db.run("DELETE FROM archived_messages WHERE user_id = ? AND account_id = ? AND date < ? AND deleted_at IS NULL",
        [p.user_id, p.id, cutoff]);
      db.run(`DELETE FROM archived_messages WHERE user_id = ? AND account_id = ? AND rowid NOT IN
              (SELECT rowid FROM archived_messages WHERE user_id = ? AND account_id = ? ORDER BY date DESC LIMIT ?)`,
        [p.user_id, p.id, p.user_id, p.id, ARCHIVE_MAX_RECORDS]);
    } catch {}
  }
  function handleDeleted(p, event) {
    try {
      const ids = (event && (event.deletedIds || event.deleted_ids)) || [];
      if (!ids.length) return;
      const peerChatId = markedChatId(event.peer || event.peerId || null);
      for (const id of ids) {
        let rows;
        if (peerChatId) {
          rows = db.query(`SELECT * FROM archived_messages WHERE user_id = ? AND account_id = ?
                           AND chat_id = ? AND message_id = ? AND deleted_at IS NULL`,
            [p.user_id, p.id, peerChatId, id]);
        } else {
          // No peer (private/group): only match non-channel chats.
          rows = db.query(`SELECT * FROM archived_messages WHERE user_id = ? AND account_id = ?
                           AND message_id = ? AND deleted_at IS NULL
                           AND CAST(chat_id AS INTEGER) > -1000000000000`,
            [p.user_id, p.id, id]);
        }
        for (const r of rows) {
          if (r.self_deleted) continue;
          db.run(`UPDATE archived_messages SET deleted_at = ? WHERE user_id = ? AND account_id = ?
                  AND chat_id = ? AND message_id = ?`,
            [Date.now(), p.user_id, p.id, r.chat_id, r.message_id]);
          broadcast(p.user_id, { type: "deleted", account_id: p.id, profile_id: p.id,
                                 chat_id: r.chat_id, message_id: r.message_id });
        }
      }
    } catch (e) { console.error("deleted handler failed:", e && e.message); }
  }
  function markSelfDeleted(p, chatId, ids) {
    try {
      for (const id of ids)
        db.run(`INSERT INTO archived_messages (user_id, account_id, chat_id, message_id, date, deleted_at, self_deleted)
                VALUES (?,?,?,?,?,?,1)
                ON CONFLICT(user_id, account_id, chat_id, message_id)
                DO UPDATE SET deleted_at = excluded.deleted_at, self_deleted = 1`,
          [p.user_id, p.id, String(chatId), id, Date.now(), Date.now()]);
    } catch {}
  }

  // ---------------------------------------------------------- connection pool
  // Total unread across all of the user's TG accounts, for the PWA
  // home-screen badge carried in the push payload (the service worker
  // calls setAppBadge on receipt, so the badge updates in real time
  // without opening the app). unread_total is refreshed from dialogs
  // on connect and incremented per incoming non-muted message; when
  // the receiving account's total is still unknown, count at least
  // this message. Always >= 1: a push means something is unread.
  function pushBadgeCount(userId, currentEntry) {
    let total = 0, currentKnown = false;
    try {
      for (const acct of accountsOf(userId)) {
        const e = pool.get(`${userId}:${acct.id}`);
        if (e && e.unread_total != null) {
          total += Math.max(0, e.unread_total);
          if (e === currentEntry) currentKnown = true;
        }
      }
    } catch {}
    if (!currentKnown) total += 1;
    return Math.max(1, total);
  }
  async function sendPush(userId, payload) {
    if (!webpush || !VAPID_PUBLIC) {
      console.error(`push skipped user=${userId} reason=${webpush ? "no-vapid" : "no-web-push"}`);
      return;
    }
    try {
      const body = { ...payload, badge: Math.max(1, Math.floor(Number(payload && payload.badge) || 1)) };
      // Subscriptions are written via whichever node served the
      // subscribe request, but sent from the account-owner node,
      // whose replica can be 30 min stale. Refreshing only when the
      // replica has NO subscription was not enough: a stale old
      // endpoint in the replica suppressed the refresh forever and
      // pushes went only to that dead endpoint (Apple still answers
      // 201, so nothing logged). Always read subscriptions fresh
      // from D1 (one small indexed query); fall back to the replica
      // if D1 is unreachable.
      let subs;
      try {
        subs = await db.queryFresh(
          "SELECT * FROM push_subscriptions WHERE user_id = ?", [userId]);
      } catch (e) {
        console.error(`push subs fresh-query failed user=${userId}: ${(e && e.message) || e}`);
        subs = db.query("SELECT * FROM push_subscriptions WHERE user_id = ?", [userId]);
      }
      console.log(`push attempt user=${userId} subs=${subs.length}` +
        (subs.length ? ` ids=${subs.map((s) => s.id).join(",")}` : ""));
      for (const sub of subs) {
        const subscription = { endpoint: sub.endpoint, keys: JSON.parse(sub.keys_json) };
        webpush.sendNotification(subscription, JSON.stringify(body),
          { TTL: 3600, urgency: "high" }).then((res) => {
          console.log(`push sent user=${userId} sub=${sub.id} status=${res && res.statusCode}`);
        }).catch((err) => {
          console.error(`push failed user=${userId} sub=${sub.id} status=${err && err.statusCode} ${(err && err.message) || err}`);
          if (err && (err.statusCode === 404 || err.statusCode === 410))
            try { db.run("DELETE FROM push_subscriptions WHERE endpoint = ?", [sub.endpoint]); } catch {}
        });
      }
    } catch (e) { console.error(`push error user=${userId}: ${(e && e.message) || e}`); }
  }
  // Presence: Telegram only shows a user online (and only pushes
  // friends' UpdateUserStatus to us) while the client periodically
  // calls account.updateStatus(offline=false); the online flag
  // expires server-side within minutes. The frontend heartbeats
  // /api/presence for every online account while the app is visible,
  // which extends presenceUntil; this timer re-asserts online for
  // accounts with a fresh heartbeat. App closed -> heartbeat stops
  // -> Telegram expires the flag -> correctly shows offline.
  async function markOnline(p, e, force) {
    if (!Api || !e.client || !e.client.connected || e.state !== "online") return false;
    const now = Date.now();
    if (!force && now - (e.lastPresenceAt || 0) < 45000) return true;
    e.lastPresenceAt = now;
    try {
      await e.client.invoke(new Api.account.UpdateStatus({ offline: false }));
      return true;
    } catch (err) {
      e.lastPresenceAt = 0;
      console.error(`tg presence failed account=${p.id}: ${(err && (err.errorMessage || err.message)) || err}`);
      return false;
    }
  }
  const presenceTimer = setInterval(() => {
    const now = Date.now();
    for (const [key, e] of pool) {
      if (!e.presenceUntil || e.presenceUntil < now) continue;
      const [userId, accountId] = key.split(":");
      const acct = accountOwned(Number(userId), Number(accountId));
      if (acct) markOnline(acct, e, false).catch(() => {});
    }
  }, 60000);
  if (presenceTimer.unref) presenceTimer.unref();
  function attachHandler(p, e) {
    if (RawEvent && Api) {
      try {
        e.client.addEventHandler((update) => {
          if (update && update.className === "UpdateReadHistoryOutbox") {
            // Peer read our outgoing messages up to maxId (private chats
            // only; groups/channels show no ticks, like official clients).
            const peer = update.peer;
            if (peer && peer.className === "PeerUser" && peer.userId != null)
              broadcast(p.user_id, { type: "read_outbox", account_id: p.id,
                chat_id: String(peer.userId), max_id: Number(update.maxId) || 0 });
            return;
          }
          if (!update || update.className !== "UpdateUserStatus" || update.userId == null) return;
          const uid = String(update.userId);
          const ent = e.entityCache.get(uid);
          if (ent) ent.status = update.status;
          broadcast(p.user_id, { type: "presence", account_id: p.id,
            user_id: uid, ...profileStatus({ status: update.status }) });
        }, new RawEvent({ types: [Api.UpdateUserStatus, Api.UpdateReadHistoryOutbox] }));
      } catch {}
    }
    try {
      e.client.addEventHandler((event) => {
        const m = event && event.message;
        if (!m) return;
        const record = archiveMessage(p, m);
        const evChatId = record ? record.chat_id : markedChatId(m);
        const evSelf = accountUser(p);
        const evEnt = evChatId ? e.entityCache.get(String(evChatId)) : null;
        const evMuted = !!(evChatId && e.mutedChats.has(String(evChatId)));
        const evSaved = !!(evSelf && evChatId && String(evSelf.id) === String(evChatId));
        // unread_total excludes muted chats (see refreshUnread), so
        // only non-muted, non-saved incoming messages increment it.
        if (!m.out && (evMuted || evSaved))
          console.log(`push skipped user=${p.user_id} chat=${evChatId} muted=${evMuted} saved=${evSaved}`);
        if (!m.out && !evMuted && !evSaved) refreshUnread(p, e);
        if (!m.out && !evMuted && !evSaved)
          sendPush(p.user_id, {
            title: (record && record.sender_name) || "Musegram",
            body: "发来一条新消息",
            account_name: displayName(freshAccount(p)),
            badge: pushBadgeCount(p.user_id, e),
          });
        broadcast(p.user_id, {
          type: "new_message", account_id: p.id, profile_id: p.id,
          account_name: displayName(freshAccount(p)), chat_id: evChatId,
          message_id: m.id, out: !!m.out,
          sender_name: record && !m.out ? record.sender_name : null,
          chat_name: evEnt ? evEnt.title ||
            [evEnt.firstName, evEnt.lastName].filter(Boolean).join(" ") || evEnt.username || null : null,
          muted: evMuted,
          saved: evSaved,
          unread_total: e.unread_total || 0,
        });
      }, new NewMessage({}));
    } catch {}
    if (DeletedMessage) {
      try { e.client.addEventHandler((event) => handleDeleted(p, event), new DeletedMessage({})); } catch {}
    }
  }
  async function refreshUnread(p, e) {
    if (e.unreadRefreshing || !e.client || e.state !== "online") return;
    e.unreadRefreshing = true;
    try {
      const dialogs = await e.client.getDialogs({ limit: 100 });
      const muted = (d) => { const ns = d.dialog && d.dialog.notifySettings;
        return !!(ns && (ns.silent || (ns.muteUntil && ns.muteUntil * 1000 > Date.now()))); };
      e.mutedChats = new Set(dialogs.filter(muted).map((d) => String(d.id)));
      e.unread_total = dialogs.reduce((n, d) => n + (!muted(d) && (d.unreadCount || 0) > 0 ? 1 : 0), 0);
      // Mute-decision observability: how many dialogs are muted by
      // the silent flag alone vs a future muteUntil. Logged only
      // when the counts change, so a silent-flag misjudgement (all
      // chats muted) is visible in the journal without spam.
      const silentOnly = dialogs.filter((d) => { const ns = d.dialog && d.dialog.notifySettings;
        return !!(ns && ns.silent && !(ns.muteUntil && ns.muteUntil * 1000 > Date.now())); }).length;
      const sig = `${dialogs.length}/${e.mutedChats.size}/${silentOnly}`;
      if (e.mutedSig !== sig) {
        e.mutedSig = sig;
        console.log(`muted stats account=${p.id} dialogs=${dialogs.length} muted=${e.mutedChats.size} silentOnly=${silentOnly}`);
      }
    } catch {} finally { e.unreadRefreshing = false; }
  }
  function scheduleReconnect(p, e) {
    if (!AUTOCONNECT || isForeign(freshAccount(p)) || !hasSession(freshAccount(p)) || e.reconnectTimer || e.retries >= 10) return;
    e.retries++;
    const delay = Math.min(30000 * 2 ** (e.retries - 1), 300000);
    e.reconnectTimer = setTimeout(() => { e.reconnectTimer = null; connectAccount(freshAccount(p)).catch(() => {}); }, delay);
    if (e.reconnectTimer.unref) e.reconnectTimer.unref();
  }
  // An account's TG session (one MTProto auth key) must be held by
  // exactly ONE node: Telegram kills an auth key used simultaneously
  // from two IPs (AUTH_KEY_DUPLICATED, session unrecoverable). The
  // owner node is tg_accounts.owner_node_id; every other node must
  // proxy API calls to the owner (see handle()) instead of connecting
  // on demand. allowForeign is only for the login flow fallback when
  // the owner is unreachable (sign-in mints a fresh auth key).
  const isForeign = (p) => {
    const mine = ownerNodeId();
    return !!(p && p.owner_node_id != null && mine != null &&
      Number(p.owner_node_id) !== Number(mine));
  };
  async function connectAccount(p, opts = {}) {
    if (!TelegramClient) throw httpErr("服务器未安装 telegram 包", 500);
    const e = entryFor(p);
    if (isForeign(p) && !opts.allowForeign) {
      if (e.client || e.connecting) await disconnectAccount(p).catch(() => {});
      e.last_error = "账号由其他节点承载";
      setState(p, e, "offline");
      return e;
    }
    if (opts.loginFlow) {
      // Re-login must not reuse a dead auth key (AUTH_KEY_DUPLICATED /
      // revoked): isUserAuthorized would throw and sendCode would fail
      // with the same key. Mint a fresh empty session instead; sign-in
      // creates a new auth key and saveSession overwrites the corpse.
      // Reuse the client only when already online or mid-login
      // (authState set: phoneCodeHash is bound to this auth key).
      if (e.client && e.client.connected && (e.state === "online" || e.authState))
        return e;
      if (e.connecting) await e.connecting.catch(() => {});
      if (e.client) { try { await e.client.disconnect(); } catch {} e.client = null; }
      if (e.reconnectTimer) { clearTimeout(e.reconnectTimer); e.reconnectTimer = null; }
      const cfg = configFor(p);
      e.client = new TelegramClient(new StringSession(""), cfg.apiId, cfg.apiHash,
        { connectionRetries: 5 });
      attachHandler(p, e);
      await e.client.connect();
      setState(p, e, "unauthorized");
      e.retries = 0;
      return e;
    }
    if (e.client && e.client.connected && (e.state === "online" || e.state === "unauthorized")) return e;
    if (e.connecting) return e.connecting;
    setState(p, e, "connecting");
    e.connecting = (async () => {
      try {
        if (!e.client) {
          const cfg = configFor(p);
          e.client = new TelegramClient(new StringSession(sessionPlain(p)), cfg.apiId, cfg.apiHash,
            { connectionRetries: 5 });
          attachHandler(p, e);
        }
        if (!e.client.connected) await e.client.connect();
        if (await e.client.isUserAuthorized()) {
          setState(p, e, "online");
          e.user = userInfo(await e.client.getMe());
          rememberUser(p, e.user);
          e.last_error = null; e.retries = 0;
          saveSession(p);
          db.run(`UPDATE tg_accounts SET
                    owner_server = CASE WHEN owner_node_id IS NULL THEN ? ELSE owner_server END,
                    owner_node_id = COALESCE(owner_node_id, ?),
                    heartbeat_at = datetime('now') WHERE id = ? AND user_id = ?`,
            [serverName, ownerNodeId(), p.id, p.user_id]);
          refreshUnread(p, e);
          pruneArchive(p);
        } else { setState(p, e, "unauthorized"); e.user = null;
          e.last_error = "登录态已失效，请重新登录";
          console.error(`tg unauthorized account=${p.id} owner_node=${p.owner_node_id} self_node=${ownerNodeId()}`); }
      } catch (err) {
        setState(p, e, hasSession(freshAccount(p)) ? "offline" : "error");
        e.last_error = err.errorMessage || err.message || String(err);
        console.error(`tg connect failed account=${p.id} owner_node=${p.owner_node_id} self_node=${ownerNodeId()}: ${e.last_error}`);
        e.user = null;
        try { if (e.client) await e.client.disconnect(); } catch {}
        e.client = null; e.entityCache.clear();
        scheduleReconnect(p, e);
      } finally { e.connecting = null; }
      return e;
    })();
    return e.connecting;
  }
  async function getClientFor(p, opts = {}) {
    const e = await connectAccount(p, opts);
    if (!e.client || !e.client.connected) throw httpErr(e.last_error || "Telegram 连接失败");
    return e.client;
  }
  async function requireAuthorizedClient(p) {
    if (!hasSession(p)) throw httpErr("尚未登录 Telegram");
    const e = await connectAccount(p);
    if (e.state !== "online" || !e.client) throw httpErr(e.last_error || "尚未登录 Telegram");
    return e.client;
  }
  // Official temporary profile link (contacts.exportContactToken):
  // the ONLY way to add a user with no username and phone privacy on.
  // A stored self access_hash does NOT work for another account —
  // Telegram access hashes are per-account/per-login-session and may
  // not be reused across accounts (core.telegram.org/api/peers), which
  // is why the old signed-token resolve failed for exactly that case.
  // The exported t.me/contact/<token> link expires in minutes, so it
  // is cached per account until shortly before expiry (the official
  // client likewise re-exports only after expiry).
  async function contactTokenFor(p, c) {
    const e = entryFor(p);
    const now = Math.floor(Date.now() / 1000);
    // Token lifetime is only ~3.5 minutes; re-export unless at least
    // 2 minutes remain, so a QR shown now is still scannable after the
    // user switches accounts / picks up another phone.
    if (e.contactToken && e.contactToken.expires > now + 120)
      return e.contactToken;
    const r = await c.invoke(new Api.contacts.ExportContactToken());
    const url = String((r && r.url) || "");
    // Real tokens contain ':'/'_'/'-' (e.g. 10chars:1_2-xxxxx-xxxxxx);
    // take the whole remainder after /contact/, never truncate.
    const m = url.match(/\/contact\/(\S+)$/);
    if (!m) throw httpErr("生成加好友链接失败");
    let token = m[1];
    try { token = decodeURIComponent(token); } catch {}
    e.contactToken = { url, token,
      expires: Number(r.expires) || now + 300 };
    return e.contactToken;
  }
  // Export a contact token for a Musegram account held by THIS node
  // (used by the node-api endpoint so a peer node can introduce its
  // scanner to a target owned here). Only accounts this node owns and
  // currently holds online; never connects a foreign session.
  async function exportContactTokenForTgId(tgId) {
    const mine = ownerNodeId();
    const rows = db.query(
      `SELECT * FROM tg_accounts WHERE tg_user_id = ?
       AND session_cipher != '' ORDER BY id`, [String(tgId)]);
    for (const row of rows) {
      if (mine != null && row.owner_node_id != null &&
          Number(row.owner_node_id) !== Number(mine)) continue;
      const e = pool.get(`${row.user_id}:${row.id}`);
      if (!e || e.state !== "online" || !e.client) continue;
      try { return await contactTokenFor(row, e.client); } catch {}
    }
    return null;
  }
  // Ask the target account's owner node for a fresh official contact
  // token (pairing-token authenticated node-api), so a legacy signed
  // Musegram token can still introduce the scanner even when the
  // target has no username / phone privacy. Returns token or null.
  async function remoteContactToken(row, tgId) {
    const mine = ownerNodeId();
    if (!row || row.owner_node_id == null ||
        Number(row.owner_node_id) === Number(mine)) {
      const own = await exportContactTokenForTgId(tgId).catch(() => null);
      return own ? own.token : null;
    }
    if (!nodes || mine == null) return null;
    const nodeId = Number(row.owner_node_id);
    const nrow = nodes.nodeById ? nodes.nodeById(nodeId) : null;
    const address = nodeId === 0
      ? (nodes.mainNodeInfo ? nodes.mainNodeInfo().address : "")
      : (nrow && nrow.address) || "";
    const selfToken = getSelfToken ? getSelfToken() : null;
    if (!address || !selfToken) return null;
    try {
      const r = await fetch(
        address.replace(/\/$/, "") + "/node-api/contact-token", {
          method: "POST",
          headers: { "Content-Type": "application/json",
            ...(process.env.NODE_API_KEY
              ? { "X-Node-Key": process.env.NODE_API_KEY } : {}),
            Authorization: `Bearer ${selfToken}`,
            "X-Node-Id": String(mine) },
          body: JSON.stringify({ node_id: mine, tg_user_id: String(tgId) }),
          signal: AbortSignal.timeout(15000),
        });
      const data = await r.json().catch(() => null);
      return (r.ok && data && data.data && data.data.token) || null;
    } catch { return null; }
  }
  async function importContactToken(c, token) {
    const u = await c.invoke(
      new Api.contacts.ImportContactToken({ token: String(token) }));
    return (u && u.className === "User" && !u.deleted) ? u : null;
  }
  // Pairing-authenticated node-api diagnostic: import a contact token
  // with an account held online by THIS node (never connects a foreign
  // session), optionally adding the resolved user as a contact. Lets
  // operators verify the export->import->addContact chain end to end.
  async function importContactTokenForTgId(tgId, token, add) {
    const mine = ownerNodeId();
    const rows = db.query(
      `SELECT * FROM tg_accounts WHERE tg_user_id = ?
       AND session_cipher != '' ORDER BY id`, [String(tgId)]);
    for (const row of rows) {
      if (mine != null && row.owner_node_id != null &&
          Number(row.owner_node_id) !== Number(mine)) continue;
      const e = pool.get(`${row.user_id}:${row.id}`);
      if (!e || e.state !== "online" || !e.client) continue;
      const u = await importContactToken(e.client, token);
      if (!u) return { imported: false };
      const out = { imported: true, id: String(u.id),
        name: entityDisplayName(u), contact: !!u.contact,
        mutual_contact: !!u.mutualContact, min: !!u.min,
        has_access_hash: u.accessHash != null && String(u.accessHash) !== "0" };
      if (add && !u.contact) {
        const r = await e.client.invoke(new Api.contacts.AddContact({
          id: new Api.InputUser({ userId: u.id,
            accessHash: u.accessHash || BigInt(0) }),
          firstName: u.firstName || entityDisplayName(u) || "联系人",
          lastName: u.lastName || "", phone: u.phone || "",
          addPhonePrivacyException: false }));
        const fresh = ((r && r.users) || []).find(
          (x) => x && String(x.id) === String(u.id));
        out.added = true;
        out.contact_after = fresh ? !!fresh.contact : null;
      }
      return out;
    }
    return null;
  }
  async function disconnectAccount(p) {
    const e = pool.get(`${p.user_id}:${p.id}`);
    if (!e) return;
    if (e.reconnectTimer) clearTimeout(e.reconnectTimer);
    e.reconnectTimer = null;
    if (e.client) { try { await e.client.disconnect(); } catch {} }
    e.client = null; e.connecting = null;
    setState(p, e, "offline");
    e.user = null; e.authState = null; e.unread_total = null; e.entityCache.clear();
  }
  // Best-effort Telegram-side logout so this session disappears from the
  // account's device list. Bounded and never throws: local removal proceeds
  // even when Telegram is unreachable.
  async function logoutSession(p) {
    if (!hasSession(p) || !hasCred(p)) return false;
    try {
      const work = (async () => {
        const c = await getClientFor(p);
        await c.invoke(new Api.auth.LogOut());
        return true;
      })();
      return await Promise.race([work,
        new Promise((r) => setTimeout(() => r(false), 20000))]);
    } catch { return false; }
  }
  function kickOffline(userId) {
    if (!AUTOCONNECT) return;
    for (const p of accountsOf(userId)) {
      const e = entryFor(p);
      if (!isForeign(p) && hasSession(p) && hasCred(p) && e.state === "offline" && !e.connecting && !e.reconnectTimer)
        connectAccount(p).catch(() => {});
    }
  }
  // Connect only accounts owned by THIS node (owner_node_id = mine).
  // Unassigned (NULL) accounts wait for the leader sweep to assign
  // them; other nodes' accounts are theirs to connect. Already-online
  // or connecting accounts are skipped without the stagger delay, so
  // this is cheap enough to run periodically (syncOwnership).
  async function connectAll() {
    if (!AUTOCONNECT || !TelegramClient) return;
    const mine = ownerNodeId();
    if (mine == null) return; // paired but unregistered: own nothing yet
    const rows = db.query(`SELECT * FROM tg_accounts WHERE session_cipher != ''
      AND (api_ref IS NOT NULL OR global_api_ref IS NOT NULL)
      AND owner_node_id = ? ORDER BY id`, [mine]);
    for (const p of rows) {
      const e = pool.get(`${p.user_id}:${p.id}`);
      if (e && (e.connecting || e.reconnectTimer ||
                (e.client && e.client.connected &&
                 (e.state === "online" || e.state === "unauthorized")))) {
        if (e) e.ownedHere = true;
        continue;
      }
      entryFor(p).ownedHere = true;
      await connectAccount(p).catch(() => {});
      await new Promise((r) => setTimeout(r, 500));
    }
  }
  // Periodic ownership sync for full nodes: connect accounts that
  // became ours (sweep takeover / new binding elsewhere) and drop live
  // connections for accounts that were ours and moved to another node,
  // so a session is never held by two nodes after a migration.
  // Accounts merely connected on demand for a user routed to this node
  // (ownedHere unset, owner elsewhere) are left alone — disconnecting
  // them every sync would just force reconnect churn. NULL-owner
  // accounts are left alone (awaiting assignment; may be mid-binding).
  async function syncOwnership() {
    const mine = ownerNodeId();
    if (mine == null) return;
    for (const key of [...pool.keys()]) {
      const [uid, aid] = key.split(":");
      const row = accountOwned(Number(uid), Number(aid));
      const e = pool.get(key);
      if (row && e && e.ownedHere &&
          row.owner_node_id != null && row.owner_node_id !== mine) {
        e.ownedHere = false;
        if (e.client || e.connecting)
          await disconnectAccount(row).catch(() => {});
      }
    }
    await connectAll();
  }
  function userInfo(me) {
    return { id: String(me.id), firstName: me.firstName || "", lastName: me.lastName || "",
             username: me.username || null, phone: me.phone || null,
             access_hash: me.accessHash != null ? String(me.accessHash) : null,
             ...premiumInfo(me) };
  }
  async function currentUserBounded(p, ms = 8000) {
    const e = entryFor(p);
    if (e.state === "online") return e.user;
    if (e.reconnectTimer) return null;
    return Promise.race([
      connectAccount(p).then((en) => (en.state === "online" ? en.user : null)),
      new Promise((resolve) => setTimeout(() => resolve(e.state === "online" ? e.user : null), ms)),
    ]).catch(() => null);
  }

  // ---------------------------------------------------------- account resolution (isolation)
  function resolveAccount(user, rawId) {
    if (rawId != null && rawId !== "") {
      const p = accountOwned(user.id, rawId);
      if (!p) throw httpErr("账号不存在", 404);
      return p;
    }
    const profile = ensureProfile(user.id);
    if (profile.active_account_id) {
      const p = accountOwned(user.id, profile.active_account_id);
      if (p) return p;
    }
    return accountsOf(user.id)[0] || null;
  }
  function requireAccount(user, rawId) {
    const p = resolveAccount(user, rawId);
    if (!p) throw httpErr(accountsOf(user.id).length
      ? "尚未选择当前账号，请先到设置页面选择" : "尚未登录账号，请先在登录页登录");
    if (!hasCred(p)) assignPoolCredential(p), p = freshAccount(p);
    return p;
  }
  const rawAccountId = (url, body) =>
    url.searchParams.get("account_id") || url.searchParams.get("profile_id") ||
    (body && (body.account_id || body.profile_id)) || null;
  function setActive(userId, accountId) {
    ensureProfile(userId);
    db.run("UPDATE gram_profiles SET active_account_id = ? WHERE user_id = ?", [accountId, userId]);
  }
  function checkQuota(userId) {
    const max = platform ? platform.permissionsFor(userId).max_tg_accounts : ensureProfile(userId).quota;
    const n = db.query("SELECT COUNT(*) AS n FROM tg_accounts WHERE user_id = ?", [userId])[0].n;
    if (n >= max) throw httpErr(`已达账号上限（${max} 个），请先退出一个账号再添加`, 403);
  }
  // ---- node selection (VIP-aware; see lib/nodes.js) ----
  const groupIdOf = (userId) =>
    platform ? platform.permissionsFor(userId).group_id : ensureProfile(userId).group_id;
  // Resolve a node pick to an owner_node_id. Explicit pick is validated
  // server-side (online + group permission — VIP gate). Auto (null):
  // stay on the serving node when the group may use it (the front door
  // already routed this client to its fastest node), otherwise the
  // least-loaded usable carrier. Never auto-assigns a VIP node to a
  // group without permission.
  function resolveNodeChoice(userId, rawNodeId) {
    if (!nodes) return ownerNodeId();
    const groupId = groupIdOf(userId);
    if (rawNodeId != null && rawNodeId !== "")
      return nodes.validateNodeChoice(groupId, rawNodeId).id;
    const mine = ownerNodeId();
    if (mine != null && nodes.canUseNode(groupId, mine)) return mine;
    const auto = nodes.pickAutoNode(groupId);
    if (!auto) throw httpErr("暂无可用节点，请联系管理员", 503);
    return auto.id;
  }
  const ownerServerLabel = (nodeId) =>
    nodeId == null ? serverName : nodeId === 0 ? "main" : `node:${nodeId}`;
  function nodeNameOf(nodeId) {
    if (nodeId == null) return null;
    if (nodeId === 0) return nodes ? nodes.mainNodeInfo().name : "主站";
    const row = nodes ? nodes.nodeById(nodeId) : null;
    return row ? row.name : null;
  }

  // ---------------------------------------------------------- views
  function publicAccount(user, p) {
    const e = entryFor(p);
    const cred = credFor(p);
    const profile = ensureProfile(user.id);
    return { id: p.id, name: displayName(p), phone: accountPhone(p),
      created_at: p.created_at || null,
      last_error: e.last_error || null, has_session: hasSession(p),
      active: profile.active_account_id === p.id, state: e.state,
      line_id: p.global_api_ref || null,
      line_name: (globalCredFor(p) || {}).name || null,
      node_id: p.owner_node_id ?? null,
      node_name: nodeNameOf(p.owner_node_id ?? null),
      node_vip: nodes && p.owner_node_id != null ? nodes.isVipNode(p.owner_node_id) : false,
      authorized: e.state === "online", user: accountUser(p),
      unread_total: e.unread_total || 0 };
  }
  function publicApi(user, a) {
    const usedBy = accountsOf(user.id).filter((x) => x.api_ref === a.id);
    return { id: a.id, name: a.name, api_id: Number(a.api_id), has_hash: !!a.api_hash_cipher,
      created_at: a.created_at || null, last_checked_at: a.last_checked_at || null,
      last_status: a.last_status || null, last_error: a.last_error || null,
      referenced_by: usedBy.length, referenced_by_names: usedBy.map(displayName) };
  }
  function overviewList(user) {
    const profile = ensureProfile(user.id);
    return accountsOf(user.id).map((p) => {
      const e = entryFor(p); const cred = credFor(p);
      return { account_id: p.id, profile_id: p.id, name: displayName(p),
        state: e.state, authorized: e.state === "online",
        user: accountUser(p), phone: accountPhone(p),
        unread_total: e.unread_total || 0, active: profile.active_account_id === p.id,
        has_session: hasSession(p) };
    });
  }
  // Cross-node account views: entryFor() state is THIS node's pool only,
  // so an account owned by another node always looks "offline" here even
  // while its owner holds it online (accounts split across nodes showed
  // one online / one offline). For list endpoints, ask each foreign
  // owner node for its own view (cookie auth, X-Gram-Proxied stops
  // re-proxying) and merge state/authorized/unread for the accounts it
  // owns. Short cache so status polling does not hammer peer nodes;
  // unreachable owner keeps the local (offline) view.
  const remoteViewCache = new Map(); // `${userId}:${nodeId}` -> {at, byId}
  async function remoteAccountViews(req, user) {
    const byId = new Map();
    // X-Gram-View marks our own merge fetch (owner must not merge back);
    // a plain owner-proxy hop (X-Gram-Proxied) still merges, so the view
    // is correct whichever node the front door landed the user on.
    if (!nodes || (req && req.headers && req.headers["x-gram-view"]))
      return byId;
    const groups = new Map(); // nodeId -> first account id owned there
    for (const p of accountsOf(user.id)) {
      if (isForeign(p) && !groups.has(Number(p.owner_node_id)))
        groups.set(Number(p.owner_node_id), p.id);
    }
    await Promise.all([...groups.entries()].map(async ([nodeId, acctId]) => {
      const key = `${user.id}:${nodeId}`;
      const cached = remoteViewCache.get(key);
      if (cached && Date.now() - cached.at < 3000) {
        for (const [id, v] of cached.byId) byId.set(id, v);
        return;
      }
      const row = nodes.nodeById ? nodes.nodeById(nodeId) : null;
      const address = nodeId === 0
        ? (nodes.mainNodeInfo ? nodes.mainNodeInfo().address : "")
        : (row && row.address) || "";
      if (!address) return;
      try {
        const upstream = await fetch(
          `${address.replace(/\/$/, "")}/api/accounts?account_id=${acctId}`, {
            headers: { ...(process.env.NODE_API_KEY
                ? { "X-Node-Key": process.env.NODE_API_KEY } : {}),
              Cookie: (req && req.headers.cookie) || "",
              "User-Agent": (req && req.headers["user-agent"]) || "",
              "X-Gram-Proxied": String(ownerNodeId()),
              "X-Gram-View": "1" },
            signal: AbortSignal.timeout(4000),
          });
        const data = await upstream.json().catch(() => null);
        const list = data && data.data && data.data.accounts;
        if (!upstream.ok || !Array.isArray(list)) return;
        const mine = new Map();
        for (const v of list) {
          const local = accountOwned(user.id, v.id);
          if (local && Number(local.owner_node_id) === nodeId) {
            mine.set(v.id, v); byId.set(v.id, v);
          }
        }
        remoteViewCache.set(key, { at: Date.now(), byId: mine });
      } catch { /* owner unreachable: keep local view */ }
    }));
    return byId;
  }
  const mergeRemoteView = (view, remote) => {
    if (!remote) return view;
    return { ...view, state: remote.state || view.state,
      authorized: remote.authorized != null ? !!remote.authorized
        : remote.state === "online",
      unread_total: remote.unread_total || 0,
      last_error: remote.last_error || null,
      user: remote.user || view.user };
  };
  async function overviewListMerged(req, user) {
    const remote = await remoteAccountViews(req, user);
    return overviewList(user).map((v) => mergeRemoteView(v, remote.get(v.account_id)));
  }
  async function publicAccountsMerged(req, user) {
    const remote = await remoteAccountViews(req, user);
    return accountsOf(user.id).map((p) =>
      mergeRemoteView(publicAccount(user, p), remote.get(p.id)));
  }
  // Cross-node verification codes: /api/codes lists EVERY account, so
  // it must not be owner-proxied as a whole to the active account's
  // node (the other node's accounts then hit the anti-double-connect
  // guard there and showed no codes). Instead each node reads only
  // its own accounts and merges the entries fetched from each foreign
  // owner. X-Gram-View marks the merge fetch so the owner neither
  // re-proxies nor merges back (no loop); only entries for accounts
  // that owner actually owns are adopted. No cache: codes are
  // time-sensitive and the page is opened on demand.
  async function remoteCodes(req, user) {
    const byId = new Map();
    if (!nodes || (req && req.headers && req.headers["x-gram-view"]))
      return byId;
    const groups = new Map(); // nodeId -> first account id owned there
    for (const p of accountsOf(user.id)) {
      if (isForeign(p) && !groups.has(Number(p.owner_node_id)))
        groups.set(Number(p.owner_node_id), p.id);
    }
    await Promise.all([...groups.entries()].map(async ([nodeId, acctId]) => {
      const row = nodes.nodeById ? nodes.nodeById(nodeId) : null;
      const address = nodeId === 0
        ? (nodes.mainNodeInfo ? nodes.mainNodeInfo().address : "")
        : (row && row.address) || "";
      if (!address) return;
      try {
        const upstream = await fetch(
          `${address.replace(/\/$/, "")}/api/codes?account_id=${acctId}`, {
            headers: { ...(process.env.NODE_API_KEY
                ? { "X-Node-Key": process.env.NODE_API_KEY } : {}),
              Cookie: (req && req.headers.cookie) || "",
              "User-Agent": (req && req.headers["user-agent"]) || "",
              "X-Gram-Proxied": String(ownerNodeId()),
              "X-Gram-View": "1" },
            signal: AbortSignal.timeout(20000),
          });
        const data = await upstream.json().catch(() => null);
        const list = data && data.data && data.data.codes;
        if (!upstream.ok || !Array.isArray(list)) return;
        for (const v of list) {
          const local = accountOwned(user.id, v.account_id);
          if (local && Number(local.owner_node_id) === nodeId)
            byId.set(v.account_id, v);
        }
      } catch { /* owner unreachable: caller shows node-unavailable */ }
    }));
    return byId;
  }

  // ---------------------------------------------------------- media helpers
  function thumbBase64(sizes) {
    if (!Array.isArray(sizes)) return null;
    for (const s of sizes) {
      if (!s || !s.bytes || !s.bytes.length) continue;
      const cn = s.className || "";
      if (cn === "PhotoCachedSize") return Buffer.from(s.bytes).toString("base64");
      if (cn === "PhotoStrippedSize") {
        const b = Buffer.from(s.bytes);
        if (b.length > 2 && b[0] === 0xff && b[1] === 0xd8) return b.toString("base64");
        if (strippedPhotoToJpg) {
          try { const jpg = strippedPhotoToJpg(b);
            if (jpg && jpg.length) return Buffer.from(jpg).toString("base64"); } catch {}
        }
      }
    }
    return null;
  }
  function mediaInfo(m) {
    if (!m || !m.media) return null;
    const cn = m.media.className || "";
    if (cn.includes("Photo") && m.media.photo) {
      const sizes = m.media.photo.sizes || [];
      let width = null, height = null, size = null;
      for (const s of sizes) if (s && s.w && (!width || s.w > width)) {
        width = s.w; height = s.h || null; size = s.size ? Number(s.size) : size;
      }
      return { type: "photo", file_name: null, size, mime: "image/jpeg",
               width, height, duration: null, thumb_base64: thumbBase64(sizes) };
    }
    if (cn.includes("Document") && m.media.document) {
      const doc = m.media.document, mime = doc.mimeType || null;
      let fileName = null, width = null, height = null, duration = null;
      let isSticker = false, isVoice = false, isVideo = false, isAudio = false;
      for (const a of doc.attributes || []) {
        const acn = a.className || "";
        if (acn === "DocumentAttributeFilename") fileName = a.fileName || fileName;
        else if (acn === "DocumentAttributeSticker") isSticker = true;
        else if (acn === "DocumentAttributeVideo") { isVideo = true;
          duration = a.duration != null ? Number(a.duration) : duration; width = a.w || width; height = a.h || height; }
        else if (acn === "DocumentAttributeAudio") { isAudio = true; isVoice = !!a.voice;
          duration = a.duration != null ? Number(a.duration) : duration; }
        else if (acn === "DocumentAttributeImageSize") { width = a.w || width; height = a.h || height; }
      }
      if (mime === "image/webp") isSticker = true;
      if (mime && mime.startsWith("video/")) isVideo = true;
      if (mime && mime.startsWith("audio/")) isAudio = true;
      const type = isSticker ? "sticker" : isVoice ? "voice" : isVideo ? "video" : isAudio ? "audio" : "file";
      return { type, file_name: fileName, size: doc.size != null ? Number(doc.size) : null,
               mime, width, height, duration, thumb_base64: thumbBase64(doc.thumbs) };
    }
    return { type: "other", file_name: null, size: null, mime: null,
             width: null, height: null, duration: null, thumb_base64: null };
  }
  const MEDIA_LABEL = { photo: "[图片]", video: "[视频]", voice: "[语音]", audio: "[音频]",
                        sticker: "[贴纸]", file: "[文件]", media: "[媒体]" };
  const mediaType = (m) => { const i = mediaInfo(m); return i ? (i.type === "other" ? "media" : i.type) : null; };
  const dialogName = (d) => d.name || d.title ||
    [d.entity && d.entity.firstName, d.entity && d.entity.lastName].filter(Boolean).join(" ") ||
    (d.entity && d.entity.username) || String(d.id);
  const isMuted = (d) => { const ns = d.dialog && d.dialog.notifySettings;
    return !!(ns && (ns.silent || (ns.muteUntil && ns.muteUntil * 1000 > Date.now()))); };
  const isOnline = (e) => !!(e && e.status && e.status.className === "UserStatusOnline" &&
    (!e.status.expires || e.status.expires * 1000 > Date.now()));
  function entityDisplayName(e) {
    if (!e) return "";
    return [e.firstName, e.lastName].filter(Boolean).join(" ") || e.title || e.username || "";
  }
  // Telegram Premium + emoji status (official star next to the name).
  // User.premium is the flag; emojiStatus.documentId is the custom
  // emoji the user picked as status (channels carry it too).
  function premiumInfo(entity) {
    if (!entity) return { premium: false, emoji_status_id: null };
    const st = entity.emojiStatus;
    const docId = st && st.documentId != null ? String(st.documentId) : null;
    return { premium: !!entity.premium,
      emoji_status_id: docId && docId !== "0" ? docId : null };
  }
  // Sticker / custom-emoji documents seen via the sticker panel,
  // keyed per account so thumbs and sends can resolve by document id
  // alone (file references stay server-side). In-memory only.
  const stickerDocCache = new Map(); // `${userId}:${accountId}:${docId}` -> {doc, at}
  const stickerThumbCache = new Map(); // same key -> {buf, mime, at}
  function rememberStickerDoc(p, doc) {
    if (!doc || doc.id == null) return;
    stickerDocCache.set(`${p.user_id}:${p.id}:${String(doc.id)}`,
      { doc, at: Date.now() });
    if (stickerDocCache.size > 6000) {
      const cutoff = Date.now() - 3600e3;
      for (const [k, v] of stickerDocCache)
        if (v.at < cutoff || stickerDocCache.size > 6000) stickerDocCache.delete(k);
    }
  }
  function cachedStickerDoc(p, docId) {
    const hit = stickerDocCache.get(`${p.user_id}:${p.id}:${String(docId)}`);
    return hit ? hit.doc : null;
  }
  function serializeStickerDoc(p, doc) {
    if (!doc || doc.id == null) return null;
    rememberStickerDoc(p, doc);
    let alt = "", width = null, height = null, customEmoji = false;
    for (const a of doc.attributes || []) {
      const acn = a.className || "";
      if (acn === "DocumentAttributeSticker") alt = a.alt || alt;
      else if (acn === "DocumentAttributeCustomEmoji") {
        alt = a.alt || alt; customEmoji = true;
      } else if (acn === "DocumentAttributeImageSize") {
        width = a.w || width; height = a.h || height;
      } else if (acn === "DocumentAttributeVideo") {
        width = a.w || width; height = a.h || height;
      }
    }
    return { id: String(doc.id),
      access_hash: doc.accessHash != null ? String(doc.accessHash) : null,
      file_reference: doc.fileReference && doc.fileReference.length
        ? Buffer.from(doc.fileReference).toString("base64") : null,
      mime: doc.mimeType || null, alt, custom_emoji: customEmoji,
      width, height, size: doc.size != null ? Number(doc.size) : null,
      thumb_base64: thumbBase64(doc.thumbs) };
  }
  function peerMarkedId(peer) {
    if (!peer) return null;
    if (peer.className === "PeerUser") return String(peer.userId);
    if (peer.className === "PeerChat") return "-" + String(peer.chatId);
    if (peer.className === "PeerChannel") return "-100" + String(peer.channelId);
    return null;
  }
  async function resolveEntity(p, chatId) {
    const key = String(chatId);
    const cache = entryFor(p).entityCache;
    if (key === "me" || key === "saved") {
      if (cache.has("me")) return cache.get("me");
      const me = await (await getClientFor(p)).getMe();
      cache.set("me", me);
      if (me && me.id != null) cache.set(String(me.id), me);
      return me;
    }
    if (cache.has(key)) return cache.get(key);
    const c = await getClientFor(p);
    let entity;
    if (/^-?\d+$/.test(key)) {
      try { entity = await c.getEntity(BigInt(key)); } catch { entity = await c.getEntity(key); }
    } else entity = await c.getEntity(key.replace(/^@/, ""));
    cache.set(key, entity);
    return entity;
  }
  function profileStatus(entity) {
    const st = entity && entity.status, cn = st && st.className;
    const kind = cn === "UserStatusOnline" && (!st.expires || st.expires * 1000 > Date.now()) ? "online"
      : cn === "UserStatusOnline" || cn === "UserStatusOffline" ? "offline"
      : cn === "UserStatusRecently" ? "recently" : cn === "UserStatusLastWeek" ? "last_week"
      : cn === "UserStatusLastMonth" ? "last_month" : null;
    return { online: kind === "online", status_kind: kind,
             last_seen: cn === "UserStatusOffline" && st.wasOnline ? st.wasOnline * 1000 : null };
  }
  function serializeUser(p, u) {
    if (!u || u.id == null) return null;
    entryFor(p).entityCache.set(String(u.id), u);
    const self = accountUser(p);
    return { id: String(u.id), name: entityDisplayName(u) || String(u.id),
      username: u.username || null, phone: u.phone || null, bot: !!u.bot,
      verified: !!u.verified, contact: !!u.contact, mutual_contact: !!u.mutualContact,
      ...premiumInfo(u),
      self: !!u.self || !!(self && String(self.id) === String(u.id)),
      access_hash: u.accessHash != null ? String(u.accessHash) : null,
      decor: decor.decorFlagsForTgIds([String(u.id)], { [String(u.id)]: u.username || null },
        { [String(u.id)]: !!u.verified }).get(String(u.id)) || null,
      ...profileStatus(u) };
  }
  function contactError(e, fallback) {
    const msg = (e && (e.errorMessage || e.message)) || fallback;
    if (/USERNAME_NOT_OCCUPIED|USERNAME_INVALID/.test(msg)) return httpErr("找不到这个用户名");
    if (/PHONE_NOT_OCCUPIED|PHONE_NUMBER_INVALID/.test(msg))
      return httpErr("这个手机号没有注册 Telegram，或号码格式不对（需带国家区号）");
    if (/FLOOD_WAIT/.test(msg)) return httpErr("操作太频繁，请稍后再试");
    if (/PRIVACY|USER_PRIVACY_RESTRICTED/.test(msg)) return httpErr("对方的隐私设置不允许这样查找/添加");
    return httpErr(`${fallback}：${msg}`);
  }
  function meError(e, fallback) {
    const msg = (e && (e.errorMessage || e.message)) || fallback;
    if (/USERNAME_OCCUPIED|USERNAME_PURCHASE_AVAILABLE/.test(msg)) return httpErr("这个用户名已被占用");
    if (/USERNAME_INVALID/.test(msg)) return httpErr("用户名不合法：5-32 位字母、数字或下划线，且以字母开头");
    if (/FLOOD_WAIT/.test(msg)) return httpErr("操作太频繁，请稍后再试");
    if (/ABOUT_TOO_LONG/.test(msg)) return httpErr("简介太长，最多 70 个字");
    if (/FIRSTNAME_INVALID/.test(msg)) return httpErr("名字不合法");
    return httpErr(`${fallback}：${msg}`);
  }

  // ---------------------------------------------------------- per-user media cache
  const userCacheDir = (userId, kind) =>
    path.join(dataDir, "users", String(userId), "cache", kind);
  function ensureCacheDirs(userId) {
    fs.mkdirSync(userCacheDir(userId, "avatars"), { recursive: true });
    fs.mkdirSync(userCacheDir(userId, "media"), { recursive: true });
  }
  function listCacheDir(dir) {
    let names = []; try { names = fs.readdirSync(dir); } catch { return []; }
    const out = [];
    for (const name of names) {
      const file = path.join(dir, name);
      try { const st = fs.statSync(file);
        if (st.isFile()) out.push({ name, file, size: st.size, mtime: st.mtimeMs, atime: st.atimeMs }); } catch {}
    }
    return out;
  }
  function cacheSettings(userId) {
    const profile = ensureProfile(userId);
    return { limit_mb: profile.cache_limit_mb || 500,
             avatar_ttl_days: AVATAR_TTL_DAYS, media_ttl_days: MEDIA_TTL_DAYS };
  }
  function cacheStats(userId) {
    ensureCacheDirs(userId);
    const sum = (list) => ({ count: list.length, bytes: list.reduce((n, f) => n + f.size, 0) });
    const avatars = sum(listCacheDir(userCacheDir(userId, "avatars")));
    const media = sum(listCacheDir(userCacheDir(userId, "media")));
    const settings = cacheSettings(userId);
    return { avatars, media, total_bytes: avatars.bytes + media.bytes,
             limit_bytes: settings.limit_mb * 1024 * 1024, settings };
  }
  function enforceCache(userId) {
    try {
      ensureCacheDirs(userId);
      const s = cacheSettings(userId), now = Date.now();
      const groups = [
        { files: listCacheDir(userCacheDir(userId, "avatars")), ttlMs: s.avatar_ttl_days * 86400e3 },
        { files: listCacheDir(userCacheDir(userId, "media")), ttlMs: s.media_ttl_days * 86400e3 },
      ];
      const alive = [];
      for (const g of groups) for (const f of g.files) {
        if (now - f.mtime > g.ttlMs) { try { fs.unlinkSync(f.file); } catch {} }
        else alive.push(f);
      }
      let total = alive.reduce((n, f) => n + f.size, 0);
      const limit = s.limit_mb * 1024 * 1024;
      if (total > limit) {
        alive.sort((a, b) => Math.min(a.atime, a.mtime) - Math.min(b.atime, b.mtime));
        for (const f of alive) {
          if (total <= limit) break;
          try { fs.unlinkSync(f.file); total -= f.size; } catch {}
        }
      }
    } catch {}
  }
  const safeCacheKey = (id) => String(id).replace(/[^A-Za-z0-9_-]/g, "_");
  function cacheFresh(file, ttlDays) {
    try { const st = fs.statSync(file);
      return st.isFile() && st.size > 0 && Date.now() - st.mtimeMs <= ttlDays * 86400e3; } catch { return false; }
  }
  function serveFile(res, file, mime, downloadName) {
    try { const st = fs.statSync(file); fs.utimesSync(file, new Date(), st.mtime); } catch {}
    res.writeHead(200, { "Content-Type": mime || "application/octet-stream",
      "Cache-Control": "private, max-age=86400",
      ...(downloadName ? { "Content-Disposition":
        `attachment; filename*=UTF-8''${encodeURIComponent(downloadName)}` } : {}) });
    fs.createReadStream(file).pipe(res);
  }

  // ---------------------------------------------------------- scheduled sends (DB)
  let scheduledRunning = false;
  function publicScheduled(user, it) {
    const p = accountOwned(user.id, it.account_id);
    return { id: it.id, account_id: it.account_id, profile_id: it.account_id,
      account_name: p ? displayName(p) : it.chat_name, profile_name: p ? displayName(p) : it.chat_name,
      chat_id: it.chat_id, chat_name: it.chat_name, text: it.text, send_at: it.send_at,
      repeat: it.repeat, status: it.status, error: it.error,
      created_at: it.created_at, last_sent_at: it.last_sent_at };
  }
  let scheduledResetDone = false;
  async function processScheduled() {
    if (scheduledRunning) return;
    // Owner-only patrol: each node sends scheduled messages only for
    // accounts it owns, so a session is never connected from two
    // nodes (AUTH_KEY_DUPLICATED). When an owner dies, the takeover
    // sweep migrates ownership and the survivor's patrol sends them.
    scheduledRunning = true;
    try {
      if (!scheduledResetDone) {
        scheduledResetDone = true;
        // Crash leftovers: reset only OUR accounts' 'sending' rows, so
        // a booting node cannot reset another node's in-flight sends.
        try { db.run(`UPDATE scheduled_messages SET status = 'pending'
          WHERE status = 'sending' AND account_id IN
            (SELECT id FROM tg_accounts WHERE owner_node_id IS NULL OR owner_node_id = ?)`,
          [ownerNodeId()]); } catch {}
      }
      const mine = ownerNodeId();
      const due = db.query(`SELECT s.* FROM scheduled_messages s
            JOIN tg_accounts a ON a.id = s.account_id
            WHERE s.status = 'pending' AND s.send_at <= ?
              AND (a.owner_node_id IS NULL OR a.owner_node_id = ?)
            ORDER BY s.send_at`, [new Date().toISOString(), mine]);
      for (const it of due) {
        db.run("UPDATE scheduled_messages SET status = 'sending' WHERE id = ? AND status = 'pending'", [it.id]);
        try {
          const p = accountOwned(it.user_id, it.account_id);
          if (!p) throw new Error("创建时的账号已被删除");
          const work = (async () => {
            const c = await requireAuthorizedClient(p);
            const entity = await resolveEntity(p, it.chat_id);
            await c.sendMessage(entity, { message: it.text });
          })();
          await Promise.race([work, new Promise((_, reject) =>
            setTimeout(() => reject(new Error("发送超时")), 30000))]);
          if (it.repeat === "none") {
            db.run("UPDATE scheduled_messages SET status = 'sent', error = NULL, last_sent_at = ? WHERE id = ?",
              [new Date().toISOString(), it.id]);
          } else {
            const step = it.repeat === "daily" ? 24 * 3600e3 : 7 * 24 * 3600e3;
            let next = Date.parse(it.send_at) + step;
            while (next <= Date.now()) next += step;
            db.run(`UPDATE scheduled_messages SET status = 'pending', error = NULL,
                    last_sent_at = ?, send_at = ? WHERE id = ?`,
              [new Date().toISOString(), new Date(next).toISOString(), it.id]);
          }
        } catch (e) {
          db.run("UPDATE scheduled_messages SET status = 'failed', error = ? WHERE id = ?",
            [e.errorMessage || e.message || String(e), it.id]);
        }
      }
    } catch {} finally { scheduledRunning = false; }
  }
  const scheduledTimer = setInterval(processScheduled, Number(process.env.SCHEDULED_CHECK_MS) || 25000);
  if (scheduledTimer.unref) scheduledTimer.unref();

  // ---------------------------------------------------------- HTTP routes
  // Returns true when handled. Shapes match the self-use frontend:
  // { ok: true, data } / { ok: false, error }.
  async function handle(req, res, url, user, body) {
    const ok = (data, code = 200) => {
      res.writeHead(code, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ ok: true, data }));
      return true;
    };
    const fail = (err, code) => {
      res.writeHead(code || err.status || 400, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ ok: false, error: err.errorMessage || err.message || String(err) }));
      return true;
    };
    const m = req.method, path_ = url.pathname;
    const acctRaw = rawAccountId(url, body);
    // Owner-node proxy: TG-session APIs must execute on the node that
    // owns the account's session. Connecting here instead would hold
    // the same MTProto auth key from two IPs and Telegram would kill
    // it (AUTH_KEY_DUPLICATED). The front door may land a user on any
    // node (latency pinning), so forward to the owner transparently.
    // /api/codes is deliberately NOT proxied: it spans all accounts,
    // so it merges per-owner entries instead (see remoteCodes).
    const PROXY_PATHS = new Set(["/api/status", "/api/overview", "/api/accounts",
      "/api/dialogs", "/api/contacts", "/api/contacts/add",
      "/api/search_user", "/api/resolve_add", "/api/messages", "/api/search", "/api/send",
      "/api/send_file", "/api/read", "/api/delete", "/api/dialog/pin",
      "/api/dialog/delete", "/api/dialog/mute", "/api/dialog/leave",
      "/api/profile", "/api/me/update",
      "/api/me/username", "/api/me/avatar", "/api/avatar", "/api/media",
      "/api/resolve_peer", "/api/join_channel", "/api/forward_saved",
      "/api/auth/logout", "/api/auth/kick_others", "/api/auth/send_code",
      "/api/auth/sign_in", "/api/events", "/api/stickers",
      "/api/stickers/set", "/api/send_sticker", "/api/sticker_thumb",
      "/api/emoji_status", "/api/me/emoji_status",
      "/api/me/emoji_status_options", "/api/presence"]);
    const proxyTargetNode = () => {
      const mine = ownerNodeId();
      if (mine == null || !nodes || req.headers["x-gram-proxied"]) return null;
      const acctPath = path_.match(/^\/api\/accounts\/(\d+)(\/(activate|devices(\/kick)?))?$/);
      const isProxyPath = PROXY_PATHS.has(path_) ||
        (acctPath && (acctPath[2] || m === "DELETE"));
      if (!isProxyPath) return null;
      let target = null;
      if (path_ === "/api/auth/send_code" && body &&
          body.node_id != null && body.node_id !== "")
        target = Number(body.node_id);
      else {
        const wanted = acctPath ? acctPath[1] : acctRaw;
        const acct = wanted ? accountOwned(user.id, wanted)
          : resolveAccount(user, null);
        if (acct && acct.owner_node_id != null) target = Number(acct.owner_node_id);
      }
      return target != null && target !== Number(mine) ? target : null;
    };
    // Validate an explicit login node pick locally first (VIP group
    // gate / offline rejection) so a bad pick errors here instead of
    // being proxied to a node the caller may not use.
    if (path_ === "/api/auth/send_code" && body &&
        body.node_id != null && body.node_id !== "" &&
        !req.headers["x-gram-proxied"]) {
      try { resolveNodeChoice(user.id, body.node_id); }
      catch (e) { return fail(e); }
    }
    // Replica is refreshed only every 30 min: an account row just
    // created on another node (e.g. send_code proxied to the picked
    // node) is invisible here, so owner lookup misses and sign_in
    // would 404 账号不存在 instead of proxying to the owner. On a
    // miss, pull a fresh snapshot once (throttled) and re-check.
    if (acctRaw && !accountOwned(user.id, acctRaw) &&
        Date.now() - lastMissRefreshAt > 60000) {
      lastMissRefreshAt = Date.now();
      await db.refresh().catch(() => {});
    }
    const targetNode = proxyTargetNode();
    if (targetNode != null) {
      const row = nodes.nodeById ? nodes.nodeById(targetNode) : null;
      const address = targetNode === 0
        ? (nodes.mainNodeInfo ? nodes.mainNodeInfo().address : "")
        : (row && row.address) || "";
      if (!address) return fail(httpErr("账号所在节点暂时不可用", 503));
      try {
        const upstream = await fetch(
          address.replace(/\/$/, "") + path_ + url.search, {
            method: m,
            headers: { "Content-Type": "application/json",
              ...(process.env.NODE_API_KEY
                ? { "X-Node-Key": process.env.NODE_API_KEY } : {}),
              Cookie: req.headers.cookie || "",
              "User-Agent": req.headers["user-agent"] || "",
              "X-Gram-Proxied": String(ownerNodeId()) },
            body: ["POST", "PATCH", "PUT", "DELETE"].includes(m)
              ? JSON.stringify(body || {}) : undefined,
            signal: AbortSignal.timeout(path_ === "/api/events" ? 3600000 : 60000),
          });
        const headers = { "Content-Type":
          upstream.headers.get("content-type") || "application/json; charset=utf-8" };
        const setCookie = upstream.headers.get("set-cookie");
        if (setCookie) headers["Set-Cookie"] = setCookie;
        res.writeHead(upstream.status, headers);
        if (path_ === "/api/events" && upstream.body) {
          const reader = upstream.body.getReader();
          req.on("close", () => reader.cancel().catch(() => {}));
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            res.write(Buffer.from(value));
          }
          res.end();
        } else {
          res.end(Buffer.from(await upstream.arrayBuffer()));
        }
        return true;
      } catch (e) {
        console.error(`owner proxy failed path=${path_} target_node=${targetNode}: ${e && e.message}`);
        if (!res.headersSent)
          return fail(httpErr("账号所在节点暂时不可用，请稍后重试", 503));
        try { res.end(); } catch {}
        return true;
      }
    }
    try {
      // ----- status / overview / events
      if (m === "GET" && path_ === "/api/status") {
        kickOffline(user.id);
        const p = resolveAccount(user, acctRaw);
        const cred = p ? credFor(p) : null;
        const profile = ensureProfile(user.id);
        const active = profile.active_account_id ? accountOwned(user.id, profile.active_account_id) : null;
        const perms = platform ? platform.permissionsFor(user.id) : null;
        const poolReady = platform ? platform.poolEnabledCount() > 0 : credsOf(user.id).length > 0;
        const accountViews = await overviewListMerged(req, user);
        const base = { version, configured: poolReady || !!cred,
          has_apis: poolReady, has_accounts: accountsOf(user.id).length > 0,
          has_profiles: accountsOf(user.id).length > 0,
          active_account_id: profile.active_account_id || null,
          active_account_name: active ? displayName(active) : null,
          active_profile_id: profile.active_account_id || null,
          active_profile_name: active ? displayName(active) : null,
          account_id: p ? p.id : null, profile_id: p ? p.id : null,
          accounts: accountViews, profiles: accountViews,
          apis: [],
          platform_user: { id: user.id, username: user.username || "", nickname: user.nickname || "" },
          decor: decor.decorFlagsForUser(user.id),
          quota: perms ? perms.max_tg_accounts : profile.quota,
          ai_enabled: perms ? perms.ai_enabled : !!profile.ai_enabled,
          permissions: perms };
        if (!p) return ok({ ...base, authorized: false, user: null, state: "offline" });
        const u = (hasSession(p) || entryFor(p).client) && hasCred(p)
          ? await currentUserBounded(p) : null;
        return ok({ ...base, authorized: !!u, user: u, state: entryFor(p).state });
      }
      if (m === "POST" && path_ === "/api/presence") {
        const p = requireAccount(user, acctRaw);
        const e = entryFor(p);
        e.presenceUntil = Date.now() + 180000;
        const online = e.state === "online" ? await markOnline(p, e, false) : false;
        return ok({ online, state: e.state });
      }
      if (m === "GET" && path_ === "/api/push/key") {
        return ok({ public_key: VAPID_PUBLIC || null });
      }
      if (m === "POST" && path_ === "/api/push/subscribe") {
        const sub = body && body.subscription;
        if (!sub || !sub.endpoint || !sub.keys) throw httpErr("订阅数据无效");
        db.run(`INSERT INTO push_subscriptions (user_id, endpoint, keys_json, created_at)
                VALUES (?,?,?,?) ON CONFLICT(endpoint) DO UPDATE SET user_id = excluded.user_id, keys_json = excluded.keys_json, created_at = excluded.created_at`,
          [user.id, String(sub.endpoint), JSON.stringify(sub.keys), Date.now()]);
        return ok({ subscribed: true });
      }
      if (m === "POST" && path_ === "/api/push/unsubscribe") {
        if (body && body.endpoint)
          db.run("DELETE FROM push_subscriptions WHERE endpoint = ? AND user_id = ?", [String(body.endpoint), user.id]);
        return ok({ unsubscribed: true });
      }
      if (m === "GET" && path_ === "/api/overview") {
        kickOffline(user.id);
        const profile = ensureProfile(user.id);
        const accountViews = await overviewListMerged(req, user);
        return ok({ accounts: accountViews, profiles: accountViews,
          active_account_id: profile.active_account_id || null,
          active_id: profile.active_account_id || null });
      }
      if (m === "GET" && path_ === "/api/events") {
        res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache",
          Connection: "keep-alive", "X-Accel-Buffering": "no" });
        res.write(`data: ${JSON.stringify({ type: "hello", version })}\n\n`);
        if (!sseClients.has(user.id)) sseClients.set(user.id, new Set());
        sseClients.get(user.id).add(res);
        const heartbeat = setInterval(() => { try { res.write(": ping\n\n"); } catch {} }, 25000);
        if (heartbeat.unref) heartbeat.unref();
        req.on("close", () => { clearInterval(heartbeat); sseClients.get(user.id)?.delete(res); });
        return true;
      }
      if (m === "GET" && path_ === "/api/deleted") {
        if (platform && !platform.permissionsFor(user.id).anti_revoke_enabled)
          return ok({ deleted: [] });
        const p = resolveAccount(user, acctRaw);
        if (!p) return ok({ deleted: [] });
        let chatId = url.searchParams.get("chat_id");
        if (chatId === "me" || chatId === "saved") {
          const u = accountUser(p); chatId = u ? String(u.id) : chatId;
        }
        const rows = db.query(`SELECT * FROM archived_messages WHERE user_id = ? AND account_id = ?
                               AND deleted_at IS NOT NULL AND self_deleted = 0
                               ${chatId ? "AND chat_id = ?" : ""} ORDER BY date`,
          chatId ? [user.id, p.id, chatId] : [user.id, p.id]);
        return ok({ deleted: rows.map((r) => ({ chat_id: r.chat_id, message_id: r.message_id,
          sender_id: r.sender_id, sender_name: r.sender_name, text: r.text,
          media_type: r.media_type, media_size: r.media_size, date: r.date,
          out: !!r.out, deleted_at: r.deleted_at })) });
      }

      // ----- accounts & credentials (frontend shapes)
      if (m === "GET" && path_ === "/api/accounts") {
        kickOffline(user.id);
        return ok({ active_account_id: ensureProfile(user.id).active_account_id || null,
          accounts: await publicAccountsMerged(req, user) });
      }
      if (m === "POST" && path_ === "/api/accounts") {
        checkQuota(user.id);
        const nodeId = resolveNodeChoice(user.id, body && body.node_id);
        const cred = platform ? platform.pickPoolCredential(body && body.pool_id) : null;
        if (!cred) throw httpErr(body && body.pool_id ? "所选分流不可用" : "暂无可用 API 凭证，请联系管理员", 503);
        const r = db.run(`INSERT INTO tg_accounts (user_id, global_api_ref, owner_node_id, owner_server)
                          VALUES (?, ?, ?, ?)`, [user.id, cred.id, nodeId, ownerServerLabel(nodeId)]);
        const p = accountOwned(user.id, r.lastInsertRowid);
        if (!ensureProfile(user.id).active_account_id) setActive(user.id, p.id);
        return ok({ account: publicAccount(user, p),
          active_account_id: ensureProfile(user.id).active_account_id });
      }
      let mm;
      if ((mm = path_.match(/^\/api\/accounts\/(\d+)\/(activate|rebind|label|node)$/)) && m === "POST") {
        const p = accountOwned(user.id, mm[1]);
        if (!p) throw httpErr("账号不存在", 404);
        if (mm[2] === "activate") {
          setActive(user.id, p.id);
          const u = hasSession(p) && hasCred(p) ? await currentUserBounded(p) : null;
          return ok({ active_account_id: p.id, active_id: p.id, authorized: !!u, user: u,
            state: entryFor(p).state });
        }
        if (mm[2] === "rebind") {
          const cred = platform ? platform.poolById(body && body.pool_id) : null;
          if (!cred || !cred.enabled) throw httpErr("所选分流不可用", 400);
          await disconnectAccount(p).catch(() => {});
          db.run("UPDATE tg_accounts SET global_api_ref = ? WHERE id = ? AND user_id = ?",
            [cred.id, p.id, user.id]);
          const fresh = freshAccount(p);
          if (hasSession(fresh) && (fresh.owner_node_id == null ||
              fresh.owner_node_id === ownerNodeId()))
            connectAccount(fresh).catch(() => {});
          return ok({ account: publicAccount(user, fresh) });
        }
        if (mm[2] === "node") {
          // Switch which node holds this account's live connection.
          // Explicit pick validated (online + VIP group gate); auto
          // (node_id null) = least-loaded usable carrier, never a VIP
          // node the group cannot use. Old owner drops the session via
          // syncOwnership (<=30s); if WE hold it and it moves away we
          // disconnect now; if it moves to us we connect now.
          const target = (body && body.node_id != null && body.node_id !== "")
            ? resolveNodeChoice(user.id, body.node_id)
            : (nodes && nodes.pickAutoNode(groupIdOf(user.id)) || {}).id;
          if (target == null) throw httpErr("暂无可用节点，请联系管理员", 503);
          db.run(`UPDATE tg_accounts SET owner_node_id = ?, owner_server = ?,
                  heartbeat_at = datetime('now') WHERE id = ? AND user_id = ?`,
            [target, ownerServerLabel(target), p.id, user.id]);
          const fresh = freshAccount(p);
          const e = entryFor(fresh);
          if (target !== ownerNodeId()) {
            e.ownedHere = false;
            if (e.client || e.connecting) await disconnectAccount(fresh).catch(() => {});
          } else if (hasSession(fresh) && hasCred(fresh)) {
            e.ownedHere = true;
            connectAccount(fresh).catch(() => {});
          }
          return ok({ account: publicAccount(user, fresh) });
        }
        // label: nickname layer was removed in self-use v2.2; accept as no-op view
        return ok({ account: publicAccount(user, p) });
      }
      if ((mm = path_.match(/^\/api\/accounts\/(\d+)$/)) && m === "DELETE") {
        const p = accountOwned(user.id, mm[1]);
        if (!p) throw httpErr("账号不存在", 404);
        await logoutSession(p);
        await onAccountDeleted(user.id, p.id);
        // 退出账号删其备份: exclusion + scrub latest snapshot, so
        // cloud backup history can never resurrect this account.
        if (onAccountRemoved) {
          try { onAccountRemoved(user.id, p.id); } catch {}
        }
        db.run("DELETE FROM tg_accounts WHERE id = ? AND user_id = ?", [p.id, user.id]);
        const profile = ensureProfile(user.id);
        if (profile.active_account_id === p.id) {
          const rest = accountsOf(user.id);
          setActive(user.id, rest.length ? rest[0].id : null);
        }
        return ok({ deleted: true, active_account_id: ensureProfile(user.id).active_account_id || null });
      }
      if (path_ === "/api/apis" || path_.startsWith("/api/apis/") || path_ === "/api/config")
        throw httpErr("API 凭证由管理员统一管理", 403);

      if (m === "GET" && path_ === "/api/lines") {
        const lines = platform ? platform.poolList().filter((c) => c.enabled)
          .map((c) => ({ id: c.id, name: c.name, status: c.status })) : [];
        return ok({ lines });
      }
      // Online nodes for 节点选择 (login page / account management).
      // VIP nodes the caller's group cannot use are included with
      // allowed=false (UI greys them with a VIP badge); picking one is
      // rejected server-side in resolveNodeChoice.
      if (m === "GET" && path_ === "/api/nodes") {
        // VIP allowed_group_ids / group changes made in admin on
        // another node must show promptly, not after 30-min refresh.
        if (Date.now() - lastNodesRefreshAt > 60000) {
          lastNodesRefreshAt = Date.now();
          await db.refresh().catch(() => {});
        }
        return ok({ nodes: nodes ? nodes.selectableNodes(groupIdOf(user.id)) : [],
          self_node_id: ownerNodeId() });
      }
      // ----- Telegram binding: send_code / sign_in / logout / kick
      if (m === "POST" && path_ === "/api/auth/send_code") {
        const phone = String((body && body.phone) || "").trim();
        if (!phone) throw httpErr("请输入手机号（带国家区号，如 +86…）");
        if (!/^\+?[\d\s-]{7,20}$/.test(phone) || phone.replace(/\D/g, "").length < 7 ||
            phone.replace(/\D/g, "").length > 15)
          throw httpErr("手机号格式不对（需带国家区号，如 +86…）");
        // Node pick (节点选择): explicit node_id validated now (online
        // + VIP group gate) so a rejected pick creates nothing; auto
        // (null) resolves at creation time. The chosen node becomes
        // the account's owner — the node holding its live connection.
        const explicitNode = body && body.node_id != null && body.node_id !== ""
          ? resolveNodeChoice(user.id, body.node_id) : null;
        let p = null;
        let createdHere = false;
        const wantedId = body && (body.account_id || body.profile_id);
        if (wantedId) {
          p = accountOwned(user.id, wantedId);
          if (!p) throw httpErr("账号不存在", 404);
        } else {
          const digits = phone.replace(/\D/g, "");
          const samePhone = accountsOf(user.id).filter((a) =>
            String(a.phone || "").replace(/\D/g, "") === digits);
          p = samePhone.find((a) =>
            entryFor(a).state !== "online" && !hasSession(a)) || samePhone[0] || null;
          if (!p) {
            checkQuota(user.id);
            const cred = platform ? platform.pickPoolCredential(body && body.pool_id) : null;
            if (!cred) throw httpErr(body && body.pool_id ? "所选分流不可用" : "暂无可用 API 凭证，请联系管理员", 503);
            const nodeId = explicitNode != null ? explicitNode
              : resolveNodeChoice(user.id, null);
            const r = db.run(`INSERT INTO tg_accounts (user_id, global_api_ref, phone, owner_node_id, owner_server)
                              VALUES (?, ?, ?, ?, ?)`,
              [user.id, cred.id, digits, nodeId, ownerServerLabel(nodeId)]);
            p = accountOwned(user.id, r.lastInsertRowid);
            createdHere = true;
            if (!ensureProfile(user.id).active_account_id) setActive(user.id, p.id);
          }
        }
        if (explicitNode != null && p.owner_node_id !== explicitNode) {
          // Re-login of an existing row with a node pick = switch node.
          db.run(`UPDATE tg_accounts SET owner_node_id = ?, owner_server = ?,
                  heartbeat_at = datetime('now') WHERE id = ? AND user_id = ?`,
            [explicitNode, ownerServerLabel(explicitNode), p.id, user.id]);
          p = freshAccount(p);
        } else if (p.owner_node_id == null) {
          const nodeId = resolveNodeChoice(user.id, null);
          db.run(`UPDATE tg_accounts SET owner_node_id = ?, owner_server = ?
                  WHERE id = ? AND user_id = ?`,
            [nodeId, ownerServerLabel(nodeId), p.id, user.id]);
          p = freshAccount(p);
        }
        if (!hasCred(p)) { assignPoolCredential(p); p = freshAccount(p); }
        else if (!createdHere && body && body.pool_id &&
                 Number(body.pool_id) !== Number(p.global_api_ref) &&
                 entryFor(p).state !== "online") {
          // Explicit 分流 pick on a re-login must actually switch the
          // credential; silently keeping the old (possibly invalid)
          // one makes the gear picker a no-op exactly when the user
          // is trying to route around a bad credential.
          const cred = platform ? platform.pickPoolCredential(body.pool_id) : null;
          if (!cred) throw httpErr("所选分流不可用", 503);
          db.run("UPDATE tg_accounts SET global_api_ref = ? WHERE id = ? AND user_id = ?",
            [cred.id, p.id, user.id]);
          p = freshAccount(p);
        }
        if (!p.phone) {
          db.run("UPDATE tg_accounts SET phone = ? WHERE id = ? AND user_id = ?",
            [phone.replace(/\D/g, ""), p.id, user.id]);
          p = freshAccount(p);
        }
        try {
          const work = (async () => {
            const c = await getClientFor(p, { allowForeign: true, loginFlow: true });
            return c.sendCode(configFor(p), phone);
          })();
          const r = await Promise.race([work,
            new Promise((_, rej) => setTimeout(
              () => rej(httpErr("发送验证码超时，请稍后重试", 504)), 30000))]);
          entryFor(p).authState = { phone, phoneCodeHash: r.phoneCodeHash, at: Date.now() };
          entryFor(p).last_error = null;
          return ok({ sent: true, isCodeViaApp: !!r.isCodeViaApp, account_id: p.id });
        } catch (err) {
          // A failed send must not leave a phantom account behind: the
          // row is created before Telegram confirms anything, so on
          // failure (e.g. API_ID_INVALID from a bad pool credential)
          // a brand-new row would sit in the account list looking
          // like a logged-in account and eating quota. Delete rows
          // created by this request; keep pre-existing rows (re-login
          // target) but mark them unauthorized with the error.
          const raw = err.errorMessage || err.message || String(err);
          console.error(`send_code failed account=${p.id} owner_node=${p.owner_node_id} self_node=${ownerNodeId()} cred=${p.global_api_ref || ""} created=${createdHere}: ${raw}`);
          const e = entryFor(p);
          e.authState = null;
          e.last_error = raw;
          await disconnectAccount(p).catch(() => {});
          const fresh = freshAccount(p);
          if (createdHere && !hasSession(fresh) && !fresh.tg_user_id) {
            await onAccountDeleted(user.id, p.id).catch(() => {});
            if (onAccountRemoved) {
              try { onAccountRemoved(user.id, p.id); } catch {}
            }
            db.run("DELETE FROM tg_accounts WHERE id = ? AND user_id = ?",
              [p.id, user.id]);
            const profile = ensureProfile(user.id);
            if (profile.active_account_id === p.id) {
              const rest = accountsOf(user.id);
              setActive(user.id, rest.length ? rest[0].id : null);
            }
          } else {
            setState(p, e, "unauthorized");
          }
          const friendly =
            raw === "API_ID_INVALID" ? "所选分流凭证无效，请换一个分流重试（API_ID_INVALID）"
            : raw === "PHONE_NUMBER_INVALID" ? "手机号无效，请检查国家区号和号码"
            : raw === "PHONE_NUMBER_BANNED" ? "该手机号已被 Telegram 封禁"
            : /^FLOOD_WAIT/.test(raw) ? `发送太频繁，请稍后再试（${raw}）`
            : raw;
          throw httpErr(friendly, err.status || 400);
        }
      }
      if (m === "POST" && path_ === "/api/auth/sign_in") {
        const code = String((body && body.code) || "").trim();
        const password = String((body && body.password) || "");
        const phone = String((body && body.phone) || "").trim();
        const p = requireAccount(user, acctRaw);
        const e = entryFor(p);
        const authState = e.authState;
        const phoneNumber = phone || (authState && authState.phone);
        if (!phoneNumber || !authState || !authState.phoneCodeHash)
          throw httpErr("请先发送验证码");
        if (!code && !password) throw httpErr("请输入验证码");
        const c = await getClientFor(p, { allowForeign: true, loginFlow: true });
        try {
          if (code) await c.invoke(new Api.auth.SignIn(
            { phoneNumber, phoneCodeHash: authState.phoneCodeHash, phoneCode: code }));
        } catch (err) {
          if (err.errorMessage !== "SESSION_PASSWORD_NEEDED") {
            const raw = err.errorMessage || err.message || String(err);
            console.error(`sign_in failed account=${p.id} self_node=${ownerNodeId()}: ${raw}`);
            if (raw === "PHONE_CODE_INVALID")
              throw httpErr("验证码不正确，请用最新一条验证码，或重新发送（PHONE_CODE_INVALID）", 400);
            if (raw === "PHONE_CODE_EXPIRED") {
              e.authState = null;
              throw httpErr("验证码已过期，请重新发送（PHONE_CODE_EXPIRED）", 400);
            }
            throw err;
          }
          if (!password) return ok({ passwordNeeded: true });
        }
        if (password && !(await c.isUserAuthorized())) {
          await c.signInWithPassword(configFor(p),
            { password: async () => password, onError: (err) => { throw err; } });
        }
        setState(p, e, "online");
        e.user = userInfo(await c.getMe());
        rememberUser(p, e.user);
        setActive(user.id, p.id);
        e.last_error = null; e.retries = 0;
        saveSession(p);
        e.authState = null;
        const signedUser = e.user;
        const fresh = freshAccount(p);
        if (fresh.owner_node_id != null && ownerNodeId() != null &&
            fresh.owner_node_id !== ownerNodeId()) {
          // Picked node is not the serving node: session is saved, drop
          // our connection so the owner node holds it (syncOwnership
          // there connects within ~30s).
          e.ownedHere = false;
          disconnectAccount(fresh).catch(() => {});
        } else {
          e.ownedHere = true;
          refreshUnread(p, e);
        }
        return ok({ authorized: true, user: signedUser, account_id: p.id,
          node_id: fresh.owner_node_id ?? null });
      }
      if (m === "POST" && path_ === "/api/auth/logout") {
        const p = resolveAccount(user, acctRaw);
        if (p) {
          const e = entryFor(p);
          await logoutSession(p);
          await disconnectAccount(p);
          db.run("UPDATE tg_accounts SET session_cipher = '' WHERE id = ? AND user_id = ?", [p.id, user.id]);
          setState(p, e, "unauthorized");
          e.unread_total = 0;
        }
        return ok({ authorized: false });
      }
      if (m === "POST" && path_ === "/api/auth/kick_others") {
        const p = requireAccount(user, acctRaw);
        const c = await getClientFor(p);
        if (!(await c.isUserAuthorized())) throw httpErr("尚未登录 Telegram，无法踢出其他登录");
        await c.invoke(new Api.auth.ResetAuthorizations());
        return ok({ kicked: true });
      }
      // ----- logged-in devices (account.GetAuthorizations)
      if ((mm = path_.match(/^\/api\/accounts\/(\d+)\/devices(\/kick)?$/)) &&
          ((m === "GET" && !mm[2]) || (m === "POST" && mm[2]))) {
        const p = accountOwned(user.id, mm[1]);
        if (!p) throw httpErr("账号不存在", 404);
        if (!hasSession(p)) throw httpErr("该账号尚未登录 Telegram，无法查看登录设备");
        const c = await requireAuthorizedClient(p).catch((e) => {
          throw httpErr("该账号当前离线，无法查看登录设备" +
            (e && e.message ? `（${e.message}）` : ""), 503);
        });
        const auths = (await c.invoke(new Api.account.GetAuthorizations())).authorizations || [];
        const isCurrent = (a) => !!a.current || String(a.hash) === "0";
        if (!mm[2]) {
          const devices = auths.map((a) => ({
            hash: String(a.hash),
            device_model: a.deviceModel || "",
            platform: a.platform || "",
            system_version: a.systemVersion || "",
            app_name: a.appName || "",
            app_version: a.appVersion || "",
            official_app: !!a.officialApp,
            ip: a.ip || "",
            country: a.country || "",
            region: a.region || "",
            date_created: a.dateCreated ? a.dateCreated * 1000 : null,
            date_active: a.dateActive ? a.dateActive * 1000 : null,
            current: isCurrent(a),
          })).sort((x, y) => (y.current - x.current) ||
            (y.date_active || 0) - (x.date_active || 0));
          return ok({ devices });
        }
        const hashRaw = body && body.hash != null ? String(body.hash).trim() : "";
        if (!/^-?\d+$/.test(hashRaw)) throw httpErr("缺少设备标识");
        const target = auths.find((a) => String(a.hash) === hashRaw);
        if (!target) throw httpErr("该设备不存在或已下线，请刷新列表", 404);
        if (isCurrent(target)) throw httpErr("这是当前设备，不能踢掉；要下线请用「退出账号」");
        await c.invoke(new Api.account.ResetAuthorization({ hash: BigInt(hashRaw) }));
        return ok({ kicked: true });
      }
      if (m === "GET" && path_ === "/api/codes") {
        // Accounts split across nodes: read ours here, fetch foreign
        // accounts' entries from their owner nodes in parallel, merge
        // in account order. Foreign sessions are never connected here.
        const remotePromise = remoteCodes(req, user);
        const results = await Promise.all(accountsOf(user.id).map(async (p) => {
          const entry = { account_id: p.id, account_name: displayName(p), profile_id: p.id,
            profile_name: displayName(p), authorized: false, user: accountUser(p),
            phone: accountPhone(p), error: null, messages: [] };
          if (isForeign(p)) { entry.error = "账号所在节点暂时不可用"; return entry; }
          if (!hasSession(p) || !hasCred(p)) { entry.error = "未登录，无验证码记录"; return entry; }
          try {
            const work = (async () => {
              const e = await connectAccount(p);
              if (e.state !== "online" || !e.client)
                throw httpErr(e.state === "unauthorized" ? "登录态已失效，请重新登录"
                  : e.last_error || "连接失败");
              entry.authorized = true; entry.user = e.user;
              let entity;
              try { entity = await e.client.getEntity(777000); }
              catch { entity = await e.client.getEntity("Telegram"); }
              const msgs = await e.client.getMessages(entity, { limit: 5 });
              entry.messages = msgs.map((x) => ({ id: x.id, text: x.message || "",
                date: x.date ? x.date * 1000 : null }));
            })();
            await Promise.race([work, new Promise((_, reject) =>
              setTimeout(() => reject(new Error("读取超时")), 15000))]);
          } catch (e) { entry.error = e.errorMessage || e.message || String(e); }
          return entry;
        }));
        const remote = await remotePromise;
        for (const entry of results) {
          const r = remote.get(entry.account_id);
          if (!r) continue;
          entry.authorized = !!r.authorized;
          entry.user = r.user || entry.user;
          entry.error = r.error || null;
          entry.messages = Array.isArray(r.messages) ? r.messages : [];
        }
        return ok({ codes: results });
      }

      // ----- chats
      if (m === "GET" && path_ === "/api/dialogs") {
        const p = requireAccount(user, acctRaw);
        const limit = Math.min(Number(url.searchParams.get("limit")) || 100, 200);
        const c = await requireAuthorizedClient(p);
        const dialogs = await c.getDialogs({ limit });
        let selfId = accountUser(p) ? String(accountUser(p).id) : null;
        if (!selfId) { try { selfId = String((await c.getMe()).id); } catch {} }
        entryFor(p).mutedChats = new Set(dialogs.filter(isMuted).map((d) => String(d.id)));
        entryFor(p).unread_total = dialogs.reduce((n, d) =>
          n + (!isMuted(d) && String(d.id) !== selfId && (d.unreadCount || 0) > 0 ? 1 : 0), 0);
        const list = dialogs.map((d) => {
          const id = String(d.id);
          if (d.entity) entryFor(p).entityCache.set(id, d.entity);
          const msg = d.message;
          const preview = !msg || msg.className === "MessageEmpty" ? ""
            : (msg.message && msg.message.trim() ? msg.message : "") ||
              MEDIA_LABEL[mediaType(msg)] || "";
          return { id, name: dialogName(d),
            type: d.isUser ? "user" : d.isChannel ? "channel" : "group",
            unread: d.unreadCount || 0, muted: isMuted(d), pinned: !!d.pinned,
            online: isOnline(d.entity), ...premiumInfo(d.entity),
            lastMessage: preview,
            lastMessageOut: !!(preview && msg && msg.out),
            lastMessageId: msg && msg.id != null ? Number(msg.id) : null,
            readOutboxMaxId: d.dialog && d.dialog.readOutboxMaxId != null ? Number(d.dialog.readOutboxMaxId) : null,
            lastMessageDate: preview && msg && msg.date ? msg.date * 1000 : null };
        });
        // Decorations: user dialogs whose TG id belongs to a Musegram
        // user carry their effect flags (frame/name/bg) for the list.
        try {
          const unById = {}, verifiedById = {};
          for (const d of dialogs) if (d.entity) {
            if (d.entity.username) unById[String(d.id)] = d.entity.username;
            if (d.entity.verified) verifiedById[String(d.id)] = true;
          }
          const flags = decor.decorFlagsForTgIds(
            list.filter((d) => d.type === "user").map((d) => d.id), unById,
            verifiedById);
          for (const d of list) {
            const f = flags.get(d.id);
            if (f) d.decor = f;
          }
          dialogs.forEach((raw, i) => {
            if (raw.entity && raw.entity.verified && list[i] &&
                !(list[i].decor && list[i].decor.cert))
              list[i].decor = { ...(list[i].decor || {}), cert: "tg" };
          });
        } catch { /* decorations are cosmetic; never break the list */ }
        const selfIdx = selfId ? list.findIndex((d) => d.id === selfId) : -1;
        const selfDialog = selfIdx >= 0 ? list.splice(selfIdx, 1)[0] : null;
        list.unshift({ id: "me", name: "收藏夹", type: "saved", unread: 0, muted: false,
          pinned: true, online: false,
          lastMessage: selfDialog && selfDialog.lastMessage ? selfDialog.lastMessage : "保存给自己的消息",
          lastMessageOut: !!(selfDialog && selfDialog.lastMessage && selfDialog.lastMessageOut),
          lastMessageDate: selfDialog && selfDialog.lastMessage ? selfDialog.lastMessageDate : null });
        return ok({ dialogs: list });
      }
      // ----- ads (chat-list promotion; ad-free groups get none)
      if (m === "GET" && path_ === "/api/ads") {
        if (platform && platform.permissionsFor(user.id).ad_free)
          return ok({ ads: [], ad_free: true });
        const rows = db.query(
          "SELECT * FROM ads WHERE enabled = 1 ORDER BY sort, id");
        return ok({ ad_free: false, ads: rows.map((r) => ({ id: r.id, type: r.type,
          title: r.title, subtitle: r.subtitle, avatar_url: r.avatar_url,
          image_url: r.image_url, link: r.link, show_label: !!r.show_label })) });
      }
      // Resolve a public @username (ad channel link) to a dialog the
      // frontend can openChat() directly; joined=false shows 加入频道.
      if (m === "POST" && path_ === "/api/resolve_peer") {
        const p = requireAccount(user, acctRaw);
        const username = String((body && body.username) || "").replace(/^@/, "").trim();
        if (!/^[A-Za-z0-9_]{3,64}$/.test(username)) throw httpErr("用户名格式不正确");
        const c = await requireAuthorizedClient(p);
        let entity;
        try { entity = await c.getEntity(username); }
        catch (e) { throw contactError(e, "找不到这个频道"); }
        const cn = entity.className;
        const marked = cn === "Channel" ? "-100" + String(entity.id)
          : cn === "Chat" ? "-" + String(entity.id) : String(entity.id);
        entryFor(p).entityCache.set(marked, entity);
        entryFor(p).entityCache.set(username.toLowerCase(), entity);
        const type = cn === "User" ? "user"
          : (entity.broadcast || cn === "Channel" && !entity.megagroup) ? "channel" : "group";
        return ok({ dialog: { id: marked, name: entityDisplayName(entity) || username,
          type, username: entity.username || username, unread: 0, muted: false,
          pinned: false, online: isOnline(entity), ...premiumInfo(entity),
          joined: cn === "User" ? true : entity.left === false,
          decor: entity.verified ? { cert: "tg" } : null,
          lastMessage: "", lastMessageOut: false, lastMessageDate: null } });
      }
      if (m === "POST" && path_ === "/api/join_channel") {
        const p = requireAccount(user, acctRaw);
        const chatId = body && body.chat_id;
        if (!chatId) throw httpErr("缺少 chat_id");
        const c = await requireAuthorizedClient(p);
        const entity = await resolveEntity(p, chatId);
        if (!entity || entity.className !== "Channel")
          throw httpErr("只有频道/超级群可以这样加入");
        if (entity.left === false) return ok({ joined: true, already: true });
        try { await c.invoke(new Api.channels.JoinChannel({ channel: entity })); }
        catch (e) { throw contactError(e, "加入失败"); }
        entity.left = false;
        return ok({ joined: true });
      }
      if (m === "GET" && path_ === "/api/messages") {
        const p = requireAccount(user, acctRaw);
        const chatId = url.searchParams.get("chat_id");
        if (!chatId) throw httpErr("缺少 chat_id");
        const limit = Math.min(Number(url.searchParams.get("limit")) || 50, 100);
        const c = await requireAuthorizedClient(p);
        const entity = await resolveEntity(p, chatId);
        const msgs = await c.getMessages(entity, { limit });
        const isSaved = String(chatId) === "me" || String(chatId) === "saved";
        const selfId = accountUser(p) ? String(accountUser(p).id) : null;
        const senderNameOf = (x) => x.sender
          ? [x.sender.firstName, x.sender.lastName].filter(Boolean).join(" ") ||
            x.sender.title || x.sender.username || "" : "";
        const isOut = (x) => !!x.out || isSaved || !!(selfId &&
          ((x.senderId && String(x.senderId) === selfId) ||
           (x.sender && String(x.sender.id) === selfId)));
        const byId = new Map(msgs.map((x) => [x.id, x]));
        const replyIdOf = (x) => (x.replyTo && (x.replyTo.replyToMsgId || x.replyTo.replyToTopId)) ||
          x.replyToMsgId || null;
        const missing = [...new Set(msgs.map(replyIdOf).filter((id) => id && !byId.has(id)))];
        if (missing.length) {
          try { for (const x of (await c.getMessages(entity, { ids: missing })) || [])
            if (x && x.id != null) byId.set(x.id, x); } catch {}
        }
        let senderDecor = new Map();
        try {
          const sUn = {}, sVerified = {};
          for (const x of msgs) if (x.sender && x.sender.id != null) {
            if (x.sender.username) sUn[String(x.sender.id)] = x.sender.username;
            if (x.sender.verified) sVerified[String(x.sender.id)] = true;
          }
          senderDecor = decor.decorFlagsForTgIds(msgs.map((x) =>
            x.sender && x.sender.id != null ? String(x.sender.id) : ""), sUn,
            sVerified);
        }
        catch { /* badge/decor cosmetic */ }
        const list = msgs.slice().reverse().map((x) => {
          const mt = mediaType(x), out = isOut(x), rid = replyIdOf(x);
          let reply = null;
          if (rid) {
            const target = byId.get(rid);
            const quote = (x.replyTo && x.replyTo.quoteText) || (target
              ? target.message || (mediaType(target) ? MEDIA_LABEL[mediaType(target)] : "") : "");
            reply = { message_id: rid,
              sender_name: target ? (isOut(target) ? "我" : senderNameOf(target)) : "",
              text: String(quote || "").slice(0, 200) };
          }
          const entities = (x.entities || [])
            .filter((en) => en && en.className === "MessageEntityCustomEmoji" &&
              en.documentId != null)
            .map((en) => ({ offset: en.offset, length: en.length,
              document_id: String(en.documentId) }));
          return { id: x.id, text: x.message || "", date: x.date ? x.date * 1000 : null,
            out, senderName: out ? "我" : senderNameOf(x), mediaType: mt,
            senderPremium: !out && x.sender ? premiumInfo(x.sender) : null,
            senderDecor: !out && x.sender && x.sender.id != null
              ? senderDecor.get(String(x.sender.id)) || null : null,
            entities: entities.length ? entities : null,
            mediaLabel: mt ? MEDIA_LABEL[mt] : null, media: mediaInfo(x), reply };
        });
        let readOutboxMaxId = null;
        if (!isSaved && entity && entity.className === "User") {
          try {
            const pd = await c.invoke(new Api.messages.GetPeerDialogs({
              peers: [new Api.InputDialogPeer({ peer: await c.getInputEntity(entity) })] }));
            const dlg = pd && pd.dialogs && pd.dialogs[0];
            if (dlg && dlg.readOutboxMaxId != null)
              readOutboxMaxId = Number(dlg.readOutboxMaxId) || 0;
          } catch {}
        }
        return ok({ messages: list, read_outbox_max_id: readOutboxMaxId });
      }
      if (m === "GET" && path_ === "/api/search") {
        const p = requireAccount(user, acctRaw);
        const q = String(url.searchParams.get("q") || "").trim();
        if (!q) throw httpErr("缺少搜索关键词");
        const c = await requireAuthorizedClient(p);
        const result = await c.invoke(new Api.messages.SearchGlobal({
          q, filter: new Api.InputMessagesFilterEmpty(), minDate: 0, maxDate: 0,
          offsetRate: 0, offsetPeer: new Api.InputPeerEmpty(), offsetId: 0, limit: 30 }));
        const users = new Map((result.users || []).map((u) => [String(u.id), u]));
        const chats = new Map((result.chats || []).map((ch) => [String(ch.id), ch]));
        const entityForPeer = (peer) => {
          if (!peer) return null;
          if (peer.className === "PeerUser") return users.get(String(peer.userId)) || null;
          if (peer.className === "PeerChat") return chats.get(String(peer.chatId)) || null;
          if (peer.className === "PeerChannel") return chats.get(String(peer.channelId)) || null;
          return null;
        };
        const list = (result.messages || []).filter((x) => x && x.id != null && x.peerId).map((x) => {
          const chatEntity = entityForPeer(x.peerId), chatId = peerMarkedId(x.peerId);
          if (chatEntity && chatId) entryFor(p).entityCache.set(chatId, chatEntity);
          const mt = mediaType(x);
          return { chat_id: chatId, chat_name: entityDisplayName(chatEntity) || chatId,
            chat_type: x.peerId.className === "PeerUser" ? "user"
              : x.peerId.className === "PeerChannel" ? "channel" : "group",
            message_id: x.id, sender_name: x.out ? "我" : entityDisplayName(entityForPeer(x.fromId)),
            text: x.message || (mt ? MEDIA_LABEL[mt] : ""), date: x.date ? x.date * 1000 : null };
        });
        return ok({ results: list });
      }
      if (m === "POST" && path_ === "/api/send") {
        const p = requireAccount(user, acctRaw);
        const chatId = body && body.chat_id;
        const text = String((body && body.text) || "").trim();
        if (!chatId) throw httpErr("缺少 chat_id");
        if (!text) throw httpErr("消息不能为空");
        let replyTo = null;
        if (body && body.reply_to != null) {
          replyTo = Number(body.reply_to);
          if (!Number.isInteger(replyTo) || replyTo <= 0) throw httpErr("reply_to 不合法");
        }
        // Custom emoji entities (offset/length in UTF-16 code units,
        // matching JS string indices on the frontend).
        let formattingEntities = null;
        if (body && Array.isArray(body.entities) && body.entities.length) {
          if (body.entities.length > 100) throw httpErr("自定义表情太多");
          formattingEntities = body.entities.map((en) => {
            const offset = Number(en && en.offset), length = Number(en && en.length);
            const docId = String((en && en.document_id) || "");
            if (!Number.isInteger(offset) || offset < 0 || offset >= text.length ||
                !Number.isInteger(length) || length <= 0 ||
                offset + length > text.length || !/^\d+$/.test(docId))
              throw httpErr("自定义表情参数不合法");
            return new Api.MessageEntityCustomEmoji(
              { offset, length, documentId: BigInt(docId) });
          });
        }
        const c = await requireAuthorizedClient(p);
        const entity = await resolveEntity(p, chatId);
        const sent = await c.sendMessage(entity, { message: text,
          ...(replyTo ? { replyTo } : {}),
          ...(formattingEntities ? { formattingEntities } : {}) });
        return ok({ id: sent.id, date: sent.date ? sent.date * 1000 : Date.now() });
      }
      if (m === "POST" && path_ === "/api/forward_saved") {
        const p = requireAccount(user, acctRaw);
        const chatId = body && body.chat_id;
        if (!chatId) throw httpErr("缺少 chat_id");
        if (String(chatId) === "me" || String(chatId) === "saved") throw httpErr("已在收藏夹里");
        const messageId = Number(body && body.message_id);
        if (!Number.isInteger(messageId) || messageId <= 0) throw httpErr("message_id 不合法");
        const c = await requireAuthorizedClient(p);
        const from = await resolveEntity(p, chatId);
        const me = await resolveEntity(p, "me");
        try {
          await c.forwardMessages(me, { messages: [messageId], fromPeer: from });
          return ok({ saved: true, via: "forward" });
        } catch (e) {
          const msg = (e && (e.errorMessage || e.message)) || "";
          if (!/FORWARD|RESTRICT|CHAT_FORWARDS/i.test(msg))
            throw httpErr(`收藏失败：${msg || "未知错误"}`);
        }
        const found = await c.getMessages(from, { ids: [messageId] });
        const msg = found && found[0];
        if (!msg) throw httpErr("原消息不存在，无法收藏");
        if (msg.media) {
          const buf = await c.downloadMedia(msg, {});
          if (!buf || !buf.length) throw httpErr("媒体下载失败，无法收藏");
          const info = mediaInfo(msg) || {};
          await c.sendFile(me, { file: new CustomFile(info.file_name || "file", buf.length, "", buf),
            caption: msg.message || "", forceDocument: !/^(image|video)\//.test(info.mime || "") });
        } else if (msg.message) await c.sendMessage(me, { message: msg.message });
        else throw httpErr("这条消息无法收藏");
        return ok({ saved: true, via: "copy" });
      }
      if (m === "POST" && path_ === "/api/read") {
        const p = requireAccount(user, acctRaw);
        const chatId = body && body.chat_id;
        if (!chatId) throw httpErr("缺少 chat_id");
        let maxId = 0;
        if (body && body.max_id != null) {
          maxId = Number(body.max_id);
          if (!Number.isInteger(maxId) || maxId < 0) throw httpErr("max_id 不合法");
        }
        const c = await requireAuthorizedClient(p);
        const entity = await resolveEntity(p, chatId);
        if (typeof c.markAsRead === "function") await c.markAsRead(entity, maxId || undefined);
        else if (entity && entity.className === "Channel")
          await c.invoke(new Api.channels.ReadHistory({ channel: await c.getInputEntity(entity), maxId }));
        else await c.invoke(new Api.messages.ReadHistory({ peer: await c.getInputEntity(entity), maxId }));
        refreshUnread(p, entryFor(p));
        return ok({ read: true, chat_id: String(chatId), max_id: maxId });
      }
      if (m === "POST" && path_ === "/api/delete") {
        const p = requireAccount(user, acctRaw);
        const chatId = body && body.chat_id;
        if (!chatId) throw httpErr("缺少 chat_id");
        const rawIds = (body && body.message_ids) || [];
        if (!Array.isArray(rawIds) || !rawIds.length) throw httpErr("缺少 message_ids");
        const ids = rawIds.map(Number);
        if (ids.some((x) => !Number.isInteger(x) || x <= 0) || ids.length > 100)
          throw httpErr("message_ids 不合法");
        const revoke = !!(body && body.revoke);
        const c = await requireAuthorizedClient(p);
        const entity = await resolveEntity(p, chatId);
        const isChannel = (entity && entity.className === "Channel") || String(chatId).startsWith("-100");
        try {
          if (isChannel) await c.invoke(new Api.channels.DeleteMessages(
            { channel: await c.getInputEntity(entity), id: ids }));
          else await c.invoke(new Api.messages.DeleteMessages({ id: ids, revoke }));
        } catch (e) {
          const msg = (e && (e.errorMessage || e.message)) || "删除失败";
          throw httpErr(/CHAT_ADMIN_REQUIRED|MESSAGE_DELETE_FORBIDDEN|RIGHT_FORBIDDEN/i.test(msg)
            ? "没有删除权限（群里删别人的消息需要管理员权限）" : `删除失败：${msg}`);
        }
        let archiveChatId = String(chatId);
        if (archiveChatId === "me" || archiveChatId === "saved") {
          const u = accountUser(p); if (u) archiveChatId = String(u.id);
        }
        markSelfDeleted(p, archiveChatId, ids);
        return ok({ deleted: ids, revoke });
      }
      if (m === "POST" && path_ === "/api/dialog/pin") {
        const p = requireAccount(user, acctRaw);
        const chatId = body && body.chat_id;
        if (!chatId) throw httpErr("缺少 chat_id");
        if (String(chatId) === "me" || String(chatId) === "saved") throw httpErr("收藏夹固定置顶");
        if (typeof (body && body.pinned) !== "boolean") throw httpErr("缺少 pinned");
        const c = await requireAuthorizedClient(p);
        const entity = await resolveEntity(p, chatId);
        try {
          await c.invoke(new Api.messages.ToggleDialogPin(
            { peer: await c.getInputEntity(entity), pinned: body.pinned }));
        } catch (e) {
          const msg = (e && (e.errorMessage || e.message)) || "操作失败";
          throw httpErr(/PINNED_DIALOGS_TOO_MUCH/i.test(msg) ? "置顶对话数量已达上限" : `置顶操作失败：${msg}`);
        }
        return ok({ chat_id: String(chatId), pinned: body.pinned });
      }
      if (m === "POST" && path_ === "/api/dialog/mute") {
        const p = requireAccount(user, acctRaw);
        const chatId = body && body.chat_id;
        if (!chatId) throw httpErr("缺少 chat_id");
        if (String(chatId) === "me" || String(chatId) === "saved") throw httpErr("收藏夹不能静音");
        if (typeof (body && body.muted) !== "boolean") throw httpErr("缺少 muted");
        const c = await requireAuthorizedClient(p);
        const entity = await resolveEntity(p, chatId);
        try {
          await c.invoke(new Api.account.UpdateNotifySettings({
            peer: new Api.InputNotifyPeer({ peer: await c.getInputEntity(entity) }),
            settings: new Api.InputPeerNotifySettings(body.muted
              ? { silent: true, muteUntil: 2147483647 }
              : { silent: false, muteUntil: 0 }),
          }));
        } catch (e) {
          throw httpErr(`静音设置失败：${(e && (e.errorMessage || e.message)) || "操作失败"}`);
        }
        const e2 = entryFor(p);
        if (body.muted) e2.mutedChats.add(String(chatId));
        else e2.mutedChats.delete(String(chatId));
        refreshUnread(p, e2);
        return ok({ chat_id: String(chatId), muted: body.muted });
      }
      if (m === "POST" && path_ === "/api/dialog/leave") {
        const p = requireAccount(user, acctRaw);
        const chatId = body && body.chat_id;
        if (!chatId) throw httpErr("缺少 chat_id");
        if (String(chatId) === "me" || String(chatId) === "saved")
          throw httpErr("收藏夹不能退出");
        const c = await requireAuthorizedClient(p);
        const entity = await resolveEntity(p, chatId);
        if (!entity) throw httpErr("找不到这个会话");
        // Channel covers both broadcast channels （退订） and
        // supergroups （退出）; Chat is a basic group. Users/bots
        // have nothing to leave — deleting the dialog is the path.
        let type;
        try {
          if (entity.className === "Channel") {
            type = entity.megagroup ? "group" : "channel";
            if (entity.left !== true)
              await c.invoke(new Api.channels.LeaveChannel(
                { channel: await c.getInputEntity(entity) }));
          } else if (entity.className === "Chat") {
            type = "group";
            await c.invoke(new Api.messages.DeleteChatUser(
              { chatId: entity.id, userId: new Api.InputUserSelf() }));
          } else {
            throw httpErr("只有群组可以退出、频道可以退订");
          }
        } catch (e) {
          const msg = (e && (e.errorMessage || e.message)) || "操作失败";
          if (/只有群组/.test(msg)) throw e;
          if (/USER_NOT_PARTICIPANT|CHANNEL_PRIVATE|CHAT_ID_INVALID/i.test(msg))
            throw httpErr("你已经不在这个群组/频道里了");
          throw httpErr(`${type === "channel" ? "退订" : "退出"}失败：${msg}`);
        }
        entity.left = true;
        const e2 = entryFor(p);
        e2.entityCache.delete(String(chatId));
        e2.mutedChats.delete(String(chatId));
        refreshUnread(p, e2);
        return ok({ chat_id: String(chatId), left: true, type });
      }
      if (m === "POST" && path_ === "/api/dialog/delete") {
        const p = requireAccount(user, acctRaw);
        const chatId = body && body.chat_id;
        if (!chatId) throw httpErr("缺少 chat_id");
        if (String(chatId) === "me" || String(chatId) === "saved") throw httpErr("不能删除收藏夹");
        const revoke = !!(body && body.revoke);
        const c = await requireAuthorizedClient(p);
        const entity = await resolveEntity(p, chatId);
        const isChannel = (entity && entity.className === "Channel") || String(chatId).startsWith("-100");
        try {
          if (isChannel) await c.invoke(new Api.channels.LeaveChannel(
            { channel: await c.getInputEntity(entity) }));
          else await c.invoke(new Api.messages.DeleteHistory(
            { peer: await c.getInputEntity(entity), maxId: 0, revoke, justClear: false }));
        } catch (e) {
          throw httpErr(`删除对话失败：${(e && (e.errorMessage || e.message)) || "删除失败"}`);
        }
        entryFor(p).entityCache.delete(String(chatId));
        refreshUnread(p, entryFor(p));
        return ok({ chat_id: String(chatId), left: isChannel, revoke });
      }

      // ----- profile / contacts
      if (m === "GET" && path_ === "/api/profile") {
        const p = requireAccount(user, acctRaw);
        const chatId = url.searchParams.get("chat_id");
        if (!chatId) throw httpErr("缺少 chat_id");
        const c = await requireAuthorizedClient(p);
        const entity = await resolveEntity(p, chatId);
        if (!entity) throw httpErr("找不到这个会话");
        const isSaved = String(chatId) === "me" || String(chatId) === "saved";
        const base = { id: entity.id != null ? String(entity.id) : String(chatId),
          chat_id: String(chatId), name: entityDisplayName(entity) || String(chatId),
          username: entity.username || null, phone: entity.phone || null, bio: null,
          bot: !!entity.bot, verified: !!entity.verified, self: !!entity.self || isSaved,
          ...premiumInfo(entity),
          participants_count: entity.participantsCount != null ? Number(entity.participantsCount) : null,
          muted: entryFor(p).mutedChats.has(String(chatId)),
          ...profileStatus(entity) };
        try {
          if (entity.className === "User") {
            base.type = isSaved ? "saved" : entity.bot ? "bot" : "user";
            const full = await c.invoke(new Api.users.GetFullUser({ id: entity.self
              ? new Api.InputUserSelf()
              : new Api.InputUser({ userId: entity.id, accessHash: entity.accessHash || BigInt(0) }) }));
            if (full && full.fullUser && full.fullUser.about) base.bio = full.fullUser.about;
            const fresh = (full.users || []).find((u) => String(u.id) === base.id);
            if (fresh) {
              base.name = entityDisplayName(fresh) || base.name;
              base.username = fresh.username || base.username;
              base.phone = fresh.phone || base.phone;
              base.bot = !!fresh.bot;
              base.verified = !!fresh.verified;
              Object.assign(base, premiumInfo(fresh));
              if (base.type !== "saved") base.type = fresh.bot ? "bot" : "user";
              Object.assign(base, profileStatus(fresh));
            }
          } else if (entity.className === "Channel") {
            base.type = entity.megagroup ? "group" : "channel";
            const full = await c.invoke(new Api.channels.GetFullChannel({ channel:
              new Api.InputChannel({ channelId: entity.id, accessHash: entity.accessHash || BigInt(0) }) }));
            const fc = full && full.fullChat;
            if (fc) { if (fc.about) base.bio = fc.about;
              if (fc.participantsCount != null) base.participants_count = Number(fc.participantsCount); }
          } else if (entity.className === "Chat") {
            base.type = "group";
            const full = await c.invoke(new Api.messages.GetFullChat({ chatId: entity.id }));
            const fc = full && full.fullChat;
            if (fc) { if (fc.about) base.bio = fc.about;
              if (fc.participants && Array.isArray(fc.participants.participants))
                base.participants_count = fc.participants.participants.length; }
          } else throw httpErr("不支持查看这个会话的资料");
        } catch (e) {
          if (/不支持查看/.test(e.message || "")) throw e;
          throw httpErr(`读取资料失败：${(e && (e.errorMessage || e.message)) || "读取资料失败"}`);
        }
        if (entity.className === "User" && !isSaved)
          base.decor = decor.decorFlagsForTgIds([base.id], { [base.id]: base.username },
            { [base.id]: !!base.verified }).get(base.id) || null;
        else if (!isSaved && base.verified)
          base.decor = { cert: "tg" };
        // Own add-friend QR/link. No username: official temporary
        // profile link (t.me/contact/<token>, expires in minutes,
        // works in official TG too). The signed Musegram token is
        // kept as the permanent paste-into-search token; resolving it
        // now introduces via a fresh official contact token from
        // this account's owner node (see /api/resolve_add).
        if (base.self) {
          base.add_token = signCookie({ add: String(base.id) });
          if (!base.username) {
            try {
              const ct = await contactTokenFor(p, c);
              base.contact_link = ct.url;
              base.contact_token = ct.token;
              base.contact_expires = ct.expires;
            } catch (e) {
              console.error("exportContactToken failed:",
                (e && (e.errorMessage || e.message)) || e);
            }
          }
        }
        return ok({ profile: base });
      }
      async function refreshOwnIdentity(p, c) {
        const me = await c.getMe();
        const u = userInfo(me);
        entryFor(p).user = u;
        rememberUser(p, u);
        entryFor(p).entityCache.set(String(me.id), me);
        return u;
      }
      if (m === "POST" && path_ === "/api/me/update") {
        const p = requireAccount(user, acctRaw);
        const firstName = String((body && body.first_name) ?? "").trim();
        const lastName = String((body && body.last_name) ?? "").trim();
        const about = String((body && body.about) ?? "").trim();
        if (!firstName) throw httpErr("名字不能为空");
        if (firstName.length > 64 || lastName.length > 64) throw httpErr("名字太长，最多 64 个字");
        if (about.length > 70) throw httpErr("简介太长，最多 70 个字");
        const c = await requireAuthorizedClient(p);
        try { await c.invoke(new Api.account.UpdateProfile({ firstName, lastName, about })); }
        catch (e) { throw meError(e, "保存资料失败"); }
        return ok({ user: await refreshOwnIdentity(p, c), about });
      }
      if (m === "POST" && path_ === "/api/me/username") {
        const p = requireAccount(user, acctRaw);
        const username = String((body && body.username) || "").trim().replace(/^@/, "");
        if (username) {
          if (username.length < 5) throw httpErr("用户名太短，至少 5 位");
          if (!/^[A-Za-z][A-Za-z0-9_]{4,31}$/.test(username))
            throw httpErr("用户名不合法：5-32 位字母、数字或下划线，且以字母开头");
        }
        const c = await requireAuthorizedClient(p);
        const current = accountUser(p);
        if (username && current && (current.username || "").toLowerCase() === username.toLowerCase())
          return ok({ user: current, unchanged: true });
        try {
          if (username) {
            const available = await c.invoke(new Api.account.CheckUsername({ username }));
            if (!available) throw httpErr("这个用户名已被占用");
          }
          await c.invoke(new Api.account.UpdateUsername({ username }));
        } catch (e) {
          if (/已被占用/.test(e.message || "")) throw e;
          throw meError(e, "修改用户名失败");
        }
        return ok({ user: await refreshOwnIdentity(p, c) });
      }
      if (m === "POST" && path_ === "/api/me/avatar") {
        const p = requireAccount(user, acctRaw);
        let b64 = body && body.data_base64;
        if (!b64 || typeof b64 !== "string") throw httpErr("缺少图片数据");
        b64 = b64.replace(/^data:image\/[a-z+]+;base64,/, "");
        if (b64.length > Math.ceil((10 * 1024 * 1024 * 4) / 3) + 1024)
          throw httpErr("图片超过 10MB，请换一张小一点的");
        const buf = Buffer.from(b64, "base64");
        if (!buf.length) throw httpErr("图片为空");
        const isJpeg = buf[0] === 0xff && buf[1] === 0xd8;
        const isPng = buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47;
        const isWebp = buf.length > 12 && buf.toString("ascii", 0, 4) === "RIFF" &&
          buf.toString("ascii", 8, 12) === "WEBP";
        if (!isJpeg && !isPng && !isWebp) throw httpErr("只支持 JPG / PNG / WebP 图片");
        const c = await requireAuthorizedClient(p);
        try {
          const file = await c.uploadFile({
            file: new CustomFile(isPng ? "avatar.png" : "avatar.jpg", buf.length, "", buf), workers: 1 });
          await c.invoke(new Api.photos.UploadProfilePhoto({ file }));
        } catch (e) { throw meError(e, "更换头像失败"); }
        const u = await refreshOwnIdentity(p, c);
        try {
          ensureCacheDirs(user.id);
          for (const key of ["me", String(u.id)]) {
            try { fs.unlinkSync(path.join(userCacheDir(user.id, "avatars"),
              safeCacheKey(p.id + "-" + key) + ".jpg")); } catch {}
            avatarMiss.delete(`${user.id}:${p.id}:${key}`);
          }
        } catch {}
        return ok({ user: u });
      }
      if (m === "GET" && path_ === "/api/contacts") {
        const p = requireAccount(user, acctRaw);
        const c = await requireAuthorizedClient(p);
        let result;
        try { result = await c.invoke(new Api.contacts.GetContacts({ hash: BigInt(0) })); }
        catch (e) { throw contactError(e, "读取联系人失败"); }
        const list = ((result && result.users) || [])
          .filter((u) => u && !u.deleted && u.className === "User")
          .map((u) => serializeUser(p, u)).filter(Boolean)
          .sort((a, b) => a.name.localeCompare(b.name, "zh-CN"));
        return ok({ contacts: list });
      }
      if (m === "GET" && path_ === "/api/search_user") {
        const p = requireAccount(user, acctRaw);
        const q = String(url.searchParams.get("q") || "").trim();
        if (!q) throw httpErr("缺少搜索关键词");
        const c = await requireAuthorizedClient(p);
        const digits = q.replace(/[\s\-()]/g, "");
        const isPhone = /^\+?\d{7,15}$/.test(digits);
        let users = [];
        if (isPhone) {
          const phone = digits.startsWith("+") ? digits : "+" + digits;
          try { users = ((await c.invoke(new Api.contacts.ResolvePhone({ phone }))) || {}).users || []; }
          catch (e) { throw contactError(e, "手机号查找失败"); }
        } else {
          const name = q.replace(/^@/, "");
          if (q.startsWith("@") && !/^[A-Za-z0-9_]{3,}$/.test(name)) throw httpErr("用户名格式不正确");
          try {
            const r = await c.invoke(new Api.contacts.Search({ q: name, limit: 20 }));
            users = ((r && r.users) || []).filter((u) => u && !u.deleted && u.className === "User");
          } catch (e) { throw contactError(e, "搜索失败"); }
          if (q.startsWith("@") &&
              !users.some((u) => (u.username || "").toLowerCase() === name.toLowerCase())) {
            try { const exact = await c.getEntity(name);
              if (exact && exact.className === "User" && !exact.deleted) users.unshift(exact); } catch {}
          }
          if (q.startsWith("@")) {
            const i = users.findIndex((u) => (u.username || "").toLowerCase() === name.toLowerCase());
            if (i > 0) users.unshift(users.splice(i, 1)[0]);
          }
        }
        const seen = new Set(), list = [];
        for (const u of users) {
          const s = serializeUser(p, u);
          if (!s || seen.has(s.id)) continue;
          seen.add(s.id); list.push(s);
        }
        return ok({ results: list.slice(0, 20) });
      }
      // Resolve a scanned/pasted add-friend payload.
      // - Official temporary profile token (t.me/contact/<token>):
      //   contacts.importContactToken returns the user with an
      //   access_hash valid for THIS account. This is the path that
      //   works with no username + phone privacy on.
      // - Signed Musegram token (permanent, paste into search): the
      //   target is a Musegram account; introduce via a fresh
      //   official contact token exported by the target's owner
      //   node. (The old stored-self-access_hash attempt could never
      //   work: access hashes are per-account, see contactTokenFor.)
      // - Bare tg_id (tg://user?id=) only resolves known entities.
      if (m === "POST" && path_ === "/api/resolve_add") {
        const token = String((body && body.token) || "");
        const contactToken = String((body && body.contact_token) || "");
        let tgId = body && body.tg_id != null ? String(body.tg_id) : "";
        let authorized = false;
        if (token) {
          const payload = verifyCookie(token);
          if (!payload || !/^\d+$/.test(String(payload.add || "")))
            throw httpErr("这个加好友链接无效");
          tgId = String(payload.add);
          authorized = true;
        }
        if (!contactToken && !/^\d+$/.test(tgId))
          throw httpErr("缺少要添加的用户");
        const p = requireAccount(user, acctRaw);
        const c = await requireAuthorizedClient(p);
        const self = accountUser(p);
        if (tgId && self && String(self.id) === tgId)
          throw httpErr("这是你自己的账号，请切换到另一个账号再添加");
        // A contact token must always be imported fresh: the entity
        // cache may hold a min user with no/zero access_hash (seen via
        // a group), which makes the later addContact fail.
        let entity = null;
        if (contactToken) {
          try { entity = await importContactToken(c, contactToken); }
          catch (e) {
            const msg = (e && (e.errorMessage || e.message)) || "";
            console.error("resolve_add importContactToken failed:", msg);
            if (/IMPORT_TOKEN_INVALID/.test(msg))
              throw httpErr("这个加好友链接已过期，请对方重新生成二维码/链接");
            throw contactError(e, "打开加好友链接失败");
          }
        }
        if (!entity && tgId && !authorized) {
          entity = entryFor(p).entityCache.get(tgId) || null;
          if (entity && (entity.className !== "User" || entity.deleted ||
              !entity.accessHash || String(entity.accessHash) === "0"))
            entity = null;
        }
        const row = authorized ? db.query(
          `SELECT tg_user_id, username, phone, owner_node_id FROM tg_accounts
           WHERE tg_user_id = ? ORDER BY id LIMIT 1`,
          [tgId])[0] : null;
        if (!entity && row && row.username) {
          try { entity = await c.getEntity(row.username); } catch {}
        }
        if (!entity && authorized) {
          // Introduction via the target's own official contact token.
          const ct = await remoteContactToken(row, tgId);
          if (ct) {
            try { entity = await importContactToken(c, ct); }
            catch (e) { console.error("resolve_add introduction import failed:",
              (e && (e.errorMessage || e.message)) || e); }
          } else console.error("resolve_add: no contact token from owner node for", tgId);
        }
        if (!entity && row && row.phone) {
          try {
            const r = await c.invoke(new Api.contacts.ResolvePhone({
              phone: "+" + String(row.phone).replace(/^\+/, "") }));
            entity = ((r && r.users) || []).find(
              (u) => String(u.id) === tgId) || null;
          } catch {}
        }
        if (!entity && tgId) {
          try { entity = await c.getEntity(BigInt(tgId)); } catch {}
        }
        if (!entity || entity.className !== "User" || entity.deleted)
          throw httpErr(authorized
            ? "找不到这个用户：对方账号可能不在线，请对方打开 Musegram 后再试，或让对方重新生成二维码"
            : "找不到这个用户，对方可能还没在 Musegram 登录过，或链接已失效");
        if (self && String(self.id) === String(entity.id))
          throw httpErr("这是你自己的账号，请切换到另一个账号再添加");
        const out = serializeUser(p, entity);
        if (out) out.phone = null; // never leak via add link
        return ok({ user: out });
      }
      if (m === "POST" && path_ === "/api/contacts/add") {
        const p = requireAccount(user, acctRaw);
        const userId = body && body.user_id != null ? String(body.user_id) : "";
        const username = String((body && body.username) || "").replace(/^@/, "");
        if (!/^\d+$/.test(userId) && !username) throw httpErr("缺少要添加的用户");
        const c = await requireAuthorizedClient(p);
        let entity = userId ? entryFor(p).entityCache.get(userId) : null;
        if (entity && entity.className !== "User") entity = null;
        // Cached min user without access_hash cannot be added; a fresh
        // contact token (from the QR just scanned) re-imports properly.
        const hashOf = (u) => u && u.accessHash &&
          String(u.accessHash) !== "0" ? u.accessHash : null;
        if (!hashOf(entity) && body.contact_token) {
          try { entity = await importContactToken(c, body.contact_token) || entity; }
          catch (e) { console.error("contacts/add importContactToken failed:",
            (e && (e.errorMessage || e.message)) || e); }
        }
        if (!entity && username) {
          try { entity = await c.getEntity(username); }
          catch (e) { throw contactError(e, "找不到这个用户"); }
        }
        const accessHash = hashOf(entity) ||
          (body.access_hash ? BigInt(String(body.access_hash)) : BigInt(0));
        const inputUser = new Api.InputUser({
          userId: entity ? entity.id : BigInt(userId), accessHash });
        const firstName = String((body && body.first_name) || "").trim() ||
          (entity && entity.firstName) || username || "联系人";
        let result;
        try {
          result = await c.invoke(new Api.contacts.AddContact({ id: inputUser, firstName,
            lastName: String((body && body.last_name) || (entity && entity.lastName) || ""),
            phone: String((body && body.phone) || (entity && entity.phone) || ""),
            addPhonePrivacyException: false }));
        } catch (e) {
          console.error("contacts/add AddContact failed:",
            (e && (e.errorMessage || e.message)) || e);
          throw contactError(e, "添加联系人失败");
        }
        const fresh = ((result && result.users) || []).find((u) => u && u.className === "User");
        const contact = fresh ? serializeUser(p, fresh)
          : entity ? { ...serializeUser(p, entity), contact: true } : null;
        return ok({ added: true, contact });
      }

      // ----- avatar / media / send_file (per-user cache dirs)
      if (m === "GET" && path_ === "/api/avatar") {
        const p = requireAccount(user, acctRaw);
        const chatId = url.searchParams.get("chat_id");
        if (!chatId) throw httpErr("缺少 chat_id");
        ensureCacheDirs(user.id);
        const file = path.join(userCacheDir(user.id, "avatars"),
          safeCacheKey(p.id + "-" + chatId) + ".jpg");
        if (cacheFresh(file, AVATAR_TTL_DAYS)) { serveFile(res, file, "image/jpeg"); return true; }
        const missKey = `${user.id}:${p.id}:${chatId}`;
        if (avatarMiss.get(missKey) && Date.now() - avatarMiss.get(missKey) < 3600e3)
          return fail(httpErr("无头像", 404));
        let buf = null;
        try {
          const c = await requireAuthorizedClient(p);
          buf = await c.downloadProfilePhoto(await resolveEntity(p, chatId), { isBig: false });
        } catch (e) {
          if (fs.existsSync(file)) { serveFile(res, file, "image/jpeg"); return true; }
          return fail(e, 404);
        }
        if (!buf || !buf.length) {
          avatarMiss.set(missKey, Date.now());
          if (fs.existsSync(file)) { serveFile(res, file, "image/jpeg"); return true; }
          return fail(httpErr("无头像", 404));
        }
        fs.writeFileSync(file, buf);
        enforceCache(user.id);
        serveFile(res, file, "image/jpeg");
        return true;
      }
      const MIME_EXT = { "image/jpeg": "jpg", "image/png": "png", "image/webp": "webp",
        "image/gif": "gif", "video/mp4": "mp4", "video/webm": "webm", "audio/ogg": "ogg",
        "audio/mpeg": "mp3", "audio/mp4": "m4a", "application/pdf": "pdf" };
      const EXT_MIME = Object.fromEntries(Object.entries(MIME_EXT).map(([a, b]) => [b, a]));
      if (m === "GET" && path_ === "/api/media") {
        const p = requireAccount(user, acctRaw);
        const chatId = url.searchParams.get("chat_id");
        const messageId = Number(url.searchParams.get("message_id"));
        if (!chatId) throw httpErr("缺少 chat_id");
        if (!Number.isInteger(messageId) || messageId <= 0) throw httpErr("缺少 message_id");
        ensureCacheDirs(user.id);
        const prefix = `${safeCacheKey(p.id + "-" + chatId)}-${messageId}.`;
        const cached = listCacheDir(userCacheDir(user.id, "media"))
          .find((f) => f.name.startsWith(prefix) && cacheFresh(f.file, MEDIA_TTL_DAYS));
        if (cached) {
          serveFile(res, cached.file, EXT_MIME[cached.name.slice(prefix.length).toLowerCase()],
            url.searchParams.get("download") ? cached.name : null);
          return true;
        }
        const c = await requireAuthorizedClient(p);
        const entity = await resolveEntity(p, chatId);
        const msgs = await c.getMessages(entity, { ids: [messageId] });
        const msg = msgs && msgs[0];
        if (!msg || !msg.media) return fail(httpErr("这条消息没有媒体", 404));
        const info = mediaInfo(msg);
        if (info && info.size && info.size > MAX_MEDIA_DOWNLOAD_BYTES)
          return fail(httpErr("文件超过 100MB，不在网页端下载", 413));
        let buf = await c.downloadMedia(msg, {});
        if (!buf || !buf.length) return fail(httpErr("媒体下载失败", 404));
        if (!Buffer.isBuffer(buf)) buf = Buffer.from(buf);
        let ext = "bin";
        if (info && info.file_name && info.file_name.includes("."))
          ext = info.file_name.split(".").pop().toLowerCase().replace(/[^a-z0-9]/g, "") || "bin";
        else if (info && MIME_EXT[info.mime]) ext = MIME_EXT[info.mime];
        else if (info && info.type === "photo") ext = "jpg";
        const file = path.join(userCacheDir(user.id, "media"), prefix + ext);
        fs.writeFileSync(file, buf);
        enforceCache(user.id);
        serveFile(res, file, (info && info.mime) || EXT_MIME[ext],
          url.searchParams.get("download") ? (info && info.file_name) || prefix + ext : null);
        return true;
      }
      if (m === "POST" && path_ === "/api/send_file") {
        const p = requireAccount(user, acctRaw);
        const chatId = body && body.chat_id;
        const fileName = String((body && body.file_name) || "file").trim() || "file";
        const mime = String((body && body.mime) || "");
        const caption = String((body && body.caption) || "");
        const b64 = body && body.data_base64;
        if (!chatId) throw httpErr("缺少 chat_id");
        if (!b64 || typeof b64 !== "string") throw httpErr("缺少文件数据");
        if (b64.length > Math.ceil((MAX_SEND_FILE_BYTES * 4) / 3) + 1024)
          throw httpErr("文件超过 20MB，无法发送");
        const buf = Buffer.from(b64, "base64");
        if (!buf.length) throw httpErr("文件为空");
        if (buf.length > MAX_SEND_FILE_BYTES) throw httpErr("文件超过 20MB，无法发送");
        const c = await requireAuthorizedClient(p);
        const entity = await resolveEntity(p, chatId);
        const sent = await c.sendFile(entity, {
          file: new CustomFile(fileName, buf.length, "", buf), caption,
          forceDocument: !/^(image|video)\//.test(mime) });
        return ok({ id: sent && sent.id, date: sent && sent.date ? sent.date * 1000 : Date.now() });
      }

      // ----- emoji status (Premium): options + set/clear own status
      if (m === "GET" && path_ === "/api/me/emoji_status_options") {
        const p = requireAccount(user, acctRaw);
        const c = await requireAuthorizedClient(p);
        const me = await c.getMe().catch(() => null);
        const grab = async (req) => { try { return await c.invoke(req); } catch { return null; } };
        const [defaults, recent, emojiAll] = await Promise.all([
          grab(new Api.account.GetDefaultEmojiStatuses({ hash: BigInt(0) })),
          grab(new Api.account.GetRecentEmojiStatuses({ hash: BigInt(0) })),
          grab(new Api.messages.GetEmojiStickers({ hash: BigInt(0) })),
        ]);
        const statusIds = (r) => ((r && r.statuses) || [])
          .map((st) => st && st.documentId != null ? String(st.documentId) : null)
          .filter((id) => id && id !== "0");
        const emojiSets = ((emojiAll && emojiAll.sets) || [])
          .filter((st) => st && st.id != null)
          .map((st) => ({ id: String(st.id),
            access_hash: st.accessHash != null ? String(st.accessHash) : null,
            title: st.title || st.shortName || "自定义表情",
            count: st.count || 0 }));
        return ok({ ...premiumInfo(me),
          defaults: statusIds(defaults), recent: statusIds(recent),
          emoji_sets: emojiSets });
      }
      if (m === "POST" && path_ === "/api/me/emoji_status") {
        const p = requireAccount(user, acctRaw);
        const docId = body && body.document_id != null && body.document_id !== ""
          ? String(body.document_id) : null;
        if (docId && !/^\d+$/.test(docId)) throw httpErr("document_id 不合法");
        const c = await requireAuthorizedClient(p);
        const me = await c.getMe().catch(() => null);
        if (!me || !me.premium)
          throw httpErr("Telegram Premium 才可设置 emoji 状态", 403);
        try {
          await c.invoke(new Api.account.UpdateEmojiStatus({
            emojiStatus: docId
              ? new Api.EmojiStatus({ documentId: BigInt(docId) })
              : new Api.EmojiStatusEmpty(),
          }));
        } catch (e) {
          const msg = (e && (e.errorMessage || e.message)) || "设置失败";
          throw httpErr(/PREMIUM/i.test(msg)
            ? "Telegram Premium 才可设置 emoji 状态"
            : `设置 emoji 状态失败：${msg}`,
            /PREMIUM/i.test(msg) ? 403 : 400);
        }
        return ok({ user: await refreshOwnIdentity(p, c) });
      }

      // ----- stickers / custom emoji (official packs) + emoji status
      // Installed sticker packs + recent + installed custom-emoji
      // packs. Set documents are lazy-loaded per set (panel tabs).
      if (m === "GET" && path_ === "/api/stickers") {
        const p = requireAccount(user, acctRaw);
        const c = await requireAuthorizedClient(p);
        const grab = async (req) => { try { return await c.invoke(req); } catch { return null; } };
        const [all, recent, emojiAll] = await Promise.all([
          grab(new Api.messages.GetAllStickers({ hash: BigInt(0) })),
          grab(new Api.messages.GetRecentStickers({ hash: BigInt(0) })),
          grab(new Api.messages.GetEmojiStickers({ hash: BigInt(0) })),
        ]);
        const setView = (st) => ({ id: String(st.id),
          access_hash: st.accessHash != null ? String(st.accessHash) : null,
          title: st.title || st.shortName || "贴纸包",
          short_name: st.shortName || null, count: st.count || 0,
          official: !!st.official, emojis: !!st.emojis });
        const sets = ((all && all.sets) || [])
          .filter((st) => st && st.id != null && !st.emojis).map(setView);
        const emojiSets = ((emojiAll && emojiAll.sets) || [])
          .filter((st) => st && st.id != null).map(setView);
        const recentDocs = ((recent && recent.stickers) || [])
          .map((doc) => serializeStickerDoc(p, doc)).filter(Boolean);
        return ok({ sets, emoji_sets: emojiSets, recent: recentDocs });
      }
      if (m === "GET" && path_ === "/api/stickers/set") {
        const p = requireAccount(user, acctRaw);
        const setId = String(url.searchParams.get("id") || "");
        const accessHash = String(url.searchParams.get("access_hash") || "");
        if (!/^\d+$/.test(setId) || !/^-?\d+$/.test(accessHash))
          throw httpErr("缺少贴纸包参数");
        const c = await requireAuthorizedClient(p);
        let result;
        try {
          result = await c.invoke(new Api.messages.GetStickerSet({
            stickerset: new Api.InputStickerSetID(
              { id: BigInt(setId), accessHash: BigInt(accessHash) }),
            hash: 0 }));
        } catch (e) {
          throw httpErr(`读取贴纸包失败：${(e && (e.errorMessage || e.message)) || "读取失败"}`);
        }
        const docs = ((result && result.documents) || [])
          .map((doc) => serializeStickerDoc(p, doc)).filter(Boolean);
        return ok({ documents: docs });
      }
      if (m === "POST" && path_ === "/api/send_sticker") {
        const p = requireAccount(user, acctRaw);
        const chatId = body && body.chat_id;
        const docId = String((body && body.document_id) || "");
        if (!chatId) throw httpErr("缺少 chat_id");
        if (!/^\d+$/.test(docId)) throw httpErr("缺少贴纸");
        let replyTo = null;
        if (body && body.reply_to != null) {
          replyTo = Number(body.reply_to);
          if (!Number.isInteger(replyTo) || replyTo <= 0) throw httpErr("reply_to 不合法");
        }
        // Prefer the server-side cached document (fresh file
        // reference); fall back to the fields the panel was given.
        const cached = cachedStickerDoc(p, docId);
        const accessHash = cached && cached.accessHash != null
          ? String(cached.accessHash) : String((body && body.access_hash) || "");
        const fileRef = cached && cached.fileReference && cached.fileReference.length
          ? Buffer.from(cached.fileReference)
          : body && body.file_reference
            ? Buffer.from(String(body.file_reference), "base64") : null;
        if (!/^-?\d+$/.test(accessHash) || !fileRef || !fileRef.length ||
            fileRef.length > 4096)
          throw httpErr("贴纸已过期，请重新打开表情面板");
        const c = await requireAuthorizedClient(p);
        const entity = await resolveEntity(p, chatId);
        try {
          await c.invoke(new Api.messages.SendMedia({
            peer: await c.getInputEntity(entity),
            media: new Api.InputMediaDocument({ id: new Api.InputDocument(
              { id: BigInt(docId), accessHash: BigInt(accessHash),
                fileReference: fileRef }) }),
            message: "",
            randomId: BigInt("0x" + crypto.randomBytes(8).toString("hex")),
            ...(replyTo ? { replyTo: new Api.InputReplyToMessage(
              { replyToMsgId: replyTo }) } : {}),
          }));
        } catch (e) {
          const msg = (e && (e.errorMessage || e.message)) || "发送失败";
          throw httpErr(/FILE_REFERENCE|MEDIA_EMPTY|DOCUMENT_INVALID/i.test(msg)
            ? "贴纸已过期，请重新打开表情面板" : `贴纸发送失败：${msg}`);
        }
        return ok({ sent: true });
      }
      // Thumbnail / image for a sticker, custom emoji or emoji-status
      // document. Resolved from the in-memory doc cache, or fetched
      // as a custom-emoji document by id (emoji status / inline
      // custom emoji in messages). Animated/video docs serve their
      // static thumb; static webp/png serve the file itself.
      if (m === "GET" && (path_ === "/api/sticker_thumb" ||
          path_ === "/api/emoji_status")) {
        const p = requireAccount(user, acctRaw);
        const docId = String(url.searchParams.get("document_id") || "");
        if (!/^\d+$/.test(docId)) return fail(httpErr("缺少 document_id", 404));
        const cacheKey = `${user.id}:${p.id}:${docId}`;
        const hit = stickerThumbCache.get(cacheKey);
        if (hit && Date.now() - hit.at < 86400e3) {
          res.writeHead(200, { "Content-Type": hit.mime,
            "Cache-Control": "private, max-age=86400" });
          res.end(hit.buf);
          return true;
        }
        const c = await requireAuthorizedClient(p);
        let doc = cachedStickerDoc(p, docId);
        if (!doc) {
          try {
            const docs = await c.invoke(new Api.messages.GetCustomEmojiDocuments(
              { documentId: [BigInt(docId)] }));
            doc = (docs || []).find((d) => d && String(d.id) === docId) || null;
            if (doc) rememberStickerDoc(p, doc);
          } catch { /* fall through to 404 */ }
        }
        if (!doc) return fail(httpErr("无图片", 404));
        let buf = null, mime = "image/jpeg";
        try {
          if (doc.thumbs && doc.thumbs.length)
            buf = await c.downloadMedia(doc, { thumb: 0 });
          if ((!buf || !buf.length) &&
              /^image\/(webp|png|jpeg|gif)$/.test(doc.mimeType || "")) {
            buf = await c.downloadMedia(doc, {});
            mime = doc.mimeType;
          }
        } catch { /* 404 below */ }
        if (!buf || !buf.length) return fail(httpErr("无图片", 404));
        if (!Buffer.isBuffer(buf)) buf = Buffer.from(buf);
        if (buf[0] === 0xff && buf[1] === 0xd8) mime = "image/jpeg";
        else if (buf[0] === 0x89 && buf[1] === 0x50) mime = "image/png";
        else if (buf.length > 12 && buf.toString("ascii", 0, 4) === "RIFF" &&
            buf.toString("ascii", 8, 12) === "WEBP") mime = "image/webp";
        else if (buf.toString("ascii", 0, 3) === "GIF") mime = "image/gif";
        if (stickerThumbCache.size > 2000) stickerThumbCache.clear();
        stickerThumbCache.set(cacheKey, { buf, mime, at: Date.now() });
        res.writeHead(200, { "Content-Type": mime,
          "Cache-Control": "private, max-age=86400" });
        res.end(buf);
        return true;
      }

      // ----- cache admin (own cache only)
      if (m === "GET" && path_ === "/api/cache/stats") return ok(cacheStats(user.id));
      if (m === "GET" && path_ === "/api/cache/settings")
        return ok({ settings: cacheSettings(user.id) });
      if (m === "POST" && path_ === "/api/cache/settings") {
        if (body && body.limit_mb != null) {
          const v = Number(body.limit_mb);
          if (!Number.isFinite(v)) throw httpErr("缓存上限不正确");
          db.run("UPDATE gram_profiles SET cache_limit_mb = ? WHERE user_id = ?",
            [Math.min(10240, Math.max(10, v)), user.id]);
        }
        enforceCache(user.id);
        return ok({ settings: cacheSettings(user.id), stats: cacheStats(user.id) });
      }
      if (m === "POST" && path_ === "/api/cache/clear") {
        const scope = String((body && body.scope) || "");
        if (!["avatars", "media", "all"].includes(scope)) throw httpErr("清理范围不正确");
        ensureCacheDirs(user.id);
        let removed = 0;
        const clearDir = (dir) => { for (const f of listCacheDir(dir)) {
          try { fs.unlinkSync(f.file); removed++; } catch {} } };
        if (scope === "avatars" || scope === "all") {
          clearDir(userCacheDir(user.id, "avatars"));
          for (const k of [...avatarMiss.keys()])
            if (k.startsWith(`${user.id}:`)) avatarMiss.delete(k);
        }
        if (scope === "media" || scope === "all") clearDir(userCacheDir(user.id, "media"));
        return ok({ removed, stats: cacheStats(user.id) });
      }

      // ----- scheduled (own rows only)
      if (m === "GET" && path_ === "/api/scheduled") {
        const rows = db.query("SELECT * FROM scheduled_messages WHERE user_id = ? ORDER BY send_at", [user.id]);
        return ok({ scheduled: rows.map((it) => publicScheduled(user, it)) });
      }
      if (m === "POST" && path_ === "/api/scheduled") {
        if (platform && !platform.permissionsFor(user.id).scheduled_enabled)
          throw httpErr("当前用户组未开通定时发送", 403);
        const p = requireAccount(user, acctRaw);
        const chatId = body && body.chat_id;
        const chatName = String((body && body.chat_name) || "").trim();
        const text = String((body && body.text) || "").trim();
        const repeat = String((body && body.repeat) || "none");
        if (!chatId) throw httpErr("缺少 chat_id");
        if (!text) throw httpErr("消息不能为空");
        if (!["none", "daily", "weekly"].includes(repeat)) throw httpErr("重复方式不正确");
        const sendAt = Date.parse(String((body && body.send_at) || ""));
        if (!Number.isFinite(sendAt)) throw httpErr("发送时间不正确");
        if (sendAt <= Date.now()) throw httpErr("发送时间必须在未来");
        const id = crypto.randomBytes(6).toString("hex");
        db.run(`INSERT INTO scheduled_messages
                (id, user_id, account_id, chat_id, chat_name, text, send_at, repeat, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending')`,
          [id, user.id, p.id, String(chatId), chatName || String(chatId), text,
           new Date(sendAt).toISOString(), repeat]);
        const it = db.query("SELECT * FROM scheduled_messages WHERE id = ? AND user_id = ?", [id, user.id])[0];
        return ok({ scheduled: publicScheduled(user, it) });
      }
      if ((mm = path_.match(/^\/api\/scheduled\/([A-Za-z0-9_-]+)$/)) && m === "DELETE") {
        const r = db.run("DELETE FROM scheduled_messages WHERE id = ? AND user_id = ?", [mm[1], user.id]);
        if (!r.changes) throw httpErr("定时消息不存在", 404);
        return ok({ deleted: true });
      }
      return false;
    } catch (e) {
      return fail(e);
    }
  }

  async function onAccountDeleted(userId, accountId) {
    const p = accountOwned(userId, accountId) || { id: accountId, user_id: userId };
    await disconnectAccount(p);
    pool.delete(`${userId}:${accountId}`);
    db.run("DELETE FROM scheduled_messages WHERE user_id = ? AND account_id = ?", [userId, accountId]);
    db.run("DELETE FROM archived_messages WHERE user_id = ? AND account_id = ?", [userId, accountId]);
    try {
      for (const kind of ["avatars", "media"])
        for (const f of listCacheDir(userCacheDir(userId, kind)))
          if (f.name.startsWith(safeCacheKey(accountId + "-")))
            try { fs.unlinkSync(f.file); } catch {}
    } catch {}
  }

  async function connectAccounts(ids) {
    if (!AUTOCONNECT || !TelegramClient) return;
    for (const id of ids) {
      const p = db.query("SELECT * FROM tg_accounts WHERE id = ?", [Number(id)])[0];
      if (p && hasSession(p)) {
        entryFor(p).ownedHere = true;
        await connectAccount(p).catch(() => {});
      }
    }
  }
  const disconnectAccountById = (userId, accountId) =>
    disconnectAccount({ id: Number(accountId), user_id: Number(userId) });

  // Deep-health TG counts for heartbeat / deep ping: of the accounts
  // this node should carry (owned here, session + credential present —
  // the same set connectAll maintains), how many clients are actually
  // connected and authorized right now. On-demand connections for
  // other nodes' accounts do not count either way.
  function stats() {
    const mine = ownerNodeId();
    let expected = 0, connected = 0;
    if (mine != null) {
      const rows = db.query(`SELECT id, user_id FROM tg_accounts
        WHERE session_cipher != ''
        AND (api_ref IS NOT NULL OR global_api_ref IS NOT NULL)
        AND owner_node_id = ?`, [mine]);
      expected = rows.length;
      for (const p of rows) {
        const e = pool.get(`${p.user_id}:${p.id}`);
        if (e && e.client && e.client.connected && e.state === "online")
          connected++;
      }
    }
    return { tg_connected: connected, tg_expected: expected,
             connected, expected, pool_size: pool.size };
  }

  // Admin ads: resolve a public channel @username / t.me link to its
  // title + small avatar, reusing any online account's client (connecting
  // one session-holding account on demand). Avatar is the small profile
  // thumb as a data URL so it can live in ads.avatar_url directly.
  function adUsernameOf(link) {
    let v = String(link || "").trim();
    if (!v) return "";
    v = v.replace(/^https?:\/\//i, "").replace(/^(?:www\.)?(?:t\.me|telegram\.me|telegram\.dog)\//i, "");
    v = v.replace(/^s\//i, "").replace(/^@/, "");
    v = v.split(/[/?#\s]/)[0];
    return /^[A-Za-z0-9_]{3,64}$/.test(v) ? v : "";
  }
  async function resolveAdChannel(link) {
    const username = adUsernameOf(link);
    if (!username)
      throw httpErr("链接里没有可读取的频道用户名，请填 @用户名 或 t.me/用户名");
    let client = null;
    for (const e of pool.values())
      if (e.state === "online" && e.client && e.client.connected) { client = e.client; break; }
    if (!client) {
      const mine = ownerNodeId();
      const rows = mine == null ? [] : db.query(`SELECT * FROM tg_accounts WHERE session_cipher != ''
        AND (api_ref IS NOT NULL OR global_api_ref IS NOT NULL)
        AND owner_node_id = ? ORDER BY id`, [mine]);
      for (const row of rows.slice(0, 3)) {
        const e = await Promise.race([connectAccount(row).catch(() => null),
          new Promise((r) => setTimeout(() => r(null), 20000))]);
        if (e && e.state === "online" && e.client) { client = e.client; break; }
      }
    }
    if (!client)
      throw httpErr("没有在线的 TG 账号，请先在主站登录一个 TG 账号再读取", 503);
    let entity;
    try {
      entity = await Promise.race([client.getEntity(username),
        new Promise((_, rej) => setTimeout(() => rej(new Error("读取超时")), 20000))]);
    } catch (e) { throw contactError(e, "读取频道失败"); }
    let avatarUrl = "";
    try {
      let buf = await Promise.race([
        client.downloadProfilePhoto(entity, { isBig: false }),
        new Promise((r) => setTimeout(() => r(null), 15000))]);
      // Small thumb is normally a few KB; if it ever comes back huge,
      // fall back to the stripped thumb instead of bloating the ad row.
      if (buf && buf.length > 100 * 1024 && strippedPhotoToJpg &&
          entity.photo && entity.photo.strippedThumb) {
        try { buf = strippedPhotoToJpg(entity.photo.strippedThumb); } catch {}
      }
      if (buf && buf.length && buf.length <= 150 * 1024) {
        const mime = buf[0] === 0x89 && buf[1] === 0x50 ? "image/png" : "image/jpeg";
        avatarUrl = `data:${mime};base64,` + Buffer.from(buf).toString("base64");
      }
    } catch { /* avatar is best-effort; title still fills */ }
    const uname = entity.username || username;
    return { title: entityDisplayName(entity) || uname, username: uname,
      avatar_url: avatarUrl, link: "@" + uname };
  }

  async function checkCredential(apiId, apiHash) {
    if (!TelegramClient) return { ok: false, error: "服务器未安装 telegram 包" };
    const client = new TelegramClient(new StringSession(""), Number(apiId), String(apiHash),
      { connectionRetries: 1, requestRetries: 1, timeout: 15, autoReconnect: false });
    try {
      await Promise.race([client.connect(),
        new Promise((_, rej) => setTimeout(() => rej(new Error("连接超时")), 20000))]);
      await client.invoke(new Api.help.GetConfig());
      return { ok: true };
    } catch (e) {
      return { ok: false, error: String(e && e.message || e).slice(0, 200) };
    } finally {
      try { await client.disconnect(); } catch {}
      try { await client.destroy(); } catch {}
    }
  }

  return { handle, connectAll, connectAccounts, syncOwnership, processScheduled, checkCredential, resolveAdChannel, exportContactTokenForTgId, importContactTokenForTgId, disconnectAccount: disconnectAccountById, onAccountDeleted, stats,
           shutdown: async () => { clearInterval(scheduledTimer);
             for (const key of [...pool.keys()]) {
               const [uid, aid] = key.split(":");
               await disconnectAccount({ id: Number(aid), user_id: Number(uid) }).catch(() => {});
             } } };
}

module.exports = { createTelegram };
