-- gram-multi business tables. Lives in its OWN D1 database (gram-db),
-- independent of any Auth provider's database.
-- user_id is the INTERNAL users.id (see identities mapping below).
-- SQLite/D1 dialect; identical DDL runs on local SQLite for development.

CREATE TABLE IF NOT EXISTS gram_profiles (
  user_id     INTEGER PRIMARY KEY,
  ai_enabled  INTEGER NOT NULL DEFAULT 0,
  quota       INTEGER NOT NULL DEFAULT 2,   -- max bound TG accounts
  vault_salt  TEXT,                          -- reserved: optional vault-password layer
  created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS tg_accounts (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id        INTEGER NOT NULL,
  tg_user_id     TEXT NOT NULL DEFAULT '',
  nickname       TEXT NOT NULL DEFAULT '',
  session_cipher TEXT NOT NULL DEFAULT '',   -- AES-256-GCM ciphertext, never plaintext
  owner_server   TEXT NOT NULL DEFAULT '',   -- server-pool reservation: which instance owns the live connection
  heartbeat_at   TEXT,
  better_node_id INTEGER,                    -- auto-migration candidate (lib/nodes.js)
  better_since   INTEGER,                    -- ms epoch candidate first seen better
  last_auto_migrated_at INTEGER,             -- ms epoch, 24h auto-migration cooldown
  created_at     TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_tg_accounts_user ON tg_accounts(user_id);

CREATE TABLE IF NOT EXISTS api_credentials (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id         INTEGER NOT NULL,
  name            TEXT NOT NULL DEFAULT '',
  api_id          TEXT NOT NULL DEFAULT '',
  api_hash_cipher TEXT NOT NULL DEFAULT '',
  created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_api_credentials_user ON api_credentials(user_id);

CREATE TABLE IF NOT EXISTS ai_configs (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER NOT NULL,
  name       TEXT NOT NULL DEFAULT '',
  account_id TEXT NOT NULL DEFAULT '',
  token_cipher TEXT NOT NULL DEFAULT '',
  model      TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_ai_configs_user ON ai_configs(user_id);

CREATE TABLE IF NOT EXISTS ai_faqs (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER NOT NULL,
  scope      TEXT NOT NULL DEFAULT 'all',    -- 'all' or a tg_accounts.id
  question   TEXT NOT NULL DEFAULT '',
  answer     TEXT NOT NULL DEFAULT '',
  status     TEXT NOT NULL DEFAULT 'approved', -- approved | pending (AI-proposed)
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_ai_faqs_user ON ai_faqs(user_id);

-- ---- GramJS migration additions (multi-user chat) ----
-- NOTE: added columns on existing tables are also listed here for fresh
-- installs via the ALTERs in lib/db.js migrations (SQLite/D1 have no
-- ADD COLUMN IF NOT EXISTS); the CREATEs above stay the base shape.
CREATE TABLE IF NOT EXISTS scheduled_messages (
  id          TEXT PRIMARY KEY,
  user_id     INTEGER NOT NULL,
  account_id  INTEGER NOT NULL,
  chat_id     TEXT NOT NULL,
  chat_name   TEXT NOT NULL DEFAULT '',
  text        TEXT NOT NULL,
  send_at     TEXT NOT NULL,
  repeat      TEXT NOT NULL DEFAULT 'none',  -- none | daily | weekly
  status      TEXT NOT NULL DEFAULT 'pending', -- pending|sending|sent|failed
  error       TEXT,
  created_at  TEXT NOT NULL DEFAULT (datetime('now')),
  last_sent_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_scheduled_user ON scheduled_messages(user_id);
CREATE INDEX IF NOT EXISTS idx_scheduled_due ON scheduled_messages(status, send_at);

-- Anti-delete archive: lightweight copy of messages seen while online.
CREATE TABLE IF NOT EXISTS archived_messages (
  user_id     INTEGER NOT NULL,
  account_id  INTEGER NOT NULL,
  chat_id     TEXT NOT NULL,
  message_id  INTEGER NOT NULL,
  sender_id   TEXT,
  sender_name TEXT,
  text        TEXT NOT NULL DEFAULT '',
  media_type  TEXT,
  media_size  INTEGER,
  date        INTEGER NOT NULL DEFAULT 0,  -- ms epoch
  out         INTEGER NOT NULL DEFAULT 0,
  deleted_at  INTEGER,                     -- ms epoch, set when TG reports deletion
  self_deleted INTEGER NOT NULL DEFAULT 0, -- deleted via this UI: no bubble
  PRIMARY KEY (user_id, account_id, chat_id, message_id)
);
CREATE INDEX IF NOT EXISTS idx_archive_user_acct ON archived_messages(user_id, account_id, date);

-- ---- Admin console / groups / global pool (2026-12-19) ----
CREATE TABLE IF NOT EXISTS user_groups (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  max_tg_accounts INTEGER NOT NULL DEFAULT 2,
  ai_enabled INTEGER NOT NULL DEFAULT 0,
  scheduled_enabled INTEGER NOT NULL DEFAULT 1,
  anti_revoke_enabled INTEGER NOT NULL DEFAULT 1,
  ad_free INTEGER NOT NULL DEFAULT 0,       -- group members see no ads
  badge_color TEXT NOT NULL DEFAULT '',    -- member badge: ''=auto gold for member groups, 'none'=off, '#rrggbb'
  is_default INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS auth_providers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL DEFAULT '',
  issuer TEXT NOT NULL DEFAULT '',
  client_id TEXT NOT NULL DEFAULT '',
  client_secret_cipher TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  sort_order INTEGER NOT NULL DEFAULT 0,
  source TEXT NOT NULL DEFAULT 'admin',  -- 'env-seed' = one-time OAUTH_* bootstrap
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS global_api_credentials (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL DEFAULT '',
  api_id TEXT NOT NULL DEFAULT '',
  api_hash_cipher TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'unknown', -- unknown|ok|reachable|error|disabled
  last_error TEXT,
  last_checked_at INTEGER,
  use_count INTEGER NOT NULL DEFAULT 0,
  last_used_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS site_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS admin_auth (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  password_hash TEXT NOT NULL DEFAULT '', -- scrypt; env ADMIN_PASSWORD also always valid
  totp_secret_cipher TEXT NOT NULL DEFAULT '', -- reserved: TOTP later
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS ai_global_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  enabled INTEGER NOT NULL DEFAULT 0,
  provider TEXT NOT NULL DEFAULT '',
  base_url TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  api_key_cipher TEXT NOT NULL DEFAULT '',
  extra_json TEXT NOT NULL DEFAULT '{}',
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS server_nodes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL DEFAULT '',
  region TEXT NOT NULL DEFAULT '',
  address TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'unknown', -- unknown|online|degraded|offline|maintenance
  capacity INTEGER NOT NULL DEFAULT 0,
  note TEXT NOT NULL DEFAULT '',
  keepalive_enabled INTEGER NOT NULL DEFAULT 1,
  health TEXT NOT NULL DEFAULT 'unknown', -- unknown|ok|degraded|down
  last_checked_at TEXT,
  last_status_code INTEGER,
  latency_ms INTEGER,
  tg_connected INTEGER,                   -- deep heartbeat: TG clients connected
  tg_expected INTEGER,                    -- deep heartbeat: accounts this node should carry
  disk_free_mb INTEGER,
  disk_total_mb INTEGER,
  mem_free_mb INTEGER,
  mem_total_mb INTEGER,
  d1_write_ok INTEGER,                    -- 1 = D1 flush queue healthy (local = 1)
  health_detail TEXT,                     -- JSON: reasons behind the health tier
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- ---- Independent D1 + multi-Auth identity layer + node pairing (2026-12-19) ----
-- Internal user ids are issued by this system; every business row hangs off
-- the internal id, never an Auth provider's sub. identities maps
-- (provider_key=issuer, sub) -> internal user, so subs from different
-- providers cannot collide and one person can link several providers.
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS identities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  provider_key TEXT NOT NULL,             -- issuer URL (env fallback: OAUTH_ISSUER)
  sub TEXT NOT NULL,                      -- provider subject, stored as text
  user_id INTEGER NOT NULL,               -- internal users.id
  username TEXT NOT NULL DEFAULT '',
  nickname TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  last_login_at TEXT,
  UNIQUE (provider_key, sub)
);
CREATE INDEX IF NOT EXISTS idx_identities_user ON identities(user_id);
CREATE TABLE IF NOT EXISTS push_subscriptions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  endpoint TEXT NOT NULL UNIQUE,
  keys_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

-- ---- Email registration / invites / points / bot / USDT (2026-12-19) ----
-- Email+password accounts hang off the internal users.id like identities do;
-- a user may have both an email account and linked OAuth identities.
CREATE TABLE IF NOT EXISTS email_accounts (
  user_id INTEGER PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,               -- stored lowercased
  password_hash TEXT NOT NULL,              -- scrypt (lib/crypto hashPassword)
  verified_at TEXT,                         -- NULL until verification link clicked
  verify_token_hash TEXT,                   -- sha256 of the emailed token
  verify_expires_at INTEGER,                -- ms epoch
  reset_token_hash TEXT,                    -- sha256 of forgot-password token (1h)
  reset_expires_at INTEGER,                 -- ms epoch
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS invite_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT NOT NULL UNIQUE,
  source TEXT NOT NULL DEFAULT 'admin',     -- admin | points | usdt
  owner_user_id INTEGER,                    -- buyer (points/usdt); NULL for admin codes
  status TEXT NOT NULL DEFAULT 'unused',    -- unused | used | disabled
  used_by INTEGER,
  used_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_invite_owner ON invite_codes(owner_user_id);
CREATE INDEX IF NOT EXISTS idx_invite_status ON invite_codes(status);
CREATE TABLE IF NOT EXISTS user_points (
  user_id INTEGER PRIMARY KEY,
  balance INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS point_ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  delta INTEGER NOT NULL,
  reason TEXT NOT NULL DEFAULT '',          -- checkin | buy_invite | buy_slot | buy_member | buy_adfree | usdt_buy_points | admin
  ref TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_ledger_user ON point_ledger(user_id);
CREATE TABLE IF NOT EXISTS checkins (
  user_id INTEGER NOT NULL,
  date TEXT NOT NULL,                       -- Asia/Shanghai YYYY-MM-DD
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (user_id, date)
);
CREATE TABLE IF NOT EXISTS bot_bindings (
  user_id INTEGER PRIMARY KEY,
  tg_user_id TEXT NOT NULL UNIQUE,
  tg_username TEXT NOT NULL DEFAULT '',
  bound_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS bot_bind_codes (
  code_hash TEXT PRIMARY KEY,               -- sha256 of the one-time code
  user_id INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,              -- ms epoch
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS usdt_orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,                 -- 0 = anonymous gate purchase (no account yet)
  type TEXT NOT NULL DEFAULT 'invite',      -- invite | points
  points INTEGER NOT NULL DEFAULT 0,        -- points granted on payment (type='points')
  address TEXT NOT NULL,                    -- TRC20 receiving address at order time
  amount_micro INTEGER NOT NULL,            -- exact USDT amount x1e6 (random tail)
  status TEXT NOT NULL DEFAULT 'pending',   -- pending | paid | expired
  tx_id TEXT,
  invite_code_id INTEGER,
  anon_token_hash TEXT,                     -- sha256 of browser-held order token (anon only)
  anon_ip TEXT,                             -- creator IP for pending-order caps (anon only)
  created_at INTEGER NOT NULL,              -- ms epoch
  expires_at INTEGER NOT NULL,              -- ms epoch
  paid_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_usdt_status ON usdt_orders(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_usdt_user ON usdt_orders(user_id);

-- ---- Ads in the chat list (2026-12-19) ----
-- type 'chat' mimics a dialog row (click opens the channel / link);
-- type 'banner' fills one dialog-row-height strip with an image or text.
-- Groups with ad_free=1 never receive ads from GET /api/ads.
CREATE TABLE IF NOT EXISTS ads (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL DEFAULT 'chat',        -- chat | banner
  title TEXT NOT NULL DEFAULT '',
  subtitle TEXT NOT NULL DEFAULT '',        -- preview line (chat) / sub line (banner)
  avatar_url TEXT NOT NULL DEFAULT '',      -- chat type
  image_url TEXT NOT NULL DEFAULT '',       -- banner type (object-fit: cover)
  link TEXT NOT NULL DEFAULT '',            -- @username / t.me link / any URL
  show_label INTEGER NOT NULL DEFAULT 1,    -- show the 推广 badge
  enabled INTEGER NOT NULL DEFAULT 1,
  sort INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- ---- Multi-node full service + user settings sync / PIN (2026-12-20) ----
-- Every full node connects to the same D1 (replica + periodic refresh in
-- lib/db.js). leader_lease is the singleton-task lease: exactly one row,
-- claimed/renewed with conditional UPDATEs (directly against D1 when the
-- backend is D1, see lib/leader.js) so bot polling / USDT chain checks /
-- scheduled sends / health checks / takeover sweep run on one node only.
-- holder: 'main@<hostname>' or 'node:<server_nodes.id>@<hostname>';
-- expires_at / updated_at are ms epoch. CREATE IF NOT EXISTS here is how
-- old databases pick up new tables (same as ads etc. above); column
-- additions to existing tables live in lib/db.js ADDITIONS.
CREATE TABLE IF NOT EXISTS leader_lease (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  holder TEXT NOT NULL DEFAULT '',
  expires_at INTEGER NOT NULL DEFAULT 0,   -- ms epoch; <= now = claimable
  updated_at INTEGER                       -- ms epoch of last claim/renew
);
-- Per-user synced UI settings + app-lock PIN (hash only, scrypt via
-- lib/crypto hashPassword; PIN reset token sha256 + ms-epoch expiry,
-- same pattern as email_accounts reset tokens).
CREATE TABLE IF NOT EXISTS user_settings (
  user_id INTEGER PRIMARY KEY,
  settings_json TEXT NOT NULL DEFAULT '{}',
  pin_hash TEXT,                           -- scrypt:<salt>:<hash>, never plaintext
  pin_len INTEGER,                         -- 4-6, for the lock-screen dots
  pin_reset_token_hash TEXT,               -- sha256 of the emailed token
  pin_reset_expires_at INTEGER,            -- ms epoch (1h)
  updated_at INTEGER                       -- ms epoch
);

-- ---- Node health tiers / mutual probes / user latency (2026-12-20) ----
-- node_probes: latest deep-ping result per (prober, target) pair only,
-- upserted in place so mutual probing does not amplify D1 writes.
-- from/to_node_id use carrier ids (0 = main, no server_nodes row).
-- A node counts offline only when its heartbeat is stale AND no recent
-- probe succeeded (double view, see lib/nodes.js).
CREATE TABLE IF NOT EXISTS node_probes (
  from_node_id INTEGER NOT NULL,
  to_node_id   INTEGER NOT NULL,
  ok           INTEGER NOT NULL DEFAULT 0,
  latency_ms   INTEGER,
  checked_at   INTEGER NOT NULL,           -- ms epoch
  error        TEXT,
  PRIMARY KEY (from_node_id, to_node_id)
);
CREATE INDEX IF NOT EXISTS idx_node_probes_to ON node_probes(to_node_id, checked_at);
-- Anonymous user-side latency reports (POST /api/node-latency): the
-- front-door speed-test results browsers measured, per node. Rows
-- older than 7 days are pruned on write. node_id 0 = main.
CREATE TABLE IF NOT EXISTS node_user_latency (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  node_id    INTEGER NOT NULL,
  latency_ms INTEGER NOT NULL,
  created_at INTEGER NOT NULL              -- ms epoch
);
CREATE INDEX IF NOT EXISTS idx_node_user_latency ON node_user_latency(node_id, created_at);

-- ---- Session cloud backup (2026-12-20) ----
-- D1 keeps only the latest encrypted snapshot (id=1); Google Drive
-- keeps the full history (<root>/<YYYY>/<MM>/tgYYMMDDHHMM.enc).
-- envelope is the JSON .enc file content: timestamp + account_count
-- in the clear, payload AES-256-GCM encrypted (lib/backup.js).
-- Exclusions: accounts the user logged out of / deleted — scrubbed
-- from the latest snapshot and filtered out of older Drive history
-- at restore time so an exited account can never come back.
CREATE TABLE IF NOT EXISTS session_backups (
  id            INTEGER PRIMARY KEY CHECK (id = 1),
  filename      TEXT NOT NULL DEFAULT '',
  envelope      TEXT NOT NULL DEFAULT '',
  account_count INTEGER NOT NULL DEFAULT 0,
  created_at    INTEGER NOT NULL DEFAULT 0,  -- ms epoch
  drive_file_id TEXT,
  drive_status  TEXT NOT NULL DEFAULT '',    -- uploaded|failed|not_configured|skipped
  last_error    TEXT,
  updated_at    INTEGER
);
CREATE TABLE IF NOT EXISTS session_backup_exclusions (
  account_id INTEGER PRIMARY KEY,            -- tg_accounts.id at exit time
  user_id    INTEGER NOT NULL,
  deleted_at INTEGER NOT NULL                -- ms epoch
);
-- Deleted users: filtered out of user-backup restore (old Drive
-- history can never resurrect a deleted user; new registrations get
-- a new id and are unaffected).
CREATE TABLE IF NOT EXISTS user_backup_exclusions (
  user_id INTEGER PRIMARY KEY,
  deleted_at INTEGER NOT NULL
);
