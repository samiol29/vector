-- Vector migration 0001: initial schema (docs/vector-spec.md §8, revision 3).
-- Extracted verbatim from the specification. Conventions: IDs are ULIDs (TEXT), times are INTEGER unix
-- milliseconds UTC, JSON columns are TEXT guarded by CHECK (json_valid(col)).
-- Forward-only: never edit an applied migration; add 0002_*.sql instead (the migrator checks checksums).

CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE daemon_runs (
  id TEXT PRIMARY KEY, version TEXT NOT NULL, started_at INTEGER NOT NULL,
  clean_shutdown_at INTEGER, crash_detected_at INTEGER, claude_code_version TEXT
);

-- Projects & repositories ---------------------------------------------------
CREATE TABLE repositories (
  id TEXT PRIMARY KEY,
  root_path TEXT NOT NULL UNIQUE,            -- git rev-parse --show-toplevel
  git_common_dir TEXT,                        -- groups worktrees of one repo
  remote_url_redacted TEXT,                   -- credentials stripped
  default_branch TEXT,
  first_seen_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL
);
CREATE TABLE projects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,                         -- config override or basename(root)
  repository_id TEXT REFERENCES repositories(id),
  path TEXT NOT NULL UNIQUE,                  -- non-git dirs are projects too
  pinned INTEGER NOT NULL DEFAULT 0,
  pr_tracking INTEGER NOT NULL DEFAULT 0,     -- opt-in gh usage
  approval_policy TEXT NOT NULL DEFAULT 'remote_allowed'
     CHECK (approval_policy IN ('remote_allowed','native_only')),
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);

-- Sessions -----------------------------------------------------------------
CREATE TABLE sessions (
  id TEXT PRIMARY KEY,
  claude_session_id TEXT NOT NULL UNIQUE,
  project_id TEXT REFERENCES projects(id),
  cwd TEXT, transcript_path TEXT,
  title TEXT,                                  -- session_title if provided
  model TEXT,
  status TEXT NOT NULL CHECK (status IN
     ('idle','working','awaiting_permission','needs_input','errored','ended','lost','stale')),
  status_reason TEXT,
  permission_mode TEXT CHECK (permission_mode IN
     ('default','acceptEdits','plan','auto','dontAsk','bypassPermissions')),
  permission_mode_observed_at INTEGER,
  pid INTEGER, pid_start_us INTEGER,
  contended INTEGER NOT NULL DEFAULT 0,
  bridge_session_id TEXT,                      -- Remote Control id
  start_source TEXT,                           -- startup|resume|clear|compact|fork|transcript_stat
  predecessor_session_id TEXT REFERENCES sessions(id),
  end_reason TEXT,
  current_activity TEXT,                       -- short label, e.g. "Bash: npm test"
  started_at INTEGER NOT NULL, last_event_at INTEGER NOT NULL,
  ended_at INTEGER,
  discovered_via TEXT NOT NULL DEFAULT 'hook'
);
CREATE INDEX sessions_status ON sessions(status, last_event_at DESC);
CREATE INDEX sessions_pid ON sessions(pid, pid_start_us);

CREATE TABLE subagents (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES sessions(id),
  agent_id TEXT NOT NULL, agent_type TEXT,
  started_at INTEGER NOT NULL, ended_at INTEGER,
  status TEXT NOT NULL CHECK (status IN ('running','completed','partial')),
  UNIQUE (session_id, agent_id)
);

CREATE TABLE permission_mode_observations (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES sessions(id),
  mode TEXT NOT NULL, observed_at INTEGER NOT NULL,
  via_event TEXT NOT NULL,                     -- hook event that carried it
  changed INTEGER NOT NULL                     -- 1 if differs from previous
);

-- Events -------------------------------------------------------------------
CREATE TABLE events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,       -- SSE cursor; monotonic
  id TEXT NOT NULL UNIQUE,
  schema TEXT NOT NULL,                        -- 'vector.event/1'
  type TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('debug','info','notice','warning','critical')),
  occurred_at INTEGER NOT NULL, received_at INTEGER NOT NULL,
  session_id TEXT REFERENCES sessions(id),
  project_id TEXT REFERENCES projects(id),
  source_kind TEXT NOT NULL CHECK (source_kind IN ('claude_hook','collector','daemon','user')),
  source_name TEXT NOT NULL,                   -- hook event name / collector name
  agent_id TEXT, tool_use_id TEXT,
  data TEXT NOT NULL CHECK (json_valid(data)),
  adapter TEXT, unknown_fields TEXT
);
CREATE INDEX events_session ON events(session_id, seq DESC);
CREATE INDEX events_type ON events(type, seq DESC);

CREATE TABLE raw_hook_events (                 -- 72 h retention, debugging only
  id TEXT PRIMARY KEY, received_at INTEGER NOT NULL,
  hook_event TEXT NOT NULL, frame TEXT NOT NULL,  -- REDACTED raw frame (see §9.3)
  parse_status TEXT NOT NULL
);

-- Permissions --------------------------------------------------------------
CREATE TABLE permission_requests (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES sessions(id),
  agent_id TEXT,
  tool_name TEXT NOT NULL,
  input_summary TEXT NOT NULL CHECK (json_valid(input_summary)),  -- redacted display form
  input_hash TEXT NOT NULL,                    -- sha256 canonical raw tool_input, for correlation
  mode_at_request TEXT,
  suggestions TEXT CHECK (suggestions IS NULL OR json_valid(suggestions)),
  risk_flags TEXT NOT NULL DEFAULT '[]',
  state TEXT NOT NULL CHECK (state IN ('pending','delivered','released','abandoned')),
  release_reason TEXT CHECK (release_reason IN
     ('presence','policy','no_device','timeout','native_answered','native_deny','daemon_restart','never_remote',
      'shim_disconnected','session_gone','degraded')),          -- NULL while pending/delivered
  hold_seconds INTEGER NOT NULL,
  requested_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, resolved_at INTEGER,
  outcome TEXT CHECK (outcome IN ('succeeded','failed','unknown'))   -- NULL until correlated
);
CREATE INDEX perm_pending ON permission_requests(state, expires_at);

CREATE TABLE permission_decisions (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL UNIQUE REFERENCES permission_requests(id),
  kind TEXT NOT NULL CHECK (kind IN
     ('deny','deny_interrupt','allow_once','allow_session_rule','allow_accept_edits')),
  note TEXT,
  device_id TEXT NOT NULL REFERENCES devices(id),
  signing_key_id TEXT NOT NULL REFERENCES device_keys(id),
  statement BLOB NOT NULL,                     -- exact signed bytes (§7.3.1)
  signature BLOB NOT NULL,                     -- DER ECDSA P-256 / SHA-256
  challenge_id TEXT NOT NULL UNIQUE REFERENCES auth_challenges(id),
  hook_output TEXT NOT NULL CHECK (json_valid(hook_output)),
  decided_at INTEGER NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE
);

-- Git / checks -------------------------------------------------------------
CREATE TABLE git_states (                      -- latest per repo
  repository_id TEXT PRIMARY KEY REFERENCES repositories(id),
  branch TEXT, head_oid TEXT, upstream TEXT,
  ahead INTEGER, behind INTEGER,
  staged INTEGER NOT NULL, unstaged INTEGER NOT NULL, untracked INTEGER NOT NULL,
  conflicted INTEGER NOT NULL,
  changed_files TEXT NOT NULL CHECK (json_valid(changed_files)),  -- [{path,xy}] cap 200
  recent_commits TEXT NOT NULL CHECK (json_valid(recent_commits)), -- [{oid,subject,at}] cap 10
  operation TEXT,                              -- merge|rebase|cherry-pick|bisect|null
  pr TEXT CHECK (pr IS NULL OR json_valid(pr)), -- {number,state,review,checks} via gh
  collected_at INTEGER NOT NULL, error TEXT
);
CREATE TABLE check_definitions (               -- mirrored from config on load
  id TEXT PRIMARY KEY,                         -- '<project>/<name>'
  project_id TEXT NOT NULL REFERENCES projects(id),
  name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('test','build','lint','typecheck','other')),
  argv TEXT NOT NULL CHECK (json_valid(argv)), -- exec, never shell
  timeout_s INTEGER NOT NULL, remote_trigger INTEGER NOT NULL DEFAULT 1,
  config_hash TEXT NOT NULL
);
CREATE TABLE check_runs (
  id TEXT PRIMARY KEY,
  check_id TEXT REFERENCES check_definitions(id),   -- NULL for passive observations
  project_id TEXT NOT NULL REFERENCES projects(id),
  session_id TEXT REFERENCES sessions(id),
  trigger TEXT NOT NULL CHECK (trigger IN ('phone','cli','schedule','observed_claude')),
  state TEXT NOT NULL CHECK (state IN ('queued','running','passed','failed','timed_out','cancelled','observed')),
  exit_code INTEGER, started_at INTEGER, finished_at INTEGER,
  output_tail TEXT,                            -- last 8 KiB, redacted
  head_oid TEXT, dirty INTEGER
);

-- Devices, auth, notifications, audit ------------------------------------
CREATE TABLE devices (
  id TEXT PRIMARY KEY, name TEXT NOT NULL,
  platform TEXT NOT NULL CHECK (platform IN ('ios')),   -- 'web' reserved for a future client
  app_version TEXT, os_version TEXT, model TEXT,
  scopes TEXT NOT NULL CHECK (json_valid(scopes)),  -- ["observe","approve","checks","admin"]
  push_key_ref TEXT NOT NULL,                  -- macOS Keychain item holding this device's 32-byte AES push key
  paired_at INTEGER NOT NULL, last_seen_at INTEGER,
  revoked_at INTEGER, revoked_reason TEXT
);
CREATE TABLE device_keys (                     -- Secure Enclave public keys registered by the phone
  id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL REFERENCES devices(id),
  purpose TEXT NOT NULL CHECK (purpose IN ('device','approval')),
  algorithm TEXT NOT NULL CHECK (algorithm IN ('ecdsa-p256-sha256')),
  public_key BLOB NOT NULL,                    -- X9.63 uncompressed point (65 bytes)
  access_control TEXT NOT NULL,                -- as reported at registration, e.g. 'privateKeyUsage' | 'privateKeyUsage+biometryCurrentSet'
  created_at INTEGER NOT NULL, last_used_at INTEGER,
  revoked_at INTEGER, revoked_reason TEXT       -- 'rekey'|'device_revoked'|'biometry_changed'
);
CREATE UNIQUE INDEX device_keys_active ON device_keys(device_id, purpose) WHERE revoked_at IS NULL;

CREATE TABLE auth_challenges (                 -- single-use nonces for sessions, decisions, admin actions
  id TEXT PRIMARY KEY,
  nonce_hash BLOB NOT NULL UNIQUE,             -- SHA-256 of the 32 random bytes sent to the phone
  device_id TEXT REFERENCES devices(id),       -- NULL only for pairing
  purpose TEXT NOT NULL CHECK (purpose IN ('session','decision','admin','pair','rekey')),
  target_id TEXT,                              -- permission_request id / admin action id
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER
);
CREATE TABLE access_tokens (                   -- short-lived bearer tokens minted from a device-key signature
  id TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES devices(id),
  token_hash BLOB NOT NULL UNIQUE,             -- SHA-256 of 32-byte random token
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,   -- 15 min
  revoked_at INTEGER
);
CREATE TABLE pairing_codes (
  code_hash BLOB PRIMARY KEY,
  purpose TEXT NOT NULL CHECK (purpose IN ('pair','rekey_approval')),
  device_id TEXT REFERENCES devices(id),       -- set for rekey_approval
  scopes TEXT NOT NULL,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER
);
CREATE TABLE apns_registrations (
  id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL REFERENCES devices(id),
  kind TEXT NOT NULL CHECK (kind IN ('alert','la_push_to_start','la_update')),
  token TEXT NOT NULL,                         -- hex
  environment TEXT NOT NULL CHECK (environment IN ('sandbox','production')),
  topic TEXT NOT NULL,                         -- bundle id, or '<bundle id>.push-type.liveactivity'
  live_activity_id TEXT REFERENCES live_activities(id),   -- for la_update
  created_at INTEGER NOT NULL, last_success_at INTEGER,
  last_error TEXT, failure_count INTEGER NOT NULL DEFAULT 0,
  invalidated_at INTEGER, invalidated_reason TEXT   -- 'Unregistered'|'BadDeviceToken'|'superseded'|'device_revoked'
);
CREATE UNIQUE INDEX apns_active ON apns_registrations(device_id, kind, token) WHERE invalidated_at IS NULL;

CREATE TABLE live_activities (
  id TEXT PRIMARY KEY,                         -- Vector id; also placed in attributes so the app can match it
  device_id TEXT NOT NULL REFERENCES devices(id),
  activity_id TEXT,                            -- ActivityKit Activity.id reported by the app
  started_via TEXT NOT NULL CHECK (started_via IN ('push_to_start','app')),
  state TEXT NOT NULL CHECK (state IN ('starting','active','ending','ended')),
  content_hash TEXT,                           -- of last sent content-state, to skip no-op updates
  last_update_at INTEGER, last_priority INTEGER,
  started_at INTEGER NOT NULL, rotate_at INTEGER NOT NULL,   -- started_at + 7h45m (8 h system limit)
  ended_at INTEGER,
  end_reason TEXT CHECK (end_reason IN ('idle','presence','rotate','user_dismissed','disabled','device_revoked','error'))
);
CREATE TABLE notifications (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,                          -- permission_needed|permission_resolved|turn_completed|turn_failed|session_lost|check_failed|daemon_crash
  dedupe_key TEXT NOT NULL,
  session_id TEXT, project_id TEXT, permission_request_id TEXT,
  title TEXT NOT NULL, body TEXT NOT NULL,     -- plaintext as rendered after NSE decryption (stored locally only)
  collapse_id TEXT,                            -- apns-collapse-id (≤ 64 bytes)
  interruption_level TEXT NOT NULL DEFAULT 'active' CHECK (interruption_level IN ('passive','active','time-sensitive')),
  created_at INTEGER NOT NULL,
  delivered_count INTEGER NOT NULL DEFAULT 0, failed_count INTEGER NOT NULL DEFAULT 0,
  last_apns_id TEXT, last_apns_status INTEGER, last_apns_reason TEXT,
  suppressed_reason TEXT                       -- quiet_hours|presence|rate_limit|disabled
);
CREATE UNIQUE INDEX notif_dedupe ON notifications(dedupe_key);
CREATE TABLE audit_log (                       -- never pruned
  id TEXT PRIMARY KEY, at INTEGER NOT NULL,
  actor_kind TEXT NOT NULL CHECK (actor_kind IN ('device','cli','daemon')),
  device_id TEXT, action TEXT NOT NULL, target TEXT,
  result TEXT NOT NULL,                        -- ok|denied|conflict|invalid|bad_signature|challenge_expired|error
  detail TEXT NOT NULL CHECK (json_valid(detail)),
  remote_addr TEXT, ts_user_login TEXT
);
CREATE INDEX audit_at ON audit_log(at DESC);
