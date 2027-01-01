-- Husky Telecom — schema inicial (Cloudflare D1 / SQLite)
-- Tokens e códigos de pareamento: só o hash SHA-256 fica no banco.

CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('father', 'admin')),
  fcm_token TEXT,
  created_at TEXT NOT NULL,
  last_seen_at TEXT
);

CREATE TABLE IF NOT EXISTS pairing_codes (
  id TEXT PRIMARY KEY,
  code_hash TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL CHECK (role IN ('father', 'admin')),
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_tokens (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  scope TEXT NOT NULL CHECK (scope IN ('device', 'mikrotik')),
  device_id TEXT REFERENCES devices(id),
  created_at TEXT NOT NULL,
  revoked_at TEXT,
  last_used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_api_tokens_scope ON api_tokens(scope, revoked_at);

CREATE TABLE IF NOT EXISTS clients (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  phone TEXT,
  address TEXT,
  due_day INTEGER,
  price_cents INTEGER,
  plan TEXT,
  note TEXT,
  router_ip TEXT,
  current_ip TEXT,
  status TEXT NOT NULL DEFAULT 'offline' CHECK (status IN ('online', 'offline', 'cut')),
  status_info TEXT,
  last_seen_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS payments (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL REFERENCES clients(id),
  month TEXT NOT NULL,
  paid INTEGER NOT NULL DEFAULT 0,
  method TEXT,
  amount_cents INTEGER,
  paid_at TEXT,
  updated_at TEXT NOT NULL,
  UNIQUE (client_id, month)
);

CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT,
  username TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);

-- payload_json pode conter a senha temporária de create_client; é apagado
-- (NULL) assim que a MikroTik confirma o resultado do comando.
CREATE TABLE IF NOT EXISTS commands (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL CHECK (type IN ('create_client', 'cut', 'reactivate')),
  username TEXT NOT NULL,
  client_id TEXT REFERENCES clients(id),
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'delivered', 'done', 'failed')),
  payload_json TEXT,
  message TEXT,
  created_by_device_id TEXT,
  created_at TEXT NOT NULL,
  delivered_at TEXT,
  lease_until TEXT,
  completed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_commands_status ON commands(status, created_at);

-- Idempotência dos eventos up/down vindos da MikroTik.
CREATE TABLE IF NOT EXISTS events_seen (
  event_id TEXT PRIMARY KEY,
  username TEXT,
  type TEXT,
  created_at TEXT NOT NULL
);

-- Bytes cumulativos da última leitura de cada sessão PPPoE.
-- O consumo diário entra pelo delta em relação a esta tabela.
CREATE TABLE IF NOT EXISTS sessions_usage (
  username TEXT NOT NULL,
  session_id TEXT NOT NULL,
  bytes_in INTEGER NOT NULL DEFAULT 0,
  bytes_out INTEGER NOT NULL DEFAULT 0,
  total_bytes INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (username, session_id)
);

-- Consumo por dia (data no fuso America/Sao_Paulo, formato YYYY-MM-DD).
CREATE TABLE IF NOT EXISTS daily_usage (
  username TEXT NOT NULL,
  date TEXT NOT NULL,
  bytes INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (username, date)
);

CREATE TABLE IF NOT EXISTS audit_log (
  id TEXT PRIMARY KEY,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at DESC);

-- Rate limit de janela fixa: uma linha por chave, janela atual guardada.
CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS mikrotik_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  router_name TEXT,
  version TEXT,
  uptime_sec INTEGER,
  cpu_load INTEGER,
  active_count INTEGER NOT NULL DEFAULT 0,
  last_seen_at TEXT
);
