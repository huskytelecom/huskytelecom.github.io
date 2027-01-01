-- Husky 3.1: VPN automática pela fila de comandos + login usuário/senha.
-- Senha nunca em texto puro: password_hash é PBKDF2-SHA256 com salt.
CREATE TABLE IF NOT EXISTS app_users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL CHECK (role IN ('father', 'admin')),
  password_hash TEXT NOT NULL,
  disabled_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_login_at TEXT
);

ALTER TABLE devices ADD COLUMN user_id TEXT REFERENCES app_users(id);
ALTER TABLE devices ADD COLUMN username TEXT;

-- Recria commands aceitando vpn_provision/vpn_revoke. O payload de VPN
-- NÃO guarda a PSK: ela é descriptografada só na entrega autenticada
-- para a MikroTik e some do payload ao confirmar o resultado.
CREATE TABLE commands_new (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL CHECK (type IN (
    'create_client', 'cut', 'reactivate', 'vpn_provision', 'vpn_revoke'
  )),
  username TEXT NOT NULL,
  client_id TEXT REFERENCES clients(id),
  target_device_id TEXT,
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
INSERT INTO commands_new (
  id, type, username, client_id, target_device_id, status, payload_json,
  message, created_by_device_id, created_at, delivered_at, lease_until,
  completed_at
)
SELECT
  id, type, username, client_id, NULL, status, payload_json,
  message, created_by_device_id, created_at, delivered_at, lease_until,
  completed_at
FROM commands;
DROP TABLE commands;
ALTER TABLE commands_new RENAME TO commands;
CREATE INDEX IF NOT EXISTS idx_commands_status ON commands(status, created_at);
CREATE INDEX IF NOT EXISTS idx_commands_target
  ON commands(type, username, status, created_at);
