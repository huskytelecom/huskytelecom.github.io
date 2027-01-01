-- Online PPPoE separado de ping/acesso remoto do aparelho.
ALTER TABLE clients ADD COLUMN device_ping_status TEXT;
ALTER TABLE clients ADD COLUMN device_remote_status TEXT;
ALTER TABLE clients ADD COLUMN device_checked_at TEXT;
ALTER TABLE clients ADD COLUMN device_check_ip TEXT;

CREATE TABLE commands_new (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL CHECK (type IN (
    'create_client', 'cut', 'reactivate', 'check_client',
    'vpn_provision', 'vpn_revoke'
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
  id, type, username, client_id, target_device_id, status, payload_json,
  message, created_by_device_id, created_at, delivered_at, lease_until,
  completed_at
FROM commands;
DROP TABLE commands;
ALTER TABLE commands_new RENAME TO commands;
CREATE INDEX IF NOT EXISTS idx_commands_status
  ON commands(status, created_at);
CREATE INDEX IF NOT EXISTS idx_commands_target
  ON commands(type, username, status, created_at);
