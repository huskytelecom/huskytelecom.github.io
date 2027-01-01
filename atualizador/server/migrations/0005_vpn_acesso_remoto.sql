-- Husky VPN (acesso remoto IKEv2): uma identidade por aparelho pareado.
-- A PSK fica criptografada (AES-GCM) em psk_cipher; nunca em texto puro.
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS vpn_devices (
  device_id TEXT PRIMARY KEY REFERENCES devices(id),
  identity TEXT NOT NULL UNIQUE,
  psk_cipher TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','ready','revoked')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  imported_at TEXT,
  revoked_at TEXT
);
