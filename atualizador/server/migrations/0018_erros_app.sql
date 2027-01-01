-- Relatórios de erro do app/servidor, já limpos no app e de novo no servidor.
-- Sem senha, token, email, telefone, IP, MAC ou dado de cliente.
CREATE TABLE IF NOT EXISTS app_error_reports (
  id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  kind TEXT NOT NULL,
  screen TEXT NOT NULL,
  action TEXT NOT NULL,
  message TEXT NOT NULL,
  stack TEXT,
  http_status INTEGER,
  endpoint TEXT,
  app_version TEXT,
  app_version_code INTEGER,
  android_version TEXT,
  device_model TEXT,
  role TEXT,
  device_id TEXT,
  count INTEGER NOT NULL DEFAULT 1,
  occurred_at TEXT NOT NULL,
  received_at TEXT NOT NULL,
  resolved_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_app_error_reports_received
  ON app_error_reports(received_at DESC);
CREATE INDEX IF NOT EXISTS idx_app_error_reports_fingerprint
  ON app_error_reports(fingerprint, device_id, received_at DESC);
