-- Alerta de queda em massa: 7+ clientes registrados, não internos,
-- caindo numa janela curta. As observações ficam separadas dos avisos
-- individuais para deduplicar por cliente e não gerar spam.
CREATE TABLE IF NOT EXISTS mass_drop_drops (
  username TEXT PRIMARY KEY,
  dropped_at TEXT NOT NULL,
  source TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mass_drop_drops_time
  ON mass_drop_drops(dropped_at DESC);

CREATE TABLE IF NOT EXISTS mass_drop_incidents (
  id TEXT PRIMARY KEY,
  alert_id TEXT NOT NULL,
  started_at TEXT NOT NULL,
  last_alert_at TEXT NOT NULL,
  last_drop_at TEXT NOT NULL,
  client_count INTEGER NOT NULL,
  usernames_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mass_drop_incidents_alert
  ON mass_drop_incidents(last_alert_at DESC);
