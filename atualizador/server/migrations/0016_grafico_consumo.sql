-- Gráfico de consumo em tempo real da rede toda.
-- daily_usage passa a separar download/upload a partir desta migração;
-- o total antigo continua em bytes e não é reescrito nem inventado.
ALTER TABLE daily_usage ADD COLUMN download_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE daily_usage ADD COLUMN upload_bytes INTEGER NOT NULL DEFAULT 0;

-- Deltas reais acumulados entre uma amostra e outra. Snapshot, eventos
-- e heartbeat alimentam o pendente; o heartbeat de 1 min fecha a amostra.
CREATE TABLE IF NOT EXISTS traffic_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  last_sample_at TEXT,
  pending_download_bytes INTEGER NOT NULL DEFAULT 0,
  pending_upload_bytes INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT
);
INSERT OR IGNORE INTO traffic_state
  (id, last_sample_at, pending_download_bytes, pending_upload_bytes, updated_at)
VALUES (1, NULL, 0, 0, NULL);

CREATE TABLE IF NOT EXISTS traffic_samples (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sampled_at TEXT NOT NULL,
  interval_sec REAL NOT NULL,
  download_bytes INTEGER NOT NULL DEFAULT 0,
  upload_bytes INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_traffic_samples_at
  ON traffic_samples(sampled_at DESC);
