-- Sinal óptico da ONU (OLT V-SOL EPON), somente leitura.
-- MACs ficam só no servidor para casar ONU x PPPoE; não vão para o app.
ALTER TABLE clients ADD COLUMN pppoe_mac TEXT;
ALTER TABLE clients ADD COLUMN optical_pon INTEGER;
ALTER TABLE clients ADD COLUMN optical_onu INTEGER;
ALTER TABLE clients ADD COLUMN optical_mac TEXT;
ALTER TABLE clients ADD COLUMN optical_rx_dbm REAL;
ALTER TABLE clients ADD COLUMN optical_tx_dbm REAL;
ALTER TABLE clients ADD COLUMN optical_quality TEXT;
ALTER TABLE clients ADD COLUMN optical_match_method TEXT;
ALTER TABLE clients ADD COLUMN optical_checked_at TEXT;

CREATE TABLE IF NOT EXISTS optical_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  status TEXT,
  host TEXT,
  readings_count INTEGER NOT NULL DEFAULT 0,
  matched_count INTEGER NOT NULL DEFAULT 0,
  unmatched_count INTEGER NOT NULL DEFAULT 0,
  checked_at TEXT,
  message TEXT
);
INSERT OR IGNORE INTO optical_state (id, status) VALUES (1, 'unknown');
