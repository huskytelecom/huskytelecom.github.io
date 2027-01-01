-- sync-leve-6: proxy do roteador adaptado à RB real (RouterOS
-- 6.49.5). O /tool fetch não expõe status/headers/Set-Cookie/
-- redirect da resposta nem faz base64, então a RB busca o próximo
-- request em texto chave=valor (next-rsc) e devolve o corpo cru
-- (result-raw, até 60000 bytes). Ao abrir uma sessão de proxy o
-- servidor enfileira o comando proxy_start para a RB acordar o
-- loop de polling só enquanto houver sessão ativa; heartbeat e
-- commands também informam proxyActiveUntil/activeSessions.
-- Recria commands aceitando proxy_start, preservando linhas e
-- índices. Não apaga cliente, pagamento, consumo nem usuário.

CREATE TABLE commands_new (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL CHECK (type IN (
    'create_client', 'cut', 'reactivate', 'check_client',
    'vpn_provision', 'vpn_revoke', 'proxy_start'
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
CREATE UNIQUE INDEX IF NOT EXISTS idx_commands_active_unique
  ON commands(type, username)
  WHERE status IN ('pending', 'delivered');
CREATE INDEX IF NOT EXISTS idx_commands_lease
  ON commands(status, lease_until);
