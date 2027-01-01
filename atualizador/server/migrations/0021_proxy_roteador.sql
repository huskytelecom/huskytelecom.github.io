-- sync-leve-5: proxy do roteador do cliente sem VPN.
-- A RB está atrás de NAT: ela busca (poll outbound, token mikrotik
-- existente) 1 request HTTP por vez da fila e devolve a resposta em
-- chunks. O IP alvo é o da sessão PPPoE conhecido pelo servidor
-- (clients.current_ip) no momento de abrir a sessão; o app nunca
-- manda IP/host. Sessão dura 10 min, é do usuário/aparelho dono e
-- os cookies do roteador ficam aqui, por sessão, nunca no app.
-- Corpo/headers são apagados ao concluir/expirar/fechar (login do
-- roteador pode passar pelo corpo). Não apaga dado existente.

CREATE TABLE IF NOT EXISTS router_proxy_sessions (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL REFERENCES clients(id),
  owner_device_id TEXT NOT NULL,
  owner_user_id TEXT,
  -- IP da sessão PPPoE (snapshot). Só o servidor e a RB veem;
  -- nenhuma resposta para o app inclui este campo.
  target_ip TEXT NOT NULL,
  port INTEGER NOT NULL DEFAULT 80 CHECK (port IN (80, 8080, 443)),
  scheme TEXT NOT NULL DEFAULT 'http' CHECK (scheme IN ('http', 'https')),
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'closed', 'expired')),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  last_used_at TEXT,
  closed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_router_proxy_sessions_owner
  ON router_proxy_sessions(owner_device_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_router_proxy_sessions_expires
  ON router_proxy_sessions(expires_at);

CREATE TABLE IF NOT EXISTS router_proxy_requests (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES router_proxy_sessions(id),
  seq INTEGER NOT NULL,
  method TEXT NOT NULL CHECK (method IN
    ('GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS')),
  scheme TEXT NOT NULL CHECK (scheme IN ('http', 'https')),
  port INTEGER NOT NULL CHECK (port IN (80, 8080, 443)),
  path TEXT NOT NULL,
  query TEXT NOT NULL DEFAULT '',
  -- Headers já filtrados (allowlist) e corpo base64 do app.
  -- Ambos viram NULL quando a resposta termina ou a sessão fecha.
  request_headers_json TEXT,
  request_body_base64 TEXT,
  status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN
    ('queued', 'delivered', 'receiving', 'done', 'failed',
     'expired', 'cancelled')),
  attempts INTEGER NOT NULL DEFAULT 0,
  lease_until TEXT,
  delivered_at TEXT,
  response_status INTEGER,
  -- Headers da resposta já processados: sem Set-Cookie (vai para a
  -- jar), sem Content-Length (recalculado) e Location reescrito.
  response_headers_json TEXT,
  response_content_length INTEGER,
  redirect_json TEXT,
  redirect_blocked INTEGER NOT NULL DEFAULT 0,
  received_bytes INTEGER NOT NULL DEFAULT 0,
  chunks_received INTEGER NOT NULL DEFAULT 0,
  error_code TEXT,
  error_message TEXT,
  created_at TEXT NOT NULL,
  completed_at TEXT,
  expires_at TEXT NOT NULL,
  result_expires_at TEXT,
  UNIQUE (session_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_router_proxy_requests_queue
  ON router_proxy_requests(status, created_at);
CREATE INDEX IF NOT EXISTS idx_router_proxy_requests_session
  ON router_proxy_requests(session_id, status, created_at);
CREATE INDEX IF NOT EXISTS idx_router_proxy_requests_expires
  ON router_proxy_requests(expires_at);

-- Resposta do roteador em chunks base64 (cada chunk é base64 dos
-- bytes crus daquele pedaço; o servidor junta e entrega inteiro).
CREATE TABLE IF NOT EXISTS router_proxy_response_chunks (
  request_id TEXT NOT NULL REFERENCES router_proxy_requests(id),
  chunk_index INTEGER NOT NULL,
  data_base64 TEXT NOT NULL,
  byte_length INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (request_id, chunk_index)
);

-- Jar de cookies por sessão (host-only: Domain é ignorado/recusado
-- no código; o alvo é um IP só). Apagada ao expirar/fechar.
CREATE TABLE IF NOT EXISTS router_proxy_cookies (
  session_id TEXT NOT NULL REFERENCES router_proxy_sessions(id),
  name TEXT NOT NULL,
  value TEXT NOT NULL,
  path TEXT NOT NULL DEFAULT '/',
  secure INTEGER NOT NULL DEFAULT 0,
  http_only INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (session_id, name, path)
);
CREATE INDEX IF NOT EXISTS idx_router_proxy_cookies_session
  ON router_proxy_cookies(session_id);
