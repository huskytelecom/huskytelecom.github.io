-- sync-leve-2: índice também custa escrita no D1. Estes só serviam
-- para retenção/busca rara em tabelas pequenas; manter custava uma
-- linha de índice a cada heartbeat/snapshot/evento. As consultas
-- continuam funcionando (varredura pequena), só param de pagar
-- escrita toda hora. Não apaga dado nenhum.
DROP INDEX IF EXISTS idx_sessions_usage_updated;
DROP INDEX IF EXISTS idx_events_seen_created;
DROP INDEX IF EXISTS idx_rate_limits_window;
DROP INDEX IF EXISTS idx_pairing_codes_expires;
DROP INDEX IF EXISTS idx_password_reset_expires;
DROP INDEX IF EXISTS idx_clients_pppoe_mac;
DROP INDEX IF EXISTS idx_clients_optical_mac;
