-- Presença por sessão PPPoE ativa, separada do consumo.
--
-- Snapshot da MikroTik chega em pedaços de 5 clientes. Cliente ausente
-- de um pedaço não pode virar offline; só quem veio no pedaço tem a
-- presença renovada (last_active_at, mesmo com bytes zero) ou marcada
-- como sem sessão (last_inactive_at). Se a MikroTik parar de enviar,
-- o servidor expira a presença após 15 minutos na leitura do sync.
-- Clientes, pagamentos e consumo não são apagados nem alterados.
ALTER TABLE clients ADD COLUMN last_active_at TEXT;
ALTER TABLE clients ADD COLUMN last_inactive_at TEXT;

UPDATE clients
SET last_active_at = last_seen_at
WHERE status = 'online' AND last_seen_at IS NOT NULL;

UPDATE clients
SET last_inactive_at = last_seen_at
WHERE status != 'online' AND last_seen_at IS NOT NULL;
