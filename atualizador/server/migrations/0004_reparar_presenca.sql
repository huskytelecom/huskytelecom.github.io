-- Repara presença gravada antes da correção snapshot/heartbeat.
-- Não apaga cliente, pagamento nem consumo. O próximo snapshot (2 min)
-- e heartbeat (1 min) renovam last_active_at de quem estiver ativo.
UPDATE clients
SET last_active_at = last_seen_at
WHERE status = 'online'
  AND last_seen_at IS NOT NULL
  AND (last_active_at IS NULL OR last_active_at < last_seen_at);

UPDATE clients
SET last_inactive_at = NULL
WHERE last_active_at IS NOT NULL
  AND last_inactive_at IS NOT NULL
  AND last_active_at >= last_inactive_at;
