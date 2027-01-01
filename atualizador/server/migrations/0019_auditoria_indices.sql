-- Auditoria vpn-wifi-husky-2: índices de desempenho/retenção e um
-- comando ativo por tipo+cliente garantido pelo banco (antes era só
-- conferência no código, que corrida entre dois toques furava).
-- Não apaga cliente, pagamento, consumo nem usuário.

-- Duplicados ativos antigos: fica o mais novo (é o que o app mostrou
-- por último); os anteriores falham e o payload é apagado, inclusive
-- senha temporária de create_client que estivesse esperando.
UPDATE commands
   SET status = 'failed',
       message = 'substituido por comando mais novo (auditoria)',
       payload_json = NULL,
       lease_until = NULL,
       completed_at = COALESCE(completed_at, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
 WHERE status IN ('pending', 'delivered')
   AND EXISTS (
     SELECT 1 FROM commands newer
      WHERE newer.type = commands.type
        AND newer.username = commands.username
        AND newer.status IN ('pending', 'delivered')
        AND newer.rowid > commands.rowid
   );

CREATE UNIQUE INDEX IF NOT EXISTS idx_commands_active_unique
  ON commands(type, username)
  WHERE status IN ('pending', 'delivered');

-- Gráfico/sync consultam consumo por data; a PK é (username, date).
CREATE INDEX IF NOT EXISTS idx_daily_usage_date
  ON daily_usage(date, username);

-- Retenção periódica (closeTrafficSample) e buscas por aparelho.
CREATE INDEX IF NOT EXISTS idx_sessions_usage_updated
  ON sessions_usage(updated_at);
CREATE INDEX IF NOT EXISTS idx_events_seen_created
  ON events_seen(created_at);
CREATE INDEX IF NOT EXISTS idx_rate_limits_window
  ON rate_limits(window_start);
CREATE INDEX IF NOT EXISTS idx_pairing_codes_expires
  ON pairing_codes(expires_at);
CREATE INDEX IF NOT EXISTS idx_password_reset_expires
  ON password_reset_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_api_tokens_device
  ON api_tokens(device_id, revoked_at);
CREATE INDEX IF NOT EXISTS idx_devices_user
  ON devices(user_id);
CREATE INDEX IF NOT EXISTS idx_commands_lease
  ON commands(status, lease_until);
CREATE INDEX IF NOT EXISTS idx_clients_pppoe_mac
  ON clients(pppoe_mac);
CREATE INDEX IF NOT EXISTS idx_clients_optical_mac
  ON clients(optical_mac);
