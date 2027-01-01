-- Atualização pela nuvem: só anuncia quando o Socram aprovar.
-- Campos ficam em settings (app_update_*); começa desligado.
INSERT INTO settings (key, value, updated_at) VALUES
  ('app_update_approved', 'false', '2026-12-30T23:12:00.000Z')
ON CONFLICT(key) DO NOTHING;
