-- Código de entrada vinculado a um usuário específico do app.
-- Antes o código era só por papel (pai/admin); agora a aba Código lista
-- os usuários existentes e gera um código que só entra com aquele usuário.
ALTER TABLE pairing_codes ADD COLUMN username TEXT;
ALTER TABLE pairing_codes ADD COLUMN user_id TEXT REFERENCES app_users(id);
CREATE INDEX IF NOT EXISTS idx_pairing_codes_username
  ON pairing_codes(username, used_at, expires_at);
