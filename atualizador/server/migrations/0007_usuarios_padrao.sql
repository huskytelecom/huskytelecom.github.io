-- Usuários padrão do app Husky, definidos pelo Socram.
-- Pai: antonioadmisp | Socram/admin: ceohuskyisp
-- A senha de entrada pode ser o código gerado daquele papel.
-- Senha fixa continua opcional e, se já existir, é preservada.
INSERT INTO settings (key, value, updated_at) VALUES
  ('login_username_father', 'antonioadmisp', '2026-12-30T23:10:00.000Z'),
  ('login_username_admin', 'ceohuskyisp', '2026-12-30T23:10:00.000Z')
ON CONFLICT(key) DO UPDATE SET
  value = excluded.value,
  updated_at = excluded.updated_at;

-- password_hash impossível de propósito: sem senha fixa até o Socram
-- criar uma. O login com código gerado continua funcionando.
INSERT INTO app_users
  (id, username, role, password_hash, disabled_at, created_at, updated_at)
VALUES
  ('user-antonioadmisp', 'antonioadmisp', 'father',
   'pbkdf2-sha256$100000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
   NULL, '2026-12-30T23:10:00.000Z', '2026-12-30T23:10:00.000Z'),
  ('user-ceohuskyisp', 'ceohuskyisp', 'admin',
   'pbkdf2-sha256$100000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
   NULL, '2026-12-30T23:10:00.000Z', '2026-12-30T23:10:00.000Z')
ON CONFLICT(username) DO UPDATE SET
  role = excluded.role,
  disabled_at = NULL,
  updated_at = excluded.updated_at;
