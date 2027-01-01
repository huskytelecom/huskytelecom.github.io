-- Senha temporária definida pela ferramenta local do Socram.
-- Só o hash PBKDF2 fica no banco. No primeiro login (site do admin ou
-- app do pai) a troca é obrigatória e a temporária é invalidada.
ALTER TABLE app_users ADD COLUMN password_must_change INTEGER NOT NULL DEFAULT 0;
ALTER TABLE app_users ADD COLUMN temporary_password_expires_at TEXT;
ALTER TABLE app_users ADD COLUMN password_version INTEGER NOT NULL DEFAULT 0;
ALTER TABLE app_users ADD COLUMN password_changed_at TEXT;
