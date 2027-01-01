-- Conta de teste do Bullet pra testar acesso remoto real via API.
-- Senha forte gerada local, guardada so em arquivo local 600 fora do chat.
-- Role father = mesmo nivel do pai (schema so aceita father/admin).
-- Pra desativar depois: UPDATE app_users SET disabled_at = datetime('now') WHERE username='bullet.teste';
INSERT INTO app_users (id, username, role, password_hash, created_at, updated_at, password_must_change, temporary_password_expires_at, password_version, password_changed_at, email, email_alt)
VALUES ('110ea441-26d9-478b-82c7-171fdf914833', 'bullet.teste', 'father', 'pbkdf2-sha256$100000$-SrfDhG4dRIppvX1aCdsKw$2-CZEbEWeohuNFyoj_lz_SUdP7xg2BwRtsjn_AIHAhk', '2027-01-01T08:55:19.591691Z', '2027-01-01T08:55:19.591691Z', 0, NULL, 1, '2027-01-01T08:55:19.591691Z', NULL, NULL)
ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash, disabled_at=NULL, password_must_change=0, temporary_password_expires_at=NULL, password_version=COALESCE(app_users.password_version,0)+1, password_changed_at=excluded.password_changed_at, updated_at=excluded.updated_at;
