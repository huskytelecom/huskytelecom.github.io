-- Correção do usuário padrão do pai: antonioadminisp (com "admin").
-- A linha antiga antonioadmisp é renomeada/mesclada sem apagar a senha
-- temporária/fixa já definida, sem trocar o id quando só ela existe e
-- sem derrubar aparelhos/sessões. O servidor também aceita o nome antigo
-- como alias temporário de entrada, mas só mostra/grava o nome novo.

-- Se os dois existirem, preserva a credencial mais recente. O hash dummy
-- dos usuários padrão nunca ganha de uma senha realmente definida.
UPDATE app_users
   SET role = 'father',
       password_hash = (SELECT old.password_hash FROM app_users old
                         WHERE old.username = 'antonioadmisp'),
       disabled_at = (SELECT old.disabled_at FROM app_users old
                       WHERE old.username = 'antonioadmisp'),
       last_login_at = COALESCE(
         (SELECT old.last_login_at FROM app_users old
           WHERE old.username = 'antonioadmisp'), last_login_at),
       password_must_change = (SELECT old.password_must_change
                                FROM app_users old
                               WHERE old.username = 'antonioadmisp'),
       temporary_password_expires_at = (
         SELECT old.temporary_password_expires_at FROM app_users old
          WHERE old.username = 'antonioadmisp'),
       password_version = (SELECT old.password_version FROM app_users old
                            WHERE old.username = 'antonioadmisp'),
       password_changed_at = (SELECT old.password_changed_at
                               FROM app_users old
                              WHERE old.username = 'antonioadmisp'),
       updated_at = (SELECT old.updated_at FROM app_users old
                      WHERE old.username = 'antonioadmisp')
 WHERE username = 'antonioadminisp'
   AND EXISTS (SELECT 1 FROM app_users old
                WHERE old.username = 'antonioadmisp')
   AND (
     password_hash = 'pbkdf2-sha256$100000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
     OR COALESCE(password_changed_at, updated_at, '') <
        COALESCE((SELECT COALESCE(old.password_changed_at, old.updated_at)
                    FROM app_users old
                   WHERE old.username = 'antonioadmisp'), '')
   );

-- Aparelhos/sessões do nome antigo passam para a conta nova, sem revogar
-- token nem VPN. Se só existia o nome antigo, o id é preservado abaixo.
UPDATE devices
   SET user_id = (SELECT id FROM app_users
                   WHERE username = 'antonioadminisp')
 WHERE user_id IN (SELECT id FROM app_users
                    WHERE username = 'antonioadmisp')
   AND EXISTS (SELECT 1 FROM app_users
                WHERE username = 'antonioadminisp');

DELETE FROM app_users
 WHERE username = 'antonioadmisp'
   AND EXISTS (SELECT 1 FROM app_users
                WHERE username = 'antonioadminisp');

-- Caso normal em produção: só existia antonioadmisp. Renomeia a mesma
-- linha, mantendo id, hash, validade da temporária e sessões ligadas.
UPDATE app_users
   SET username = 'antonioadminisp',
       role = 'father'
 WHERE username = 'antonioadmisp';

-- Banco novo/sem usuário do pai: cria o padrão já com o nome certo.
INSERT INTO app_users
  (id, username, role, password_hash, disabled_at, created_at, updated_at,
   password_must_change, temporary_password_expires_at, password_version,
   password_changed_at)
VALUES
  ('user-antonioadminisp', 'antonioadminisp', 'father',
   'pbkdf2-sha256$100000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
   NULL, '2026-12-30T23:10:00.000Z', '2026-12-30T23:10:00.000Z',
   0, NULL, 0, NULL)
ON CONFLICT(username) DO UPDATE SET
  role = 'father';

UPDATE devices
   SET username = 'antonioadminisp'
 WHERE username = 'antonioadmisp';

INSERT INTO settings (key, value, updated_at) VALUES
  ('login_username_father', 'antonioadminisp', '2026-12-30T23:10:00.000Z'),
  ('login_username_admin', 'ceohuskyisp', '2026-12-30T23:10:00.000Z')
ON CONFLICT(key) DO UPDATE SET
  value = excluded.value,
  updated_at = excluded.updated_at;
