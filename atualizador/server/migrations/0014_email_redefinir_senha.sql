ALTER TABLE app_users ADD COLUMN email TEXT;
CREATE TABLE IF NOT EXISTS password_reset_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_password_reset_user
  ON password_reset_tokens(user_id, created_at);
UPDATE app_users
   SET email = 'killergaab@gmail.com'
 WHERE username = 'ceohuskyisp'
   AND (email IS NULL OR email = '');
UPDATE app_users
   SET email = 'antoniomarcossilvamachado@gmail.com'
 WHERE username = 'antonioadminisp'
   AND (email IS NULL OR email = '');
ALTER TABLE app_users ADD COLUMN email_alt TEXT;
UPDATE app_users
   SET email_alt = 'ceohuskyisp@gmail.com'
 WHERE username = 'antonioadminisp'
   AND (email_alt IS NULL OR email_alt = '');
