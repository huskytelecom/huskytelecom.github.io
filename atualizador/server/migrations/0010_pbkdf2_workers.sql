-- Correção PBKDF2 no Cloudflare Workers: acima de 100.000 iterações o
-- runtime recusa (NotSupportedError), então hashes/dummy de 210.000 não
-- verificam em produção. O dummy impossível dos usuários padrão passa a
-- 100.000. Hash real antigo de 210.000 (se existir) não tem como ser
-- verificado no Workers: precisa ser redefinido pela ferramenta/app,
-- que grava o novo hash já em 100.000.
UPDATE app_users
   SET password_hash = 'pbkdf2-sha256$100000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
 WHERE password_hash = 'pbkdf2-sha256$210000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
