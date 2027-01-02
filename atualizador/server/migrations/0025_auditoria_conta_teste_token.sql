-- sync-leve-26: so a parte de token da auditoria 25.
-- A desativacao da conta bullet.teste foi ADIADA de proposito:
-- ela e a conta da sonda real que valida o acesso remoto; desativar
-- agora cegaria o teste. Desativar depois que Socram confirmar
-- roteadores completos <8s, numa migration propria (0026+).
-- Expiracao opcional de token de aparelho (novos logins 90 dias;
-- token antigo e o da RB ficam sem vencimento).
ALTER TABLE api_tokens ADD COLUMN expires_at TEXT;
