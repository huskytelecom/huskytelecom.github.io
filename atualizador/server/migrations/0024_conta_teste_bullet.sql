-- REDIGIDO na auditoria sync-leve-25: a versao original desta
-- migracao criava uma conta de teste permanente com hash de senha
-- no pacote. O hash foi removido desta copia e a conta NAO e mais
-- criada aqui. Em banco onde a 0024 original ja rodou, a 0025
-- desativa a conta e revoga as sessoes dela (sem apagar dados).
-- Nao reaplicar a versao antiga deste arquivo.
SELECT 1;
