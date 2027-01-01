-- Porta que abriu no teste do aparelho (80/8080/443), cache p/ o app
-- abrir o roteador direto nela. NULL = não respondeu/nunca testado.
ALTER TABLE clients ADD COLUMN device_remote_port INTEGER;
