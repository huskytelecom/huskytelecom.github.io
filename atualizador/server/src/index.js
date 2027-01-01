// Husky Telecom — backend (Cloudflare Worker + D1, sem dependências npm).
//
// Contrato (Android e MikroTik seguem exatamente isto):
//   Admin (Bearer ADMIN_TOKEN): POST /v1/admin/pairing-codes,
//                               POST /v1/admin/mikrotik-token
//   Pareamento:                 POST /v1/pair
//   Login usuário/senha:        POST /v1/login
//   Usuários (admin/Socram):    POST /v1/admin/users (temporary:true opcional)
//                               POST /v1/login/change-password
//                               POST /v1/app/admin/users
//                               POST /v1/app/admin/father-password-reset
//                               POST /v1/admin/users/temporary-both
//                               POST /v1/app/admin/temporary-password-both
//                               POST /v1/web/father-password-reset
//                               POST /v1/web/temporary-password-both
//                               GET  /v1/app/admin/users
//   Erros do app:               POST /v1/app/error-reports (aparelho)
//                               GET  /v1/app/admin/error-reports (Socram)
//                               POST /v1/app/admin/error-reports/:id/resolve
//   Aparelho (escopo device):   GET  /v1/app/sync
//                               GET  /v1/app/traffic
//                               POST /v1/app/clients
//                               POST /v1/app/clients/:id/payment
//                               POST /v1/app/import
//                               POST /v1/app/commands
//                               GET  /v1/app/commands/status
//                               POST /v1/app/fcm-token
//                               GET  /v1/app/export
//   MikroTik (escopo mikrotik): POST /v1/mikrotik/heartbeat
//                               POST /v1/mikrotik/events
//                               POST /v1/mikrotik/snapshot
//                               GET  /v1/mikrotik/commands?limit=5
//                               GET  /v1/mikrotik/commands/wait?wait=40
//                               POST /v1/mikrotik/commands/:id/result
//   VPN automática:             POST /v1/app/vpn-profile (aparelho)
//                               POST /v1/admin/vpn-config (admin)
//                               POST /v1/app/admin/vpn-config (Socram)
//                               A MikroTik recebe vpn_provision/vpn_revoke
//                               pela fila de comandos e confirma o resultado.
//                               GET  /v1/admin/vpn-identities.rsc (admin)
//                               POST /v1/admin/vpn-imported (admin)
//                               DELETE /v1/admin/vpn-devices/:id (admin)
//   Proxy roteador sem VPN:     POST /v1/app/router-proxy/sessions
//                               GET  /v1/app/router-proxy/sessions/:id
//                               DELETE /v1/app/router-proxy/sessions/:id
//                               POST /v1/app/router-proxy/sessions/:id/requests
//                               GET  /v1/app/router-proxy/sessions/:id/requests?ids=
//                               GET  /v1/app/router-proxy/sessions/:id/requests/:rid
//                               GET  /v1/mikrotik/router-proxy/next-rsc
//                               POST /v1/mikrotik/router-proxy/requests/:rid/result-raw
//                               (legado, RB real não usa: poll/result JSON)
//   Público:                    GET  /v1/health
//
// Segurança: tokens aleatórios guardados só como hash SHA-256; códigos de
// pareamento idem, uso único e com expiração; rate limit geral em memória + sensíveis no D1; sem CORS
// (app nativo e MikroTik não precisam); logs sem segredos (este arquivo
// não loga corpo, token nem senha).

import { parseUsername } from "./parser.js";
import { sendPush } from "./push.js";
import { matchOpticalReadings, normalizeMac, normalizeReading } from "./optical.js";

const SERVER_VERSION = "sync-leve-17";
const DEFAULT_LOGIN_USERNAMES = { father: "antonioadminisp", admin: "ceohuskyisp" };
// Alias temporário: o nome antigo continua entrando na mesma conta do pai,
// mas nenhuma tela/resposta nova mostra ou grava esse nome.
const LEGACY_FATHER_USERNAME = "antonioadmisp";

export { parseUsername, sendPush, rewriteProxyBodyBytes, proxyRawBodyError,
  chooseProxySessionPort, proxyChunkAssemblyError };

// ---------------------------------------------------------------- utilidades

class HttpError extends Error {
  constructor(status, message, code = null, headers = null) {
    super(message);
    this.status = status;
    this.code = code;
    this.headers = headers;
  }
}

/** decodeURIComponent que não derruba a requisição com % malformado. */
function safeDecode(value) {
  try { return decodeURIComponent(value); } catch { return String(value || ""); }
}

const SECURITY_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: SECURITY_HEADERS });
}

function nowIso() {
  return new Date().toISOString();
}

/** Data de hoje (YYYY-MM-DD) no fuso America/Sao_Paulo. */
export function todaySaoPaulo(date = new Date()) {
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: "America/Sao_Paulo",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).format(date);
}

/** Soma dias a uma data YYYY-MM-DD (aritmética em UTC, sem fuso). */
function addDays(dateStr, days) {
  const [y, m, d] = dateStr.split("-").map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d + days));
  return dt.toISOString().slice(0, 10);
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Comparação em tempo constante para strings de mesmo tamanho (hashes). */
function timingSafeEqual(a, b) {
  const ea = new TextEncoder().encode(a);
  const eb = new TextEncoder().encode(b);
  let diff = ea.length ^ eb.length;
  const len = Math.max(ea.length, eb.length);
  for (let i = 0; i < len; i++) diff |= (ea[i] || 0) ^ (eb[i] || 0);
  return diff === 0;
}

function randomToken() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return "husky_" + btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// Alfabeto legível: sem 0/O, 1/I/L para não confundir ao digitar.
const READABLE = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
function randomReadable(length) {
  // Rejection sampling: sem viés de módulo no alfabeto legível.
  const limit = Math.floor(256 / READABLE.length) * READABLE.length;
  let out = "";
  while (out.length < length) {
    const bytes = new Uint8Array(length - out.length + 8);
    crypto.getRandomValues(bytes);
    for (const b of bytes) {
      if (b < limit && out.length < length) out += READABLE[b % READABLE.length];
    }
  }
  return out;
}

// ------------------------------------------------------------- validação

async function readBody(request, maxBytes = 256 * 1024) {
  const declared = Number(request.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new HttpError(413, "corpo muito grande");
  }
  const text = await request.text();
  if (new TextEncoder().encode(text).length > maxBytes) {
    throw new HttpError(413, "corpo muito grande");
  }
  if (!text.trim()) return {};
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw new HttpError(400, "JSON inválido");
  }
  if (data === null || typeof data !== "object" || Array.isArray(data)) {
    throw new HttpError(400, "corpo deve ser um objeto JSON");
  }
  return data;
}

function optString(value, field, max = 200) {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (typeof value !== "string") throw new HttpError(400, `${field} deve ser texto`);
  const v = value.trim();
  if (v.length > max) throw new HttpError(400, `${field} muito longo`);
  return v === "" ? null : v;
}

const FIELD_LABELS = {
  password: "senha", newPassword: "nova senha", username: "usuário",
};
function reqString(value, field, max = 200, min = 1) {
  const label = FIELD_LABELS[field] || field;
  if (value === undefined || value === null
      || (typeof value === "string" && value.trim() === "")) {
    throw new HttpError(400, label === field ? `${field} é obrigatório.` : `Informe a ${label}.`, "campo_obrigatorio");
  }
  if (typeof value !== "string") {
    throw new HttpError(400, `O campo ${label} deve ser texto.`, "campo_invalido");
  }
  const v = value.trim();
  if (v.length < min) {
    throw new HttpError(400,
      label === field
        ? `${field} precisa ter pelo menos ${min} caracteres.`
        : `A ${label} precisa ter pelo menos ${min} caracteres (sem contar espaços nas pontas).`,
      field.includes("assword") ? "senha_curta" : "campo_curto");
  }
  if (v.length > max) {
    throw new HttpError(400, label === field ? `${field} pode ter no máximo ${max} caracteres.` : `A ${label} pode ter no máximo ${max} caracteres.`, field.includes("assword") ? "senha_longa" : "campo_longo");
  }
  return v;
}

function optInt(value, field, min, max) {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    throw new HttpError(400, `${field} deve ser inteiro entre ${min} e ${max}`);
  }
  return value;
}

function reqBool(value, field) {
  if (typeof value !== "boolean") throw new HttpError(400, `${field} deve ser true/false`);
  return value;
}

const USERNAME_RE = /^[a-z0-9][a-z0-9._@-]{0,63}$/;
/**
 * Chave de correspondência do PPPoE: caixa, espaços e acentos não podem
 * fazer o mesmo cliente virar outro (ou sumir) entre Active Connections,
 * secret, heartbeat e cadastro do app.
 */
function canonicalUsername(value) {
  if (typeof value !== "string") return null;
  const u = value.normalize("NFD").replace(/[\u0300-\u036f]/g, "")
    .trim().toLowerCase().replace(/\s+/g, "");
  return USERNAME_RE.test(u) ? u : null;
}
function normalizeUsername(value, field = "username") {
  if (typeof value !== "string" || !value.trim()) {
    throw new HttpError(400, `${field} é obrigatório`);
  }
  const u = canonicalUsername(value);
  if (!u) throw new HttpError(400, `${field} inválido`);
  return u;
}

// ------------------------------------------------------------------- banco

async function one(db, sql, ...params) {
  return (await db.prepare(sql).bind(...params).first()) || null;
}
async function all(db, sql, ...params) {
  const { results } = await db.prepare(sql).bind(...params).all();
  return results || [];
}
async function run(db, sql, ...params) {
  return db.prepare(sql).bind(...params).run();
}
function stmt(db, sql, ...params) {
  return db.prepare(sql).bind(...params);
}
/**
 * D1 aceita no máximo 100 variáveis ligadas por consulta (não é o
 * limite de 999 do SQLite): passar disso dá "too many SQL variables"
 * e derruba o heartbeat inteiro com 81 clientes (username IN +
 * session_id IN = 162). Toda consulta com IN de tamanho variável
 * fatia por aqui, já contando as variáveis fixas da consulta e
 * quantas cada item ocupa (ex.: par username+session_id ocupa 2,
 * então vão 50 pares por consulta, usando o índice da PK).
 */
const D1_MAX_VARS = 100;
function inChunks(values, varsPerValue = 1, fixedVars = 0) {
  const size = Math.max(1,
    Math.floor((D1_MAX_VARS - fixedVars) / varsPerValue));
  const chunks = [];
  for (let i = 0; i < values.length; i += size) {
    chunks.push(values.slice(i, i + size));
  }
  return chunks;
}
function marks(values) {
  return values.map(() => "?").join(",");
}
/** Executa escritas em lote (1 round-trip ao D1 por lote, quando há batch). */
async function runBatch(db, statements) {
  const results = [];
  for (let i = 0; i < statements.length; i += 50) {
    const slice = statements.slice(i, i + 50);
    if (typeof db.batch === "function") results.push(...await db.batch(slice));
    else for (const st of slice) results.push(await st.run());
  }
  return results;
}

async function audit(db, actor, action, detail = {}) {
  await run(
    db,
    "INSERT INTO audit_log (id, actor, action, detail, created_at) VALUES (?, ?, ?, ?, ?)",
    crypto.randomUUID(), actor, action, JSON.stringify(detail), nowIso(),
  );
}

async function createAlert(db, kind, title, detail, username) {
  const id = crypto.randomUUID();
  await run(
    db,
    "INSERT INTO alerts (id, kind, title, detail, username, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    id, kind, title, detail || null, username || null, nowIso(),
  );
  return id;
}

function pushLater(ctx, env, db, title, body, data) {
  const p = sendPush(env, db, title, body, data).catch(() => {});
  if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(p);
  // Sem ctx (testes), a promessa roda solta; sendPush nunca lança.
}

// ------------------------------------------------------- queda em massa
// 7+ clientes registrados e não internos caindo em até 5 minutos geram
// UM aviso destacado. Novas quedas do mesmo incidente só atualizam a
// contagem no aviso já criado durante 30 minutos, sem nova notificação.
// Tentativa PPPoE desconhecida nem chega aqui: evento sem cliente
// cadastrado é ignorado antes, e snapshot só conta transição de cliente
// conhecido que estava online.
const MASS_DROP_THRESHOLD = 7;
const MASS_DROP_WINDOW_MS = 5 * 60 * 1000;
const MASS_DROP_COOLDOWN_MS = 30 * 60 * 1000;

function isInternalUsername(username) {
  const parsed = parseUsername(username);
  return parsed?.internal === true;
}

function massDropText(count, names) {
  const shown = names.slice(0, 12);
  const extra = names.length > shown.length
    ? ` e mais ${names.length - shown.length}` : "";
  return {
    title: `⚠ Caíram ${count} pessoas de uma vez`,
    detail: `Pode ter acontecido algo no local. ${count} clientes caíram em até 5 minutos: ${shown.join(", ")}${extra}.`,
  };
}

/** Cliente voltou: a queda antiga não conta para um incidente futuro. */
async function clearMassDropCandidates(db, usernames) {
  const unique = [...new Set((usernames || [])
    .map((username) => String(username || "").trim().toLowerCase())
    .filter(Boolean))];
  if (unique.length === 0) return;
  // Heartbeat/snapshot chamam isto toda hora: só escreve se existe
  // candidato para limpar (DELETE vazio também custa no D1).
  const existing = [];
  for (const slice of inChunks(unique)) {
    const rows = await all(db,
      `SELECT username FROM mass_drop_drops
        WHERE username IN (${marks(slice)})`, ...slice);
    existing.push(...rows.map((row) => row.username));
  }
  if (existing.length === 0) return;
  const writes = inChunks(existing).map((slice) => stmt(
    db,
    `DELETE FROM mass_drop_drops
      WHERE username IN (${marks(slice)})`,
    ...slice,
  ));
  await runBatch(db, writes);
}

async function recordMassDropCandidates(ctx, env, db, candidates, source) {
  const unique = [...new Set((candidates || [])
    .map((username) => String(username || "").trim().toLowerCase())
    .filter((username) => username && !isInternalUsername(username)))];
  if (unique.length === 0) return null;

  const nowMs = Date.now();
  const now = new Date(nowMs).toISOString();
  const writes = unique.map((username) => stmt(
    db,
    `INSERT INTO mass_drop_drops (username, dropped_at, source) VALUES (?, ?, ?)
     ON CONFLICT(username) DO UPDATE SET
       dropped_at = excluded.dropped_at, source = excluded.source`,
    username, now, source,
  ));
  writes.push(stmt(
    db,
    "DELETE FROM mass_drop_drops WHERE dropped_at < ?",
    new Date(nowMs - 24 * 60 * 60 * 1000).toISOString(),
  ));
  await runBatch(db, writes);

  const rows = await all(
    db,
    `SELECT d.username, c.name
       FROM mass_drop_drops d
       JOIN clients c ON c.username = d.username
      WHERE d.dropped_at >= ?
      ORDER BY d.dropped_at ASC, c.name ASC`,
    new Date(nowMs - MASS_DROP_WINDOW_MS).toISOString(),
  );
  const drops = rows.filter((row) => !isInternalUsername(row.username));
  if (drops.length < MASS_DROP_THRESHOLD) return null;

  const usernames = drops.map((row) => row.username);
  const names = drops.map((row) => row.name || row.username);
  const text = massDropText(drops.length, names);
  const cooldownSince = new Date(nowMs - MASS_DROP_COOLDOWN_MS).toISOString();
  const recent = await one(
    db,
    `SELECT * FROM mass_drop_incidents
      WHERE last_alert_at >= ?
      ORDER BY last_alert_at DESC LIMIT 1`,
    cooldownSince,
  );
  if (recent) {
    // Mesmo incidente: atualiza contagem/nomes no aviso existente, mas
    // não cria outro aviso nem manda outra notificação.
    await runBatch(db, [
      stmt(
        db,
        `UPDATE mass_drop_incidents
            SET last_drop_at = ?, client_count = ?, usernames_json = ?
          WHERE id = ?`,
        now, drops.length, JSON.stringify(usernames), recent.id,
      ),
      stmt(
        db,
        "UPDATE alerts SET title = ?, detail = ? WHERE id = ?",
        text.title, text.detail, recent.alert_id,
      ),
    ]);
    return { created: false, count: drops.length, alertId: recent.alert_id };
  }

  // Id determinístico por janela: duas requisições simultâneas disputam
  // o mesmo incidente e só uma cria o aviso. A consulta de cooldown
  // acima impede um segundo aviso por 30 minutos.
  const incidentId = `mass-${Math.floor(nowMs / MASS_DROP_COOLDOWN_MS)}`
    + `-${Math.floor(nowMs / MASS_DROP_WINDOW_MS)}`;
  const alertId = crypto.randomUUID();
  const inserted = await run(
    db,
    `INSERT OR IGNORE INTO mass_drop_incidents
       (id, alert_id, started_at, last_alert_at, last_drop_at,
        client_count, usernames_json)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    incidentId, alertId, now, now, now, drops.length,
    JSON.stringify(usernames),
  );
  if (!inserted.meta || inserted.meta.changes === 0) {
    const existing = await one(
      db, "SELECT * FROM mass_drop_incidents WHERE id = ?", incidentId);
    if (existing && existing.last_alert_at < cooldownSince) {
      // Incidente antigo caiu no mesmo id determinístico: abre um novo.
      const newIncidentId = `mass-${crypto.randomUUID()}`;
      await run(
        db,
        `INSERT INTO mass_drop_incidents
           (id, alert_id, started_at, last_alert_at, last_drop_at,
            client_count, usernames_json)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        newIncidentId, alertId, now, now, now, drops.length,
        JSON.stringify(usernames),
      );
      await run(
        db,
        "INSERT INTO alerts (id, kind, title, detail, username, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        alertId, "mass_drop", text.title, text.detail, null, now,
      );
      await audit(db, "mikrotik", "mass_drop_alert", {
        count: drops.length, usernames, source,
      });
      pushLater(ctx, env, db, text.title, text.detail, {
        kind: "mass_drop", count: drops.length, urgent: "true",
      });
      return { created: true, count: drops.length, alertId };
    }
    if (existing) {
      await runBatch(db, [
        stmt(
          db,
          `UPDATE mass_drop_incidents
              SET last_drop_at = ?, client_count = ?, usernames_json = ?
            WHERE id = ?`,
          now, drops.length, JSON.stringify(usernames), existing.id,
        ),
        stmt(
          db,
          "UPDATE alerts SET title = ?, detail = ? WHERE id = ?",
          text.title, text.detail, existing.alert_id,
        ),
      ]);
      return { created: false, count: drops.length, alertId: existing.alert_id };
    }
    return null;
  }

  await run(
    db,
    "INSERT INTO alerts (id, kind, title, detail, username, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    alertId, "mass_drop", text.title, text.detail, null, now,
  );
  await audit(db, "mikrotik", "mass_drop_alert", {
    count: drops.length, usernames, source,
  });
  pushLater(ctx, env, db, text.title, text.detail, {
    kind: "mass_drop", count: drops.length, urgent: "true",
  });
  return { created: true, count: drops.length, alertId };
}

// -------------------------------------------------------------- rate limit

async function rateLimit(db, key, limit, windowSec) {
  const nowSec = Math.floor(Date.now() / 1000);
  const bucket = Math.floor(nowSec / windowSec) * windowSec;
  const row = await one(
    db,
    `INSERT INTO rate_limits (key, window_start, count) VALUES (?, ?, 1)
     ON CONFLICT(key) DO UPDATE SET
       count = CASE WHEN window_start = excluded.window_start THEN count + 1 ELSE 1 END,
       window_start = excluded.window_start
     RETURNING count`,
    key, bucket,
  );
  if (row && row.count > limit) {
    const retryAfter = Math.max(1, bucket + windowSec - nowSec);
    throw new HttpError(429, "muitas tentativas, aguarde", "rate_limit",
      { "retry-after": String(retryAfter) });
  }
}

// Limite geral por IP em memória do isolate: NÃO grava no D1 a cada
// requisição (polling da MikroTik/app estourava as escritas do plano
// grátis). É uma trava grossa contra flood; os limites sensíveis
// (login, esqueci a senha, VPN, erros) continuam no D1, persistentes.
const memoryRateBuckets = new Map();
function memoryRateLimit(key, limit, windowSec) {
  const nowSec = Math.floor(Date.now() / 1000);
  const bucket = Math.floor(nowSec / windowSec) * windowSec;
  if (memoryRateBuckets.size > 5000) {
    for (const [k, v] of memoryRateBuckets) {
      if (v.bucket !== bucket) memoryRateBuckets.delete(k);
    }
  }
  const current = memoryRateBuckets.get(key);
  const count = current && current.bucket === bucket ? current.count + 1 : 1;
  memoryRateBuckets.set(key, { bucket, count });
  if (count > limit) {
    throw new HttpError(429, "muitas tentativas, aguarde", "rate_limit",
      { "retry-after": String(Math.max(1, bucket + windowSec - nowSec)) });
  }
}

function clientIp(request) {
  // Só o header que a Cloudflare injeta. X-Forwarded-For é forjável por
  // quem chama direto e furaria rate limit e o bloqueio de VPN no Wi-Fi
  // da Husky (comparação com o IP público da MikroTik).
  const ip = (request.headers.get("cf-connecting-ip") || "").trim();
  return ip && ip.length <= 64 ? ip : "unknown";
}

// --------------------------------------------------------------------- auth

function bearerToken(request) {
  const header = request.headers.get("authorization") || "";
  const m = /^Bearer\s+(.+)$/i.exec(header.trim());
  return m ? m[1].trim() : null;
}

async function requireAdmin(request, env) {
  if (!env.ADMIN_TOKEN) throw new HttpError(503, "admin não configurado");
  const token = bearerToken(request);
  if (!token) throw new HttpError(401, "não autorizado");
  const [given, expected] = await Promise.all([sha256Hex(token), sha256Hex(env.ADMIN_TOKEN)]);
  if (!timingSafeEqual(given, expected)) throw new HttpError(401, "não autorizado");
}

async function requireScope(request, db, scope) {
  const token = bearerToken(request);
  if (!token) throw new HttpError(401, "não autorizado");
  const hash = await sha256Hex(token);
  const row = await one(
    db,
    `SELECT t.id AS token_id, t.scope, t.device_id, t.revoked_at,
            t.last_used_at AS token_last_used_at,
            d.last_seen_at AS device_last_seen_at,
            d.name AS device_name, d.role AS device_role,
            d.username AS device_username, d.user_id AS device_user_id,
            u.username AS user_username, u.role AS user_role,
            u.disabled_at AS user_disabled_at
       FROM api_tokens t
       LEFT JOIN devices d ON d.id = t.device_id
       LEFT JOIN app_users u ON u.id = d.user_id
      WHERE t.token_hash = ?`,
    hash,
  );
  if (!row || row.revoked_at) throw new HttpError(401, "não autorizado");
  // Aparelho ligado a um usuário segue o estado atual da conta: usuário
  // desativado/removido derruba a sessão e troca de papel vale na hora,
  // sem depender do papel gravado no aparelho no dia do login.
  if (row.device_user_id && (!row.user_username || row.user_disabled_at)) {
    throw new HttpError(401, "não autorizado");
  }
  if (row.scope !== scope) throw new HttpError(403, "token sem permissão para isto");
  // last_used/last_seen são só telemetria: gravar no máximo a cada
  // 1 hora corta 2 escritas D1 de quase toda requisição autenticada
  // (sync do app e polling da MikroTik passam por aqui).
  const nowMs = Date.now();
  const stale = (value) => !value || nowMs - Date.parse(value) > 60 * 60 * 1000;
  const writes = [];
  if (stale(row.token_last_used_at)) {
    writes.push(stmt(db, "UPDATE api_tokens SET last_used_at = ? WHERE id = ?",
      nowIso(), row.token_id));
  }
  if (row.device_id && stale(row.device_last_seen_at)) {
    writes.push(stmt(db, "UPDATE devices SET last_seen_at = ? WHERE id = ?",
      nowIso(), row.device_id));
  }
  if (writes.length) await runBatch(db, writes);
  return { tokenId: row.token_id, deviceId: row.device_id, deviceName: row.device_name,
    role: row.user_role || row.device_role,
    username: row.user_username || row.device_username,
    userId: row.device_user_id };
}

async function issueToken(db, scope, deviceId) {
  const token = randomToken();
  await run(
    db,
    "INSERT INTO api_tokens (id, token_hash, scope, device_id, created_at) VALUES (?, ?, ?, ?, ?)",
    crypto.randomUUID(), await sha256Hex(token), scope, deviceId || null, nowIso(),
  );
  return token;
}

async function requireAdminDevice(request, db) {
  const auth = await requireScope(request, db, "device");
  if (auth.role !== "admin") throw new HttpError(403, "só o Socram/admin pode fazer isso");
  return auth;
}

// Senha do app: PBKDF2-SHA256, salt aleatório por usuário. O formato
// guardado é pbkdf2-sha256$iteracoes$salt$hash, nunca a senha.
// ATENÇÃO: o Cloudflare Workers recusa PBKDF2 acima de 100.000 iterações
// (NotSupportedError em produção, embora o Node local aceite). 210.000
// causava "erro interno" ao definir senha temporária. Não subir daqui.
const PASSWORD_ITERATIONS = 100000;
function normalizeEmail(value) {
  const email = String(value || "").trim().toLowerCase();
  if (!/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(email)
      || email.length > 254 || email.split("@")[0].length > 64) {
    throw new HttpError(400, "Digite um email válido.", "email_invalido");
  }
  return email;
}

function normalizeAppUsername(raw) {
  const username = reqString(raw, "username", 32).toLowerCase();
  if (!/^[a-z0-9][a-z0-9._-]{2,31}$/.test(username)) {
    throw new HttpError(400, "usuário deve ter 3 a 32 letras/números, ponto, hífen ou underline");
  }
  return username === LEGACY_FATHER_USERNAME
    ? DEFAULT_LOGIN_USERNAMES.father : username;
}
async function passwordDigest(password, salt, iterations) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 256);
  return new Uint8Array(bits);
}
async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const digest = await passwordDigest(password, salt, PASSWORD_ITERATIONS);
  return `pbkdf2-sha256$${PASSWORD_ITERATIONS}$${b64url(salt)}$${b64url(digest)}`;
}
async function verifyPassword(password, stored) {
  try {
    const [kind, iterText, saltText, hashText] = String(stored || "").split("$");
    const iterations = Number.parseInt(iterText, 10);
    if (kind !== "pbkdf2-sha256" || !Number.isInteger(iterations)
        || iterations < 100000 || iterations > PASSWORD_ITERATIONS || !saltText || !hashText) return false;
    const digest = await passwordDigest(password, b64urlDecode(saltText), iterations);
    return timingSafeEqual(b64url(digest), hashText);
  } catch {
    return false;
  }
}

const TEMPORARY_PASSWORD_DEFAULT_HOURS = 72;
function passwordMustChange(user) {
  return !!(user && Number(user.password_must_change || 0));
}
function temporaryPasswordExpired(user) {
  return passwordMustChange(user) && !!user.temporary_password_expires_at
    && user.temporary_password_expires_at <= nowIso();
}
function passwordVersion(user) {
  return Number(user && user.password_version || 0);
}
/** Link de recuperação pendente morre junto com troca de senha/email. */
async function invalidatePasswordResetTokens(db, userId) {
  await run(db,
    `UPDATE password_reset_tokens SET used_at = ?
      WHERE user_id = ? AND used_at IS NULL`,
    nowIso(), userId);
}
async function completeMandatoryPasswordChange(db, user, newPasswordRaw, actor) {
  const newPassword = reqString(newPasswordRaw, "newPassword", 128, 8);
  if (await verifyPassword(newPassword, user.password_hash)) {
    throw new HttpError(400, "a nova senha precisa ser diferente da temporária");
  }
  const now = nowIso();
  const passwordHash = await hashPassword(newPassword);
  const changed = await run(db,
    `UPDATE app_users
        SET password_hash = ?, password_must_change = 0,
            temporary_password_expires_at = NULL,
            password_version = COALESCE(password_version, 0) + 1,
            password_changed_at = ?, last_login_at = ?, updated_at = ?
      WHERE id = ? AND password_must_change = 1
        AND COALESCE(password_version, 0) = ?`,
    passwordHash, now, now, now, user.id, passwordVersion(user));
  if (!changed.meta || changed.meta.changes === 0) {
    throw new HttpError(401, "senha temporária já foi trocada ou invalidada");
  }
  await invalidatePasswordResetTokens(db, user.id);
  await audit(db, actor, "temporary_password_changed",
    { username: user.username, role: user.role });
  return one(db, "SELECT * FROM app_users WHERE id = ?", user.id);
}

// ----------------------------------------------------------------- clientes

async function getClientByUsername(db, username) {
  return one(db, "SELECT * FROM clients WHERE username = ?", username);
}
async function getClientById(db, id) {
  return one(db, "SELECT * FROM clients WHERE id = ?", id);
}

/** Cria o cliente com nome/endereço parseados do username quando der. */
async function createClient(db, username, fields = {}) {
  const parsed = parseUsername(username);
  const now = nowIso();
  const client = {
    id: crypto.randomUUID(),
    username,
    name: fields.name || (parsed ? parsed.name : username),
    phone: fields.phone ?? null,
    address: fields.address ?? (parsed ? parsed.address : null),
    due_day: fields.dueDay ?? null,
    price_cents: fields.priceCents ?? null,
    plan: fields.plan ?? null,
    note: fields.note ?? null,
    router_ip: fields.routerIp ?? null,
    current_ip: null,
    status: fields.status || "offline",
    status_info: fields.statusInfo ?? null,
    last_seen_at: null,
    created_at: now,
    updated_at: now,
  };
  const inserted = await run(
    db,
    `INSERT OR IGNORE INTO clients (id, username, name, phone, address, due_day, price_cents,
       plan, note, router_ip, current_ip, status, status_info, last_seen_at, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    client.id, client.username, client.name, client.phone, client.address, client.due_day,
    client.price_cents, client.plan, client.note, client.router_ip, client.current_ip,
    client.status, client.status_info, client.last_seen_at, client.created_at, client.updated_at,
  );
  if (inserted.meta && inserted.meta.changes === 0) {
    // Corrida: outra requisição criou o mesmo username antes.
    return { ...(await getClientByUsername(db, username)), __existed: true };
  }
  return client;
}

async function ensureClient(db, username, fields = {}) {
  const existing = await getClientByUsername(db, username);
  if (existing) return { client: existing, created: false };
  const client = await createClient(db, username, fields);
  const created = !client.__existed;
  delete client.__existed;
  return { client, created };
}

/**
 * Presença derivada da sessão PPPoE ativa, nunca do consumo: cliente
 * conectado e ocioso (bytes zero) continua online. Snapshot vem em
 * pedaços de 5 clientes; quem está ausente de um pedaço NÃO muda de
 * status. Só expira se nenhuma leitura ativa chegar por 17 minutos
 * (snapshot roda a cada 2 min e heartbeat a cada 1 min), o que cobre MikroTik parada, secret
 * removido ou evento down perdido, sem derrubar quem só não estava
 * no pedaço atual.
 */
const PRESENCE_TTL_MS = 17 * 60 * 1000;
function effectiveStatus(c, nowMs = Date.now()) {
  // Sessão PPPoE ativa manda: mesmo se o secret foi desabilitado depois
  // de conectar, quem está no Active Connections está ONLINE.
  // Ping/acesso remoto são estados separados.
  const activeMs = c.last_active_at ? Date.parse(c.last_active_at) : NaN;
  const inactiveMs = c.last_inactive_at ? Date.parse(c.last_inactive_at) : NaN;
  if (Number.isFinite(activeMs)) {
    const inactiveAfter = Number.isFinite(inactiveMs) && inactiveMs > activeMs;
    if (!inactiveAfter && nowMs - activeMs <= PRESENCE_TTL_MS) return "online";
    return c.status === "cut" ? "cut" : "offline";
  }
  if (c.status === "cut") return "cut";
  // Compatibilidade com linhas antigas sem last_active_at.
  if (c.status === "online") {
    const seenMs = c.last_seen_at ? Date.parse(c.last_seen_at) : NaN;
    if (Number.isFinite(seenMs) && nowMs - seenMs <= PRESENCE_TTL_MS) return "online";
    return "offline";
  }
  return c.status || "offline";
}

const DEVICE_CHECK_TTL_MS = 24 * 60 * 60 * 1000;
function deviceCheck(c, status, nowMs = Date.now()) {
  const checkedMs = c.device_checked_at ? Date.parse(c.device_checked_at) : NaN;
  const fresh = status === "online" && Number.isFinite(checkedMs)
    && nowMs - checkedMs <= DEVICE_CHECK_TTL_MS
    && c.device_check_ip && c.device_check_ip === c.current_ip;
  if (!fresh) return { pingStatus: "unknown", remoteStatus: "unknown", remotePort: 0, checkedAt: null };
  return {
    pingStatus: c.device_ping_status === "ok" ? "ok" : "no_response",
    remoteStatus: c.device_remote_status === "ok" ? "ok" : "no_response",
    // Porta que abriu no teste (cache p/ abrir direto nela).
    remotePort: [80, 8080, 443].includes(c.device_remote_port)
      ? c.device_remote_port : 0,
    checkedAt: c.device_checked_at,
  };
}

/** Monta a lista de clientes no formato do /v1/app/sync (com uso e pagamento). */
async function serializeClients(db, onlyId = null) {
  const today = todaySaoPaulo();
  const month = today.slice(0, 7);
  const weekStart = addDays(today, -6);
  const since = weekStart < `${month}-01` ? weekStart : `${month}-01`;

  // sync-leve-15: 3 consultas independentes em paralelo e, quando
  // e um cliente so (ficha/edicao), nao carrega a base inteira.
  const [clients, usageRows, paymentRows] = await Promise.all([
    onlyId
      ? all(db, "SELECT * FROM clients WHERE id = ?", onlyId)
      : all(db, "SELECT * FROM clients ORDER BY name COLLATE NOCASE, username"),
    onlyId
      ? all(db,
          `SELECT username, date, bytes FROM daily_usage
            WHERE date >= ? AND username =
              (SELECT username FROM clients WHERE id = ?)`, since, onlyId)
      : all(db,
          "SELECT username, date, bytes FROM daily_usage WHERE date >= ?",
          since),
    all(db,
      `SELECT p.client_id, p.month, p.method, p.paid_at
         FROM payments p
        WHERE p.paid = 1 ${onlyId ? "AND p.client_id = ?" : ""}
          AND p.month = (SELECT MAX(p2.month) FROM payments p2
                          WHERE p2.client_id = p.client_id AND p2.paid = 1)`,
      ...(onlyId ? [onlyId] : [])),
  ]);
  const usageByUser = new Map();
  for (const r of usageRows) {
    if (!usageByUser.has(r.username)) usageByUser.set(r.username, new Map());
    usageByUser.get(r.username).set(r.date, r.bytes);
  }

  const lastPaidByClient = new Map();
  for (const r of paymentRows) {
    if (!lastPaidByClient.has(r.client_id)) lastPaidByClient.set(r.client_id, r);
  }

  return clients.map((c) => {
    const days = usageByUser.get(c.username) || new Map();
    let usageMonth = 0;
    for (const [date, bytes] of days) if (date.startsWith(month)) usageMonth += bytes;
    const week = [];
    for (let i = 6; i >= 0; i--) week.push(days.get(addDays(today, -i)) || 0);
    const paid = lastPaidByClient.get(c.id) || null;
    const status = effectiveStatus(c);
    const parsed = parseUsername(c.username);
    const rawName = String(c.name || "").trim().toLowerCase();
    const generatedName = !rawName || rawName === c.username.toLowerCase();
    // Clientes já importados com login cru ganham nome legível na
    // leitura. Edição manual (nome diferente do username) é preservada.
    const displayName = parsed && (generatedName || parsed.internal)
      ? parsed.name : c.name;
    const displayAddress = c.address && String(c.address).trim()
      ? c.address : parsed?.address ?? c.address;
    return {
      id: c.id,
      username: c.username,
      name: displayName,
      internal: parsed?.internal === true,
      phone: c.phone,
      address: displayAddress,
      dueDay: c.due_day,
      priceCents: c.price_cents,
      plan: c.plan,
      note: c.note,
      routerIp: c.router_ip,
      currentIp: status === "online" ? c.current_ip : null,
      deviceCheck: deviceCheck(c, status),
      optical: c.optical_checked_at ? {
        pon: c.optical_pon, onu: c.optical_onu,
        rxDbm: c.optical_rx_dbm, txDbm: c.optical_tx_dbm,
        quality: c.optical_quality || "unknown",
        checkedAt: c.optical_checked_at,
        // OLT é lida a cada ~10 min; acima de 30 min a leitura é velha
        // (ONU sem casar ou OLT parada) e não deve parecer atual.
        stale: Date.now() - Date.parse(c.optical_checked_at) > 3 * 60 * 60 * 1000,
      } : null,
      status,
      statusInfo: c.status_info,
      lastSeenAt: c.last_seen_at,
      usageTodayBytes: days.get(today) || 0,
      usageMonthBytes: usageMonth,
      usageWeekBytes: week,
      paidMonth: paid ? paid.month : null,
      paidMethod: paid ? paid.method : null,
      paidAt: paid ? paid.paid_at : null,
      updatedAt: c.updated_at,
    };
  });
}

async function serializeClient(db, id) {
  const list = await serializeClients(db, id);
  return list.find((c) => c.id === id) || null;
}

/**
 * Soma consumo pelo delta da sessão: bytes são cumulativos na sessão.
 * - Primeira leitura de uma sessão/interface: só grava a baseline,
 *   delta zero. O acumulado histórico dela NÃO vira consumo de hoje
 *   (foi isso que inflou a primeira sincronização para 1373 GB).
 * - Mesma sessão, contador maior: entra só a diferença (snapshot repetido
 *   com o mesmo valor soma zero, não duplica).
 * - Contador menor que o anterior numa direção (reset de interface,
 *   reconexão com o mesmo id, ou uma sessão duplicada que saiu da
 *   soma): aquela direção conta zero e a baseline passa a ser o valor
 *   atual; a outra direção segue contando o crescimento dela. Contar
 *   o valor atual aqui duplicaria bytes já contados.
 */
function usageDelta(prevTotal, total) {
  if (prevTotal === undefined || prevTotal === null) return 0;
  if (total >= prevTotal) return total - prevTotal;
  return 0;
}

/**
 * Delta separado por direção. Na MikroTik, bytesIn é o upload do
 * cliente (rx da interface PPP) e bytesOut é o download dele (tx).
 * Primeira leitura ou reset em qualquer direção: delta zero e a
 * leitura atual vira a nova baseline, sem inventar tráfego.
 */
function usageSplitDelta(prev, bytesIn, bytesOut) {
  if (!prev) return { downloadBytes: 0, uploadBytes: 0, totalBytes: 0 };
  const prevIn = Number(prev.bytes_in || 0);
  const prevOut = Number(prev.bytes_out || 0);
  // Cada direção anda sozinha: reset só no upload não pode jogar fora
  // o download que cresceu de verdade (e vice-versa).
  const uploadBytes = Math.max(0, bytesIn - prevIn);
  const downloadBytes = Math.max(0, bytesOut - prevOut);
  return {
    downloadBytes,
    uploadBytes,
    totalBytes: downloadBytes + uploadBytes,
  };
}

function queueTrafficPending(db, writes, downloadBytes, uploadBytes) {
  if (downloadBytes <= 0 && uploadBytes <= 0) return;
  writes.push(stmt(
    db,
    `INSERT INTO traffic_state
       (id, last_sample_at, pending_download_bytes, pending_upload_bytes, updated_at)
     VALUES (1, NULL, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET
       pending_download_bytes = pending_download_bytes + excluded.pending_download_bytes,
       pending_upload_bytes = pending_upload_bytes + excluded.pending_upload_bytes,
       updated_at = excluded.updated_at`,
    downloadBytes, uploadBytes, nowIso(),
  ));
}

/**
 * Reivindica a baseline de cada sessão de forma atômica antes de somar
 * consumo. Heartbeat (1 min) e snapshot (2 min) podem se sobrepor na
 * MikroTik: sem isto, os dois leem a mesma baseline e somam o mesmo
 * delta duas vezes no dia e no gráfico. Quem perde a corrida não soma
 * nada; a leitura seguinte conta o restante a partir da baseline nova.
 * entries: [{username, sessionId, bytesIn, bytesOut, prev, delta}]
 * Retorna só as entradas reivindicadas (delta pode ser somado).
 */
const USAGE_WRITE_MIN_BYTES = 100_000_000;
const USAGE_WRITE_MAX_AGE_MS = 15 * 60 * 1000;
async function claimSessionUsage(db, entries, force = false) {
  // D1 grátis: não regrava baseline+consumo do dia de cada cliente a
  // cada heartbeat/snapshot. Delta pequeno acumula na baseline antiga
  // e entra inteiro na próxima gravação (no máximo 15 min depois, ou
  // ao passar de 100 MB). Evento up/down força, para não perder o fim
  // da sessão. Delta zero e reset são tratados sem inventar consumo.
  if (!force) {
    const nowMs = Date.now();
    entries = entries.filter((e) => {
      if (!e.prev) return true;
      const reset = e.bytesIn < Number(e.prev.bytes_in || 0)
        || e.bytesOut < Number(e.prev.bytes_out || 0);
      if (reset) return true;
      if (e.delta.totalBytes <= 0) return false;
      if (e.delta.totalBytes >= USAGE_WRITE_MIN_BYTES) return true;
      const updatedMs = Date.parse(e.prev.updated_at || "");
      return !Number.isFinite(updatedMs)
        || nowMs - updatedMs >= USAGE_WRITE_MAX_AGE_MS;
    });
  }
  if (entries.length === 0) return [];
  const now = nowIso();
  const claims = entries.map((e) => (e.prev
    ? stmt(db,
      `UPDATE sessions_usage
          SET bytes_in = ?, bytes_out = ?, total_bytes = ?, updated_at = ?
        WHERE username = ? AND session_id = ?
          AND bytes_in = ? AND bytes_out = ?`,
      e.bytesIn, e.bytesOut, e.bytesIn + e.bytesOut, now,
      e.username, e.sessionId,
      Number(e.prev.bytes_in || 0), Number(e.prev.bytes_out || 0))
    : stmt(db,
      `INSERT OR IGNORE INTO sessions_usage
         (username, session_id, bytes_in, bytes_out, total_bytes, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      e.username, e.sessionId, e.bytesIn, e.bytesOut,
      e.bytesIn + e.bytesOut, now)));
  const results = await runBatch(db, claims);
  return entries.filter((_, i) => results[i]?.meta?.changes === 1);
}

/** Soma no dia + pendente do gráfico só o delta já reivindicado. */
function queueClaimedUsage(db, writes, claimed) {
  const today = todaySaoPaulo();
  let pendingDownload = 0;
  let pendingUpload = 0;
  for (const e of claimed) {
    if (e.delta.totalBytes <= 0) continue;
    writes.push(stmt(
      db,
      `INSERT INTO daily_usage
         (username, date, bytes, download_bytes, upload_bytes)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(username, date) DO UPDATE SET
         bytes = bytes + excluded.bytes,
         download_bytes = download_bytes + excluded.download_bytes,
         upload_bytes = upload_bytes + excluded.upload_bytes`,
      e.username, today, e.delta.totalBytes,
      e.delta.downloadBytes, e.delta.uploadBytes,
    ));
    pendingDownload += e.delta.downloadBytes;
    pendingUpload += e.delta.uploadBytes;
  }
  queueTrafficPending(db, writes, pendingDownload, pendingUpload);
}

async function applySessionUsage(db, username, sessionId, bytesIn, bytesOut) {
  const empty = { downloadBytes: 0, uploadBytes: 0, totalBytes: 0 };
  if (bytesIn == null && bytesOut == null) return empty;
  const inB = bytesIn || 0;
  const outB = bytesOut || 0;
  const prev = await one(
    db,
    "SELECT bytes_in, bytes_out, total_bytes, updated_at FROM sessions_usage WHERE username = ? AND session_id = ?",
    username, sessionId,
  );
  const entry = {
    username, sessionId, bytesIn: inB, bytesOut: outB, prev,
    delta: usageSplitDelta(prev, inB, outB),
  };
  const claimed = await claimSessionUsage(db, [entry], true);
  if (claimed.length === 0) return empty;
  const writes = [];
  queueClaimedUsage(db, writes, claimed);
  if (writes.length) await runBatch(db, writes);
  return entry.delta;
}

/**
 * Fecha uma amostra do gráfico a partir dos deltas reais acumulados
 * desde a amostra anterior (heartbeat, snapshot e eventos). A primeira
 * leitura do heartbeat novo só marca a baseline de tempo: o tráfego
 * anterior a ela não tem intervalo conhecido e não vira ponto falso.
 */
async function closeTrafficSample(db) {
  const now = new Date();
  const nowText = now.toISOString();
  const state = await one(db, "SELECT * FROM traffic_state WHERE id = 1");
  if (!state || !state.last_sample_at) {
    // Baseline: só grava se ninguém gravou antes (corrida entre
    // heartbeat e snapshot não pode zerar pendente já acumulado).
    await runBatch(db, [
      stmt(db,
        `INSERT OR IGNORE INTO traffic_state
           (id, last_sample_at, pending_download_bytes, pending_upload_bytes, updated_at)
         VALUES (1, NULL, 0, 0, ?)`, nowText),
      // Um UPDATE só: baseline + zera o pendente anterior a ela. Se
      // outra chamada já marcou a baseline, isto não toca em nada.
      stmt(db,
        `UPDATE traffic_state SET last_sample_at = ?,
           pending_download_bytes = 0, pending_upload_bytes = 0,
           updated_at = ?
         WHERE id = 1 AND last_sample_at IS NULL`, nowText, nowText),
    ]);
    return { sampled: false, baseline: true };
  }
  const elapsedSec = (now.getTime() - Date.parse(state.last_sample_at)) / 1000;
  if (!Number.isFinite(elapsedSec) || elapsedSec < 840) {
    return { sampled: false, baseline: false };
  }
  // Fecha a amostra num lote só, reivindicando pelo last_sample_at
  // lido: duas chamadas simultâneas não geram duas amostras com o
  // mesmo pendente, e delta que chegar durante o lote (batch do D1 é
  // transacional) entra na amostra seguinte, sem se perder no reset.
  const dayAgo = (days) => new Date(now.getTime() - days * 24 * 60 * 60 * 1000).toISOString();
  const writes = [
    stmt(
      db,
      `INSERT INTO traffic_samples
         (sampled_at, interval_sec, download_bytes, upload_bytes)
       SELECT ?, ?, pending_download_bytes, pending_upload_bytes
         FROM traffic_state
        WHERE id = 1 AND last_sample_at = ?`,
      nowText, elapsedSec, state.last_sample_at,
    ),
    stmt(
      db,
      `UPDATE traffic_state SET last_sample_at = ?,
         pending_download_bytes = 0, pending_upload_bytes = 0,
         updated_at = ? WHERE id = 1 AND last_sample_at = ?`,
      nowText, nowText, state.last_sample_at,
    ),
  ];
  // Retenção só na primeira amostra de cada dia (UTC): DELETE vazio
  // repetido a cada amostra também consome o orçamento do D1.
  if (String(state.last_sample_at).slice(0, 10) !== nowText.slice(0, 10)) {
    writes.push(
      stmt(db, "DELETE FROM traffic_samples WHERE sampled_at < ?", dayAgo(7)),
      stmt(db, "DELETE FROM sessions_usage WHERE updated_at < ?", dayAgo(30)),
      stmt(db, "DELETE FROM events_seen WHERE created_at < ?", dayAgo(30)),
      stmt(db, "DELETE FROM rate_limits WHERE window_start < ?",
        Math.floor(now.getTime() / 1000) - 24 * 60 * 60),
      stmt(db, "DELETE FROM pairing_codes WHERE expires_at < ?", dayAgo(30)),
      stmt(db, "DELETE FROM password_reset_tokens WHERE expires_at < ?", dayAgo(30)),
      stmt(db, "DELETE FROM alerts WHERE created_at < ?", dayAgo(90)),
      stmt(db, "DELETE FROM audit_log WHERE created_at < ?", dayAgo(90)),
      stmt(db, "DELETE FROM commands WHERE completed_at IS NOT NULL AND completed_at < ?", dayAgo(30)),
      stmt(db, "DELETE FROM daily_usage WHERE date < ?", dayAgo(400).slice(0, 10)),
    );
  }
  let results;
  try {
    results = await runBatch(db, writes);
  } catch (err) {
    if (!String(err?.message || "").includes("UNIQUE constraint")) throw err;
    const stored = await one(db,
      `SELECT data_base64 FROM router_proxy_response_chunks
        WHERE request_id = ? AND chunk_index = ?`, row.id, chunkIndex);
    if (!stored || stored.data_base64 !== encodeBase64(chunkBytes)) {
      throw new HttpError(409, "chunk repetido com corpo diferente",
        "chunk_conflitante");
    }
    const current = await one(db,
      "SELECT * FROM router_proxy_requests WHERE id = ?", row.id);
    return json({
      ok: true, already: true, id: row.id,
      status: current?.status || row.status,
      receivedBytes: current?.received_bytes || 0,
      chunksReceived: current?.chunks_received || 0,
      expectedChunkIndex: current?.chunks_received || 0,
    });
  }
  const sampled = results[0]?.meta?.changes === 1;
  return { sampled, baseline: false, intervalSec: elapsedSec };
}

async function trafficPayload(db) {
  const today = todaySaoPaulo();
  const [totals, rows, state] = await Promise.all([
    one(
      db,
      `SELECT COALESCE(SUM(bytes), 0) AS total_bytes,
              COALESCE(SUM(download_bytes), 0) AS download_bytes,
              COALESCE(SUM(upload_bytes), 0) AS upload_bytes
         FROM daily_usage WHERE date = ?`,
      today,
    ),
    all(
      db,
      `SELECT sampled_at, interval_sec, download_bytes, upload_bytes
         FROM traffic_samples ORDER BY sampled_at DESC, id DESC LIMIT 120`,
    ),
    one(db, "SELECT last_sample_at FROM traffic_state WHERE id = 1"),
  ]);
  const samples = rows.reverse().map((r) => {
    const intervalSec = Math.max(1, Number(r.interval_sec || 60));
    const downloadBytes = Number(r.download_bytes || 0);
    const uploadBytes = Number(r.upload_bytes || 0);
    return {
      at: r.sampled_at,
      intervalSec,
      downloadBytes,
      uploadBytes,
      downloadMbps: downloadBytes * 8 / intervalSec / 1_000_000,
      uploadMbps: uploadBytes * 8 / intervalSec / 1_000_000,
    };
  });
  return {
    generatedAt: nowIso(),
    sampleIntervalSec: 900,
    lastSampleAt: state?.last_sample_at ?? null,
    todayBytes: Number(totals?.total_bytes || 0),
    todayDownloadBytes: Number(totals?.download_bytes || 0),
    todayUploadBytes: Number(totals?.upload_bytes || 0),
    samples,
  };
}

async function touchMikrotik(db, fields = {}) {
  const now = nowIso();
  const current = await one(db, "SELECT * FROM mikrotik_state WHERE id = 1");
  // Estado da RB é telemetria, mas last_seen_at é o "sinal" que o
  // app mostra: ele considera recente só < 3 min. Dedupe de 5 min
  // fazia o app cair em AGUARDANDO com a RB viva. 45 s: heartbeat
  // de 1 min sempre renova (1 linha/min é nada pro D1) e rajada de
  // snapshot/eventos não regrava à toa.
  const identityChanged = current && (
    (fields.routerName !== undefined && fields.routerName !== current.router_name)
    || (fields.version !== undefined && fields.version !== current.version));
  if (!identityChanged && current?.last_seen_at
      && Date.now() - Date.parse(current.last_seen_at) < 45 * 1000) {
    return current;
  }
  const next = {
    router_name: fields.routerName !== undefined ? fields.routerName : current?.router_name ?? null,
    version: fields.version !== undefined ? fields.version : current?.version ?? null,
    uptime_sec: fields.uptimeSec !== undefined ? fields.uptimeSec : current?.uptime_sec ?? null,
    cpu_load: fields.cpuLoad !== undefined ? fields.cpuLoad : current?.cpu_load ?? null,
    active_count: fields.activeCount !== undefined ? fields.activeCount : current?.active_count ?? 0,
    last_seen_at: now,
  };
  await run(
    db,
    `INSERT INTO mikrotik_state (id, router_name, version, uptime_sec, cpu_load, active_count, last_seen_at)
     VALUES (1, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET router_name = excluded.router_name, version = excluded.version,
       uptime_sec = excluded.uptime_sec, cpu_load = excluded.cpu_load,
       active_count = excluded.active_count, last_seen_at = excluded.last_seen_at`,
    next.router_name, next.version, next.uptime_sec, next.cpu_load, next.active_count, next.last_seen_at,
  );
  return next;
}

const TRUSTED_UPDATE_HOSTS = new Set([
  "github.com", "objects.githubusercontent.com",
  "huskytelecom.github.io", "betovistore.github.io",
]);

function validUpdateFields(fields) {
  const versionCode = Number(fields.versionCode);
  const versionName = String(fields.versionName || "").trim();
  const apkUrl = String(fields.apkUrl || "").trim();
  const sha256 = String(fields.sha256 || "").trim().toLowerCase();
  const notes = String(fields.notes || "").trim().slice(0, 500);
  let url;
  try { url = new URL(apkUrl); } catch { return null; }
  if (!Number.isSafeInteger(versionCode) || versionCode <= 0
      || versionCode > 2_100_000_000) return null;
  if (!versionName || versionName.length > 40) return null;
  if (apkUrl.length > 1000 || url.protocol !== "https:"
      || url.username || url.password
      || !TRUSTED_UPDATE_HOSTS.has(url.hostname)) return null;
  if (!/^[a-f0-9]{64}$/.test(sha256)) return null;
  return { versionCode, versionName, apkUrl, sha256, notes: notes || null };
}

async function appUpdate(env, db) {
  // Só anuncia atualização aprovada pelo Socram. O anúncio fica no banco
  // (settings app_update_*) e pode ser ligado/desligado sem redeploy.
  const rows = await all(db,
    "SELECT key, value FROM settings WHERE key LIKE 'app_update_%'");
  const saved = {};
  for (const row of rows) saved[row.key] = row.value;
  // "off" é desligamento explícito pelo app/admin: vence até o fallback
  // por ambiente. A migração inicial grava "false", que ainda permite o
  // anúncio configurado só por variável de ambiente.
  if (saved.app_update_approved === "off") return null;
  if (saved.app_update_approved === "true") {
    const update = validUpdateFields({
      versionCode: saved.app_update_version_code,
      versionName: saved.app_update_version_name,
      apkUrl: saved.app_update_apk_url,
      sha256: saved.app_update_sha256,
      notes: saved.app_update_notes,
    });
    if (update) return { ...update, approved: true };
  }
  // Fallback por ambiente, também só com aprovação explícita.
  if (String(env.APP_UPDATE_APPROVED || "").trim().toLowerCase() !== "true") return null;
  const update = validUpdateFields({
    versionCode: env.APP_UPDATE_VERSION_CODE,
    versionName: env.APP_UPDATE_VERSION_NAME,
    apkUrl: env.APP_UPDATE_APK_URL,
    sha256: env.APP_UPDATE_SHA256,
    notes: env.APP_UPDATE_NOTES,
  });
  return update ? { ...update, approved: true } : null;
}

async function saveAppUpdate(db, body, actor) {
  const approved = body.approved === true;
  const now = nowIso();
  if (!approved) {
    await run(db,
      `INSERT INTO settings (key, value, updated_at) VALUES ('app_update_approved', 'off', ?)
       ON CONFLICT(key) DO UPDATE SET value = 'off', updated_at = excluded.updated_at`, now);
    await audit(db, actor, "app_update_unapproved", {});
    return { approved: false };
  }
  const update = validUpdateFields(body);
  if (!update) {
    throw new HttpError(400,
      "atualização inválida: confira versão, link HTTPS confiável e SHA-256");
  }
  // Campos primeiro e aprovação por último, num lote só: uma falha no
  // meio nunca anuncia a atualização antiga como se fosse a nova.
  const entries = [
    ["app_update_version_code", String(update.versionCode)],
    ["app_update_version_name", update.versionName],
    ["app_update_apk_url", update.apkUrl],
    ["app_update_sha256", update.sha256],
    ["app_update_notes", update.notes || ""],
    ["app_update_approved", "true"],
  ];
  await runBatch(db, entries.map(([key, value]) => stmt(db,
    `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
    key, value, now)));
  await audit(db, actor, "app_update_approved", {
    versionCode: update.versionCode, versionName: update.versionName,
  });
  return { ...update, approved: true };
}

async function handleAdminAppUpdate(request, env, db) {
  await requireAdmin(request, env);
  return json({ ok: true, update: await saveAppUpdate(db, await readBody(request), "admin") });
}

async function handleAppAdminAppUpdate(request, env, db) {
  const auth = await requireAdminDevice(request, db);
  return json({
    ok: true,
    update: await saveAppUpdate(db, await readBody(request), `device:${auth.deviceId}`),
  });
}

// ------------------------------------------------------------- admin / pair

async function createPairingCode(db, body, actor) {
  let role = body.role === undefined ? "father" : body.role;
  if (role !== "father" && role !== "admin") throw new HttpError(400, "role deve ser father ou admin");
  let username = DEFAULT_LOGIN_USERNAMES[role];
  let user = null;
  if (body.username !== undefined && body.username !== null && body.username !== "") {
    username = normalizeAppUsername(body.username);
    user = await one(db, "SELECT * FROM app_users WHERE username = ?", username);
    if (!user) throw new HttpError(404, "usuário não encontrado");
    if (user.disabled_at) throw new HttpError(400, "este usuário está desativado");
    role = user.role;
  } else {
    user = await one(db, "SELECT * FROM app_users WHERE username = ?", username);
    if (user && user.disabled_at) user = null;
  }
  const ttlMinutes = optInt(body.ttlMinutes, "ttlMinutes", 1, 1440) ?? 15;
  const code = randomReadable(8);
  const expiresAt = new Date(Date.now() + ttlMinutes * 60_000).toISOString();
  await run(
    db,
    `INSERT INTO pairing_codes
       (id, code_hash, role, username, user_id, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    crypto.randomUUID(), await sha256Hex(code), role, username,
    user ? user.id : null, expiresAt, nowIso(),
  );
  await audit(db, actor, "pairing_code_created", { role, username, ttlMinutes });
  return json({
    code, expiresAt, ttlMinutes, username,
    pairPayload: `husky://pair?code=${code}`, role,
  }, 201);
}

async function handleCreatePairingCode(request, env, db) {
  await requireAdmin(request, env);
  return createPairingCode(db, await readBody(request), "admin");
}

async function handleAppCreatePairingCode(request, env, db) {
  const auth = await requireScope(request, db, "device");
  const body = await readBody(request);
  const requestedRole = body.role === undefined ? "father" : body.role;
  if (auth.role === "father") {
    // Aba Código também existe no app do pai, mas ele só gera o próprio:
    // nem código admin, nem código de outro usuário existente.
    const ownUsername = auth.username || DEFAULT_LOGIN_USERNAMES.father;
    const requestedUsername = body.username
      ? normalizeAppUsername(body.username) : ownUsername;
    if (requestedRole !== "father" || requestedUsername !== ownUsername) {
      throw new HttpError(403, "tu só podes gerar o teu próprio código");
    }
    body.username = ownUsername;
    await rateLimit(db, `app-code:${auth.deviceId}`, 10, 3600);
  } else if (auth.role === "admin") {
    await rateLimit(db, `app-code:${auth.deviceId}`, 30, 3600);
  } else {
    throw new HttpError(403, "este aparelho não pode gerar código");
  }
  return createPairingCode(db, body, `device:${auth.deviceId}`);
}

async function handleMikrotikToken(request, env, db) {
  await requireAdmin(request, env);
  await readBody(request);
  // Rotação: revoga o anterior, o novo é mostrado uma única vez.
  await run(db, "UPDATE api_tokens SET revoked_at = ? WHERE scope = 'mikrotik' AND revoked_at IS NULL", nowIso());
  const token = await issueToken(db, "mikrotik", null);
  await audit(db, "admin", "mikrotik_token_rotated", {});
  return json({ token, scope: "mikrotik", createdAt: nowIso() }, 201);
}

async function handlePair(request, env, db) {
  const body = await readBody(request);
  const rawCode = reqString(body.code, "code", 32);
  const code = rawCode.toUpperCase().replace(/[^A-Z0-9]/g, "");
  const deviceName = reqString(body.deviceName, "deviceName", 80);
  const fcmToken = optString(body.fcmToken, "fcmToken", 512);

  // Rate limit mais rígido no pareamento: por IP e por código.
  await rateLimit(db, `pair:ip:${clientIp(request)}`, 20, 600);
  await rateLimit(db, `pair:code:${await sha256Hex(code)}`, 10, 600);

  const row = await one(db, "SELECT * FROM pairing_codes WHERE code_hash = ?", await sha256Hex(code));
  if (!row || row.used_at || row.expires_at <= nowIso()) {
    throw new HttpError(401, "código inválido ou expirado");
  }
  if (row.user_id) {
    const codeUser = await one(db, "SELECT * FROM app_users WHERE id = ?", row.user_id);
    if (!codeUser || codeUser.disabled_at) {
      throw new HttpError(401, "código inválido ou expirado");
    }
  }
  const used = await run(
    db, "UPDATE pairing_codes SET used_at = ? WHERE id = ? AND used_at IS NULL", nowIso(), row.id,
  );
  if (!used.meta || used.meta.changes === 0) throw new HttpError(401, "código inválido ou expirado");

  const deviceId = crypto.randomUUID();
  await run(
    db,
    `INSERT INTO devices
       (id, name, role, fcm_token, user_id, username, created_at, last_seen_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    deviceId, deviceName, row.role, fcmToken ?? null,
    row.user_id || null, row.username || null, nowIso(), nowIso(),
  );
  const token = await issueToken(db, "device", deviceId);
  await audit(db, `device:${deviceId}`, "paired",
    { deviceName, role: row.role, username: row.username || null });
  // Acesso remoto: o aparelho já nasce registrado para a VPN, sem o pai
  // precisar tocar em nada. Se falhar aqui, o app registra ao abrir.
  try { await ensureVpnDevice(env, db, deviceId, row.role); } catch { /* app tenta de novo */ }
  return json({ deviceId, token, role: row.role,
    username: row.username || null, serverTime: nowIso() }, 201);
}


// ------------------------------------------------------- login usuário/senha
// Usuários padrão: antonioadminisp (pai) e ceohuskyisp (Socram/admin).
// A senha pode ser o código gerado daquele papel; senha fixa é opcional.
// O código de pareamento continua como recuperação.

async function fixedLoginUsernames(db) {
  // Usuários padrão definidos pelo Socram: já vêm no sistema e não
  // precisam ser configurados no app. A migração 0011 grava os mesmos
  // valores; este fallback cobre banco ainda sem a migração aplicada.
  return { ...DEFAULT_LOGIN_USERNAMES };
}

async function handleAppAdminLoginUsernames(request, env, db) {
  const auth = await requireAdminDevice(request, db);
  if (request.method === "GET") {
    return json({ usernames: await fixedLoginUsernames(db) });
  }
  // Usuários são padrão do sistema; POST só reafirma os valores no banco.
  const now = nowIso();
  for (const [key, value] of [
    ["login_username_father", DEFAULT_LOGIN_USERNAMES.father],
    ["login_username_admin", DEFAULT_LOGIN_USERNAMES.admin],
  ]) {
    await run(db,
      `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
      key, value, now);
  }
  await audit(db, `device:${auth.deviceId}`, "fixed_login_usernames_default",
    { ...DEFAULT_LOGIN_USERNAMES });
  return json({ ok: true, usernames: { ...DEFAULT_LOGIN_USERNAMES } });
}

/** Um email de recuperação só pode apontar para uma conta. */
async function assertEmailsAvailable(db, userId, emails) {
  const wanted = [...new Set((emails || []).filter(Boolean)
    .map((email) => String(email).trim().toLowerCase()))];
  if (wanted.length === 0) return;
  let clash = null;
  for (const slice of inChunks(wanted, 2, 1)) {
    clash = await one(db,
      `SELECT username FROM app_users
        WHERE id != ? AND (lower(email) IN (${marks(slice)})
          OR lower(email_alt) IN (${marks(slice)})) LIMIT 1`,
      userId || "", ...slice, ...slice);
    if (clash) break;
  }
  if (clash) {
    throw new HttpError(409,
      "Esse email já está cadastrado para outro usuário. Usa um email diferente para cada um.",
      "email_em_uso");
  }
}

async function upsertAppUser(db, body, actor, preserveDeviceId = null,
    revokeRoleDevices = false, fixedTemporaryExpiresAt = null) {
  const username = normalizeAppUsername(body.username);
  const role = body.role === undefined ? "father" : body.role;
  if (role !== "father" && role !== "admin") {
    throw new HttpError(400,
      "Escolha quem vai usar a senha: Socram ou pai.", "papel_invalido");
  }
  if (body.temporary !== undefined && typeof body.temporary !== "boolean") {
    throw new HttpError(400,
      "A opção de senha temporária veio inválida. Atualiza a ferramenta e tenta de novo.",
      "temporaria_invalida");
  }
  const temporary = body.temporary === true;
  const password = reqString(body.password, "password", 128, temporary ? 6 : 8);
  let expiresInHours = TEMPORARY_PASSWORD_DEFAULT_HOURS;
  if (body.expiresInHours !== undefined) {
    expiresInHours = Number(body.expiresInHours);
    if (!Number.isInteger(expiresInHours) || expiresInHours < 1 || expiresInHours > 168) {
      throw new HttpError(400,
        "A validade da senha temporária deve ser de 1 a 7 dias.", "validade_invalida");
    }
  }
  const email = body.email === undefined ? undefined
    : body.email === null || String(body.email).trim() === "" ? null
    : normalizeEmail(body.email);
  const emailAlt = body.emailAlt === undefined ? undefined
    : body.emailAlt === null || String(body.emailAlt).trim() === "" ? null
    : normalizeEmail(body.emailAlt);
  if (email && emailAlt && email === emailAlt) {
    throw new HttpError(400,
      "O email alternativo precisa ser diferente do email principal.",
      "email_repetido");
  }
  const existing = await one(db, "SELECT * FROM app_users WHERE username = ?", username);
  await assertEmailsAvailable(db, existing?.id,
    [email, emailAlt].filter((value) => value !== undefined));
  const now = nowIso();
  const temporaryExpiresAt = temporary
    ? fixedTemporaryExpiresAt
      || new Date(Date.now() + expiresInHours * 60 * 60 * 1000).toISOString()
    : null;
  const passwordHash = await hashPassword(password);
  let userId;
  if (existing) {
    userId = existing.id;
    await run(db,
      `UPDATE app_users SET role = ?, password_hash = ?, disabled_at = NULL,
         email = CASE WHEN ? THEN ? ELSE email END,
         email_alt = CASE WHEN ? THEN ? ELSE email_alt END,
         password_must_change = ?, temporary_password_expires_at = ?,
         password_version = COALESCE(password_version, 0) + 1,
         password_changed_at = ?, updated_at = ? WHERE id = ?`,
      role, passwordHash,
      email === undefined ? 0 : 1, email ?? null,
      emailAlt === undefined ? 0 : 1, emailAlt ?? null,
      temporary ? 1 : 0, temporaryExpiresAt, now, now, userId);
  } else {
    userId = crypto.randomUUID();
    await run(db,
      `INSERT INTO app_users (id, username, role, password_hash, created_at, updated_at,
         password_must_change, temporary_password_expires_at, password_version,
         password_changed_at, email, email_alt)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`,
      userId, username, role, passwordHash, now, now,
      temporary ? 1 : 0, temporaryExpiresAt, now, email || null,
      emailAlt || null);
  }
  // Trocar/resetar a senha derruba sessões antigas desse usuário e revoga
  // a VPN dos aparelhos antigos. No reset do pai, também derruba aparelhos
  // pareados só por código (role father, sem user_id). O aparelho admin
  // que fez a troca fica preservado.
  await invalidatePasswordResetTokens(db, userId);
  const devices = revokeRoleDevices
    ? await all(db,
      "SELECT id, user_id, username FROM devices WHERE user_id = ? OR role = ?",
      userId, role)
    : await all(db,
      "SELECT id, user_id, username FROM devices WHERE user_id = ?", userId);
  for (const device of devices) {
    // Preserva o aparelho admin que fez a troca, exceto quando a senha
    // nova é temporária do próprio dono dele: sessão antiga não pode
    // furar a troca obrigatória no primeiro acesso.
    const ownDevice = device.user_id === userId || device.username === username;
    if (device.id === preserveDeviceId && !(temporary && ownDevice)) continue;
    await run(db,
      "UPDATE api_tokens SET revoked_at = ? WHERE device_id = ? AND revoked_at IS NULL",
      now, device.id);
    const vpn = await one(db, "SELECT * FROM vpn_devices WHERE device_id = ?", device.id);
    if (vpn && vpn.status !== "revoked") {
      await run(db,
        `UPDATE vpn_devices SET status = 'revoked', revoked_at = ?, updated_at = ?
          WHERE device_id = ?`, now, now, device.id);
      await enqueueVpnCommand(db, "vpn_revoke", vpn, await vpnServerHost(db));
    }
  }
  await audit(db, actor,
    temporary ? "app_user_temporary_password_set"
      : existing ? "app_user_password_changed" : "app_user_created",
    { username, role, temporary, temporaryExpiresAt });
  return { id: userId, username, role, created: !existing,
    mustChangePassword: temporary, temporaryExpiresAt };
}

async function handleAdminUpsertUser(request, env, db) {
  await requireAdmin(request, env);
  const body = await readBody(request);
  return json({ ok: true, user: await upsertAppUser(db, body, "admin") }, 201);
}

async function handleAppAdminUpsertUser(request, env, db) {
  const auth = await requireAdminDevice(request, db);
  const body = await readBody(request);
  const user = await upsertAppUser(db, body, `device:${auth.deviceId}`, auth.deviceId);
  return json({ ok: true, user }, 201);
}

async function resetFatherPassword(db, body, actor, preserveDeviceId = null) {
  const supplied = body && typeof body.password === "string" && body.password !== ""
    ? reqString(body.password, "password", 128, 6) : null;
  const generatedPassword = supplied ? null
    : `${randomReadable(4)}-${randomReadable(4)}`;
  const user = await upsertAppUser(db, {
    username: DEFAULT_LOGIN_USERNAMES.father,
    role: "father",
    password: supplied || generatedPassword,
    temporary: true,
    expiresInHours: body ? body.expiresInHours : undefined,
  }, actor, preserveDeviceId, true);
  // Código antigo do pai também deixa de valer no reset.
  await run(db,
    `UPDATE pairing_codes SET used_at = ?
      WHERE role = 'father' AND used_at IS NULL AND expires_at > ?`,
    nowIso(), nowIso());
  await audit(db, actor, "father_password_reset_by_admin", {
    username: user.username,
    generated: !!generatedPassword,
    temporaryExpiresAt: user.temporaryExpiresAt,
  });
  const response = { ok: true, user, generated: !!generatedPassword };
  // Senha digitada nunca volta na resposta. A gerada aparece uma única vez
  // para o Socram passar ao pai; no banco fica só o hash.
  if (generatedPassword) response.temporaryPassword = generatedPassword;
  return response;
}

async function setTemporaryPasswordBoth(db, body, actor, preserveDeviceId = null) {
  const supplied = body && typeof body.password === "string" && body.password !== ""
    ? reqString(body.password, "password", 128, 6) : null;
  const generatedPassword = supplied ? null
    : `${randomReadable(4)}-${randomReadable(4)}`;
  const password = supplied || generatedPassword;
  const expiresInHours = body && body.expiresInHours !== undefined
    ? body.expiresInHours : 48;
  // Valida antes de gravar qualquer um dos dois.
  if (!Number.isInteger(Number(expiresInHours))
      || Number(expiresInHours) < 1 || Number(expiresInHours) > 168) {
    throw new HttpError(400,
      "A validade da senha temporária deve ser de 1 a 7 dias.",
      "validade_invalida");
  }
  const temporaryExpiresAt = new Date(
    Date.now() + Number(expiresInHours) * 60 * 60 * 1000).toISOString();
  const admin = await upsertAppUser(db, {
    username: DEFAULT_LOGIN_USERNAMES.admin,
    role: "admin",
    password,
    temporary: true,
    expiresInHours: Number(expiresInHours),
  }, actor, preserveDeviceId, false, temporaryExpiresAt);
  const father = await upsertAppUser(db, {
    username: DEFAULT_LOGIN_USERNAMES.father,
    role: "father",
    password,
    temporary: true,
    expiresInHours: Number(expiresInHours),
  }, actor, preserveDeviceId, true, temporaryExpiresAt);
  await run(db,
    `UPDATE pairing_codes SET used_at = ?
      WHERE role = 'father' AND used_at IS NULL AND expires_at > ?`,
    nowIso(), nowIso());
  await audit(db, actor, "temporary_password_set_for_both", {
    usernames: [admin.username, father.username],
    generated: !!generatedPassword,
    temporaryExpiresAt,
  });
  const response = {
    ok: true,
    users: { admin, father },
    generated: !!generatedPassword,
    mustChangePassword: true,
    temporaryExpiresAt,
  };
  // Senha digitada nunca volta. A gerada aparece uma única vez.
  if (generatedPassword) response.temporaryPassword = generatedPassword;
  return response;
}

async function handleAdminTemporaryPasswordBoth(request, env, db) {
  await requireAdmin(request, env);
  const body = await readBody(request);
  return json(await setTemporaryPasswordBoth(db, body, "admin"), 201);
}

async function handleAppAdminTemporaryPasswordBoth(request, env, db) {
  const auth = await requireAdminDevice(request, db);
  await rateLimit(db, `app-temporary-both:${auth.deviceId}`, 10, 3600);
  const body = await readBody(request);
  return json(await setTemporaryPasswordBoth(
    db, body, `device:${auth.deviceId}`, auth.deviceId));
}

async function handleAppAdminFatherPasswordReset(request, env, db) {
  const auth = await requireAdminDevice(request, db);
  await rateLimit(db, `app-father-reset:${auth.deviceId}`, 10, 3600);
  const body = await readBody(request);
  return json(await resetFatherPassword(
    db, body, `device:${auth.deviceId}`, auth.deviceId));
}

async function handleAppAdminListUsers(request, env, db) {
  await requireAdminDevice(request, db);
  const rows = await all(db,
    `SELECT username, role, email, email_alt, disabled_at, created_at,
            updated_at, last_login_at, password_must_change,
            temporary_password_expires_at
       FROM app_users ORDER BY username`);
  return json({ users: rows.map((r) => ({
    username: r.username,
    role: r.role,
    email: r.email || null,
    emailAlt: r.email_alt || null,
    disabled: !!r.disabled_at,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
    lastLoginAt: r.last_login_at,
    mustChangePassword: !!Number(r.password_must_change || 0),
    temporaryExpiresAt: r.temporary_password_expires_at || null,
  })) });
}

async function signedPasswordChangeToken(env, user) {
  const exp = Math.floor(Date.now() / 1000) + 15 * 60;
  const nonce = b64url(crypto.getRandomValues(new Uint8Array(18)));
  const payload = `change.${exp}.${nonce}.${user.id}.${passwordVersion(user)}`;
  return `${payload}.${await webHmac(env, payload)}`;
}
async function verifyPasswordChangeToken(env, token) {
  const parts = String(token || "").split(".");
  if (parts.length !== 6 || parts[0] !== "change") return null;
  const exp = Number.parseInt(parts[1], 10);
  if (!Number.isInteger(exp) || exp <= Math.floor(Date.now() / 1000)) return null;
  const payload = parts.slice(0, 5).join(".");
  if (!timingSafeEqual(parts[5], await webHmac(env, payload))) return null;
  return { userId: parts[3], passwordVersion: Number.parseInt(parts[4], 10) };
}
async function issueDeviceLogin(env, db, user, deviceName, fcmToken, auditAction = "login") {
  const deviceId = crypto.randomUUID();
  const now = nowIso();
  await run(db,
    `INSERT INTO devices (id, name, role, fcm_token, user_id, username, created_at, last_seen_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    deviceId, deviceName, user.role, fcmToken ?? null, user.id, user.username, now, now);
  await run(db, "UPDATE app_users SET last_login_at = ? WHERE id = ?", now, user.id);
  const token = await issueToken(db, "device", deviceId);
  await audit(db, `device:${deviceId}`, auditAction,
    { username: user.username, role: user.role });
  try { await ensureVpnDevice(env, db, deviceId, user.role); } catch { /* app tenta de novo */ }
  return json({ deviceId, token, role: user.role, username: user.username,
    mustChangePassword: false, serverTime: nowIso() }, 201);
}
async function handleLoginChangePassword(request, env, db) {
  const body = await readBody(request);
  const changeToken = reqString(body.changeToken, "changeToken", 512);
  const deviceName = reqString(body.deviceName, "deviceName", 80);
  const fcmToken = optString(body.fcmToken, "fcmToken", 512);
  await rateLimit(db, `login-change:ip:${clientIp(request)}`, 20, 600);
  const claim = await verifyPasswordChangeToken(env, changeToken);
  if (!claim) throw new HttpError(401, "troca de senha expirada, entre de novo");
  const user = await one(db, "SELECT * FROM app_users WHERE id = ?", claim.userId);
  if (!user || user.disabled_at || !passwordMustChange(user)
      || passwordVersion(user) !== claim.passwordVersion) {
    throw new HttpError(401, "senha temporária já foi trocada ou invalidada");
  }
  if (temporaryPasswordExpired(user)) {
    throw new HttpError(401, "senha temporária expirada; peça outra ao Socram");
  }
  const updated = await completeMandatoryPasswordChange(
    db, user, body.newPassword, `user:${user.username}`);
  return issueDeviceLogin(env, db, updated, deviceName, fcmToken,
    "login_after_temporary_password_change");
}


async function handleSetUserEmail(request, env, db, actor) {
  const body = await readBody(request);
  const username = normalizeAppUsername(body.username);
  const email = body.email === null || String(body.email || "").trim() === ""
    ? null : normalizeEmail(body.email);
  const emailAlt = body.emailAlt === undefined ? undefined
    : body.emailAlt === null || String(body.emailAlt || "").trim() === ""
    ? null : normalizeEmail(body.emailAlt);
  const user = await one(db, "SELECT * FROM app_users WHERE username = ?", username);
  if (!user) throw new HttpError(404, "usuário não encontrado");
  const nextEmailAlt = emailAlt === undefined ? user.email_alt : emailAlt;
  if (email && nextEmailAlt
      && email.toLowerCase() === String(nextEmailAlt).toLowerCase()) {
    throw new HttpError(400,
      "O email alternativo precisa ser diferente do email principal.",
      "email_repetido");
  }
  await assertEmailsAvailable(db, user.id, [email, nextEmailAlt]);
  await run(db,
    `UPDATE app_users
        SET email = ?,
            email_alt = CASE WHEN ? THEN ? ELSE email_alt END,
            updated_at = ?
      WHERE id = ?`,
    email, emailAlt === undefined ? 0 : 1, emailAlt ?? null,
    nowIso(), user.id);
  // Email trocado/removido: link já enviado para o endereço antigo
  // deixa de valer na hora.
  await invalidatePasswordResetTokens(db, user.id);
  await audit(db, actor, "app_user_email_set",
    { username, hasEmail: !!email, hasEmailAlt: !!nextEmailAlt });
  return json({ ok: true, username, email, emailAlt: nextEmailAlt || null });
}

async function handleAdminSetUserEmail(request, env, db) {
  await requireAdmin(request, env);
  return handleSetUserEmail(request, env, db, "admin");
}

async function handleAppAdminSetUserEmail(request, env, db) {
  const auth = await requireAdminDevice(request, db);
  return handleSetUserEmail(request, env, db, `device:${auth.deviceId}`);
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

/**
 * Email profissional de recuperação (HTML em tabelas + texto puro).
 * Fica neste arquivo de propósito: o atualizador do servidor copia só
 * index.js/parser.js/push.js/optical.js + migrations, então template
 * em arquivo novo quebraria a publicação na pasta antiga do Socram.
 */
export function buildPasswordResetEmail({ resetUrl, username = "" } = {}) {
  const url = String(resetUrl || "");
  const safeUrl = escapeHtml(url);
  const account = String(username || "").trim();
  const safeAccount = escapeHtml(account);
  const subject = "Husky Telecom — troque sua senha";
  const accountText = account
    ? `Conta: ${account}\n\n` : "";
  const text = [
    "HUSKY TELECOM",
    "",
    "Troque sua senha",
    "",
    "Recebemos um pedido para redefinir a senha do aplicativo Husky Telecom.",
    "",
    accountText.trimEnd(),
    "Para criar uma senha nova, abra este link em até 30 minutos:",
    url,
    "",
    "O link só pode ser usado uma vez. Depois de 30 minutos, peça outro",
    "no aplicativo, em “Esqueci a senha”.",
    "",
    "SEGURANÇA",
    "Não compartilhe este link com ninguém. Ninguém da Husky Telecom",
    "precisa dele para te ajudar, e a Husky nunca pede sua senha.",
    "",
    "Se não foi você que pediu, ignore este email: sua senha continua",
    "a mesma e nada muda na sua conta.",
    "",
    "— Husky Telecom",
    "Email automático, não precisa responder.",
  ].filter((line, index, lines) =>
    line !== "" || (index > 0 && lines[index - 1] !== "")).join("\n");
  const accountRow = account ? `
                      <tr>
                        <td style="padding:0 40px 6px 40px;" class="pad">
                          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#eef4fb;border:1px solid #d9e4f2;border-radius:14px;">
                            <tr>
                              <td style="padding:14px 18px;font-family:Arial,Helvetica,sans-serif;font-size:14px;line-height:20px;color:#52657d;">
                                Conta&nbsp;&nbsp;<strong style="color:#0f1b2d;font-size:16px;">${safeAccount}</strong>
                              </td>
                            </tr>
                          </table>
                        </td>
                      </tr>` : "";
  const html = `<!doctype html>
<html lang="pt-BR" xmlns="http://www.w3.org/1999/xhtml" xmlns:v="urn:schemas-microsoft-com:vml" xmlns:o="urn:schemas-microsoft-com:office:office">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="color-scheme" content="light">
  <meta name="supported-color-schemes" content="light">
  <title>${subject}</title>
  <!--[if mso]><xml><o:OfficeDocumentSettings><o:PixelsPerInch>96</o:PixelsPerInch></o:OfficeDocumentSettings></xml><![endif]-->
  <style>
    html,body{margin:0!important;padding:0!important;height:100%!important;width:100%!important;}
    *{-ms-text-size-adjust:100%;-webkit-text-size-adjust:100%;}
    table,td{mso-table-lspace:0pt!important;mso-table-rspace:0pt!important;border-collapse:collapse!important;}
    img{-ms-interpolation-mode:bicubic;border:0;height:auto;line-height:100%;outline:none;text-decoration:none;}
    a{text-decoration:none;}
    @media only screen and (max-width:620px){
      .email-container{width:100%!important;max-width:100%!important;}
      .pad{padding-left:22px!important;padding-right:22px!important;}
      .title{font-size:28px!important;line-height:34px!important;}
      .button-a{display:block!important;width:auto!important;}
      .fallback{word-break:break-all!important;}
    }
  </style>
</head>
<body style="margin:0;padding:0;background-color:#e8eff7;">
  <div style="display:none;font-size:1px;line-height:1px;max-height:0;max-width:0;opacity:0;overflow:hidden;mso-hide:all;">
    Use o botão para criar uma senha nova. O link vale por 30 minutos e só pode ser usado uma vez.
  </div>
  <center role="article" aria-roledescription="email" lang="pt-BR" style="width:100%;background-color:#e8eff7;">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#e8eff7;">
      <tr>
        <td align="center" style="padding:32px 12px 40px 12px;">
          <table role="presentation" class="email-container" width="600" cellpadding="0" cellspacing="0" border="0" style="width:600px;max-width:600px;background-color:#ffffff;border:1px solid #d9e4f2;border-radius:24px;overflow:hidden;">
            <tr>
              <td align="center" bgcolor="#0b1b33" style="background-color:#0b1b33;background-image:linear-gradient(135deg,#0b1b33 0%,#123a6d 58%,#0e7490 100%);padding:34px 40px 30px 40px;" class="pad">
                <table role="presentation" cellpadding="0" cellspacing="0" border="0">
                  <tr>
                    <td align="center" width="72" height="72" style="width:72px;height:72px;background-color:#ffffff;border-radius:36px;font-size:38px;line-height:72px;">🐺</td>
                  </tr>
                </table>
                <div style="font-family:Arial,Helvetica,sans-serif;font-size:25px;line-height:31px;font-weight:bold;letter-spacing:2px;color:#ffffff;padding-top:16px;">HUSKY TELECOM</div>
                <div style="font-family:Arial,Helvetica,sans-serif;font-size:14px;line-height:20px;color:#bcd3ee;padding-top:5px;">Segurança da sua conta</div>
              </td>
            </tr>
            <tr>
              <td style="height:6px;line-height:6px;background-color:#16a34a;font-size:0;">&nbsp;</td>
            </tr>
            <tr>
              <td style="padding:36px 40px 10px 40px;" class="pad">
                <h1 class="title" style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:32px;line-height:38px;color:#0f1b2d;">Troque sua senha</h1>
                <p style="margin:16px 0 0 0;font-family:Arial,Helvetica,sans-serif;font-size:17px;line-height:26px;color:#334155;">
                  Recebemos um pedido para redefinir a senha do aplicativo <strong style="color:#0f1b2d;">Husky Telecom</strong>.
                  Toque no botão abaixo para criar uma senha nova.
                </p>
              </td>
            </tr>${accountRow}
            <tr>
              <td align="center" style="padding:22px 40px 8px 40px;" class="pad">
                <!--[if mso]>
                <v:roundrect xmlns:v="urn:schemas-microsoft-com:vml" href="${safeUrl}" style="width:320px;height:58px;v-text-anchor:middle;" arcsize="24%" fillcolor="#16a34a" strokecolor="#15803d">
                  <v:textbox inset="0,0,0,0"><center style="font-family:Arial,Helvetica,sans-serif;font-size:18px;font-weight:bold;color:#ffffff;">Trocar minha senha</center></v:textbox>
                </v:roundrect>
                <![endif]-->
                <!--[if !mso]><!-->
                <a class="button-a" href="${safeUrl}" target="_blank" style="display:inline-block;background-color:#16a34a;border:1px solid #15803d;border-radius:16px;color:#ffffff;font-family:Arial,Helvetica,sans-serif;font-size:18px;font-weight:bold;line-height:24px;padding:16px 38px;text-align:center;">Trocar minha senha</a>
                <!--<![endif]-->
                <p style="margin:16px 0 0 0;font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:22px;color:#52657d;">
                  ⏱&nbsp; O link vale por <strong style="color:#0f1b2d;">30 minutos</strong> e só pode ser usado <strong style="color:#0f1b2d;">uma vez</strong>.
                </p>
              </td>
            </tr>
            <tr>
              <td style="padding:18px 40px 4px 40px;" class="pad">
                <p style="margin:0;font-family:Arial,Helvetica,sans-serif;font-size:14px;line-height:21px;color:#52657d;">
                  Se o botão não abrir, copie e cole este endereço no navegador:
                </p>
                <p class="fallback" style="margin:8px 0 0 0;font-family:Arial,Helvetica,sans-serif;font-size:13px;line-height:19px;word-break:break-all;">
                  <a href="${safeUrl}" target="_blank" style="color:#2563eb;text-decoration:underline;">${safeUrl}</a>
                </p>
              </td>
            </tr>
            <tr>
              <td style="padding:24px 40px 8px 40px;" class="pad">
                <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#fff7ed;border:1px solid #fed7aa;border-radius:16px;">
                  <tr>
                    <td style="padding:18px 20px;font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:23px;color:#7c2d12;">
                      <strong>🔒 Aviso de segurança</strong><br>
                      Não compartilhe este link com ninguém. Ninguém da Husky Telecom precisa dele para te ajudar, e a Husky nunca pede sua senha.
                    </td>
                  </tr>
                </table>
                <p style="margin:20px 0 0 0;font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:23px;color:#52657d;">
                  <strong style="color:#0f1b2d;">Não foi você?</strong>
                  Ignore este email. Sua senha continua a mesma e nada muda na sua conta.
                  Se o link vencer, peça outro no aplicativo, em “Esqueci a senha”.
                </p>
              </td>
            </tr>
            <tr>
              <td align="center" style="padding:26px 40px 32px 40px;border-top:1px solid #e2e8f0;" class="pad">
                <div style="font-family:Arial,Helvetica,sans-serif;font-size:15px;line-height:21px;font-weight:bold;color:#0f1b2d;">Husky Telecom</div>
                <div style="font-family:Arial,Helvetica,sans-serif;font-size:13px;line-height:19px;color:#71839b;padding-top:5px;">
                  Email automático de segurança. Não precisa responder.
                </div>
              </td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </center>
</body>
</html>`;
  return { subject, html, text };
}

export async function sendPasswordResetEmail(env, email, resetUrl, details = {}) {
  const recipients = [...new Set((Array.isArray(email) ? email : [email])
    .map((value) => String(value || "").trim().toLowerCase())
    .filter(Boolean))];
  if (!env.RESEND_API_KEY || !env.EMAIL_FROM || recipients.length === 0) {
    return { sent: false, skipped: true, sentCount: 0, failedCount: 0 };
  }
  const message = buildPasswordResetEmail({
    resetUrl, username: details.username || "",
  });
  // Um email por destinatário: o endereço principal e o alternativo
  // não veem um ao outro, e a falha de um não derruba o outro.
  const results = await Promise.allSettled(recipients.map(async (to) => {
    const response = await fetch("https://api.resend.com/emails", {
      method: "POST",
      signal: AbortSignal.timeout(10_000),
      headers: {
        authorization: `Bearer ${env.RESEND_API_KEY}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        from: env.EMAIL_FROM,
        to: [to],
        subject: message.subject,
        html: message.html,
        text: message.text,
      }),
    });
    if (!response.ok) throw new Error(`email provider ${response.status}`);
    return true;
  }));
  const sentCount = results.filter((r) => r.status === "fulfilled").length;
  const failedCount = results.length - sentCount;
  if (sentCount === 0) {
    const first = results.find((r) => r.status === "rejected");
    throw first?.reason || new Error("email provider failed");
  }
  return { sent: true, skipped: false, sentCount, failedCount };
}

async function handleForgotPassword(request, env, db, ctx) {
  const body = await readBody(request);
  const identifier = String(body.identifier || body.username || body.email || "")
    .trim().toLowerCase().slice(0, 254);
  await rateLimit(db, `forgot:ip:${clientIp(request)}`, 10, 900);
  await rateLimit(db, `forgot:id:${await sha256Hex(identifier || "-")}`, 5, 900);
  const generic = {
    ok: true,
    message: "Se esse usuário tiver email cadastrado, o link de redefinição foi enviado. Confira também o spam. Se não chegar, procure o Socram.",
  };
  if (!identifier) return json(generic);
  let user = null;
  if (identifier.includes("@")) {
    // Principal ganha do alternativo se um email antigo estiver
    // repetido em duas contas; resultado sempre determinístico.
    user = await one(db,
      `SELECT * FROM app_users
        WHERE lower(email) = ? OR lower(email_alt) = ?
        ORDER BY CASE WHEN lower(email) = ? THEN 0 ELSE 1 END, username
        LIMIT 1`,
      identifier, identifier, identifier);
  } else {
    try {
      user = await one(db, "SELECT * FROM app_users WHERE username = ?",
        normalizeAppUsername(identifier));
    } catch {
      // Usuário malformado recebe a mesma resposta genérica de quem
      // não existe: nada aqui entrega quais contas/emails existem.
      return json(generic);
    }
  }
  if (!user || user.disabled_at || (!user.email && !user.email_alt)) return json(generic);
  if (!env.RESEND_API_KEY || !env.EMAIL_FROM) {
    await audit(db, "password-reset", "email_provider_not_configured",
      { username: user.username });
    return json(generic);
  }
  const token = randomToken(32);
  const now = nowIso();
  const expiresAt = new Date(Date.now() + 30 * 60 * 1000).toISOString();
  // Só o link mais novo vale: pedir outro invalida os anteriores.
  await invalidatePasswordResetTokens(db, user.id);
  await run(db,
    `INSERT INTO password_reset_tokens
       (id, user_id, token_hash, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?)`,
    crypto.randomUUID(), user.id, await sha256Hex(token), expiresAt, now);
  const origin = new URL(request.url).origin;
  const resetUrl = `${origin}/redefinir-senha?token=${encodeURIComponent(token)}`;
  const sending = sendPasswordResetEmail(
    env, [user.email, user.email_alt], resetUrl, { username: user.username })
    .then((result) => audit(db, "password-reset",
      result.failedCount ? "email_partially_sent" : "email_sent",
      { username: user.username, sentCount: result.sentCount,
        failedCount: result.failedCount }))
    .catch(() => audit(db, "password-reset", "email_failed",
      { username: user.username }));
  if (ctx && ctx.waitUntil) ctx.waitUntil(sending); else await sending;
  return json(generic);
}

async function handleResetPassword(request, env, db) {
  const body = await readBody(request);
  const token = reqString(body.token, "token", 512);
  const password = reqString(body.password, "password", 128, 8);
  await rateLimit(db, `reset:ip:${clientIp(request)}`, 10, 900);
  const row = await one(db,
    "SELECT * FROM password_reset_tokens WHERE token_hash = ?",
    await sha256Hex(token));
  if (!row || row.used_at || row.expires_at <= nowIso()) {
    throw new HttpError(400, "Link inválido ou vencido. Peça um novo no app ou procure o Socram.");
  }
  const user = await one(db, "SELECT * FROM app_users WHERE id = ?", row.user_id);
  if (!user || user.disabled_at) {
    throw new HttpError(400, "Link inválido ou vencido. Peça um novo no app ou procure o Socram.");
  }
  const used = await run(db,
    "UPDATE password_reset_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL",
    nowIso(), row.id);
  if (!used.meta || used.meta.changes === 0) {
    throw new HttpError(400, "Link inválido ou vencido. Peça um novo no app ou procure o Socram.");
  }
  // Sem passar email: principal/alternativo ficam como estão e um
  // email duplicado antigo em outra conta não faz a redefinição
  // falhar depois de o link já ter sido consumido.
  await upsertAppUser(db, {
    username: user.username, role: user.role, password,
  }, "password-reset", null, true);
  await audit(db, "password-reset", "password_reset_done", { username: user.username });
  return json({ ok: true, message: "Senha redefinida. Entre no app com usuário e senha nova." });
}

function handleResetPasswordPage() {
  const html = `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Husky Telecom — Redefinir senha</title>
<style>*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#e8eff7;color:#0f1b2d}main{max-width:560px;margin:0 auto;padding:28px 16px 40px}.card{background:#fff;border:1px solid #d9e4f2;border-radius:24px;overflow:hidden;box-shadow:0 12px 34px rgba(15,27,45,.10)}.head{background:linear-gradient(135deg,#0b1b33,#123a6d 58%,#0e7490);color:#fff;text-align:center;padding:28px 24px 24px;border-bottom:6px solid #16a34a}.badge{width:64px;height:64px;border-radius:50%;background:#fff;display:grid;place-items:center;font-size:34px;margin:0 auto 12px}.brand{font-size:22px;font-weight:900;letter-spacing:2px}.body{padding:26px 28px 30px}h1{margin:0 0 10px;font-size:28px}.note{color:#52657d;line-height:1.55}label{font-weight:700;color:#52657d;display:block;margin:16px 0 7px}input{width:100%;font-size:18px;padding:15px;border:1px solid #d9e4f2;border-radius:14px;background:#f4f8fc}button{width:100%;border:0;border-radius:16px;padding:16px;font-size:17px;font-weight:800;background:#16a34a;color:#fff;margin-top:18px;cursor:pointer}button:disabled{opacity:.55}.status{display:none;padding:13px;border-radius:14px;font-weight:700;margin-top:16px;line-height:1.45}.show{display:block}.error{background:#fee2e2;color:#991b1b}.ok{background:#dcfce7;color:#166534}@media(max-width:430px){main{padding:14px 10px 28px}.body{padding:22px 18px 26px}h1{font-size:24px}}</style>
</head><body><main><div class="card"><div class="head"><div class="badge">🐺</div><div class="brand">HUSKY TELECOM</div></div><div class="body"><h1>Troque sua senha</h1>
<p class="note">Escolha uma senha nova com pelo menos 8 caracteres. Este link vale por 30 minutos e só pode ser usado uma vez.</p>
<form id="form"><label>Nova senha</label><input id="password" type="password" autocomplete="new-password" required>
<label>Repita a nova senha</label><input id="confirm" type="password" autocomplete="new-password" required>
<button type="submit">Salvar nova senha</button><p id="status" class="status"></p></form>
<p class="note">Se o link venceu, volte ao app, toque em “Esqueci a senha” ou procure o Socram. Não compartilhe este link com ninguém.</p>
</div></div></main><script>
const token=new URLSearchParams(location.search).get("token")||"";
const status=document.getElementById("status");
document.getElementById("form").addEventListener("submit",async e=>{
 e.preventDefault();
 const password=document.getElementById("password").value.trim();
 const confirm=document.getElementById("confirm").value.trim();
 const show=(m,ok)=>{status.textContent=m;status.className="status show "+(ok?"ok":"error")};
 if(password.length<8)return show("A senha precisa ter pelo menos 8 caracteres.");
 if(password!==confirm)return show("As senhas não conferem.");
 try{
  const r=await fetch("/v1/password/reset",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({token,password})});
  const d=await r.json().catch(()=>({}));
  if(!r.ok)throw new Error(d.error||"Não consegui redefinir a senha.");
  show(d.message||"Senha redefinida.",true);
 }catch(err){show(err.message||"Não consegui redefinir a senha.")}
});
</script></body></html>`;
  return new Response(html, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "x-frame-options": "DENY",
      "content-security-policy":
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    },
  });
}

async function handleLogin(request, env, db) {
  const body = await readBody(request);
  const username = normalizeAppUsername(body.username);
  const password = reqString(body.password, "password", 128);
  const deviceName = reqString(body.deviceName, "deviceName", 80);
  const fcmToken = optString(body.fcmToken, "fcmToken", 512);

  await rateLimit(db, `login:ip:${clientIp(request)}`, 20, 600);
  await rateLimit(db, `login:user:${username}`, 10, 600);

  const user = await one(db, "SELECT * FROM app_users WHERE username = ?", username);
  // Mesmo trabalho com usuário inexistente, para não entregar quais
  // usuários existem pelo tempo de resposta.
  const stored = user && !user.disabled_at ? user.password_hash
    : "pbkdf2-sha256$100000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  const ok = await verifyPassword(password, stored);
  if (!user || user.disabled_at || !ok) {
    // Login só com usuário e senha fixa/temporária. Código não entra.
    await audit(db, "login", "login_failed", { username });
    throw new HttpError(401, "usuário ou senha incorretos");
  }

  if (passwordMustChange(user)) {
    if (temporaryPasswordExpired(user)) {
      await audit(db, "login", "temporary_password_expired", { username });
      throw new HttpError(401, "senha temporária expirada; peça outra ao Socram");
    }
    await audit(db, "login", "temporary_password_login", { username, role: user.role });
    return json({ ok: true, mustChangePassword: true,
      changeToken: await signedPasswordChangeToken(env, user),
      username: user.username, role: user.role,
      temporaryExpiresAt: user.temporary_password_expires_at || null,
      serverTime: nowIso() });
  }
  return issueDeviceLogin(env, db, user, deviceName, fcmToken);
}


// ---------------------------------------------------------- erros do app
// Fluxo: app reporta erro limpo -> Socram vê em Avisos/Configuração ->
// copia resumo para a Mindinga -> ela explica/propõe correção -> ele
// aprova antes de publicar/aplicar. Servidor limpa de novo por segurança.
export function sanitizeErrorText(raw, max = 500) {
  let text = String(raw ?? "");
  text = text.replace(/["'](password|passwd|senha|token|secret|psk|community|authorization|api[_-]?key|changeToken|fcmToken)["']\s*:\s*(?:"[^"]*"|'[^']*')/gi,
    '"$1":"[removido]"');
  text = text.replace(/\b(password|passwd|senha|token|secret|psk|community|api[_-]?key|changeToken|fcmToken)\b\s*[:=]\s*(?:"[^"]*"|'[^']*')/gi,
    "$1=[removido]");
  text = text.replace(/authorization\s*[:=]\s*\S+\s+\S+/gi,
    "authorization=[removido]");
  text = text.replace(/\b(?:bearer|basic)\s+[A-Za-z0-9._~+\-/=]+/gi, "[removido]");
  text = text.replace(/\bhusky_[A-Za-z0-9_\-]{16,}\b/g, "[token removido]");
  text = text.replace(/\b(password|passwd|senha|token|secret|psk|community|authorization|api[_-]?key|changeToken|fcmToken)\b\s*[:=]\s*[^\s,;\]}]+/gi,
    "$1=[removido]");
  text = text.replace(/\b(username|usuario|usuário|cliente|pppoe)\s*[:=]\s*[^\s,;\]}]+/gi,
    "cliente=[removido]");
  text = text.replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, "[email removido]");
  text = text.replace(/https?:\/\/[^\s"']+/gi, "[link removido]");
  text = text.replace(/\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b/gi, "[MAC removido]");
  text = text.replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b/g, "[IP removido]");
  text = text.replace(/(?<!\d)(?:\+?55\s*)?(?:\(?\d{2}\)?\s*)?9?\d{4}[- ]\d{4}(?!\d)/g,
    "[telefone removido]");
  text = text.replace(/\b[A-Za-z0-9_\-]{32,}\b/g, "[identificador removido]");
  text = text.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, " ").trim();
  return text.length > max ? text.slice(0, max).trim() + "…" : text;
}

function errorTag(raw, fallback = "app") {
  const tag = String(raw ?? "").trim().toLowerCase()
    .replace(/[^a-z0-9_\-]/g, "_").replace(/^_+|_+$/g, "").slice(0, 48);
  return tag || fallback;
}

function serializeErrorReport(row) {
  return {
    id: row.id, fingerprint: row.fingerprint, kind: row.kind,
    screen: row.screen, action: row.action, message: row.message,
    stack: row.stack || "", httpStatus: row.http_status || 0,
    endpoint: row.endpoint || "", appVersion: row.app_version || "",
    appVersionCode: row.app_version_code || 0,
    androidVersion: row.android_version || "",
    deviceModel: row.device_model || "", role: row.role || "",
    count: row.count || 1, occurredAt: row.occurred_at,
    createdAt: row.received_at, resolvedAt: row.resolved_at || "",
  };
}

async function listErrorReports(db, limit = 30) {
  const rows = await all(db,
    `SELECT * FROM app_error_reports
      ORDER BY resolved_at IS NOT NULL, received_at DESC LIMIT ?`, limit);
  return rows.map(serializeErrorReport);
}

async function saveErrorReport(db, raw, auth = {}) {
  const report = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const id = /^[0-9a-f-]{36}$/i.test(String(report.id || ""))
    ? String(report.id) : crypto.randomUUID();
  const kind = ["crash", "app_error", "api_error", "server_error", "manual"]
    .includes(report.kind) ? report.kind : "app_error";
  const screen = errorTag(report.screen, "app");
  const action = errorTag(report.action, "uso");
  const message = sanitizeErrorText(report.message, 500) || "Erro sem mensagem";
  const fingerprint = errorTag(report.fingerprint,
    await sha256Hex(`${kind}|${screen}|${action}|${message.replace(/\d+/g, "#")}`));
  const occurredMs = Date.parse(report.occurredAt || "");
  const occurredAt = Number.isFinite(occurredMs)
    ? new Date(Math.min(Math.max(occurredMs,
        Date.now() - 90 * 24 * 60 * 60 * 1000), Date.now())).toISOString()
    : nowIso();
  const count = Math.max(1, Math.min(999, Number(report.count) || 1));
  const deviceId = auth.deviceId || null;
  const existing = await one(db, "SELECT * FROM app_error_reports WHERE id = ?", id);
  if (existing) return { report: serializeErrorReport(existing), duplicate: true };

  // Mesmo defeito no mesmo aparelho em 24h vira contagem, sem inundar.
  const recent = await one(db,
    `SELECT * FROM app_error_reports
      WHERE fingerprint = ? AND COALESCE(device_id, '') = COALESCE(?, '')
        AND resolved_at IS NULL AND received_at >= ?
      ORDER BY received_at DESC LIMIT 1`,
    fingerprint, deviceId,
    new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString());
  if (recent) {
    await run(db,
      `UPDATE app_error_reports
          SET count = MIN(999, count + ?), occurred_at = ?, received_at = ?
        WHERE id = ?`,
      count, occurredAt, nowIso(), recent.id);
    const updated = await one(db,
      "SELECT * FROM app_error_reports WHERE id = ?", recent.id);
    return { report: serializeErrorReport(updated), duplicate: true };
  }

  await run(db,
    `INSERT INTO app_error_reports
       (id, fingerprint, kind, screen, action, message, stack, http_status,
        endpoint, app_version, app_version_code, android_version,
        device_model, role, device_id, count, occurred_at, received_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    id, fingerprint, kind, screen, action, message,
    sanitizeErrorText(report.stack, 6000) || null,
    Math.max(0, Math.min(599, Number(report.httpStatus) || 0)) || null,
    errorTag(report.endpoint, "") || null,
    sanitizeErrorText(report.appVersion, 40) || null,
    Math.max(0, Math.min(2100000000, Number(report.appVersionCode) || 0)) || null,
    sanitizeErrorText(report.androidVersion, 40) || null,
    sanitizeErrorText(report.deviceModel, 80) || null,
    // Papel vem da sessão autenticada, não do corpo: aparelho do pai
    // não se passa por admin no relatório.
    auth.role || (["local", "server"].includes(report.role) ? report.role : null),
    deviceId, count, occurredAt, nowIso());
  // Retenção curta e teto simples para o D1 não crescer sem fim.
  await runBatch(db, [
    stmt(db, "DELETE FROM app_error_reports WHERE received_at < ?",
      new Date(Date.now() - 90 * 24 * 60 * 60 * 1000).toISOString()),
    stmt(db,
      `DELETE FROM app_error_reports WHERE id IN
         (SELECT id FROM app_error_reports ORDER BY received_at DESC LIMIT -1 OFFSET 500)`),
  ]);
  const saved = await one(db, "SELECT * FROM app_error_reports WHERE id = ?", id);
  return { report: serializeErrorReport(saved), duplicate: false };
}

async function handleCreateErrorReport(request, env, db) {
  const auth = await requireScope(request, db, "device");
  await rateLimit(db, `error-report:${auth.deviceId || "device"}`, 60, 3600);
  const body = await readBody(request, 32 * 1024);
  const saved = await saveErrorReport(db, body.report || body, auth);
  return json({ ok: true, duplicate: saved.duplicate, report: saved.report }, 201);
}

async function handleAdminErrorReports(request, env, db) {
  await requireAdminDevice(request, db);
  return json({ ok: true, serverVersion: SERVER_VERSION,
    errorReports: await listErrorReports(db, 50) });
}

async function handleResolveErrorReport(request, env, db, id) {
  await requireAdminDevice(request, db);
  const changed = await run(db,
    "UPDATE app_error_reports SET resolved_at = ? WHERE id = ? AND resolved_at IS NULL",
    nowIso(), id);
  if (!changed.meta || changed.meta.changes === 0) {
    const exists = await one(db,
      "SELECT id FROM app_error_reports WHERE id = ?", id);
    if (!exists) throw new HttpError(404, "erro não encontrado");
  }
  return json({ ok: true });
}

const serverErrorCaptureAt = new Map();
async function captureServerError(db, request, err) {
  try {
    // Numa queda, a MikroTik tenta de novo a cada poucos segundos:
    // gravar o mesmo erro toda vez só estoura o D1 e atrasa a volta.
    const throttleKey = `${request.method} ${new URL(request.url).pathname} ${err?.name || "Error"}`;
    const lastCapture = serverErrorCaptureAt.get(throttleKey) || 0;
    if (Date.now() - lastCapture < 60 * 60 * 1000) return;
    serverErrorCaptureAt.set(throttleKey, Date.now());
    const url = new URL(request.url);
    if (url.pathname.includes("/error-reports")) return;
    const action = errorTag(`${request.method}_${url.pathname}`, "servidor");
    await saveErrorReport(db, {
      kind: "server_error", screen: "servidor", action,
      message: `${err?.name || "Error"}: ${err?.message || "erro interno"}`,
      stack: sanitizeErrorText(err?.stack, 6000),
      httpStatus: 500, endpoint: action, appVersion: SERVER_VERSION,
      role: "server", occurredAt: nowIso(), count: 1,
    }, {});
  } catch { /* relatório nunca derruba a resposta */ }
}

// ---------------------------------------------------------------------- app

async function handleSync(request, env, db) {
  const auth = await requireScope(request, db, "device");
  // Consultas independentes em paralelo: sync mais rápido no celular.
  const [state, alerts, commands, clients, update, traffic, errorReports] = await Promise.all([
    one(db, "SELECT * FROM mikrotik_state WHERE id = 1"),
    all(db, "SELECT id, kind, title, detail, username, created_at FROM alerts ORDER BY created_at DESC, rowid DESC LIMIT 50"),
    all(db, `SELECT id, type, username, status, message, created_at, completed_at
       FROM commands
      WHERE type IN ('create_client', 'cut', 'reactivate', 'check_client')
      ORDER BY created_at DESC, rowid DESC LIMIT 20`),
    serializeClients(db),
    appUpdate(env, db),
    trafficPayload(db),
    // Erros só para Socram/admin; pai não recebe lista técnica.
    auth.role === "admin" ? listErrorReports(db, 30) : Promise.resolve([]),
  ]);
  const onlineCount = clients.filter((c) => !c.internal && c.status === "online").length;
  return json({
    serverTime: nowIso(),
    serverVersion: SERVER_VERSION,
    mikrotik: {
      lastSeenAt: state?.last_seen_at ?? null,
      routerName: state?.router_name ?? null,
      version: state?.version ?? null,
      activeCount: state?.active_count ?? 0,
      onlineCount,
    },
    clients,
    traffic,
    alerts: alerts.map((a) => ({
      id: a.id, kind: a.kind, title: a.title, detail: a.detail,
      username: a.username, createdAt: a.created_at,
    })),
    commands: commands.map((c) => ({
      id: c.id, type: c.type, username: c.username, status: c.status,
      message: c.message, createdAt: c.created_at, completedAt: c.completed_at,
    })),
    errorReports,
    update,
  });
}

async function handleTraffic(request, env, db) {
  await requireScope(request, db, "device");
  return json({
    ok: true,
    serverTime: nowIso(),
    serverVersion: SERVER_VERSION,
    traffic: await trafficPayload(db),
  });
}

const CLIENT_FIELDS = [
  ["name", "name", (v) => optString(v, "name", 120)],
  ["phone", "phone", (v) => optString(v, "phone", 40)],
  ["address", "address", (v) => optString(v, "address", 200)],
  ["dueDay", "due_day", (v) => optInt(v, "dueDay", 1, 31)],
  ["priceCents", "price_cents", (v) => optInt(v, "priceCents", 0, 100_000_000)],
  ["plan", "plan", (v) => optString(v, "plan", 80)],
  ["note", "note", (v) => optString(v, "note", 500)],
  ["routerIp", "router_ip", (v) => optString(v, "routerIp", 64)],
];

async function handleUpsertClient(request, env, db) {
  const auth = await requireScope(request, db, "device");
  const body = await readBody(request);
  const username = normalizeUsername(body.username);
  const fields = {};
  for (const [apiName, , parse] of CLIENT_FIELDS) {
    if (body[apiName] !== undefined) fields[apiName] = parse(body[apiName]);
  }
  if (fields.name === null) throw new HttpError(400, "name não pode ficar vazio");

  const existing = await getClientByUsername(db, username);
  let client;
  if (!existing) {
    client = await createClient(db, username, fields);
    await audit(db, `device:${auth.deviceId}`, "client_created", { username });
  } else {
    const sets = [];
    const params = [];
    for (const [apiName, column] of CLIENT_FIELDS) {
      if (fields[apiName] !== undefined) {
        sets.push(`${column} = ?`);
        params.push(fields[apiName]);
      }
    }
    if (sets.length > 0) {
      sets.push("updated_at = ?");
      params.push(nowIso(), existing.id);
      await run(db, `UPDATE clients SET ${sets.join(", ")} WHERE id = ?`, ...params);
    }
    client = await getClientById(db, existing.id);
    await audit(db, `device:${auth.deviceId}`, "client_updated", { username, fields: Object.keys(fields) });
  }
  return json({ client: await serializeClient(db, client.id) }, existing ? 200 : 201);
}

async function handlePayment(request, env, db, ctx, clientId) {
  const auth = await requireScope(request, db, "device");
  const body = await readBody(request);
  const month = reqString(body.month, "month", 7);
  if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) throw new HttpError(400, "month deve ser YYYY-MM");
  const paid = reqBool(body.paid, "paid");
  const method = optString(body.method, "method", 40);
  const amountCents = optInt(body.amountCents, "amountCents", 0, 100_000_000);

  const client = await getClientById(db, clientId);
  if (!client) throw new HttpError(404, "cliente não encontrado");
  const previous = await one(db,
    "SELECT paid FROM payments WHERE client_id = ? AND month = ?",
    client.id, month);
  const now = nowIso();
  await run(
    db,
    `INSERT INTO payments (id, client_id, month, paid, method, amount_cents, paid_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(client_id, month) DO UPDATE SET paid = excluded.paid, method = excluded.method,
       amount_cents = excluded.amount_cents, paid_at = excluded.paid_at, updated_at = excluded.updated_at`,
    crypto.randomUUID(), client.id, month, paid ? 1 : 0,
    method ?? null, amountCents ?? null, paid ? now : null, now,
  );
  await audit(db, `device:${auth.deviceId}`, paid ? "payment_marked" : "payment_unmarked", {
    username: client.username, month, method: method ?? null, amountCents: amountCents ?? null,
  });
  // Alerta/push só na transição para pago: tocar de novo no mesmo mês
  // (ou corrigir método/valor) não avisa outra vez.
  if (paid && !(previous && previous.paid === 1)) {
    const title = `${client.name} pagou`;
    const detail = `Mensalidade de ${month}${method ? ` via ${method}` : ""}`;
    await createAlert(db, "payment", title, detail, client.username);
    pushLater(ctx, env, db, title, detail, { kind: "payment", username: client.username });
  }
  return json({ ok: true });
}

async function handleImport(request, env, db) {
  const auth = await requireScope(request, db, "device");
  const body = await readBody(request);
  if (!Array.isArray(body.usernames) || body.usernames.length > 500) {
    throw new HttpError(400, "usernames deve ser uma lista de até 500 itens");
  }
  // Valida tudo antes de gravar: um username inválido no meio da lista
  // não deixa importação pela metade.
  const usernames = body.usernames.map((raw) => normalizeUsername(raw, "usernames[]"));
  const unknown = usernames.filter((u) => !parseUsername(u)).length;
  const unique = [...new Set(usernames)];
  const existingSet = new Set();
  for (const slice of inChunks(unique)) {
    const rows = await all(db,
      `SELECT username FROM clients WHERE username IN (${marks(slice)})`,
      ...slice);
    for (const row of rows) existingSet.add(row.username);
  }
  const now = nowIso();
  const writes = unique.filter((u) => !existingSet.has(u)).map((username) => {
    const parsed = parseUsername(username);
    return stmt(db,
      `INSERT OR IGNORE INTO clients (id, username, name, phone, address, due_day,
         price_cents, plan, note, router_ip, current_ip, status, status_info,
         last_seen_at, created_at, updated_at)
       VALUES (?, ?, ?, NULL, ?, NULL, NULL, NULL, NULL, NULL, NULL,
         'offline', NULL, NULL, ?, ?)`,
      crypto.randomUUID(), username, parsed ? parsed.name : username,
      parsed ? parsed.address : null, now, now);
  });
  const results = writes.length ? await runBatch(db, writes) : [];
  const created = results.reduce((sum, r) => sum + (r?.meta?.changes || 0), 0);
  const existing = usernames.length - created;
  await audit(db, `device:${auth.deviceId}`, "clients_imported", { created, existing, unknown });
  return json({ created, existing, unknown });
}

/**
 * Poll leve do app enquanto há comando pendente (testar/cortar/etc.):
 * só comandos ativos/recentes e o estado do aparelho, sem baixar a
 * lista inteira de clientes a cada segundo.
 */
async function handleAppCommandStatus(request, env, db) {
  await requireScope(request, db, "device");
  const recent = new Date(Date.now() - 2 * 60 * 1000).toISOString();
  const rows = await all(
    db,
    `SELECT c.id, c.type, c.username, c.status, c.message,
            c.created_at, c.completed_at,
            cl.id AS client_id, cl.status AS client_status,
            cl.current_ip, cl.last_active_at, cl.last_inactive_at,
            cl.last_seen_at, cl.device_ping_status,
            cl.device_remote_status, cl.device_remote_port, cl.device_checked_at,
            cl.device_check_ip
       FROM commands c
       LEFT JOIN clients cl ON cl.username = c.username
      WHERE c.type IN ('create_client', 'cut', 'reactivate', 'check_client')
        AND (c.status IN ('pending', 'delivered')
             OR c.completed_at >= ?)
      ORDER BY c.created_at DESC, c.rowid DESC LIMIT 20`,
    recent,
  );
  return json({
    ok: true,
    serverTime: nowIso(),
    serverVersion: SERVER_VERSION,
    commands: rows.map((c) => {
      const status = c.client_id ? effectiveStatus({
        status: c.client_status,
        last_active_at: c.last_active_at,
        last_inactive_at: c.last_inactive_at,
        last_seen_at: c.last_seen_at,
      }) : null;
      return {
        id: c.id,
        type: c.type,
        username: c.username,
        status: c.status,
        message: c.message,
        createdAt: c.created_at,
        completedAt: c.completed_at,
        clientStatus: status,
        deviceCheck: c.client_id ? deviceCheck({
          device_checked_at: c.device_checked_at,
          device_check_ip: c.device_check_ip,
          current_ip: c.current_ip,
          device_ping_status: c.device_ping_status,
          device_remote_status: c.device_remote_status,
          device_remote_port: c.device_remote_port,
        }, status) : null,
      };
    }),
  });
}

async function handleCreateCommand(request, env, db) {
  const auth = await requireScope(request, db, "device");
  const body = await readBody(request);
  const type = body.type;
  if (!["create_client", "cut", "reactivate", "check_client"].includes(type)) {
    throw new HttpError(400, "type deve ser create_client, cut, reactivate ou check_client");
  }
  const username = normalizeUsername(body.username);
  const payloadIn = body.payload === undefined ? {} : body.payload;
  if (payloadIn === null || typeof payloadIn !== "object" || Array.isArray(payloadIn)) {
    throw new HttpError(400, "payload deve ser um objeto");
  }
  const profile = optString(payloadIn.profile, "payload.profile", 80);
  const service = optString(payloadIn.service, "payload.service", 40);
  // O parser RouterOS é simples de propósito: nada de aspas/barra no payload.
  for (const [label, value] of [["payload.profile", profile], ["payload.service", service]]) {
    if (value && /["\\]/.test(value)) throw new HttpError(400, `${label} não pode ter aspas nem barra`);
  }

  let client = null;
  if (body.clientId !== undefined && body.clientId !== null) {
    client = await getClientById(db, reqString(body.clientId, "clientId", 64));
    if (!client) throw new HttpError(404, "cliente não encontrado");
    if (client.username !== username) throw new HttpError(400, "clientId não é desse username");
  } else {
    client = await getClientByUsername(db, username);
  }
  if (!client && type !== "create_client") throw new HttpError(404, "cliente não encontrado");
  if (!client) client = (await ensureClient(db, username)).client;

  const duplicate = await one(
    db,
    "SELECT id FROM commands WHERE type = ? AND username = ? AND status IN ('pending', 'delivered')",
    type, username,
  );
  if (duplicate) throw new HttpError(409, "já existe comando pendente desse tipo para esse cliente");

  const payload = {};
  if (profile) payload.profile = profile;
  if (service) payload.service = service;
  let temporaryPassword;
  if (type === "create_client") {
    if (payloadIn.password !== undefined && payloadIn.password !== null && payloadIn.password !== "") {
      const password = reqString(payloadIn.password, "payload.password", 128, 6);
      if (/["\\]/.test(password)) {
        throw new HttpError(400, "payload.password não pode ter aspas nem barra");
      }
      payload.password = password;
    } else {
      // Senha temporária legível, mostrada uma vez; fica no payload só até o ack.
      temporaryPassword = `${randomReadable(4)}-${randomReadable(4)}`;
      payload.password = temporaryPassword;
    }
  }

  const id = crypto.randomUUID();
  try {
    await run(
      db,
      `INSERT INTO commands (id, type, username, client_id, status, payload_json, created_by_device_id, created_at)
       VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)`,
      id, type, username, client.id, JSON.stringify(payload), auth.deviceId, nowIso(),
    );
  } catch (err) {
    // Índice único parcial (0019): corrida entre dois toques no app.
    if (String(err?.message || "").includes("UNIQUE constraint")) {
      throw new HttpError(409, "já existe comando pendente desse tipo para esse cliente");
    }
    throw err;
  }
  await audit(db, `device:${auth.deviceId}`, "command_created", { type, username, commandId: id });
  const response = { command: { id, type, username, status: "pending" } };
  if (temporaryPassword) response.temporaryPassword = temporaryPassword;
  return json(response, 201);
}


/**
 * Testar todos os PPPoE online de uma vez, leve: só enfileira
 * check_client p/ quem está online e sem resultado fresco no cache
 * (24h, mesmo IP) — ou todos os online no modo madrugada (force).
 * A RB drena aos poucos (máx. 2 testes por rodada na entrega) e o
 * resultado fica no cache do cliente (ping, acesso remoto, porta).
 * Interno/teste fica fora; quem já tem teste pendente não duplica
 * (índice único parcial também protege).
 */
async function enqueueDeviceChecks(db, { force = false, source = "batch", deviceId = null } = {}) {
  const nowMs = Date.now();
  const rows = await all(
    db,
    `SELECT id, username, current_ip, last_active_at,
              device_checked_at, device_check_ip
       FROM clients
      WHERE current_ip IS NOT NULL AND status != 'cut'
        AND last_active_at IS NOT NULL
      ORDER BY username ASC LIMIT 300`,
  );
  const pendingRows = await all(
    db,
    `SELECT username FROM commands
      WHERE type = 'check_client' AND status IN ('pending', 'delivered')`,
  );
  const pending = new Set(pendingRows.map((r) => r.username));
  let queued = 0, fresh = 0, alreadyPending = 0, offline = 0;
  const writes = [];
  for (const c of rows) {
    if (parseUsername(c.username)?.internal) continue;
    const activeMs = c.last_active_at ? Date.parse(c.last_active_at) : NaN;
    if (!Number.isFinite(activeMs) || nowMs - activeMs > PRESENCE_TTL_MS) {
      offline++;
      continue;
    }
    if (pending.has(c.username)) { alreadyPending++; continue; }
    const checkedMs = c.device_checked_at
      ? Date.parse(c.device_checked_at) : NaN;
    const isFresh = Number.isFinite(checkedMs)
      && nowMs - checkedMs <= DEVICE_CHECK_TTL_MS
      && c.device_check_ip && c.device_check_ip === c.current_ip;
    if (isFresh && !force) { fresh++; continue; }
    if (queued >= 150) break;
    writes.push(stmt(db,
      `INSERT OR IGNORE INTO commands
         (id, type, username, client_id, status, payload_json,
          created_by_device_id, created_at)
       VALUES (?, 'check_client', ?, ?, 'pending', ?, ?, ?)`,
      crypto.randomUUID(), c.username, c.id,
      JSON.stringify({ source }), deviceId, nowIso()));
    queued++;
  }
  if (writes.length) await runBatch(db, writes);
  await audit(db, deviceId ? `device:${deviceId}` : "cron",
    "device_checks_queued", { source, queued, fresh, alreadyPending });
  return { queued, fresh, alreadyPending, online: rows.length - offline };
}

async function handleCheckAllDevices(request, env, db) {
  const auth = await requireScope(request, db, "device");
  const result = await enqueueDeviceChecks(db, {
    force: false, source: "batch", deviceId: auth.deviceId,
  });
  return json({ ok: true, ...result });
}

async function handleFcmToken(request, env, db) {
  const auth = await requireScope(request, db, "device");
  const body = await readBody(request);
  const fcmToken = optString(body.fcmToken, "fcmToken", 512);
  if (fcmToken === undefined) throw new HttpError(400, "fcmToken é obrigatório");
  await run(db, "UPDATE devices SET fcm_token = ? WHERE id = ?", fcmToken, auth.deviceId);
  return json({ ok: true });
}

async function handleExport(request, env, db) {
  await requireScope(request, db, "device");
  const clients = await serializeClients(db);
  const payments = await all(
    db,
    `SELECT p.month, p.paid, p.method, p.amount_cents, p.paid_at, c.username
       FROM payments p JOIN clients c ON c.id = p.client_id ORDER BY p.month, c.username`,
  );
  const alerts = await all(
    db, "SELECT kind, title, detail, username, created_at FROM alerts ORDER BY created_at DESC, rowid DESC LIMIT 200",
  );
  const auditRows = await all(
    db, "SELECT actor, action, detail, created_at FROM audit_log ORDER BY created_at DESC, rowid DESC LIMIT 200",
  );
  // Backup sem tokens, sem hashes e sem senhas: só dados do negócio.
  return json({
    exportedAt: nowIso(),
    clients,
    payments: payments.map((p) => ({
      username: p.username, month: p.month, paid: p.paid === 1,
      method: p.method, amountCents: p.amount_cents, paidAt: p.paid_at,
    })),
    alerts: alerts.map((a) => ({
      kind: a.kind, title: a.title, detail: a.detail, username: a.username, createdAt: a.created_at,
    })),
    audit: auditRows.map((a) => {
      let detail = null;
      try { detail = JSON.parse(a.detail); } catch { detail = null; }
      return { actor: a.actor, action: a.action, detail, createdAt: a.created_at };
    }),
  });
}

// ------------------------------------------------------------------ mikrotik

async function handleHeartbeat(request, env, db) {
  await requireScope(request, db, "mikrotik");
  await rememberMikrotikPublicIp(env, request, db);
  const body = await readBody(request, 256 * 1024);
  // A própria MikroTik informa o DDNS do IP Cloud. Assim ninguém precisa
  // copiar host no PC/app: heartbeat autenticado configura e enfileira a
  // liberação automática dos aparelhos pendentes.
  const ddnsHost = optString(body.ddnsHost, "ddnsHost", 253);
  if (ddnsHost && HOST_RE.test(ddnsHost.toLowerCase())) {
    // setVpnServerHost já enfileira os pendentes.
    await setVpnServerHost(db, ddnsHost.toLowerCase(), "mikrotik");
  } else {
    await queuePendingVpnDevices(db);
  }
  // Heartbeat leve de presença: a MikroTik manda só os usernames ativos
  // (sem senha/IP/consumo) a cada 1 min. Isso renova last_active_at de
  // quem está no Active Connections mesmo entre snapshots e impede a
  // home de zerar por presença velha. Ausente da lista NÃO vira offline
  // aqui: quem decide ausência é snapshot/evento/TTL.
  let presenceUpdated = 0;
  if (body.activeUsernames !== undefined) {
    if (!Array.isArray(body.activeUsernames) || body.activeUsernames.length > 2000) {
      throw new HttpError(400, "activeUsernames deve ser uma lista de até 2000 itens");
    }
    // Um username estranho no Active não derruba o heartbeat inteiro.
    const names = [...new Set(body.activeUsernames
      .map((u) => canonicalUsername(u)).filter(Boolean))];
    const now = nowIso();
    // Presença vale 17 min: renovar todo mundo a cada 1 min gravava
    // ~80 linhas/min no D1. Só renova quem mudou de estado ou cuja
    // presença passou de 12 min (margem segura antes de expirar).
    const staleBefore = new Date(Date.now() - 12 * 60 * 1000).toISOString();
    const writes = inChunks(names, 1, 4).map((slice) => stmt(
      db,
      `UPDATE clients SET status = 'online', last_seen_at = ?, last_active_at = ?,
         last_inactive_at = NULL, updated_at = ?
       WHERE username IN (${marks(slice)})
         AND (status != 'online' OR last_active_at IS NULL
              OR last_active_at < ? OR last_inactive_at IS NOT NULL)`,
      now, now, now, ...slice, staleBefore,
    ));
    if (writes.length) await runBatch(db, writes);
    await clearMassDropCandidates(db, names);
    presenceUpdated = names.length;
  }
  // Contadores das sessões ativas para o gráfico ao vivo. O heartbeat
  // novo manda activeTraffic a cada 1 min; heartbeat antigo, sem esse
  // campo, continua funcionando igual e só não fecha amostra.
  let traffic = null;
  if (body.activeTraffic !== undefined) {
    if (!Array.isArray(body.activeTraffic) || body.activeTraffic.length > 2000) {
      throw new HttpError(400, "activeTraffic deve ser uma lista de até 2000 itens");
    }
    const trafficByUser = new Map();
    for (const raw of body.activeTraffic) {
      if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
        throw new HttpError(400, "item de activeTraffic inválido");
      }
      const username = canonicalUsername(raw.username);
      if (!username || trafficByUser.has(username)) continue;
      trafficByUser.set(username, {
        sessionId: optString(raw.sessionId, "sessionId", 128),
        bytesIn: optInt(raw.bytesIn, "bytesIn", 0, Number.MAX_SAFE_INTEGER),
        bytesOut: optInt(raw.bytesOut, "bytesOut", 0, Number.MAX_SAFE_INTEGER),
        callerId: optString(raw.callerId, "callerId", 64),
      });
    }
    const usernames = [...trafficByUser.keys()];
    const known = new Set();
    const prevUsage = new Map();
    for (const slice of inChunks(usernames)) {
      const clientRows = await all(
        db, `SELECT username FROM clients WHERE username IN (${marks(slice)})`,
        ...slice);
      for (const row of clientRows) known.add(row.username);
    }
    // username + session_id: 2 variáveis por cliente, 50 por consulta.
    for (const slice of inChunks(usernames, 2)) {
      const sessionIds = slice.map((u) =>
        trafficByUser.get(u).sessionId || `active:${u}`);
      const usageRows = await all(
        db,
        `SELECT username, session_id, bytes_in, bytes_out, updated_at
           FROM sessions_usage
          WHERE username IN (${marks(slice)})
            AND session_id IN (${marks(sessionIds)})`,
        ...slice, ...sessionIds,
      );
      for (const row of usageRows) {
        prevUsage.set(`${row.username}\n${row.session_id}`, row);
      }
    }
    const entries = [];
    for (const [username, session] of trafficByUser) {
      // Desconhecido no Active não cria cliente nem entra no gráfico.
      if (!known.has(username)) continue;
      if (session.bytesIn == null && session.bytesOut == null) continue;
      const sessionId = session.sessionId || `active:${username}`;
      const inB = session.bytesIn || 0;
      const outB = session.bytesOut || 0;
      const prev = prevUsage.get(`${username}\n${sessionId}`) || null;
      entries.push({
        username, sessionId, bytesIn: inB, bytesOut: outB, prev,
        delta: usageSplitDelta(prev, inB, outB),
      });
    }
    const claimed = await claimSessionUsage(db, entries);
    const writes = [];
    queueClaimedUsage(db, writes, claimed);
    if (writes.length) await runBatch(db, writes);
    traffic = await closeTrafficSample(db);
  }
  const state = await touchMikrotik(db, {
    routerName: optString(body.routerName, "routerName", 80) ?? undefined,
    version: optString(body.version, "version", 40) ?? undefined,
    uptimeSec: optInt(body.uptimeSec, "uptimeSec", 0, 10_000_000_000) ?? undefined,
    cpuLoad: optInt(body.cpuLoad, "cpuLoad", 0, 100) ?? undefined,
    activeCount: optInt(body.activeCount, "activeCount", 0, 100_000) ?? undefined,
  });
  // Gate do proxy: a RB só mantém o loop next-rsc enquanto houver
  // sessão ativa (proxyActiveUntil ISO + epoch p/ comparar fácil).
  const proxy = await proxyGate(db);
  return json({ ok: true, serverTime: nowIso(), serverVersion: SERVER_VERSION, activeCount: state.active_count, presenceUpdated, traffic,
    proxyActiveUntil: proxy.proxyActiveUntil,
    proxyActiveUntilSec: proxy.proxyActiveUntilSec,
    activeSessions: proxy.activeSessions });
}

async function handleEvents(request, env, db, ctx) {
  await requireScope(request, db, "mikrotik");
  const body = await readBody(request, 512 * 1024);
  if (!Array.isArray(body.events) || body.events.length > 200) {
    throw new HttpError(400, "events deve ser uma lista de até 200 itens");
  }
  let processed = 0;
  let ignored = 0;
  let duplicates = 0;
  const massDropCandidates = [];
  const lastTransition = new Map();

  for (const raw of body.events) {
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
      throw new HttpError(400, "evento inválido");
    }
    const eventId = reqString(raw.eventId, "eventId", 128);
    const username = canonicalUsername(raw.username);
    if (!username) { ignored++; continue; }
    if (raw.type !== "up" && raw.type !== "down") throw new HttpError(400, "type deve ser up ou down");
    const ip = optString(raw.ip, "ip", 64);
    const sessionId = optString(raw.sessionId, "sessionId", 128);
    const bytesIn = optInt(raw.bytesIn, "bytesIn", 0, Number.MAX_SAFE_INTEGER);
    const bytesOut = optInt(raw.bytesOut, "bytesOut", 0, Number.MAX_SAFE_INTEGER);
    optInt(raw.uptimeSec, "uptimeSec", 0, 10_000_000_000);

    const seen = await run(
      db,
      "INSERT OR IGNORE INTO events_seen (event_id, username, type, created_at) VALUES (?, ?, ?, ?)",
      eventId, username, raw.type, nowIso(),
    );
    if (!seen.meta || seen.meta.changes === 0) {
      duplicates++;
      continue;
    }

    const client = await getClientByUsername(db, username);
    if (!client) {
      // Usuário desconhecido (tentativa de login não cadastrada): ignora,
      // sem alerta e sem criar cliente.
      ignored++;
      continue;
    }

    if (bytesIn != null || bytesOut != null) {
      // Sem sessionId, usa a mesma chave do heartbeat/snapshot para o
      // delta fechar com a baseline da sessão ativa (não baseline nova
      // a cada evento, que nunca somaria nada).
      await applySessionUsage(db, username, sessionId || `active:${username}`, bytesIn, bytesOut);
    }

    const now = nowIso();
    if (raw.type === "up") {
      const wasOnline = effectiveStatus(client) === "online";
      await run(
        db,
        "UPDATE clients SET status = 'online', current_ip = ?, last_seen_at = ?, last_active_at = ?, last_inactive_at = NULL, updated_at = ? WHERE id = ?",
        ip ?? client.current_ip, now, now, now, client.id,
      );
      lastTransition.set(username, "up");
      // Up repetido de quem já estava online só renova presença:
      // sem alerta/push duplicado.
      if (!wasOnline) {
        const title = `${client.name} voltou`;
        const detail = ip ? `Conectou com IP ${ip}` : "Conectou";
        await createAlert(db, "client_up", title, detail, username);
        pushLater(ctx, env, db, title, detail, { kind: "client_up", username });
      }
    } else {
      // Presença velha (TTL vencido) já estava offline na tela: down
      // tardio não é queda nova nem entra na queda em massa.
      const wasOnline = effectiveStatus(client) === "online";
      const nextStatus = client.status === "cut" ? "cut" : "offline";
      await run(
        db,
        "UPDATE clients SET status = ?, current_ip = NULL, last_seen_at = ?, last_inactive_at = ?, updated_at = ? WHERE id = ?",
        nextStatus, now, now, now, client.id,
      );
      // Só a transição online -> offline é queda nova. Down repetido de
      // quem já estava offline/cortado não gera alerta nem entra na
      // conta da queda em massa. Conta interna é filtrada no detector;
      // desconhecido já foi ignorado acima.
      if (wasOnline && nextStatus === "offline") {
        lastTransition.set(username, "down");
        massDropCandidates.push(username);
        const title = `${client.name} caiu`;
        const detail = "Desconectou";
        await createAlert(db, "client_down", title, detail, username);
        pushLater(ctx, env, db, title, detail, { kind: "client_down", username });
      }
    }
    processed++;
  }

  await clearMassDropCandidates(db,
    [...lastTransition].filter(([, kind]) => kind === "up")
      .map(([username]) => username));
  const massDrop = await recordMassDropCandidates(
    ctx, env, db,
    massDropCandidates.filter((username) =>
      lastTransition.get(username) === "down"),
    "event");
  await touchMikrotik(db, {});
  return json({
    ok: true, processed, ignored, duplicates,
    massDrop: massDrop ? { count: massDrop.count, created: massDrop.created } : null,
    serverTime: nowIso(),
  });
}

async function handleSnapshot(request, env, db, ctx) {
  await requireScope(request, db, "mikrotik");
  const body = await readBody(request, 1024 * 1024);
  const secrets = body.secrets === undefined ? [] : body.secrets;
  const active = body.active === undefined ? [] : body.active;
  if (!Array.isArray(secrets) || secrets.length > 2000) {
    throw new HttpError(400, "secrets deve ser uma lista de até 2000 itens");
  }
  if (!Array.isArray(active) || active.length > 2000) {
    throw new HttpError(400, "active deve ser uma lista de até 2000 itens");
  }

  // Valida tudo antes de escrever qualquer coisa.
  const activeByUser = new Map();
  for (const raw of active) {
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
      throw new HttpError(400, "item de active inválido");
    }
    const username = canonicalUsername(raw.username);
    if (!username) continue;
    if (!activeByUser.has(username)) {
      activeByUser.set(username, {
        ip: optString(raw.ip, "ip", 64),
        sessionId: optString(raw.sessionId, "sessionId", 128),
        bytesIn: optInt(raw.bytesIn, "bytesIn", 0, Number.MAX_SAFE_INTEGER),
        bytesOut: optInt(raw.bytesOut, "bytesOut", 0, Number.MAX_SAFE_INTEGER),
        callerId: optString(raw.callerId, "callerId", 64),
      });
      optInt(raw.uptimeSec, "uptimeSec", 0, 10_000_000_000);
    }
  }
  const secretByUser = new Map();
  for (const raw of secrets) {
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
      throw new HttpError(400, "item de secrets inválido");
    }
    const username = canonicalUsername(raw.username);
    if (!username) continue;
    const incoming = {
      disabled: raw.disabled === undefined ? false : reqBool(raw.disabled, "disabled"),
      profile: optString(raw.profile, "profile", 80),
    };
    const previous = secretByUser.get(username);
    // Duplicado só mudando caixa/espaço/acento é o mesmo cliente:
    // secret habilitado vence duplicado desabilitado.
    secretByUser.set(username, previous ? {
      disabled: previous.disabled && incoming.disabled,
      profile: (!incoming.disabled && incoming.profile)
        || previous.profile || incoming.profile,
    } : incoming);
  }

  // Sem N+1: clientes e consumo anterior vêm em consultas em bloco e
  // todas as escritas vão num batch. Antes eram ~5 consultas D1
  // sequenciais por cliente; um pedaço de ~14 clientes passava de
  // 10s e estourava o timeout do fetch da MikroTik (RouterOS 6).
  const usernames = [...new Set([...secretByUser.keys(), ...activeByUser.keys()])];
  const clientsByUser = new Map();
  for (const slice of inChunks(usernames)) {
    const rows = await all(
      db,
      `SELECT * FROM clients WHERE username IN (${marks(slice)})`,
      ...slice,
    );
    for (const row of rows) clientsByUser.set(row.username, row);
  }
  const usagePairs = [];
  for (const [username, session] of activeByUser) {
    if (session.bytesIn != null || session.bytesOut != null) {
      usagePairs.push([username, session.sessionId || `active:${username}`]);
    }
  }
  const prevUsage = new Map();
  // Pares (username, session_id): 2 variáveis por par, 50 por consulta.
  for (const pairs of inChunks(usagePairs, 2)) {
    const names = pairs.map(([u]) => u);
    const sessionIds = pairs.map(([, id]) => id);
    const rows = await all(
      db,
      `SELECT username, session_id, bytes_in, bytes_out, total_bytes, updated_at FROM sessions_usage
        WHERE username IN (${marks(names)})
          AND session_id IN (${marks(sessionIds)})`,
      ...names, ...sessionIds,
    );
    for (const row of rows) prevUsage.set(`${row.username}\n${row.session_id}`, row);
  }

  const now = nowIso();
  const writes = [];
  let created = 0;
  let updated = 0;
  let ignored = 0;
  const massDropCandidates = [];

  const usageEntries = [];
  const queueUsage = (username, session) => {
    if (!session || (session.bytesIn == null && session.bytesOut == null)) return;
    const sessionId = session.sessionId || `active:${username}`;
    const inB = session.bytesIn || 0;
    const outB = session.bytesOut || 0;
    const prev = prevUsage.get(`${username}\n${sessionId}`) || null;
    usageEntries.push({
      username, sessionId, bytesIn: inB, bytesOut: outB, prev,
      delta: usageSplitDelta(prev, inB, outB),
    });
  };

  for (const [username, secret] of secretByUser) {
    const session = activeByUser.get(username) || null;
    let client = clientsByUser.get(username) || null;
    const wasCreated = !client;
    if (wasCreated) {
      created++;
      const parsed = parseUsername(username);
      client = {
        id: crypto.randomUUID(), username,
        name: parsed ? parsed.name : username,
        address: parsed ? parsed.address : null,
        current_ip: null, status: "offline", status_info: null, last_seen_at: null,
        last_active_at: null, last_inactive_at: null,
      };
      writes.push(stmt(
        db,
        `INSERT OR IGNORE INTO clients (id, username, name, phone, address, due_day, price_cents,
           plan, note, router_ip, current_ip, status, status_info, last_seen_at, created_at, updated_at)
         VALUES (?, ?, ?, NULL, ?, NULL, NULL, NULL, NULL, NULL, NULL, 'offline', NULL, NULL, ?, ?)`,
        client.id, username, client.name, client.address, now, now,
      ));
    }
    // Active Connections manda no ONLINE. O heartbeat enviado logo
    // depois do snapshot re-online quem segue ativo se a sessão
    // nasceu durante a leitura dos pedaços.
    const status = session ? "online"
      : secret.disabled ? "cut" : "offline";
    // Guarda o último IP no banco (só é exposto se online): heartbeat
    // de presença não traz IP e não pode apagar o IP da sessão ativa.
    const currentIp = session ? session.ip ?? client.current_ip ?? null
      : client.current_ip ?? null;
    const statusInfo = status === "cut" ? "Cortado na MikroTik"
      : secret.profile ?? null;
    const lastSeenAt = session ? now : client.last_seen_at;
    const mac = session ? normalizeMac(session.callerId) : null;
    const changed =
      client.status !== status || client.current_ip !== currentIp
      || client.status_info !== statusInfo
      || (mac && client.pppoe_mac !== mac);
    const lastActiveAt = session ? now : client.last_active_at ?? null;
    const lastInactiveAt = status === "online" ? null : now;
    // Snapshot a cada 2 min não regrava quem não mudou: presença
    // online renova no máximo a cada 12 min (TTL é 17) e offline já
    // marcado não ganha carimbo novo toda vez. Isso corta a maior
    // parte das escritas do D1 sem mudar o que o app mostra.
    const activeMs = Date.parse(client.last_active_at || "");
    const inactiveMs = Date.parse(client.last_inactive_at || "");
    const presenceStale = session && (!Number.isFinite(activeMs)
      || Date.now() - activeMs >= 12 * 60 * 1000
      || client.last_inactive_at);
    const inactiveAlready = !session && Number.isFinite(inactiveMs)
      && (!Number.isFinite(activeMs) || inactiveMs > activeMs);
    if (wasCreated || changed || presenceStale || (!session && !inactiveAlready)) {
      writes.push(stmt(
        db,
        `UPDATE clients SET status = ?, current_ip = ?, status_info = ?,
           last_seen_at = ?, last_active_at = ?, last_inactive_at = ?,
           pppoe_mac = COALESCE(?, pppoe_mac),
           updated_at = ? WHERE username = ?`,
        status, currentIp, statusInfo, lastSeenAt, lastActiveAt, lastInactiveAt,
        mac, now, username,
      ));
    }
    if (changed && !wasCreated) updated++;
    // Snapshot só conta quem estava online e sumiu da sessão sem estar
    // cortado/desabilitado. Cliente novo/offline não entra na conta.
    if (!wasCreated && effectiveStatus(client) === "online" && status === "offline") {
      massDropCandidates.push(username);
    }
    queueUsage(username, session);
  }

  // Sessões ativas de clientes já conhecidos que não vieram em secrets:
  // atualiza presença/consumo. Desconhecido em active não cria cliente.
  for (const [username, session] of activeByUser) {
    if (secretByUser.has(username)) continue;
    const client = clientsByUser.get(username);
    if (!client) {
      ignored++;
      continue;
    }
    const mac = normalizeMac(session.callerId);
    const ip = session.ip ?? client.current_ip;
    const activeMs = Date.parse(client.last_active_at || "");
    if (client.status !== "online" || client.current_ip !== ip
        || (mac && client.pppoe_mac !== mac) || client.last_inactive_at
        || !Number.isFinite(activeMs)
        || Date.now() - activeMs >= 12 * 60 * 1000) {
      writes.push(stmt(
        db,
        "UPDATE clients SET status = 'online', current_ip = ?, last_seen_at = ?, last_active_at = ?, last_inactive_at = NULL, pppoe_mac = COALESCE(?, pppoe_mac), updated_at = ? WHERE id = ?",
        ip, now, now, mac, now, client.id,
      ));
    }
    queueUsage(username, session);
  }

  // Reivindica as baselines antes do lote final: delta de quem perdeu
  // a corrida para o heartbeat não entra duas vezes.
  const claimedUsage = await claimSessionUsage(db, usageEntries);
  queueClaimedUsage(db, writes, claimedUsage);
  // active.length aqui é só o pedaço atual (ex.: 3 no último), nunca o
  // total da rede: não sobrescrever active_count. Quem informa o total
  // real do Active Connections é o heartbeat ao fim do snapshot.
  const stateRow = await one(db,
    "SELECT last_seen_at FROM mikrotik_state WHERE id = 1");
  if (!stateRow?.last_seen_at
      || Date.now() - Date.parse(stateRow.last_seen_at) >= 5 * 60 * 1000) {
    writes.push(stmt(
      db,
      `INSERT INTO mikrotik_state (id, active_count, last_seen_at) VALUES (1, 0, ?)
       ON CONFLICT(id) DO UPDATE SET last_seen_at = excluded.last_seen_at`,
      now,
    ));
  }
  await runBatch(db, writes);
  // Quem está ativo neste pedaço voltou: a queda antiga sai da conta
  // antes de avaliar as quedas novas do mesmo snapshot.
  const recovered = [];
  for (const username of activeByUser.keys()) recovered.push(username);
  await clearMassDropCandidates(db, recovered);
  const massDrop = await recordMassDropCandidates(
    ctx, env, db, massDropCandidates, "snapshot");
  return json({
    ok: true, created, updated, ignored, chunkActiveCount: active.length,
    massDrop: massDrop ? { count: massDrop.count, created: massDrop.created } : null,
    serverTime: nowIso(),
  });
}

async function handleOptical(request, env, db) {
  await requireScope(request, db, "mikrotik");
  const body = await readBody(request, 512 * 1024);
  const readingsRaw = body.readings === undefined ? [] : body.readings;
  if (!Array.isArray(readingsRaw) || readingsRaw.length > 512) {
    throw new HttpError(400, "readings deve ser uma lista de até 512 itens");
  }
  const readings = readingsRaw.map(normalizeReading).filter(Boolean);
  const clients = await all(db,
    `SELECT username, pppoe_mac, optical_pon, optical_onu, optical_mac,
            optical_rx_dbm, optical_tx_dbm, optical_quality,
            optical_match_method, optical_checked_at FROM clients`);
  const result = matchOpticalReadings(clients.map((c) => ({
    username: c.username, pppoeMac: c.pppoe_mac,
    opticalPon: c.optical_pon, opticalOnu: c.optical_onu,
    opticalMac: c.optical_mac,
  })), readings);
  const now = nowIso();
  const writes = [];
  const clientByUser = new Map(clients.map((c) => [c.username, c]));
  for (const m of result.matches) {
    const c = clientByUser.get(m.username);
    const checkedMs = Date.parse(c?.optical_checked_at || "");
    // Rx/Tx oscilam décimos toda leitura: só regrava mudança real
    // (qualidade/PON/ONU/MAC/método ou >=1 dB) ou carimbo de 2 h.
    const sameSignal = c && c.optical_pon === m.pon && c.optical_onu === m.onu
      && c.optical_mac === m.mac && c.optical_quality === m.quality
      && c.optical_match_method === m.method
      && Math.abs(Number(c.optical_rx_dbm ?? 999) - Number(m.rxDbm ?? 999)) < 1
      && Math.abs(Number(c.optical_tx_dbm ?? 999) - Number(m.txDbm ?? 999)) < 1;
    if (sameSignal && Number.isFinite(checkedMs)
        && Date.now() - checkedMs < 2 * 60 * 60 * 1000) continue;
    writes.push(stmt(db,
      `UPDATE clients SET optical_pon=?, optical_onu=?, optical_mac=?,
         optical_rx_dbm=?, optical_tx_dbm=?, optical_quality=?,
         optical_match_method=?, optical_checked_at=? WHERE username=?`,
      m.pon, m.onu, m.mac, m.rxDbm, m.txDbm, m.quality, m.method, now, m.username));
  }
  const opticalHost = typeof body.host === "string"
    ? body.host.replace(/[\u0000-\u001F\u007F]/g, "").trim().slice(0, 64) || null
    : null;
  const opticalStatus = readings.length ? "ok" : "empty";
  const prevOptical = await one(db, "SELECT * FROM optical_state WHERE id = 1");
  const opticalCheckedMs = Date.parse(prevOptical?.checked_at || "");
  if (!prevOptical || prevOptical.status !== opticalStatus
      || prevOptical.host !== opticalHost
      || prevOptical.readings_count !== readings.length
      || prevOptical.matched_count !== result.matches.length
      || prevOptical.unmatched_count !== result.unmatchedReadings.length
      || !Number.isFinite(opticalCheckedMs)
      || Date.now() - opticalCheckedMs >= 60 * 60 * 1000) {
    writes.push(stmt(db,
      `INSERT INTO optical_state (id,status,host,readings_count,matched_count,unmatched_count,checked_at,message)
       VALUES (1,?,?,?,?,?,?,NULL)
       ON CONFLICT(id) DO UPDATE SET status=excluded.status,host=excluded.host,
         readings_count=excluded.readings_count,matched_count=excluded.matched_count,
         unmatched_count=excluded.unmatched_count,checked_at=excluded.checked_at,message=NULL`,
      opticalStatus, opticalHost,
      readings.length, result.matches.length, result.unmatchedReadings.length, now));
  }
  if (writes.length) await runBatch(db, writes);
  await touchMikrotik(db, {});
  return json({ ok:true, readings:readings.length, matched:result.matches.length,
    unmatched:result.unmatchedReadings.length, serverTime:now });
}

const COMMAND_WAIT_MAX_SEC = 40;
const COMMAND_WAIT_STEP_MS = 750;

function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function hasWakeCommand(db) {
  const now = nowIso();
  const row = await one(
    db,
    `SELECT id FROM commands
      WHERE status = 'pending'
         OR (status = 'delivered' AND lease_until < ?)
      ORDER BY created_at ASC, rowid ASC LIMIT 1`,
    now,
  );
  return Boolean(row);
}

/**
 * Long-poll leve da RB: segura a resposta até entrar comando
 * (testar aparelho, proxy_start do remoto, cortar etc.) ou vencer
 * o prazo. Não reivindica comando nem segura trava na RB; quem
 * executa continua sendo o husky-commands. A consulta é indexada
 * por status e só lê 1 linha a cada 750 ms enquanto espera.
 */
async function handleWaitCommands(request, env, db, url) {
  await requireScope(request, db, "mikrotik");
  let waitSec = Number.parseInt(url.searchParams.get("wait") || "40", 10);
  if (!Number.isInteger(waitSec)) waitSec = COMMAND_WAIT_MAX_SEC;
  waitSec = Math.min(COMMAND_WAIT_MAX_SEC, Math.max(0, waitSec));
  const deadline = Date.now() + waitSec * 1000;
  let pending = await hasWakeCommand(db);
  while (!pending && Date.now() < deadline) {
    await sleepMs(Math.min(COMMAND_WAIT_STEP_MS, deadline - Date.now()));
    pending = await hasWakeCommand(db);
  }
  const proxy = await proxyGate(db);
  return json({
    ok: true,
    pending,
    waitSec,
    serverVersion: SERVER_VERSION,
    proxyActiveUntil: proxy.proxyActiveUntil,
    proxyActiveUntilSec: proxy.proxyActiveUntilSec,
    activeSessions: proxy.activeSessions,
  });
}

async function handleGetCommands(request, env, db, url) {
  await requireScope(request, db, "mikrotik");
  let limit = Number.parseInt(url.searchParams.get("limit") || "5", 10);
  if (!Number.isInteger(limit)) limit = 5;
  limit = Math.min(20, Math.max(1, limit));
  const now = nowIso();
  // Pendentes + entregues cujo lease venceu (MikroTik caiu no meio).
  const rows = await all(
    db,
    `SELECT id, type, username, payload_json FROM commands
      WHERE status = 'pending' OR (status = 'delivered' AND lease_until < ?)
      ORDER BY created_at ASC, rowid ASC LIMIT 20`,
    now,
  );
  // Leve p/ RB: no máximo 2 testes de aparelho por rodada (cada um
  // pode levar ~3s de fetch); comando de verdade (cortar/proxy)
  // passa na frente. O resto fica pending p/ próxima rodada/wake.
  const selected = [];
  let checksSelected = 0;
  for (const row of rows) {
    if (selected.length >= limit) break;
    if (row.type === "check_client") {
      if (checksSelected >= 2) continue;
      checksSelected++;
    }
    selected.push(row);
  }
  // Se só havia teste além do teto, a rodada volta com os 2 mesmo.
  rows.length = 0;
  rows.push(...selected);
  const leaseUntil = new Date(Date.now() + 120_000).toISOString();
  // Gate do proxy vai em toda resposta: mesmo sem comando, a RB
  // sabe se deve manter (ou parar) o loop next-rsc.
  const proxy = await proxyGate(db);
  const commands = [];
  for (const row of rows) {
    // Reivindica o lease: dois polls simultâneos não entregam o mesmo
    // comando duas vezes.
    const claimed = await run(
      db,
      `UPDATE commands SET status = 'delivered', delivered_at = ?, lease_until = ?
        WHERE id = ? AND (status = 'pending'
          OR (status = 'delivered' AND lease_until < ?))`,
      now, leaseUntil, row.id, now,
    );
    if (!claimed.meta || claimed.meta.changes === 0) continue;
    let payload = {};
    try { payload = row.payload_json ? JSON.parse(row.payload_json) : {}; } catch { payload = {}; }
    if (row.type === "vpn_provision") {
      const vpn = await one(db,
        "SELECT * FROM vpn_devices WHERE device_id = ? AND identity = ?",
        payload.deviceId, row.username);
      if (!vpn || vpn.status === "revoked") {
        await run(db,
          `UPDATE commands SET status = 'failed', message = 'aparelho VPN revogado',
             payload_json = NULL, lease_until = NULL, completed_at = ? WHERE id = ?`,
          now, row.id);
        continue;
      }
      // A PSK não fica no payload guardado: é descriptografada só aqui,
      // na entrega HTTPS autenticada para a MikroTik.
      payload = {
        identity: vpn.identity,
        serverHost: await vpnServerHost(db),
        psk: await decryptPsk(env, vpn.psk_cipher),
      };
      if (!payload.serverHost) {
        // Sem DDNS ainda: devolve para a fila sem segurar o lease.
        await run(db,
          "UPDATE commands SET status = 'pending', lease_until = NULL WHERE id = ?",
          row.id);
        continue;
      }
    }
    if (row.type === "proxy_start") {
      // Acorda o loop next-rsc. Se a sessão já fechou/expirou antes
      // da entrega, não acorda nada: comando falha sem ir para a RB.
      if (!proxy.activeSessions) {
        await run(db,
          `UPDATE commands SET status = 'failed',
             message = 'sessão do proxy expirou',
             payload_json = NULL, lease_until = NULL,
             completed_at = ? WHERE id = ?`,
          now, row.id);
        continue;
      }
      // Payload sempre com o gate atual (sessões podem ter mudado
      // desde a criação do comando).
      payload = {
        sessionId: typeof payload.sessionId === "string"
          ? payload.sessionId : null,
        proxyActiveUntil: proxy.proxyActiveUntil,
        proxyActiveUntilSec: proxy.proxyActiveUntilSec,
        activeSessions: proxy.activeSessions,
        keepAliveSec: proxy.keepAliveSec,
      };
    }
    commands.push({ id: row.id, type: row.type, username: row.username, payload });
  }
  return json({
    commands,
    proxyActiveUntil: proxy.proxyActiveUntil,
    proxyActiveUntilSec: proxy.proxyActiveUntilSec,
    activeSessions: proxy.activeSessions,
  });
}

async function handleCommandResult(request, env, db, ctx, commandId) {
  await requireScope(request, db, "mikrotik");
  const body = await readBody(request);
  const ok = reqBool(body.ok, "ok");
  const message = optString(body.message, "message", 500);

  const command = await one(db, "SELECT * FROM commands WHERE id = ?", commandId);
  if (!command) throw new HttpError(404, "comando não encontrado");
  if (command.status === "done" || command.status === "failed") {
    // Retry da MikroTik: idempotente, sem repetir alerta/status.
    return json({ ok: true, already: true, command: { id: command.id, status: command.status } });
  }

  const now = nowIso();
  const status = ok ? "done" : "failed";
  const claimed = await run(
    db,
    `UPDATE commands SET status = ?, message = ?, completed_at = ?,
       payload_json = NULL, lease_until = NULL
      WHERE id = ? AND status IN ('pending', 'delivered')`,
    status, message ?? null, now, command.id,
  );
  if (!claimed.meta || claimed.meta.changes === 0) {
    const current = await one(db, "SELECT status FROM commands WHERE id = ?", command.id);
    return json({ ok: true, already: true,
      command: { id: command.id, status: current?.status || status } });
  }

  if (command.type === "proxy_start") {
    // Só confirma que o loop acordou: não muda cliente, não alerta
    // e não aparece no sync do app (tipo fora da lista exibida).
    await audit(db, "mikrotik", "proxy_start_result", {
      commandId: command.id, username: command.username, ok,
    });
    return json({ ok: true, command: { id: command.id, status } });
  }

  if (command.type === "vpn_provision" || command.type === "vpn_revoke") {
    if (ok && command.type === "vpn_provision") {
      await run(db,
        `UPDATE vpn_devices SET status = 'ready', imported_at = ?, updated_at = ?
          WHERE device_id = ? AND identity = ? AND status = 'pending'`,
        now, now, command.target_device_id, command.username);
    }
    if (ok && command.type === "vpn_revoke") {
      await run(db,
        `UPDATE vpn_devices SET status = 'revoked', revoked_at = ?, updated_at = ?
          WHERE device_id = ? AND identity = ?`,
        now, now, command.target_device_id, command.username);
    }
    await audit(db, "mikrotik", "vpn_command_result", {
      commandId: command.id, type: command.type, identity: command.username, ok,
    });
    return json({ ok: true, command: { id: command.id, status } });
  }

  const { client } = await ensureClient(db, command.username);
  if (command.type === "check_client") {
    // Teste do aparelho nunca muda Online/Offline PPPoE.
    if (ok) {
      const pingOk = body.pingOk === true;
      const remoteOk = body.remoteOk === true;
      const checkedIp = optString(body.checkedIp, "checkedIp", 64);
      const remotePort = remoteOk
        && [80, 8080, 443].includes(body.remotePort)
        ? body.remotePort : null;
      await run(
        db,
        `UPDATE clients SET device_ping_status = ?, device_remote_status = ?,
           device_remote_port = ?, device_checked_at = ?,
           device_check_ip = ?, updated_at = ?
         WHERE id = ?`,
        pingOk ? "ok" : "no_response",
        remoteOk ? "ok" : "no_response",
        remotePort,
        now, checkedIp ?? client.current_ip ?? null, now, client.id,
      );
    }
    await audit(db, "mikrotik", "device_check_result", {
      commandId: command.id, username: command.username, ok,
      pingOk: body.pingOk === true, remoteOk: body.remoteOk === true,
      remotePort: [80, 8080, 443].includes(body.remotePort)
        ? body.remotePort : null,
    });
    return json({ ok: true, command: { id: command.id, status } });
  }
  if (ok && command.type === "cut") {
    await run(
      db,
      "UPDATE clients SET status = 'cut', current_ip = NULL, last_inactive_at = ?, updated_at = ? WHERE id = ?",
      now, now, client.id,
    );
  } else if (ok && command.type === "create_client") {
    await run(
      db,
      "UPDATE clients SET status = 'offline', current_ip = NULL, last_inactive_at = ?, updated_at = ? WHERE id = ? AND status != 'online'",
      now, now, client.id,
    );
  } else if (ok && command.type === "reactivate") {
    // Cortado volta para offline aguardando conectar; quem já está no
    // Active continua online com o IP (presença é do heartbeat/
    // snapshot/evento, não do comando).
    await run(
      db,
      "UPDATE clients SET status = 'offline', updated_at = ? WHERE id = ? AND status = 'cut'",
      now, client.id,
    );
  }

  const labels = {
    create_client: "Cliente criado",
    cut: "Cliente cortado",
    reactivate: "Cliente reativado",
    check_client: "Aparelho testado",
  };
  const title = ok ? `${labels[command.type]}: ${client.name}` : `Falha no comando: ${client.name}`;
  const detail = message || command.username;
  await createAlert(db, ok ? "command_done" : "command_failed", title, detail, command.username);
  await audit(db, "mikrotik", "command_result", {
    commandId: command.id, type: command.type, username: command.username, ok,
  });
  pushLater(ctx, env, db, title, detail, { kind: ok ? "command_done" : "command_failed", username: command.username });
  return json({ ok: true, command: { id: command.id, status } });
}



// ------------------------------------------------- proxy roteador (sem VPN)
// A RB está atrás de NAT, então nada entra nela: o app autenticado
// abre uma sessão curta (10 min) para um cliente ONLINE e enfileira
// requests HTTP; a RB autenticada (token mikrotik existente) busca
// 1 request por vez e devolve a resposta; o app faz poll do
// resultado. O alvo é sempre o IP da sessão PPPoE que o servidor já
// conhece (clients.current_ip, snapshot na abertura da sessão): o
// app nunca manda IP/host/URL e nenhuma resposta para o app contém
// IP nem token. Portas só 80/8080 (http) e 443 (https).
//
// RB REAL (RouterOS 6.49.5, sync-leve-6): o /tool fetch NÃO expõe
// status, headers, Set-Cookie nem redirect da resposta, não faz
// base64 e a variável de saída tem teto de 64512 bytes. Por isso o
// caminho da RB é outro:
//   GET  /v1/mikrotik/router-proxy/next-rsc
//        texto chave=valor (1 por linha): id, username, method
//        (get/post minúsculo, pronto p/ http-method), scheme,
//        port, pathQuery, headersString (pronto p/
//        http-header-field, separado por vírgula, já com
//        Content-Type/Cookie/Accept-Encoding: identity, sem
//        Host/Content-Length que o fetch deriva), contentType
//        (informativo, não duplicar), bodyText (escapado: \\,
//        \r, \n, \t; resto literal) e keepAliveSec. id vazio =
//        nada na fila; keepAliveSec 0 = parar o loop. A RB resolve
//        o IP pelo username na sessão PPPoE ativa dela.
//   POST /v1/mikrotik/router-proxy/requests/:id/result-raw
//        corpo CRU (texto ou binário) de até 60000 bytes, com
//        header X-Husky-Result: ok | fetch-error | truncated.
//        ok/truncated viram status 200 sintetizado com
//        content-type inferido (extensão/magic/sniff); truncated
//        ganha header x-husky-truncated. fetch-error vira falha
//        http_error (corpo é o texto do erro, raspado).
// Só GET/POST com corpo de texto até 16 KB entram na fila:
// binário/multipart são recusados na criação (erro p/ o app) e,
// se um request antigo assim estiver na fila, o next-rsc o falha
// com o mesmo erro em vez de entregar para a RB. Como a RB não vê
// Set-Cookie/redirect/status, login do roteador por cookie e
// redirect NÃO são capturados neste caminho (a jar/redirect do
// código abaixo só serve ao poll/result JSON legado, que a RB
// real não usa e ficou só por compatibilidade).
// Ativação: abrir sessão enfileira o comando proxy_start e o
// heartbeat/commands informam proxyActiveUntil (ISO),
// proxyActiveUntilSec (epoch) e activeSessions para o gate do
// loop na RB (sem sessão ativa, ela nem pergunta next-rsc).
const PROXY_SESSION_TTL_MS = 10 * 60 * 1000;
const PROXY_REQUEST_TTL_MS = 180 * 1000;
const PROXY_LEASE_MS = 30 * 1000;
const PROXY_RESULT_GRACE_MS = 2 * 60 * 1000;
const PROXY_MAX_ACTIVE_SESSIONS = 3;
const PROXY_MAX_IN_FLIGHT = 32;
const PROXY_MAX_REQUESTS_PER_SESSION = 1000;
// Limites da RB real: corpo de texto até 16 KB (escapado cabe com
// folga no teto de 64512 do fetch) e resposta crua até 60000.
const PROXY_MAX_REQUEST_BODY_BYTES = 16 * 1024;
const PROXY_MAX_RAW_RESPONSE_BYTES = 60000;
// Asset grande (JS/CSS) volta da RB em pedaços de até 60000 (Range)
// ou comprimido em gzip; remontado aqui até este teto.
const PROXY_MAX_RESPONSE_BYTES = 1536 * 1024;
const PROXY_MAX_RAW_CHUNKS = 32;
// Legado poll/result JSON (RB real não usa): tetos antigos.
const PROXY_LEGACY_MAX_REQUEST_BODY_BYTES = 128 * 1024;
const PROXY_LEGACY_MAX_RESPONSE_BODY_BYTES = 2 * 1024 * 1024;
const PROXY_LEGACY_MAX_CHUNK_BYTES = 64 * 1024;
const PROXY_MAX_CHUNKS = 32;
const PROXY_MAX_COOKIES = 50;
const PROXY_METHODS = ["GET", "POST"];
const PROXY_LIMITS = {
  sessionTtlSec: PROXY_SESSION_TTL_MS / 1000,
  allowedPorts: [80, 8080, 443],
  allowedMethods: PROXY_METHODS,
  maxActiveSessions: PROXY_MAX_ACTIVE_SESSIONS,
  maxInFlight: PROXY_MAX_IN_FLIGHT,
  maxRequestsPerSession: PROXY_MAX_REQUESTS_PER_SESSION,
  // Corpo do request: só texto, até 16 KB (sem multipart/binário).
  maxRequestBodyBytes: PROXY_MAX_REQUEST_BODY_BYTES,
  // Resposta crua da RB: até 60000 bytes, status sempre 200
  // sintetizado (fetch não expõe status/headers do roteador).
  maxResponseBodyBytes: PROXY_MAX_RESPONSE_BYTES,
  maxResponseChunkBytes: PROXY_MAX_RAW_RESPONSE_BYTES,
  maxResponseChunks: PROXY_MAX_RAW_CHUNKS,
  requestTimeoutSec: PROXY_REQUEST_TTL_MS / 1000,
};

function rejectUnknownFields(body, allowed) {
  for (const key of Object.keys(body)) {
    if (!allowed.includes(key)) {
      throw new HttpError(400, `campo não permitido: ${key}`, "campo_nao_permitido");
    }
  }
}

function proxySchemeForPort(port) {
  return port === 443 ? "https" : "http";
}

/** Porta/scheme do alvo: só 80/8080 http e 443 https, sem exceção. */
function validateProxyTarget(body, defaults = {}) {
  const port = body.port === undefined ? (defaults.port ?? 80) : body.port;
  if (!Number.isInteger(port) || ![80, 8080, 443].includes(port)) {
    throw new HttpError(400, "port deve ser 80, 8080 ou 443", "porta_nao_permitida");
  }
  const scheme = body.scheme === undefined
    ? (body.port === undefined && defaults.scheme ? defaults.scheme : proxySchemeForPort(port))
    : body.scheme;
  if (scheme !== proxySchemeForPort(port)) {
    throw new HttpError(400,
      "scheme deve ser http nas portas 80/8080 e https na 443", "scheme_invalido");
  }
  return { port, scheme };
}

/**
 * Porta da sessao (sync-leve-15): o app manda a porta explicita,
 * mas nao diz se foi toque do Socram ou troca automatica depois de
 * pagina branca. Regra segura: 80 sempre; 8080/443 so quando o
 * teste do aparelho (check_client) provou aquela porta neste IP
 * (device_remote_port fresco). Roteador que so responde 8080/443
 * continua abrindo, porque o check_client novo so grava essas
 * portas se a 80 recusou conexao de verdade. Sem prova, pedido
 * 8080/443 vira 80 em vez de pular a toa.
 */
function chooseProxySessionPort(requestedPort, client, nowMs = Date.now(), manual = false) {
  // App troca sozinho sem esperar: troca rapida vira 80.
  // Socram tocando na porta depois de esperar = manual, respeita.
  if (manual && [80, 8080, 443].includes(requestedPort)) {
    return { port: requestedPort, scheme: proxySchemeForPort(requestedPort) };
  }
  return { port: 80, scheme: "http" };
}

/**
 * IP alvo válido: unicast IPv4/IPv6. Recusa loopback, link-local,
 * multicast, não especificado e reservado 0/8 — mesmo vindo da
 * sessão PPPoE, isso nunca é roteador de cliente.
 */
function validProxyTargetIp(raw) {
  const ip = String(raw || "").trim().toLowerCase();
  if (!ip || ip.includes("%") || ip.length > 45) return null;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(ip)) {
    const octets = ip.split(".");
    if (octets.some((o) => (o.length > 1 && o.startsWith("0"))
        || Number(o) > 255)) return null;
    const [a, b] = octets.map(Number);
    if (a === 0 || a === 127 || a >= 224) return null;
    if (a === 169 && b === 254) return null;
    if (ip === "255.255.255.255") return null;
    return ip;
  }
  if (ip.includes(":")) {
    let hostname;
    try { hostname = new URL(`http://[${ip}]/`).hostname; } catch { return null; }
    const normalized = hostname.replace(/^\[|\]$/g, "").toLowerCase();
    if (!normalized.includes(":")) return null;
    if (normalized === "::" || normalized === "::1") return null;
    if (/^fe[89ab]/.test(normalized) || normalized.startsWith("ff")) return null;
    return normalized;
  }
  return null;
}

function proxyHostForUrl(ip) {
  return ip.includes(":") ? `[${ip}]` : ip;
}

const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
function decodeBase64Strict(value, field, maxBytes) {
  if (value === undefined || value === null || value === "") return new Uint8Array(0);
  if (typeof value !== "string" || value.length > Math.ceil(maxBytes / 3) * 4 + 4
      || !BASE64_RE.test(value)) {
    throw new HttpError(400, `${field} deve ser base64 válido`, "base64_invalido");
  }
  let bin;
  try { bin = atob(value); } catch {
    throw new HttpError(400, `${field} deve ser base64 válido`, "base64_invalido");
  }
  if (bin.length > maxBytes) {
    throw new HttpError(413, `${field} muito grande`, "corpo_muito_grande");
  }
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}
function encodeBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

const HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9a-z]+$/;
const PROXY_REQUEST_HEADERS = new Set([
  "accept", "accept-language", "authorization", "cache-control",
  "content-type", "cookie", "if-match", "if-modified-since",
  "if-none-match", "if-unmodified-since", "origin", "pragma",
  "referer", "user-agent", "x-requested-with",
]);
const PROXY_RESPONSE_HEADERS = new Set([
  "cache-control", "content-disposition", "content-encoding",
  "content-language", "content-type", "etag", "expires",
  "last-modified", "pragma", "retry-after", "vary", "www-authenticate",
]);
function proxyHeaderAllowed(name, kind) {
  if (name.startsWith("x-forwarded-") || name === "x-real-ip"
      || name.startsWith("x-husky-")) return false;
  if (name.startsWith("x-")) return true; // tokens CSRF etc. da UI do roteador
  return kind === "request"
    ? PROXY_REQUEST_HEADERS.has(name) : PROXY_RESPONSE_HEADERS.has(name);
}

/**
 * Headers entram/saem como [{name, value}] (preserva duplicados).
 * Nome minúsculo, valor sem controle/CR/LF e limites de contagem e
 * tamanho. Request: allowlist (host/cookie/origin/referer do app
 * são descartados; cookie/host quem põe é o servidor).
 */
function validateProxyHeaders(raw, kind) {
  if (raw === undefined || raw === null) return [];
  const maxCount = kind === "request" ? 32 : 64;
  const maxTotal = kind === "request" ? 32 * 1024 : 32 * 1024;
  if (!Array.isArray(raw) || raw.length > maxCount) {
    throw new HttpError(400, `headers deve ser lista de até ${maxCount} itens`, "headers_invalidos");
  }
  const out = [];
  const seenSingle = new Set();
  let total = 0;
  for (const item of raw) {
    if (!item || typeof item !== "object" || Array.isArray(item)
        || typeof item.name !== "string" || typeof item.value !== "string") {
      throw new HttpError(400, "cada header deve ser {name, value} texto", "headers_invalidos");
    }
    const name = item.name.trim().toLowerCase();
    const value = item.value.trim();
    const maxValue = kind === "request"
      ? (name === "cookie" ? 8192 : 2048) : 4096;
    if (!HEADER_NAME_RE.test(name) || value.length > maxValue
        || /[\u0000-\u0008\u000a-\u001f\u007f]/.test(value)) {
      throw new HttpError(400, `header inválido: ${name || "?"}`, "headers_invalidos");
    }
    total += name.length + value.length;
    if (total > maxTotal) {
      throw new HttpError(400, "headers muito grandes", "headers_invalidos");
    }
    if (kind === "request") {
      if (!proxyHeaderAllowed(name, kind)) continue;
      if (["authorization", "content-type", "user-agent"].includes(name)) {
        if (seenSingle.has(name)) {
          throw new HttpError(400, `header duplicado: ${name}`, "headers_invalidos");
        }
        seenSingle.add(name);
      }
    }
    out.push({ name, value });
  }
  return out;
}

// Referer/Origin da WebView local viram só o caminho do roteador
// antes de guardar: o token local nunca fica no banco e o login do
// aparelho (que confere Referer/Origin) volta a funcionar na RB.
function proxyRefererPath(value) {
  const v = String(value || "").trim();
  if (!v) return "";
  if (v.startsWith("/") && !v.startsWith("//")) return v.slice(0, 2048);
  const local = v.match(
    /^https?:\/\/(?:127\.0\.0\.1:\d+|husky-proxy\.invalid)(?:\/[^/]+)?\/(?:80|8080|443)\/(?:http|https)(\/.*)?$/i);
  if (local) return (local[1] || "/").slice(0, 2048);
  // App novo 5.0.x: pagina em 127.0.0.1:porta/token/ e asset em
  // /token/css/x.css (sem /80/http). Sem isto o Referer caia, o
  // TP-Link real nao entregava CSS/JS (timeout) e o miolo ficava
  // branco. Provado no real 2027-01-01: sem Referer 0/13 assets,
  // com Referer 11/13.
  const tokenLocal = v.match(
    /^https?:\/\/127\.0\.0\.1:\d+\/[^/]+(\/.*)?$/i);
  if (tokenLocal) return (tokenLocal[1] || "/").slice(0, 2048);
  const proxy = v.match(
    /^https?:\/\/husky-proxy\.invalid\/(?:80|8080|443)\/(?:http|https)(\/.*)?$/i);
  if (proxy) return (proxy[1] || "/").slice(0, 2048);
  return "";
}
function sanitizeProxyStoredHeaders(headers) {
  const out = [];
  for (const h of headers || []) {
    if (h.name === "referer") {
      const path = proxyRefererPath(h.value);
      if (path) out.push({ name: "x-husky-referer-path", value: path });
    } else if (h.name === "origin") {
      if (h.value) out.push({ name: "x-husky-origin", value: "same-origin" });
    } else if (h.name.startsWith("sec-")
        || h.name === "upgrade-insecure-requests") {
      continue;
    } else {
      out.push(h);
    }
  }
  return out;
}
function sanitizeProxyCookie(value) {
  const pairs = [];
  let total = 0;
  for (const part of String(value || "").split(";")) {
    const pair = part.trim();
    const eq = pair.indexOf("=");
    if (eq <= 0) continue;
    const name = pair.slice(0, eq).trim();
    const val = pair.slice(eq + 1).trim();
    if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) continue;
    if (/[\r\n\0,;]/.test(val) || val.length > 4096) continue;
    pairs.push(`${name}=${val}`);
    total += name.length + val.length + 3;
    if (total > 8192) break;
  }
  return pairs.join("; ");
}

function validateProxyPath(raw) {
  if (typeof raw !== "string" || raw.length < 1 || raw.length > 2048
      || !raw.startsWith("/") || raw.startsWith("//")
      || /[\s\\\u0000-\u001f\u007f#?]/.test(raw)
      || /%(?![0-9A-Fa-f]{2})/.test(raw)) {
    throw new HttpError(400,
      "path deve começar com / (sem host, sem ?query, sem #)", "path_invalido");
  }
  for (const segment of raw.split("/")) {
    const decoded = segment.replace(/%2e/gi, ".");
    if (decoded === "." || decoded === "..") {
      throw new HttpError(400, "path não pode ter . nem ..", "path_invalido");
    }
  }
  return raw;
}
function validateProxyQuery(raw) {
  if (raw === undefined || raw === null) return "";
  if (typeof raw !== "string" || raw.length > 2048
      || /[\s\u0000-\u001f\u007f#]/.test(raw)
      || /%(?![0-9A-Fa-f]{2})/.test(raw)) {
    throw new HttpError(400, "query inválida (sem ? inicial e sem #)", "query_invalida");
  }
  return raw.startsWith("?") ? raw.slice(1) : raw;
}


/** Content-Type declarado nos headers do request (minúsculo, sem parâmetros). */
function proxyDeclaredContentType(headers) {
  const found = (headers || []).find((h) => h.name === "content-type");
  if (!found) return "";
  return found.value.split(";")[0].trim().toLowerCase();
}
function proxyFullContentType(headers) {
  const found = (headers || []).find((h) => h.name === "content-type");
  return found ? found.value.trim() : "";
}

const PROXY_TEXT_CONTENT_TYPES = new Set([
  "application/x-www-form-urlencoded", "application/json",
  "application/xml", "application/javascript",
  "application/x-javascript", "application/graphql",
  "application/x-ndjson", "application/yaml", "application/x-yaml",
  "application/sparql-query",
]);
function proxyIsTextContentType(contentType) {
  return !contentType || contentType.startsWith("text/")
    || PROXY_TEXT_CONTENT_TYPES.has(contentType)
    || contentType.endsWith("+json") || contentType.endsWith("+xml");
}

/** Binário de verdade: controle fora de TAB/CR/LF (NUL incluso). */
function proxyBodyLooksBinary(bytes) {
  for (const b of bytes) {
    if (b === 0x7f) return true;
    if (b < 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d) return true;
  }
  return false;
}

/**
 * O que a RB real consegue mandar: só GET/POST, corpo de texto até
 * 16 KB, sem multipart/binário. Vale na criação (erro direto p/ o
 * app) e de novo no next-rsc (request antigo fora do padrão falha
 * com o mesmo código/mensagem em vez de ir para a RB).
 * Devolve o contentType efetivo (declarado ou inferido do corpo).
 */
function validateProxyTextRequest(method, headers, bodyBytes) {
  if (!PROXY_METHODS.includes(method)) {
    throw new HttpError(400,
      "só GET e POST passam pela RB para o roteador", "metodo_nao_suportado");
  }
  if (bodyBytes.length > PROXY_MAX_REQUEST_BODY_BYTES) {
    throw new HttpError(413,
      "corpo do request passa de 16 KB de texto", "corpo_muito_grande");
  }
  if (bodyBytes.length && method === "GET") {
    throw new HttpError(400, "GET não leva corpo", "corpo_nao_permitido");
  }
  const declared = proxyDeclaredContentType(headers);
  if (declared.startsWith("multipart/")) {
    throw new HttpError(415,
      "multipart não passa pela RB para o roteador", "multipart_nao_suportado");
  }
  if (!proxyIsTextContentType(declared)) {
    throw new HttpError(415,
      "corpo binário não passa pela RB para o roteador", "binario_nao_suportado");
  }
  if (proxyBodyLooksBinary(bodyBytes)) {
    throw new HttpError(415,
      "corpo binário não passa pela RB para o roteador", "binario_nao_suportado");
  }
  const full = proxyFullContentType(headers);
  if (full) return full;
  if (!bodyBytes.length) return "";
  // Sem Content-Type declarado, infere do corpo para o fetch da RB
  // não mandar o padrão errado para o roteador.
  let head = "";
  for (let i = 0; i < Math.min(bodyBytes.length, 512); i++) {
    head += String.fromCharCode(bodyBytes[i]);
  }
  const trimmed = head.trimStart();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    return "application/json";
  }
  if (trimmed.startsWith("<")) return "application/xml";
  if (/^[A-Za-z0-9_.~-]+=[^&]*(&[A-Za-z0-9_.~-]+=[^&]*)*$/.test(trimmed)) {
    return "application/x-www-form-urlencoded";
  }
  return "text/plain; charset=utf-8";
}

/**
 * bodyText do next-rsc: escape mínimo e reversível byte a byte
 * (\\, \r, \n, \t); o resto vai literal, inclusive UTF-8/latin1.
 * Assim 16 KB de corpo viram no máximo ~32 KB de linha e o
 * next-rsc inteiro cabe no teto de 64512 do fetch. A RB desfaz
 * varrendo a string: \\ -> \, \r -> CR, \n -> LF, \t -> TAB.
 */
function escapeProxyBodyText(bytes) {
  const out = [];
  for (const b of bytes) {
    if (b === 0x5c) out.push(0x5c, 0x5c);
    else if (b === 0x0d) out.push(0x5c, 0x72); // \r
    else if (b === 0x0a) out.push(0x5c, 0x6e); // \n
    else if (b === 0x09) out.push(0x5c, 0x74); // \t
    else out.push(b);
  }
  return new Uint8Array(out);
}

function proxyHeaderTitleCase(name) {
  return name.split("-")
    .map((part) => part ? part[0].toUpperCase() + part.slice(1) : part)
    .join("-");
}

/**
 * headersString pronto p/ http-header-field do fetch: pares
 * "Nome: valor" separados por vírgula (é assim que o RouterOS
 * separa). Vírgula dentro de valor quebraria a separação, então
 * Accept/Accept-Language ficam só com a primeira opção e as
 * demais vírgulas viram ";". Host e Content-Length ficam fora
 * (o fetch deriva da URL e do http-data); Content-Type vai aqui
 * dentro e também no campo contentType (informativo).
 * Accept-Encoding: gzip: JS/CSS grande cabe no teto de 64 KB do
 * fetch da RB e o servidor descompacta/remonta. Cookie do app
 * (login na WebView) tem prioridade sobre o jar do servidor;
 * Referer/Origin são remontados com o endereço do aparelho.
 */
function buildProxyHeadersString(headers, cookie, contentType, target) {
  const parts = [];
  for (const { name, value } of headers || []) {
    if (["host", "content-length", "content-type", "cookie",
      "accept-encoding", "connection", "referer", "origin",
      "x-husky-referer-path", "x-husky-origin",
      "upgrade-insecure-requests"].includes(name)) continue;
    // Sec-* da WebView (fetch/site/mode) nao fazem sentido p/ o
    // aparelho e alguns respondem 403/tela vazia com eles.
    if (name.startsWith("sec-")) continue;
    let v = value.trim();
    if (!v) continue;
    if (name === "accept" || name === "accept-language") {
      v = v.split(",")[0].trim();
    } else {
      v = v.replace(/,/g, ";");
    }
    if (v) parts.push(`${proxyHeaderTitleCase(name)}: ${v}`);
  }
  const appCookie = sanitizeProxyCookie(
    (headers || []).find((h) => h.name === "cookie")?.value || "");
  const jarCookie = sanitizeProxyCookie(cookie || "");
  const mergedCookies = new Map();
  for (const source of [jarCookie, appCookie]) {
    for (const pair of source.split(";")) {
      const trimmed = pair.trim();
      const eq = trimmed.indexOf("=");
      if (eq > 0) mergedCookies.set(trimmed.slice(0, eq), trimmed);
    }
  }
  if (mergedCookies.size) {
    parts.push(`Cookie: ${[...mergedCookies.values()].join("; ")}`);
  }
  if (target) {
    const refererPath = (headers || [])
      .find((h) => h.name === "x-husky-referer-path")?.value || "";
    if (refererPath) {
      parts.push(`Referer: ${target.scheme}://${target.host}:${target.port}${refererPath}`);
    }
    if ((headers || []).some((h) => h.name === "x-husky-origin")) {
      parts.push(`Origin: ${target.scheme}://${target.host}:${target.port}`);
    }
  }
  if (contentType) {
    parts.push(`Content-Type: ${contentType.replace(/,/g, ";")}`);
  }
  parts.push("Accept-Encoding: identity");
  return parts.join(",");
}

const PROXY_EXTENSION_CONTENT_TYPES = {
  html: "text/html", htm: "text/html", shtml: "text/html",
  css: "text/css", js: "application/javascript",
  mjs: "application/javascript", json: "application/json",
  map: "application/json", xml: "application/xml",
  txt: "text/plain", svg: "image/svg+xml", png: "image/png",
  jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif",
  webp: "image/webp", ico: "image/x-icon", bmp: "image/bmp",
  woff: "font/woff", woff2: "font/woff2", ttf: "font/ttf",
  otf: "font/otf", pdf: "application/pdf", eot: "font/eot",
  cur: "image/x-icon", avif: "image/avif", wasm: "application/wasm",
  properties: "text/plain", lng: "text/plain", csv: "text/csv",
  manifest: "application/manifest+json",
  appcache: "text/cache-manifest", swf: "application/x-shockwave-flash",
  mp4: "video/mp4", webm: "video/webm", mp3: "audio/mpeg",
  wav: "audio/wav", ogg: "audio/ogg",
};
function proxyMagicContentType(bytes) {
  const starts = (...sig) => sig.every((b, i) => bytes[i] === b);
  if (starts(0x89, 0x50, 0x4e, 0x47)) return "image/png";
  if (starts(0xff, 0xd8, 0xff)) return "image/jpeg";
  if (starts(0x47, 0x49, 0x46, 0x38)) return "image/gif";
  if (starts(0x52, 0x49, 0x46, 0x46) && bytes.length > 11
      && bytes[8] === 0x57 && bytes[9] === 0x45
      && bytes[10] === 0x42 && bytes[11] === 0x50) return "image/webp";
  if (starts(0x00, 0x00, 0x01, 0x00)) return "image/x-icon";
  if (starts(0x25, 0x50, 0x44, 0x46)) return "application/pdf";
  if (starts(0x77, 0x4f, 0x46, 0x46)) return "font/woff";
  if (starts(0x77, 0x4f, 0x46, 0x32)) return "font/woff2";
  return null;
}
function proxyIsValidUtf8(bytes) {
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return true;
  } catch { return false; }
}

/**
 * Content-Type da resposta crua (a RB não vê o header real):
 * magic bytes > extensão do path > sniff do corpo (HTML/JSON/XML)
 * > Accept específico do app > text/html (tela do roteador) ou
 * octet-stream se o corpo é binário desconhecido. Texto ganha
 * charset utf-8 ou iso-8859-1 conforme os bytes.
 */
function inferProxyResponseContentType(row, requestHeaders, bytes) {
  let type = proxyMagicContentType(bytes);
  if (!type) {
    const path = String(row.path || "").toLowerCase();
    const dot = path.lastIndexOf(".");
    const ext = dot > path.lastIndexOf("/") ? path.slice(dot + 1) : "";
    type = PROXY_EXTENSION_CONTENT_TYPES[ext] || null;
    if (!type) {
      // Sem extensão, mas caminho de asset conhecido (/css/, /js/).
      if (/(^|\/)css(\/|$)/.test(path)) type = "text/css";
      else if (/(^|\/)js(\/|$)/.test(path)) type = "application/javascript";
    }
  }
  if (!type && bytes.length && !proxyBodyLooksBinary(bytes)) {
    let head = "";
    for (let i = 0; i < Math.min(bytes.length, 1024); i++) {
      head += String.fromCharCode(bytes[i]);
    }
    const trimmed = head.trimStart().toLowerCase();
    if (trimmed.startsWith("<!doctype html") || trimmed.startsWith("<html")
        || trimmed.startsWith("<head") || trimmed.startsWith("<body")
        || trimmed.startsWith("<div") || trimmed.startsWith("<form")
        || trimmed.startsWith("<script") || trimmed.startsWith("<table")
        || trimmed.startsWith("<frameset")) {
      type = "text/html";
    } else if (trimmed.startsWith("<?xml")) {
      type = "application/xml";
    } else if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      type = "application/json";
    }
  }
  if (!type) {
    const accept = (requestHeaders || [])
      .find((h) => h.name === "accept")?.value || "";
    const first = accept.split(",")[0].trim().toLowerCase()
      .split(";")[0].trim();
    if (/^[a-z]+\/[a-z0-9.+-]+$/.test(first) && !first.endsWith("/*")) {
      type = first;
    }
  }
  if (!type) {
    type = bytes.length && proxyBodyLooksBinary(bytes)
      ? "application/octet-stream" : "text/html";
  }
  if (type.startsWith("text/") || type === "application/json"
      || type === "application/javascript"
      || type === "application/xml" || type.endsWith("+xml")) {
    type += `; charset=${proxyIsValidUtf8(bytes) ? "utf-8" : "iso-8859-1"}`;
  }
  return type;
}

/** Tira IP alvo e qualquer token do texto que volta para o app. */
function scrubProxyText(text, session, { max = 300, tokens = true } = {}) {
  let out = String(text || "");
  if (session?.target_ip) {
    out = out.split(`[${session.target_ip}]`).join("husky-proxy.invalid");
    out = out.split(session.target_ip).join("husky-proxy.invalid");
  }
  if (tokens) {
    out = out.replace(/husky_[A-Za-z0-9_-]+/g, "[oculto]");
    out = out.replace(/Bearer\s+\S+/gi, "Bearer [oculto]");
  }
  return out.replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, max);
}

function proxyCookiePathMatches(cookiePath, requestPath) {
  if (requestPath === cookiePath) return true;
  if (!requestPath.startsWith(cookiePath)) return false;
  return cookiePath.endsWith("/") || requestPath[cookiePath.length] === "/";
}

async function proxyCookieHeader(db, session, requestPath, scheme) {
  const rows = await all(db,
    `SELECT name, value, path, secure, created_at FROM router_proxy_cookies
      WHERE session_id = ? AND (expires_at IS NULL OR expires_at > ?)`,
    session.id, nowIso());
  const matching = rows
    .filter((c) => proxyCookiePathMatches(c.path, requestPath)
      && (!c.secure || scheme === "https"))
    .sort((a, b) => b.path.length - a.path.length
      || String(a.created_at).localeCompare(String(b.created_at)));
  const parts = [];
  let total = 0;
  for (const cookie of matching) {
    const part = `${cookie.name}=${cookie.value}`;
    if (total + part.length + 2 > 8192) break;
    parts.push(part);
    total += part.length + 2;
  }
  return parts.length ? parts.join("; ") : null;
}

/**
 * Processa os Set-Cookie da resposta para a jar da sessão e devolve
 * as escritas (para gravar em lote com o chunk). Domain diferente
 * do IP alvo recusa o cookie; Domain igual vira host-only (o
 * domínio não é guardado). Max-Age<=0 / Expires passado apaga.
 */
async function proxyCookieWrites(db, session, requestRow, setCookies) {
  const writes = [];
  if (!setCookies.length) return writes;
  const existing = await all(db,
    "SELECT name, path FROM router_proxy_cookies WHERE session_id = ?",
    session.id);
  const keys = new Set(existing.map((c) => `${c.name}\n${c.path}`));
  const now = nowIso();
  const sessionExpired = Date.parse(session.expires_at) <= Date.now();
  for (const raw of setCookies.slice(0, 32)) {
    const segments = String(raw).split(";");
    const first = segments.shift() || "";
    const eq = first.indexOf("=");
    if (eq < 1) continue;
    const name = first.slice(0, eq).trim();
    const value = first.slice(eq + 1).trim();
    if (!HEADER_NAME_RE.test(name.toLowerCase()) || name.length > 128
        || value.length > 4096 || /[\u0000-\u001f\u007f;]/.test(value)) continue;
    let path = requestRow.path.slice(0, requestRow.path.lastIndexOf("/")) || "/";
    let secure = 0;
    let httpOnly = 0;
    let expiresAt = null;
    let deleteCookie = false;
    let refuse = sessionExpired;
    for (const segment of segments) {
      const [attrRaw, ...rest] = segment.split("=");
      const attr = attrRaw.trim().toLowerCase();
      const attrValue = rest.join("=").trim();
      if (attr === "path" && attrValue.startsWith("/")
          && attrValue.length <= 512 && !/[\s\u0000-\u001f\u007f]/.test(attrValue)) {
        path = attrValue;
      } else if (attr === "secure") secure = 1;
      else if (attr === "httponly") httpOnly = 1;
      else if (attr === "domain") {
        const domain = attrValue.replace(/^\./, "").toLowerCase();
        if (domain !== session.target_ip) refuse = true;
      } else if (attr === "max-age") {
        const seconds = Number.parseInt(attrValue, 10);
        if (Number.isInteger(seconds)) {
          if (seconds <= 0) deleteCookie = true;
          else expiresAt = new Date(Math.min(
            Date.now() + seconds * 1000,
            Date.parse(session.expires_at))).toISOString();
        }
      } else if (attr === "expires" && !expiresAt) {
        const parsed = Date.parse(attrValue);
        if (Number.isFinite(parsed)) {
          if (parsed <= Date.now()) deleteCookie = true;
          else expiresAt = new Date(Math.min(
            parsed, Date.parse(session.expires_at))).toISOString();
        }
      }
    }
    if (refuse) continue;
    const key = `${name}\n${path}`;
    if (deleteCookie) {
      writes.push(stmt(db,
        "DELETE FROM router_proxy_cookies WHERE session_id = ? AND name = ? AND path = ?",
        session.id, name, path));
      keys.delete(key);
      continue;
    }
    if (!keys.has(key) && keys.size >= PROXY_MAX_COOKIES) continue;
    keys.add(key);
    writes.push(stmt(db,
      `INSERT INTO router_proxy_cookies
         (session_id, name, value, path, secure, http_only, expires_at, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(session_id, name, path) DO UPDATE SET
         value = excluded.value, secure = excluded.secure,
         http_only = excluded.http_only, expires_at = excluded.expires_at,
         updated_at = excluded.updated_at`,
      session.id, name, value, path, secure, httpOnly, expiresAt, now, now));
  }
  return writes;
}

/**
 * Redirect: relativo ou absoluto para o MESMO IP e porta permitida
 * vira URL do proxy que o app intercepta. Outro host/porta/scheme:
 * bloqueado (Location removido, redirectBlocked=true), sem expor
 * o destino.
 */
function rewriteProxyLocation(session, requestRow, location) {
  const base = `${requestRow.scheme}://${proxyHostForUrl(session.target_ip)}`
    + `:${requestRow.port}${requestRow.path}`
    + (requestRow.query ? `?${requestRow.query}` : "");
  let url;
  try { url = new URL(location, base); } catch { return { blocked: true }; }
  const host = url.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!["http:", "https:"].includes(url.protocol) || host !== session.target_ip) {
    return { blocked: true };
  }
  const scheme = url.protocol.slice(0, -1);
  const port = url.port ? Number(url.port) : (scheme === "https" ? 443 : 80);
  if (![80, 8080, 443].includes(port) || proxySchemeForPort(port) !== scheme) {
    return { blocked: true };
  }
  const path = url.pathname.replace(/^\/+/, "/") || "/";
  const query = url.search ? url.search.slice(1) : "";
  const proxyUrl = `https://husky-proxy.invalid/${port}/${scheme}${path}`
    + (query ? `?${query}` : "");
  return {
    blocked: false,
    headerValue: proxyUrl,
    redirect: { port, scheme, path, query, url: proxyUrl },
  };
}

/**
 * Headers da resposta que o app pode ver: allowlist, sem
 * Set-Cookie (jar), sem Content-Length (recalculado na entrega),
 * Location reescrito e IP alvo raspado de qualquer valor.
 */
function processProxyResponseHeaders(session, requestRow, rawHeaders) {
  const headers = [];
  const setCookies = [];
  let redirect = null;
  let redirectBlocked = false;
  let originalContentLength = null;
  let locationSeen = false;
  for (const { name, value } of rawHeaders) {
    if (name === "set-cookie") { setCookies.push(value); continue; }
    if (name === "content-length") {
      const parsed = Number.parseInt(value, 10);
      if (Number.isInteger(parsed) && parsed >= 0) originalContentLength = parsed;
      continue;
    }
    if (name === "location") {
      if (locationSeen) continue;
      locationSeen = true;
      const rewritten = rewriteProxyLocation(session, requestRow, value);
      if (rewritten.blocked) { redirectBlocked = true; continue; }
      redirect = rewritten.redirect;
      headers.push({ name, value: rewritten.headerValue });
      continue;
    }
    if (!proxyHeaderAllowed(name, "response")) continue;
    if (name === "content-encoding"
        && !/^(identity|gzip|deflate|br)$/i.test(value)) continue;
    const scrubbed = scrubProxyText(value, session,
      { max: 4096, tokens: false });
    headers.push({ name, value: scrubbed });
  }
  return { headers, setCookies, redirect, redirectBlocked, originalContentLength };
}

/**
 * Corpo textual (HTML/CSS/JS/JSON/XML): links absolutos com o IP
 * alvo viram URL do proxy, o IP pelado vira husky-proxy.invalid e
 * caminho absoluto/relativo de asset (/css/x.css, ../js/y.js) é
 * normalizado contra o caminho da página e prefixado com
 * /porta/scheme — sem isso o CSS/JS escapa do proxy e a página do
 * roteador abre quebrada, só texto. Byte a byte (charset do
 * roteador não é reinterpretado). Binário não é tocado.
 */
function rewriteProxyBodyBytes(bytes, session, requestRow, headers) {
  const contentType = (headers.find((h) => h.name === "content-type")?.value || "")
    .toLowerCase();
  if (!/^(text\/|application\/(json|javascript|x-javascript|xml|xhtml\+xml))/.test(contentType)
      && !/\+(json|xml)\b/.test(contentType)) return bytes;
  let text = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    text += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  const ip = session.target_ip;
  const proxyBase = `https://husky-proxy.invalid/${requestRow.port}/${requestRow.scheme}`;
  const normalize = (value) => {
    try {
      const url = new URL(value, `http://router.invalid${requestRow.path}`);
      return proxyBase + url.pathname + url.search + url.hash;
    } catch { return value; }
  };
  const isHtml = contentType.startsWith("text/html")
    || /\.(html?|shtml|php|asp|aspx|jsp|cgi|gch|do|action|lua)$/i
      .test(requestRow.path || "")
    || (requestRow.path || "/").endsWith("/");
  const isCss = contentType.startsWith("text/css")
    || /\.css$/i.test(requestRow.path || "");
  const isJs = contentType.includes("javascript")
    || /\.m?js$/i.test(requestRow.path || "");
  if (isHtml) {
    // <base href>: sem barra final o navegador resolve os
    // relativos um nivel acima e o miolo da pagina some.
    const withTrailingSlash = (value) => {
      const cut = value.search(/[?#]/);
      const head = cut === -1 ? value : value.slice(0, cut);
      const tail = cut === -1 ? "" : value.slice(cut);
      return head.endsWith("/") ? value : `${head}/${tail}`;
    };
    text = text.replace(
      /(<base\b[^>]*\bhref\s*=\s*")((?:\/|\.\.?\/)[^"\s]*)/gi,
      (m, pre, value) => value.startsWith("//")
        ? m : pre + withTrailingSlash(normalize(value)));
    text = text.replace(
      /(<base\b[^>]*\bhref\s*=\s*')((?:\/|\.\.?\/)[^'\s]*)/gi,
      (m, pre, value) => value.startsWith("//")
        ? m : pre + withTrailingSlash(normalize(value)));
    text = text.replace(
      /(<base\b[^>]*\bhref\s*=\s*)((?:\/|\.\.?\/)[^\s>"']*)/gi,
      (m, pre, value) => value.startsWith("//")
        ? m : `${pre}"${withTrailingSlash(normalize(value))}"`);
    text = text.replace(
      /(\b(?:href|src|action|formaction|poster|background|data)\s*=\s*")((?:\/|\.\.?\/)[^"\s]*)/gi,
      (m, pre, value) => value.startsWith("//") ? m : pre + normalize(value));
    text = text.replace(
      /(\b(?:href|src|action|formaction|poster|background|data)\s*=\s*')((?:\/|\.\.?\/)[^'\s]*)/gi,
      (m, pre, value) => value.startsWith("//") ? m : pre + normalize(value));
    // Atributo sem aspas (src=/main.html): ganha aspas ao reescrever.
    text = text.replace(
      /(\b(?:href|src|action|formaction|poster|background|data)\s*=\s*)((?:\/|\.\.?\/)[^\s>"']*)/gi,
      (m, pre, value) => value.startsWith("//")
        ? m : `${pre}"${normalize(value)}"`);
    // srcset: cada candidato "url descritor", separados por virgula.
    // data: tem virgula dentro, entao esse atributo fica como veio.
    const rewriteSrcset = (value) => {
      if (/data:/i.test(value)) return value;
      return value.split(",").map((candidate) => {
        const trimmed = candidate.trim();
        if (!trimmed) return candidate;
        const [url, ...rest] = trimmed.split(/\s+/);
        if (!/^(?:\/|\.\.?\/)/.test(url) || url.startsWith("//")) {
          return candidate;
        }
        const lead = candidate.slice(0, candidate.length
          - candidate.trimStart().length);
        return lead + [normalize(url), ...rest].join(" ");
      }).join(",");
    };
    text = text.replace(
      /(\bsrcset\s*=\s*")([^"]*)/gi,
      (m, pre, value) => pre + rewriteSrcset(value));
    text = text.replace(
      /(\bsrcset\s*=\s*')([^']*)/gi,
      (m, pre, value) => pre + rewriteSrcset(value));
    text = text.replace(
      /(\bsrcset\s*=\s*)((?:\/|\.\.?\/)[^\s>"']*)/gi,
      (m, pre, value) => value.startsWith("//")
        ? m : `${pre}"${normalize(value)}"`);
    // Meta refresh: so dentro da tag <meta ... refresh ...>.
    text = text.replace(/<meta\b[^>]*>/gi, (tag) => {
      if (!/http-equiv\s*=\s*["']?\s*refresh/i.test(tag)) return tag;
      return tag.replace(
        /(\burl\s*=\s*)((?:\/|\.\.?\/)[^"'\s;>]*)/gi,
        (m, pre, value) => value.startsWith("//")
          ? m : pre + normalize(value));
    });
  }
  if (isCss || isHtml) {
    text = text.replace(
      /url\(\s*(["']?)((?:\/|\.\.?\/)[^"')\s]+)\1\s*\)/gi,
      (m, quote, value) => value.startsWith("//")
        ? m : `url(${quote}${normalize(value)}${quote})`);
    text = text.replace(
      /@import\s+(["'])((?:\/|\.\.?\/)[^"']+)\1/gi,
      (m, quote, value) => value.startsWith("//")
        ? m : `@import ${quote}${normalize(value)}${quote}`);
  }
  if (isJs || isHtml) {
    // Caminho absoluto de asset/CGI dentro de string JS.
    text = text.replace(
      /(["'])(\/[A-Za-z0-9_\-./~%]+\.(?:css|m?js|json|xml|txt|html?|shtml|php|cgi|asp|png|jpe?g|gif|webp|ico|svg|woff2?|ttf|otf|eot)(?:\?[^"']*)?)\1/gi,
      (m, quote, value) => quote + normalize(value) + quote);
    text = text.replace(
      /((?:window\.)?location(?:\.href)?\s*=\s*|location\.(?:replace|assign)\s*\(\s*)(["'])(\/(?!\/)[^"']*)\2/gi,
      (m, pre, quote, value) => pre + quote + normalize(value) + quote);
    // fetch/ajax/window.open com caminho absoluto SEM extensao
    // (ex.: fetch("/cgi-bin/status")): sem reescrever, o pedido
    // escapa do proxy e o frame principal fica branco. So dentro
    // dessas chamadas, nunca texto comum nem URL externa.
    text = text.replace(
      /(\b(?:fetch|window\.open)\s*\(\s*)(["'])(\/(?!\/)[^"']*)\2/gi,
      (m, pre, quote, value) => pre + quote + normalize(value) + quote);
    text = text.replace(
      /(\$\.(?:ajax|get|post|getJSON|getScript|load)\s*\(\s*)(["'])(\/(?!\/)[^"']*)\2/gi,
      (m, pre, quote, value) => pre + quote + normalize(value) + quote);
    text = text.replace(
      /(\burl\s*:\s*)(["'])(\/(?!\/)[^"']*)\2/gi,
      (m, pre, quote, value) => pre + quote + normalize(value) + quote);
    // XMLHttpRequest: open("GET", "/cgi-bin/status")
    text = text.replace(
      /(\.open\s*\(\s*(["'])(?:GET|POST|PUT|DELETE|HEAD|PATCH)\2\s*,\s*)(["'])(\/(?!\/)[^"']*)\3/gi,
      (m, pre, _methodQuote, quote, value) =>
        pre + quote + normalize(value) + quote);
  }
  if (text.includes(ip)) {
    const escaped = ip.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const hostPattern = ip.includes(":") ? `\\[${escaped}\\]` : escaped;
    const proxyBaseFor = (port, scheme) =>
      `https://husky-proxy.invalid/${port}/${scheme}`;
    text = text.replace(
      new RegExp(`(https?:)?//${hostPattern}(?::(\\d{1,5}))?`, "gi"),
      (match, schemePart, portPart) => {
        const scheme = schemePart
          ? schemePart.slice(0, -1).toLowerCase()
          : (portPart === "443" ? "https" : requestRow.scheme);
        const port = portPart ? Number(portPart)
          : (schemePart ? (scheme === "https" ? 443 : 80) : requestRow.port);
        if (![80, 8080, 443].includes(port)
            || proxySchemeForPort(port) !== scheme) {
          return "https://husky-proxy.invalid";
        }
        return proxyBaseFor(port, scheme);
      });
    text = text.replace(
      new RegExp(`(^|[^0-9A-Za-z.])${escaped}(?::(\\d{1,5}))?(?![0-9.])`, "g"),
      (match, prefix, portPart) => {
        if (portPart && [80, 8080, 443].includes(Number(portPart))) {
          const port = Number(portPart);
          return `${prefix}husky-proxy.invalid/${port}/${proxySchemeForPort(port)}`;
        }
        return `${prefix}husky-proxy.invalid`;
      });
  }
  if (isHtml) {
    // <base href> que veio com o IP do aparelho: depois da troca
    // acima ele vira URL do proxy; garante a barra final tambem.
    text = text.replace(
      /(<base\b[^>]*\bhref\s*=\s*["'])(https:\/\/husky-proxy\.invalid\/[^"'\s?#]*[^"'\s?#\/])(["'])/gi,
      (m, pre, value, quote) => `${pre}${value}/${quote}`);
    // Caminho relativo PELADO (src="js/app.js", action="cgi-bin/luci",
    // href="login.html"): sem reescrever, resolve contra a URL da
    // WebView e pode cair fora do prefixo /porta/scheme, o JS do
    // login nao carrega e o botao Log in nao faz nada (TP-Link real).
    const bareOk = (value) => !/^(?:[a-z][a-z0-9+.-]*:|#|\/\/)/i.test(value)
      && (value.includes("/") || /\.[A-Za-z0-9]{2,5}(?:[?#]|$)/.test(value)
        || /^(?:cgi-bin|luci|login|index|main|home)\b/i.test(value));
    text = text.replace(
      /(\b(?:href|src|action|formaction|poster|background)\s*=\s*")([^"\s]+)(")/gi,
      (m, pre, value, quote) => bareOk(value) && !value.startsWith("/")
        && !value.startsWith(".") ? pre + normalize(value) + quote : m);
    text = text.replace(
      /(\b(?:href|src|action|formaction|poster|background)\s*=\s*')([^'\s]+)(')/gi,
      (m, pre, value, quote) => bareOk(value) && !value.startsWith("/")
        && !value.startsWith(".") ? pre + normalize(value) + quote : m);
    // Menu tres tracinhos Husky (aprovado pelo Socram): canto
    // superior direito, recarregar + porta 80/8080/443, padrao 80,
    // porta so muda tocando. CSS puro (checkbox), sem JS pra nao
    // brigar com CSP/script da pagina do roteador. Fecha tocando fora.
    if (!text.includes("husky-menu-toggle")
        && !(requestRow.path || "").startsWith("/__husky_porta/")
        && /<body[\s>]/i.test(text)) {
      const reloadUrl = proxyBase + (requestRow.path || "/")
        + (requestRow.query ? `?${requestRow.query}` : "");
      const portLink = (port) => `<a class="husky-menu-item${requestRow.port === port ? " husky-menu-on" : ""}" href="${proxyBase}/__husky_porta/${port}">Porta ${port}${requestRow.port === port ? " &#10003;" : ""}</a>`;
      const menu = `<style>
#husky-menu-toggle{display:none!important}
.husky-menu-btn{position:fixed!important;top:10px!important;right:10px!important;z-index:2147483647!important;width:44px!important;height:44px!important;border-radius:14px!important;background:linear-gradient(145deg,#071a33,#12325e)!important;color:#fff!important;font:700 26px/44px system-ui,sans-serif!important;text-align:center!important;box-shadow:0 8px 24px rgba(0,0,0,.38)!important;cursor:pointer!important;-webkit-tap-highlight-color:transparent!important}
.husky-menu-back{position:fixed!important;inset:0!important;z-index:2147483646!important;display:none!important;background:transparent!important}
.husky-menu{position:fixed!important;top:62px!important;right:10px!important;z-index:2147483647!important;width:210px!important;display:none!important;border-radius:16px!important;padding:8px!important;background:#0b2142!important;color:#fff!important;box-shadow:0 16px 40px rgba(0,0,0,.45)!important;font:600 16px/1.35 system-ui,sans-serif!important}
.husky-menu-item{display:block!important;padding:12px!important;border-radius:10px!important;color:#fff!important;text-decoration:none!important}
.husky-menu-item:active{background:rgba(34,211,238,.28)!important}
.husky-menu-on{background:rgba(34,211,238,.22)!important}
.husky-menu-sep{height:1px!important;background:rgba(255,255,255,.18)!important;margin:4px!important}
#husky-menu-toggle:checked~.husky-menu-back{display:block!important}
#husky-menu-toggle:checked~.husky-menu{display:block!important}
</style><input type="checkbox" id="husky-menu-toggle"><label class="husky-menu-btn" for="husky-menu-toggle">&#8942;</label><label class="husky-menu-back" for="husky-menu-toggle"></label><nav class="husky-menu"><a class="husky-menu-item" href="${reloadUrl}">&#8635;&nbsp; Recarregar p&aacute;gina</a><div class="husky-menu-sep"></div>${portLink(80)}${portLink(8080)}${portLink(443)}</nav>`;
      text = /<\/body\s*>/i.test(text)
        ? text.replace(/<\/body\s*>/i, `${menu}</body>`)
        : text + menu;
    }
  }
  if (isCss || isHtml) {
    // url(js/x.png) / @import "tema.css" pelados tambem.
    text = text.replace(
      /url\(\s*(["']?)([A-Za-z0-9_~%][A-Za-z0-9_~%./-]*(?:\?[^"')\s]*)?)\1\s*\)/gi,
      (m, quote, value) => value.includes("/") || /\.[A-Za-z0-9]{2,5}(?:\?|$)/.test(value)
        ? `url(${quote}${normalize(value)}${quote})` : m);
    text = text.replace(
      /@import\s+(["'])([A-Za-z0-9_~%][A-Za-z0-9_~%./-]*)\1/gi,
      (m, quote, value) => `@import ${quote}${normalize(value)}${quote}`);
  }
  if (isJs || isHtml) {
    // fetch("cgi-bin/luci") / $.post("login.cgi") pelados: login
    // TP-Link/LuCI usa isso; sem reescrever escapa do proxy.
    const bareJs = (value) => !/^(?:[a-z][a-z0-9+.-]*:|#|\/\/)/i.test(value)
      && (value.includes("/") || /\.[A-Za-z0-9]{2,5}(?:[?#]|$)/.test(value));
    const jsCall = (re) => {
      text = text.replace(re, (m, pre, quote, value) =>
        bareJs(value) && !value.startsWith("/") && !value.startsWith(".")
          ? pre + quote + normalize(value) + quote : m);
    };
    jsCall(/(\b(?:fetch|window\.open)\s*\(\s*)(["'])([^"'\s]+)\2/gi);
    jsCall(/(\$\.(?:ajax|get|post|getJSON|getScript|load)\s*\(\s*)(["'])([^"'\s]+)\2/gi);
    jsCall(/(\burl\s*:\s*)(["'])([^"'\s]+)\2/gi);
    text = text.replace(
      /(\.open\s*\(\s*(["'])(?:GET|POST|PUT|DELETE|HEAD|PATCH)\2\s*,\s*)(["'])([^"'\s]+)\3/gi,
      (m, pre, _mq, quote, value) => bareJs(value)
        && !value.startsWith("/") && !value.startsWith(".")
        ? pre + quote + normalize(value) + quote : m);
    text = text.replace(
      /((?:window\.)?location(?:\.href)?\s*=\s*|location\.(?:replace|assign)\s*\(\s*)(["'])([^"'\s]+)\2/gi,
      (m, pre, quote, value) => bareJs(value)
        && !value.startsWith("/") && !value.startsWith(".")
        ? pre + quote + normalize(value) + quote : m);
  }
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i) & 0xff;
  return out;
}

let lastProxyCleanupMs = 0;
/**
 * Limpeza oportunista (no máximo 1x/30s por isolate): expira
 * sessões, falha o que ficou na fila e apaga corpo/cookies/chunks
 * vencidos. Correção não depende disto (expiração é preguiçosa em
 * cada acesso); é só não acumular dado sensível no D1.
 */
async function cleanupRouterProxy(db) {
  const nowMs = Date.now();
  if (nowMs - lastProxyCleanupMs < 30 * 1000) return;
  lastProxyCleanupMs = nowMs;
  const now = new Date(nowMs).toISOString();
  const graceCutoff = new Date(nowMs - PROXY_RESULT_GRACE_MS).toISOString();
  try {
    await runBatch(db, [
      stmt(db,
        `UPDATE router_proxy_requests
            SET status = 'expired', error_code = 'sessao_expirada',
                error_message = 'sessão do proxy expirou',
                request_headers_json = NULL, request_body_base64 = NULL,
                completed_at = COALESCE(completed_at, ?),
                result_expires_at = COALESCE(result_expires_at, ?)
          WHERE status = 'queued'
            AND session_id IN (SELECT id FROM router_proxy_sessions
                                WHERE status != 'active' OR expires_at <= ?)`,
        now, new Date(nowMs + PROXY_RESULT_GRACE_MS).toISOString(), now),
      stmt(db,
        `UPDATE router_proxy_sessions SET status = 'expired'
          WHERE status = 'active' AND expires_at <= ?`, now),
      stmt(db,
        `DELETE FROM router_proxy_cookies
          WHERE session_id IN (SELECT id FROM router_proxy_sessions
                                WHERE status != 'active' OR expires_at <= ?)`,
        now),
      stmt(db,
        `DELETE FROM router_proxy_response_chunks
          WHERE request_id IN (SELECT id FROM router_proxy_requests
                                WHERE (result_expires_at IS NOT NULL
                                       AND result_expires_at < ?)
                                   OR expires_at < ?)`,
        now, graceCutoff),
      stmt(db,
        `DELETE FROM router_proxy_requests
          WHERE (result_expires_at IS NOT NULL AND result_expires_at < ?)
             OR expires_at < ?`,
        now, graceCutoff),
      stmt(db,
        `DELETE FROM router_proxy_sessions
          WHERE (status = 'expired' AND expires_at < ?)
             OR (status = 'closed' AND closed_at IS NOT NULL
                 AND closed_at < ?)`,
        graceCutoff, graceCutoff),
    ]);
  } catch { /* limpeza nunca derruba a requisição */ }
}

async function getProxySession(db, sessionId) {
  if (typeof sessionId !== "string" || sessionId.length > 64) return null;
  return one(db, "SELECT * FROM router_proxy_sessions WHERE id = ?", sessionId);
}

/** Dono: mesmo usuário (qualquer aparelho dele) ou o aparelho que abriu. */
function assertProxyOwner(auth, session) {
  const sameUser = session.owner_user_id && auth.userId
    && session.owner_user_id === auth.userId;
  const sameDevice = auth.deviceId && session.owner_device_id === auth.deviceId;
  if (!sameUser && !sameDevice) {
    throw new HttpError(404, "sessão não encontrada", "sessao_nao_encontrada");
  }
}

/**
 * Expiração preguiçosa: sessão vencida não aceita request novo nem
 * entrega para a RB; o que já estava entregue pode terminar em até
 * 30s (resultado legível na graça), o que estava na fila expira e
 * os cookies somem na hora.
 */
async function expireProxySessionIfNeeded(db, session) {
  if (session.status !== "active" || Date.parse(session.expires_at) > Date.now()) {
    return session;
  }
  const now = nowIso();
  await runBatch(db, [
    stmt(db,
      "UPDATE router_proxy_sessions SET status = 'expired' WHERE id = ? AND status = 'active'",
      session.id),
    stmt(db,
      `UPDATE router_proxy_requests
          SET status = 'expired', error_code = 'sessao_expirada',
              error_message = 'sessão do proxy expirou',
              request_headers_json = NULL, request_body_base64 = NULL,
              completed_at = ?, result_expires_at = ?
        WHERE session_id = ? AND status = 'queued'`,
      now, new Date(Date.now() + PROXY_RESULT_GRACE_MS).toISOString(), session.id),
    stmt(db, "DELETE FROM router_proxy_cookies WHERE session_id = ?", session.id),
  ]);
  return { ...session, status: "expired" };
}

async function closeProxySession(db, session, status = "closed") {
  const now = nowIso();
  await runBatch(db, [
    stmt(db,
      `DELETE FROM router_proxy_response_chunks
        WHERE request_id IN (SELECT id FROM router_proxy_requests
                              WHERE session_id = ?)`, session.id),
    stmt(db, "DELETE FROM router_proxy_cookies WHERE session_id = ?", session.id),
    stmt(db,
      `UPDATE router_proxy_requests
          SET status = CASE WHEN status IN ('queued', 'delivered', 'receiving')
                            THEN 'cancelled' ELSE status END,
              error_code = CASE WHEN status IN ('queued', 'delivered', 'receiving')
                                THEN 'sessao_encerrada' ELSE error_code END,
              error_message = CASE WHEN status IN ('queued', 'delivered', 'receiving')
                                   THEN 'sessão do proxy encerrada' ELSE error_message END,
              request_headers_json = NULL, request_body_base64 = NULL,
              completed_at = COALESCE(completed_at, ?),
              result_expires_at = COALESCE(result_expires_at, ?)
        WHERE session_id = ?`,
      now, new Date(Date.now() + PROXY_RESULT_GRACE_MS).toISOString(), session.id),
    stmt(db,
      "UPDATE router_proxy_sessions SET status = ?, closed_at = ? WHERE id = ?",
      status, now, session.id),
  ]);
  return { ...session, status, closed_at: now };
}


/**
 * Gate do loop da RB: quantas sessões de proxy estão ativas e até
 * quando. Vai no heartbeat, no commands e no payload do
 * proxy_start. Falha de leitura (ex.: migração ainda não aplicada)
 * nunca derruba heartbeat/commands: gate fechado e segue.
 */
async function proxyGate(db) {
  const inactive = {
    activeSessions: 0, proxyActiveUntil: null,
    proxyActiveUntilSec: 0, keepAliveSec: 0,
  };
  try {
    const nowMs = Date.now();
    const row = await one(db,
      `SELECT COUNT(*) AS total, MAX(expires_at) AS until
         FROM router_proxy_sessions
        WHERE status = 'active' AND expires_at > ?`,
      new Date(nowMs).toISOString());
    const activeSessions = row?.total || 0;
    if (!activeSessions || !row.until) return inactive;
    const untilMs = Date.parse(row.until);
    return {
      activeSessions,
      proxyActiveUntil: row.until,
      proxyActiveUntilSec: Math.floor(untilMs / 1000),
      keepAliveSec: Math.max(1, Math.ceil((untilMs - nowMs) / 1000)),
    };
  } catch {
    return inactive;
  }
}

/**
 * Enfileira (ou renova) o comando proxy_start que acorda o loop
 * next-rsc na RB. Um comando ativo por cliente (índice único):
 * sessão nova do mesmo cliente só atualiza o payload do comando
 * que já espera. Falha aqui não derruba a criação da sessão: o
 * gate do heartbeat/commands acorda a RB em até ~1 min mesmo sem
 * o comando.
 */
async function enqueueProxyStartCommand(db, session, client, auth) {
  try {
    const gate = await proxyGate(db);
    const payload = JSON.stringify({
      sessionId: session.id,
      proxyActiveUntil: gate.proxyActiveUntil || session.expires_at,
      proxyActiveUntilSec: gate.proxyActiveUntilSec
        || Math.floor(Date.parse(session.expires_at) / 1000),
      activeSessions: Math.max(1, gate.activeSessions),
      keepAliveSec: gate.keepAliveSec || PROXY_SESSION_TTL_MS / 1000,
    });
    const existing = await one(db,
      `SELECT id FROM commands
        WHERE type = 'proxy_start' AND username = ?
          AND status IN ('pending', 'delivered')`,
      client.username);
    if (existing) {
      await run(db,
        `UPDATE commands SET payload_json = ?, client_id = ?,
           created_by_device_id = ? WHERE id = ?`,
        payload, client.id, auth.deviceId, existing.id);
      return existing.id;
    }
    const id = crypto.randomUUID();
    try {
      await run(db,
        `INSERT INTO commands
           (id, type, username, client_id, status, payload_json,
            created_by_device_id, created_at)
         VALUES (?, 'proxy_start', ?, ?, 'pending', ?, ?, ?)`,
        id, client.username, client.id, payload, auth.deviceId, nowIso());
      return id;
    } catch (err) {
      if (!String(err?.message || "").includes("UNIQUE constraint")) throw err;
      const raced = await one(db,
        `SELECT id FROM commands
          WHERE type = 'proxy_start' AND username = ?
            AND status IN ('pending', 'delivered')`,
        client.username);
      if (raced) {
        await run(db,
          "UPDATE commands SET payload_json = ? WHERE id = ?",
          payload, raced.id);
        return raced.id;
      }
      return null;
    }
  } catch {
    return null;
  }
}

/** Falha um request do proxy com erro legível p/ o app e limpa o corpo. */
async function failProxyRequest(db, row, code, message) {
  const now = nowIso();
  const resultExpires = new Date(
    Date.now() + PROXY_RESULT_GRACE_MS).toISOString();
  await runBatch(db, [
    stmt(db,
      "DELETE FROM router_proxy_response_chunks WHERE request_id = ?", row.id),
    stmt(db,
      `UPDATE router_proxy_requests
          SET status = 'failed', error_code = ?, error_message = ?,
              request_headers_json = NULL, request_body_base64 = NULL,
              lease_until = NULL, completed_at = ?, result_expires_at = ?
        WHERE id = ? AND status IN ('queued', 'delivered', 'receiving')`,
      code, message, now, resultExpires, row.id),
  ]);
}

async function proxyRbOnline(db) {
  const state = await one(db,
    "SELECT last_seen_at FROM mikrotik_state WHERE id = 1");
  return !!(state?.last_seen_at
    && Date.now() - Date.parse(state.last_seen_at) < 3 * 60 * 1000);
}

function proxySessionView(session, rbOnline) {
  return {
    id: session.id,
    clientId: session.client_id,
    port: session.port,
    scheme: session.scheme,
    status: session.status,
    createdAt: session.created_at,
    expiresAt: session.expires_at,
    expiresInSec: Math.max(0,
      Math.floor((Date.parse(session.expires_at) - Date.now()) / 1000)),
    rbOnline: !!rbOnline,
  };
}

function proxyRequestView(row) {
  const inFlight = ["queued", "delivered", "receiving"].includes(row.status);
  return {
    id: row.id,
    sessionId: row.session_id,
    seq: row.seq,
    status: row.status,
    method: row.method,
    port: row.port,
    scheme: row.scheme,
    path: row.path,
    query: row.query,
    responseStatus: row.response_status ?? null,
    receivedBytes: row.received_bytes || 0,
    chunksReceived: row.chunks_received || 0,
    createdAt: row.created_at,
    completedAt: row.completed_at ?? null,
    expiresAt: row.expires_at,
    error: row.error_code
      ? { code: row.error_code, message: row.error_message || row.error_code }
      : null,
    ...(inFlight ? { pollAfterMs: 100 } : {}),
  };
}

/** Request vencido vira expired/failed na leitura (sem depender da limpeza). */
async function lazyExpireProxyRequest(db, row) {
  if (!["queued", "delivered", "receiving"].includes(row.status)) return row;
  if (Date.parse(row.expires_at) > Date.now()) return row;
  const now = nowIso();
  const resultExpires = new Date(
    Date.now() + PROXY_RESULT_GRACE_MS).toISOString();
  await run(db,
    `UPDATE router_proxy_requests
        SET status = 'expired', error_code = 'tempo_esgotado',
            error_message = 'o roteador não respondeu a tempo',
            request_headers_json = NULL, request_body_base64 = NULL,
            completed_at = ?, result_expires_at = ?
      WHERE id = ? AND status IN ('queued', 'delivered', 'receiving')`,
    now, resultExpires, row.id);
  return {
    ...row, status: "expired", error_code: "tempo_esgotado",
    error_message: "o roteador não respondeu a tempo",
    completed_at: now, result_expires_at: resultExpires,
  };
}

/**
 * O cliente continua online na MESMA sessão PPPoE (mesmo IP) de
 * quando a sessão abriu? Se caiu ou trocou de IP, a sessão fecha:
 * proxy nunca segue o cliente para outro endereço.
 */
async function proxyClientStillMatches(db, session) {
  const client = await getClientById(db, session.client_id);
  return !!(client && effectiveStatus(client) === "online"
    && client.current_ip === session.target_ip);
}

async function handleCreateProxySession(request, env, db) {
  const auth = await requireScope(request, db, "device");
  if (!auth.deviceId) throw new HttpError(401, "não autorizado");
  memoryRateLimit(`router-proxy-session:${auth.deviceId}`, 20, 600);
  await cleanupRouterProxy(db);
  const body = await readBody(request, 16 * 1024);
  rejectUnknownFields(body, ["clientId", "port", "scheme"]);
  const clientId = reqString(body.clientId, "clientId", 64);
  const requested = validateProxyTarget(body);
  const client = await getClientById(db, clientId);
  if (!client) throw new HttpError(404, "cliente não encontrado", "cliente_nao_encontrado");
  let manualPort = false;
  if (requested.port !== 80) {
    const previous = await one(db,
      `SELECT created_at FROM router_proxy_sessions
        WHERE owner_device_id = ? AND client_id = ?
        ORDER BY created_at DESC LIMIT 1`,
      auth.deviceId, client.id);
    const previousMs = previous?.created_at ? Date.parse(previous.created_at) : NaN;
    // Troca automatica do app acontece logo apos abrir, sem esperar
    // carregar. Toque do Socram vem depois de esperar: 20s ou mais
    // desde a abertura anterior = manual.
    manualPort = Number.isFinite(previousMs) && Date.now() - previousMs >= 20000;
  }
  const { port, scheme } = chooseProxySessionPort(requested.port, client, Date.now(), manualPort);
  const targetIp = validProxyTargetIp(client.current_ip);
  if (effectiveStatus(client) !== "online" || !targetIp) {
    throw new HttpError(409,
      "cliente offline ou sem IP de sessão conhecido", "cliente_offline");
  }
  const active = await one(db,
    `SELECT COUNT(*) AS total FROM router_proxy_sessions
      WHERE status = 'active' AND expires_at > ?
        AND (owner_device_id = ? OR (owner_user_id IS NOT NULL AND owner_user_id = ?))`,
    nowIso(), auth.deviceId, auth.userId || "");
  if ((active?.total || 0) >= PROXY_MAX_ACTIVE_SESSIONS) {
    throw new HttpError(429,
      "sessões demais abertas; fecha uma e tenta de novo", "sessoes_demais",
      { "retry-after": "60" });
  }
  const nowMs = Date.now();
  const session = {
    id: crypto.randomUUID(),
    client_id: client.id,
    owner_device_id: auth.deviceId,
    owner_user_id: auth.userId || null,
    target_ip: targetIp,
    port,
    scheme,
    status: "active",
    created_at: new Date(nowMs).toISOString(),
    expires_at: new Date(nowMs + PROXY_SESSION_TTL_MS).toISOString(),
  };
  const insertedSession = await run(db,
    `INSERT INTO router_proxy_sessions
       (id, client_id, owner_device_id, owner_user_id, target_ip,
        port, scheme, status, created_at, expires_at, last_used_at)
     SELECT ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?
      WHERE (SELECT COUNT(*) FROM router_proxy_sessions
              WHERE status = 'active' AND expires_at > ?
                AND (owner_device_id = ?
                     OR (owner_user_id IS NOT NULL AND owner_user_id = ?))) < ?`,
    session.id, session.client_id, session.owner_device_id,
    session.owner_user_id, session.target_ip, port, scheme,
    session.created_at, session.expires_at, session.created_at,
    session.created_at, auth.deviceId, auth.userId || "",
    PROXY_MAX_ACTIVE_SESSIONS);
  if (!insertedSession.meta || insertedSession.meta.changes === 0) {
    throw new HttpError(429,
      "sessões demais abertas; fecha uma e tenta de novo", "sessoes_demais",
      { "retry-after": "60" });
  }
  // Acorda o loop next-rsc na RB já na criação (sem esperar o
  // próximo heartbeat/commands).
  const proxyStartCommandId = await enqueueProxyStartCommand(
    db, session, client, auth);
  await audit(db, `device:${auth.deviceId}`, "router_proxy_session_created", {
    clientId: client.id, username: client.username, port, scheme,
    sessionId: session.id, proxyStartCommandId,
  });
  return json({
    ok: true,
    serverVersion: SERVER_VERSION,
    session: proxySessionView(session, await proxyRbOnline(db)),
    limits: PROXY_LIMITS,
  }, 201);
}

async function loadOwnedProxySession(request, db, sessionId) {
  const auth = await requireScope(request, db, "device");
  await cleanupRouterProxy(db);
  let session = await getProxySession(db, sessionId);
  if (!session) {
    throw new HttpError(404, "sessão não encontrada", "sessao_nao_encontrada");
  }
  assertProxyOwner(auth, session);
  session = await expireProxySessionIfNeeded(db, session);
  return { auth, session };
}

async function handleGetProxySession(request, env, db, sessionId) {
  const { session } = await loadOwnedProxySession(request, db, sessionId);
  const counts = await one(db,
    `SELECT
       SUM(CASE WHEN status IN ('queued', 'delivered', 'receiving')
                THEN 1 ELSE 0 END) AS in_flight,
       COUNT(*) AS total
     FROM router_proxy_requests WHERE session_id = ?`, session.id);
  return json({
    ok: true,
    serverVersion: SERVER_VERSION,
    session: proxySessionView(session, await proxyRbOnline(db)),
    inFlight: counts?.in_flight || 0,
    totalRequests: counts?.total || 0,
    limits: PROXY_LIMITS,
  });
}

async function handleCloseProxySession(request, env, db, sessionId) {
  const { auth, session } = await loadOwnedProxySession(request, db, sessionId);
  const closed = session.status === "closed"
    ? session : await closeProxySession(db, session);
  if (session.status !== "closed") {
    await audit(db, `device:${auth.deviceId}`, "router_proxy_session_closed", {
      clientId: session.client_id, sessionId: session.id,
    });
  }
  return json({
    ok: true,
    serverVersion: SERVER_VERSION,
    session: proxySessionView(closed, await proxyRbOnline(db)),
  });
}

async function handleCreateProxyRequest(request, env, db, sessionId) {
  const { auth, session } = await loadOwnedProxySession(request, db, sessionId);
  if (session.status !== "active") {
    throw new HttpError(410,
      session.status === "expired"
        ? "sessão do proxy expirou; abre outra"
        : "sessão do proxy encerrada; abre outra",
      session.status === "expired" ? "sessao_expirada" : "sessao_encerrada");
  }
  memoryRateLimit(`router-proxy-request:${session.id}`, 600, 60);
  if (!(await proxyClientStillMatches(db, session))) {
    await closeProxySession(db, session);
    throw new HttpError(409,
      "cliente caiu ou trocou de IP; abre outra sessão", "cliente_offline");
  }
  const body = await readBody(request, 256 * 1024);
  rejectUnknownFields(body,
    ["method", "path", "query", "headers", "bodyBase64", "port", "scheme"]);
  const method = typeof body.method === "string"
    ? body.method.trim().toUpperCase() : "";
  if (!PROXY_METHODS.includes(method)) {
    throw new HttpError(400,
      "só GET e POST passam pela RB para o roteador", "metodo_nao_suportado");
  }
  const requestedTarget = validateProxyTarget(body, session);
  // Request nao pula de porta sozinho: vale a porta da sessao, ou
  // outra so se provada pelo teste do aparelho (mesma regra da
  // criacao). Sem isso, asset pediria 8080 numa sessao forcada 80.
  // sync-leve-16: porta da sessao manda. App novo 5.0.0 mandava o
  // caminho do frame com prefixo /80/http/ e o roteador respondia
  // vazio/404: topo carregava, miolo branco. Tira o prefixo aqui
  // tambem (trava extra) e nunca pula de porta por request solto;
  // porta so muda na criacao da sessao ou no menu __husky_porta.
  const { port, scheme } = { port: session.port, scheme: session.scheme };
  const rawPath = typeof body.path === "string"
    ? body.path.replace(/^\/(80|8080|443)\/(http|https)(?=\/|$)/, "") || "/"
    : body.path;
  const path = validateProxyPath(rawPath);
  const query = validateProxyQuery(body.query);
  // Menu tres tracinhos: toque do Socram na porta. Intercepta aqui,
  // NUNCA vai pra RB/roteador. Atualiza a sessao e devolve redirect
  // pronto pra raiz na porta nova. Troca automatica do app nao usa
  // este caminho e continua virando 80 (regra da criacao de sessao).
  const menuPort = path.match(/^\/__husky_porta\/(80|8080|443)$/);
  if (menuPort && method === "GET") {
    const newPort = Number(menuPort[1]);
    const newScheme = proxySchemeForPort(newPort);
    const nowMs = Date.now();
    const createdAt = new Date(nowMs).toISOString();
    const expiresAt = new Date(Math.min(
      nowMs + PROXY_REQUEST_TTL_MS,
      Date.parse(session.expires_at) + PROXY_LEASE_MS)).toISOString();
    const target = `https://husky-proxy.invalid/${newPort}/${newScheme}/`;
    const html = `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">`
      + `<meta http-equiv="refresh" content="0;url=${target}">`
      + `<title>Husky</title></head><body>`
      + `<script>location.replace(${JSON.stringify(target)});</script>`
      + `</body></html>`;
    const htmlBytes = new TextEncoder().encode(html);
    const id = crypto.randomUUID();
    await runBatch(db, [
      stmt(db,
        "UPDATE router_proxy_sessions SET port = ?, scheme = ?, last_used_at = ? WHERE id = ?",
        newPort, newScheme, createdAt, session.id),
      stmt(db,
        `INSERT INTO router_proxy_requests
           (id, session_id, seq, method, scheme, port, path, query,
            request_headers_json, status, attempts, response_status,
            response_headers_json, response_content_length,
            received_bytes, chunks_received, created_at, completed_at,
            expires_at, result_expires_at)
         VALUES (?, ?,
            (SELECT COALESCE(MAX(seq), 0) + 1 FROM router_proxy_requests
              WHERE session_id = ?),
            'GET', ?, ?, ?, '', NULL, 'done', 0, 200, ?, ?,
            ?, 1, ?, ?, ?, ?)`,
        id, session.id, session.id, newScheme, newPort, path,
        JSON.stringify([
          { name: "content-type", value: "text/html; charset=utf-8" },
          { name: "cache-control", value: "no-store" },
        ]),
        htmlBytes.length, htmlBytes.length, createdAt, createdAt,
        expiresAt,
        new Date(nowMs + PROXY_RESULT_GRACE_MS).toISOString()),
      stmt(db,
        `INSERT INTO router_proxy_response_chunks
           (request_id, chunk_index, data_base64, byte_length, created_at)
         VALUES (?, 0, ?, ?, ?)`,
        id, encodeBase64(htmlBytes), htmlBytes.length, createdAt),
    ]);
    const row = await one(db,
      "SELECT * FROM router_proxy_requests WHERE id = ?", id);
    return json({
      ok: true, serverVersion: SERVER_VERSION,
      request: proxyRequestView(row),
    }, 202);
  }
  const headers = sanitizeProxyStoredHeaders(
    validateProxyHeaders(body.headers, "request"));
  const bodyBytes = decodeBase64Strict(
    body.bodyBase64, "bodyBase64", PROXY_MAX_REQUEST_BODY_BYTES);
  // RB real: só texto até 16 KB, sem multipart/binário (erro p/ o
  // app já na criação, sem enfileirar o que a RB não consegue).
  validateProxyTextRequest(method, headers, bodyBytes);
  const counts = await one(db,
    `SELECT
       SUM(CASE WHEN status IN ('queued', 'delivered', 'receiving')
                THEN 1 ELSE 0 END) AS in_flight,
       COUNT(*) AS total
     FROM router_proxy_requests WHERE session_id = ?`, session.id);
  if ((counts?.total || 0) >= PROXY_MAX_REQUESTS_PER_SESSION) {
    throw new HttpError(429,
      "limite de requests da sessão; abre outra sessão", "limite_sessao",
      { "retry-after": "60" });
  }
  if ((counts?.in_flight || 0) >= PROXY_MAX_IN_FLIGHT) {
    throw new HttpError(429,
      "fila cheia; espera os requests atuais terminarem", "fila_cheia",
      { "retry-after": "2" });
  }
  const nowMs = Date.now();
  const id = crypto.randomUUID();
  const createdAt = new Date(nowMs).toISOString();
  // Prazo do request: 120s, sem passar de 30s depois do fim da
  // sessão (só para terminar o que já foi entregue à RB).
  const expiresAt = new Date(Math.min(
    nowMs + PROXY_REQUEST_TTL_MS,
    Date.parse(session.expires_at) + PROXY_LEASE_MS)).toISOString();
  const insertedRequest = await run(db,
    `INSERT INTO router_proxy_requests
       (id, session_id, seq, method, scheme, port, path, query,
        request_headers_json, request_body_base64, status,
        created_at, expires_at)
     SELECT ?, ?,
        (SELECT COALESCE(MAX(seq), 0) + 1 FROM router_proxy_requests
          WHERE session_id = ?),
        ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?
      WHERE (SELECT COUNT(*) FROM router_proxy_requests
              WHERE session_id = ?
                AND status IN ('queued', 'delivered', 'receiving')) < ?
        AND (SELECT COUNT(*) FROM router_proxy_requests
              WHERE session_id = ?) < ?`,
    id, session.id, session.id, method, scheme, port, path, query,
    JSON.stringify(headers),
    bodyBytes.length ? encodeBase64(bodyBytes) : null,
    createdAt, expiresAt,
    session.id, PROXY_MAX_IN_FLIGHT,
    session.id, PROXY_MAX_REQUESTS_PER_SESSION);
  if (!insertedRequest.meta || insertedRequest.meta.changes === 0) {
    throw new HttpError(429,
      "fila cheia; espera os requests atuais terminarem", "fila_cheia",
      { "retry-after": "2" });
  }
  if (!session.last_used_at
      || nowMs - Date.parse(session.last_used_at) > 30 * 1000) {
    await run(db,
      "UPDATE router_proxy_sessions SET last_used_at = ? WHERE id = ?",
      createdAt, session.id);
  }
  const row = await one(db,
    "SELECT * FROM router_proxy_requests WHERE id = ?", id);
  return json({
    ok: true,
    serverVersion: SERVER_VERSION,
    request: proxyRequestView(row),
  }, 202);
}

async function handleProxyRequestBatch(request, env, db, sessionId, url) {
  const { session } = await loadOwnedProxySession(request, db, sessionId);
  memoryRateLimit(`router-proxy-poll:${session.id}`, 600, 60);
  const idsParam = url.searchParams.get("ids") || "";
  const ids = idsParam.split(",").map((id) => id.trim()).filter(Boolean);
  if (!ids.length || ids.length > PROXY_MAX_IN_FLIGHT
      || ids.some((id) => id.length > 64)) {
    throw new HttpError(400,
      `ids deve listar de 1 a ${PROXY_MAX_IN_FLIGHT} requests`, "ids_invalidos");
  }
  const rows = await all(db,
    `SELECT * FROM router_proxy_requests
      WHERE session_id = ? AND id IN (${marks(ids)})`,
    session.id, ...ids);
  const byId = new Map();
  for (const row of rows) {
    byId.set(row.id, await lazyExpireProxyRequest(db, row));
  }
  return json({
    ok: true,
    serverVersion: SERVER_VERSION,
    session: proxySessionView(session, await proxyRbOnline(db)),
    results: ids.map((id) => byId.has(id)
      ? proxyRequestView(byId.get(id))
      : { id, status: "not_found" }),
  });
}

async function handleGetProxyRequest(request, env, db, sessionId, requestId) {
  const { session } = await loadOwnedProxySession(request, db, sessionId);
  memoryRateLimit(`router-proxy-poll:${session.id}`, 600, 60);
  let row = await one(db,
    "SELECT * FROM router_proxy_requests WHERE id = ? AND session_id = ?",
    requestId, session.id);
  if (!row) {
    throw new HttpError(404, "request não encontrado", "request_nao_encontrado");
  }
  row = await lazyExpireProxyRequest(db, row);
  const view = proxyRequestView(row);
  if (row.status !== "done") {
    return json({
      ok: true, serverVersion: SERVER_VERSION, request: view, result: null,
    });
  }
  const chunks = await all(db,
    `SELECT chunk_index, data_base64 FROM router_proxy_response_chunks
      WHERE request_id = ? ORDER BY chunk_index ASC`, row.id);
  const parts = chunks.map((chunk) => decodeBase64Strict(
    chunk.data_base64, "chunk", PROXY_LEGACY_MAX_CHUNK_BYTES));
  let bodyBytes = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0));
  let offset = 0;
  for (const part of parts) { bodyBytes.set(part, offset); offset += part.length; }
  let headers = [];
  try { headers = JSON.parse(row.response_headers_json || "[]"); } catch { headers = []; }
  bodyBytes = rewriteProxyBodyBytes(bodyBytes, session, row, headers);
  const contentLength = row.method === "HEAD"
      && row.response_content_length !== null
      && row.response_content_length !== undefined
    ? row.response_content_length : bodyBytes.length;
  // Velocidade no 4G: asset estatico integro pode ficar no cache
  // do app por 5 min (reabrir nao refaz a viagem RB). Pagina/login
  // nunca cacheia. So sucesso 200 e extensao estatica conhecida.
  const staticAsset = row.response_status === 200
    && /\.(?:css|m?js|png|jpe?g|gif|webp|ico|svg|woff2?|ttf|otf|eot|avif|bmp)$/i
      .test(row.path || "");
  headers = [...headers.filter((h) => h.name !== "cache-control"),
    { name: "cache-control",
      value: staticAsset ? "private, max-age=300" : "no-store" },
    { name: "content-length", value: String(contentLength) }];
  let redirect = null;
  try { redirect = row.redirect_json ? JSON.parse(row.redirect_json) : null; }
  catch { redirect = null; }
  return json({
    ok: true,
    serverVersion: SERVER_VERSION,
    request: view,
    result: {
      status: row.response_status,
      headers,
      bodyBase64: bodyBytes.length ? encodeBase64(bodyBytes) : "",
      bodyBytes: bodyBytes.length,
      redirect,
      redirectBlocked: !!row.redirect_blocked,
    },
  });
}

/**
 * Reivindica o próximo request da fila (o mais antigo), com lease
 * de 30s. Só GET é reentregue se o lease vencer (POST pode já ter
 * agido no roteador; resultado atrasado dele ainda é aceito até o
 * prazo do request). Cliente que caiu ou trocou de IP fecha a
 * sessão e o request não vai para a RB. Devolve null sem fila.
 */
async function claimNextProxyRequest(db) {
  const nowMs = Date.now();
  const now = new Date(nowMs).toISOString();
  for (let attempt = 0; attempt < 5; attempt++) {
    const candidates = await all(db,
      `SELECT r.*, s.target_ip AS session_target_ip,
              s.expires_at AS session_expires_at,
              s.status AS session_status,
              c.username AS client_username,
              c.current_ip AS client_current_ip,
              c.status AS client_status,
              c.last_active_at AS client_last_active_at,
              c.last_inactive_at AS client_last_inactive_at,
              c.last_seen_at AS client_last_seen_at
         FROM router_proxy_requests r
         JOIN router_proxy_sessions s ON s.id = r.session_id
         JOIN clients c ON c.id = s.client_id
        WHERE s.status = 'active' AND s.expires_at > ?
          AND r.expires_at > ? AND r.attempts < 3
          AND (r.status = 'queued'
               OR (r.status = 'delivered' AND r.lease_until < ?
                   AND r.method = 'GET' AND r.chunks_received = 0))
        ORDER BY
          CASE
            WHEN r.method = 'POST' THEN 0
            WHEN r.path = '/' OR r.path LIKE '%/'
              OR lower(r.path) LIKE '%.htm' OR lower(r.path) LIKE '%.html'
              OR lower(r.path) LIKE '%.shtml' OR lower(r.path) LIKE '%.php'
              OR lower(r.path) LIKE '%.cgi' OR lower(r.path) LIKE '%.asp'
              OR lower(r.path) LIKE '%.gch' OR lower(r.path) LIKE '%.do'
              OR lower(r.path) LIKE '%.action' OR lower(r.path) LIKE '%.lua'
              THEN 1
            WHEN lower(r.path) LIKE '%.css' OR lower(r.path) LIKE '%.js'
              OR lower(r.path) LIKE '%.mjs' THEN 2
            WHEN lower(r.path) LIKE '%.json' OR lower(r.path) LIKE '%.xml'
              OR lower(r.path) LIKE '%.txt' THEN 3
            WHEN lower(r.path) LIKE '%.png' OR lower(r.path) LIKE '%.jpg'
              OR lower(r.path) LIKE '%.jpeg' OR lower(r.path) LIKE '%.gif'
              OR lower(r.path) LIKE '%.webp' OR lower(r.path) LIKE '%.ico'
              OR lower(r.path) LIKE '%.woff' OR lower(r.path) LIKE '%.woff2'
              OR lower(r.path) LIKE '%.ttf' OR lower(r.path) LIKE '%.svg'
              OR lower(r.path) LIKE '%.avif' OR lower(r.path) LIKE '%.bmp' THEN 5
            ELSE 4
          END,
          r.created_at ASC, r.rowid ASC
        LIMIT 5`,
      now, now, now);
    if (!candidates.length) return null;
    let claimedAny = false;
    for (const candidate of candidates) {
      const session = {
        id: candidate.session_id,
        client_id: null,
        target_ip: candidate.session_target_ip,
        expires_at: candidate.session_expires_at,
        status: candidate.session_status,
      };
      const clientView = {
        status: candidate.client_status,
        current_ip: candidate.client_current_ip,
        last_active_at: candidate.client_last_active_at,
        last_inactive_at: candidate.client_last_inactive_at,
        last_seen_at: candidate.client_last_seen_at,
      };
      if (effectiveStatus(clientView) !== "online"
          || candidate.client_current_ip !== candidate.session_target_ip) {
        const fullSession = await getProxySession(db, candidate.session_id);
        if (fullSession) await closeProxySession(db, fullSession);
        continue;
      }
      const leaseUntil = new Date(nowMs + PROXY_LEASE_MS).toISOString();
      const claimed = await run(db,
        `UPDATE router_proxy_requests
            SET status = 'delivered', delivered_at = ?, lease_until = ?,
                attempts = attempts + 1
          WHERE id = ? AND attempts < 3
            AND (status = 'queued'
                 OR (status = 'delivered' AND lease_until < ?
                     AND method = 'GET' AND chunks_received = 0))`,
        now, leaseUntil, candidate.id, now);
      if (!claimed.meta || claimed.meta.changes === 0) continue;
      claimedAny = true;
      const row = await one(db,
        "SELECT * FROM router_proxy_requests WHERE id = ?", candidate.id);
      return {
        row, session, username: candidate.client_username, leaseUntil,
      };
    }
    if (!claimedAny) return null;
  }
  return null;
}

function parseProxyRequestHeaders(row) {
  try {
    const parsed = JSON.parse(row.request_headers_json || "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch { return []; }
}

/**
 * Poll JSON legado (compatibilidade; a RB real usa next-rsc).
 * Entrega no máximo 1 request com alvo/headers/corpo base64.
 */
async function handleMikrotikProxyPoll(request, env, db) {
  const auth = await requireScope(request, db, "mikrotik");
  memoryRateLimit(`router-proxy-rb-poll:${auth.tokenId}`, 240, 60);
  await cleanupRouterProxy(db);
  const claimed = await claimNextProxyRequest(db);
  if (claimed) {
    const { row, session, leaseUntil } = claimed;
    const appHeaders = parseProxyRequestHeaders(row);
    const defaultPort = row.scheme === "https" ? 443 : 80;
    const hostHeader = proxyHostForUrl(session.target_ip)
      + (row.port === defaultPort ? "" : `:${row.port}`);
    const headers = [{ name: "host", value: hostHeader },
      ...appHeaders.filter((h) => !h.name.startsWith("x-husky-")
        && h.name !== "cookie")];
    const cookie = await proxyCookieHeader(db, session, row.path, row.scheme);
    const appCookie = sanitizeProxyCookie(
      appHeaders.find((h) => h.name === "cookie")?.value || "");
    const mergedCookies = new Map();
    for (const source of [sanitizeProxyCookie(cookie || ""), appCookie]) {
      for (const pair of source.split(";")) {
        const trimmed = pair.trim();
        const eq = trimmed.indexOf("=");
        if (eq > 0) mergedCookies.set(trimmed.slice(0, eq), trimmed);
      }
    }
    if (mergedCookies.size) {
      headers.push({ name: "cookie",
        value: [...mergedCookies.values()].join("; ") });
    }
    const refererPath = appHeaders
      .find((h) => h.name === "x-husky-referer-path")?.value || "";
    if (refererPath) {
      headers.push({ name: "referer",
        value: `${row.scheme}://${session.target_ip}:${row.port}${refererPath}` });
    }
    if (appHeaders.some((h) => h.name === "x-husky-origin")) {
      headers.push({ name: "origin",
        value: `${row.scheme}://${session.target_ip}:${row.port}` });
    }
    headers.push({ name: "accept-encoding", value: "identity" });
    headers.push({ name: "connection", value: "close" });
    const bodyBytes = row.request_body_base64
      ? decodeBase64Strict(row.request_body_base64, "bodyBase64",
          PROXY_LEGACY_MAX_REQUEST_BODY_BYTES).length
      : 0;
    if (bodyBytes || row.method === "POST") {
      headers.push({ name: "content-length", value: String(bodyBytes) });
    }
    const url = `${row.scheme}://${proxyHostForUrl(session.target_ip)}`
      + `:${row.port}${row.path}` + (row.query ? `?${row.query}` : "");
    return json({
      ok: true,
      serverVersion: SERVER_VERSION,
      pollAfterMs: 250,
      request: {
        id: row.id,
        sessionId: row.session_id,
        attempt: row.attempts,
        method: row.method,
        scheme: row.scheme,
        port: row.port,
        targetIp: session.target_ip,
        url,
        path: row.path,
        query: row.query,
        headers,
        bodyBase64: row.request_body_base64 || "",
        deadlineAt: leaseUntil,
        sessionExpiresAt: session.expires_at,
      },
    });
  }
  const gate = await proxyGate(db);
  return json({
    ok: true,
    serverVersion: SERVER_VERSION,
    request: null,
    activeSessions: gate.activeSessions,
    proxyActiveUntil: gate.proxyActiveUntil,
    proxyActiveUntilSec: gate.proxyActiveUntilSec,
    pollAfterMs: gate.activeSessions ? 500 : 5000,
  });
}

/**
 * Resposta do next-rsc: linhas chave=valor simples, sempre as
 * mesmas 10 chaves na mesma ordem, valor = resto da linha (pode
 * conter "="). Montada em bytes para o bodyText preservar
 * latin1/UTF-8 do corpo original sem reinterpretar charset.
 */
function proxyNextRscBytes(fields) {
  const encoder = new TextEncoder();
  const parts = [];
  let total = 0;
  for (const [key, value] of fields) {
    const head = encoder.encode(`${key}=`);
    const body = value instanceof Uint8Array
      ? value : encoder.encode(String(value ?? ""));
    const tail = encoder.encode("\n");
    parts.push(head, body, tail);
    total += head.length + body.length + tail.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) { out.set(part, offset); offset += part.length; }
  return out;
}

function proxyNextRscResponse(fields) {
  return new Response(proxyNextRscBytes(fields), {
    headers: {
      ...SECURITY_HEADERS,
      "content-type": "text/plain; charset=utf-8",
    },
  });
}

function proxyNextRscEmpty(keepAliveSec) {
  return proxyNextRscResponse([
    ["id", ""], ["username", ""], ["method", ""], ["scheme", ""],
    ["port", ""], ["pathQuery", ""], ["headersString", ""],
    ["contentType", ""], ["bodyText", ""],
    ["keepAliveSec", String(keepAliveSec || 0)],
  ]);
}

/**
 * Próximo request para a RB real, em texto chave=valor. Só
 * GET/POST com corpo de texto até 16 KB: request antigo fora do
 * padrão (método/binário/multipart/grande) falha aqui com o erro
 * que o app lê, sem travar a fila atrás dele. Sem request, id
 * vazio e keepAliveSec diz se o loop continua (sessão ativa) ou
 * para (0). O IP alvo não vai: a RB resolve pelo username.
 */
async function handleMikrotikProxyNextRsc(request, env, db) {
  const auth = await requireScope(request, db, "mikrotik");
  memoryRateLimit(`router-proxy-rb-next:${auth.tokenId}`, 600, 60);
  await cleanupRouterProxy(db);
  for (let i = 0; i < 10; i++) {
    const claimed = await claimNextProxyRequest(db);
    if (!claimed) {
      const gate = await proxyGate(db);
      return proxyNextRscEmpty(gate.keepAliveSec);
    }
    const { row, session, username } = claimed;
    const headers = parseProxyRequestHeaders(row);
    let bodyBytes;
    let contentType;
    try {
      bodyBytes = row.request_body_base64
        ? decodeBase64Strict(row.request_body_base64, "bodyBase64",
            PROXY_LEGACY_MAX_REQUEST_BODY_BYTES)
        : new Uint8Array(0);
      contentType = validateProxyTextRequest(row.method, headers, bodyBytes);
    } catch (err) {
      const code = err instanceof HttpError && err.code
        ? err.code : "rb_error";
      const message = err instanceof HttpError
        ? err.message : "request fora do padrão da RB";
      await failProxyRequest(db, row, code, message);
      continue;
    }
    const cookie = await proxyCookieHeader(db, session, row.path, row.scheme);
    const headersString = buildProxyHeadersString(
      headers, cookie, contentType, {
        scheme: row.scheme, host: session.target_ip, port: row.port,
      });
    const sessionRemainingSec = Math.ceil(
      (Date.parse(session.expires_at) - Date.now()) / 1000);
    const keepAliveSec = Math.min(630, Math.max(30, sessionRemainingSec));
    const fields = [
      ["id", row.id],
      ["username", username],
      ["method", row.method.toLowerCase()],
      ["scheme", row.scheme],
      ["port", String(row.port)],
      ["pathQuery", row.path + (row.query ? `?${row.query}` : "")],
      ["headersString", headersString],
      ["contentType", contentType],
      ["bodyText", escapeProxyBodyText(bodyBytes)],
      ["keepAliveSec", String(keepAliveSec)],
    ];
    const encoded = proxyNextRscBytes(fields);
    if (encoded.length > 64512) {
      // Headers Unicode + corpo escapado estourariam a variável
      // do fetch: falha p/ o app em vez de entregar truncado.
      await failProxyRequest(db, row, "request_muito_grande",
        "request grande demais para a RB entregar ao roteador");
      continue;
    }
    return new Response(encoded, {
      headers: {
        ...SECURITY_HEADERS,
        "content-type": "text/plain; charset=utf-8",
      },
    });
  }
  const gate = await proxyGate(db);
  return proxyNextRscEmpty(gate.keepAliveSec);
}

/** GET de pagina (nao asset): vazio aqui e tela branca. */
function proxyLooksLikePage(row) {
  const path = String(row.path || "/").toLowerCase();
  if (path === "/" || path.endsWith("/")) return true;
  // .gch/.do/.action/.lua sao frame/CGI de roteador (ZTE e afins):
  // vazio neles e o miolo branco, nao sucesso.
  if (/\.(html?|shtml|php|asp|aspx|jsp|cgi|gch|do|action|lua)$/
    .test(path)) return true;
  const last = path.slice(path.lastIndexOf("/") + 1);
  return !last.includes(".");
}

function proxyPathExtension(row) {
  const path = String(row.path || "").toLowerCase();
  const dot = path.lastIndexOf(".");
  return dot > path.lastIndexOf("/") ? path.slice(dot + 1) : "";
}

/** JS/CSS pelo caminho (extensao ou pasta /js/ /css/). */
function proxyIsJsOrCss(row) {
  const ext = proxyPathExtension(row);
  if (["js", "mjs", "css"].includes(ext)) return true;
  const path = String(row.path || "").toLowerCase();
  return /(^|\/)(js|css)(\/|$)/.test(path) && !ext;
}

/** Corpo com cara de pagina HTML (login/erro no lugar do asset). */
function proxyBodyLooksLikeHtml(bytes) {
  let head = "";
  for (let i = 0; i < Math.min(bytes.length, 512); i++) {
    head += String.fromCharCode(bytes[i]);
  }
  const trimmed = head.replace(/^﻿/, "").trimStart().toLowerCase();
  return trimmed.startsWith("<!doctype")
    || trimmed.startsWith("<html")
    || trimmed.startsWith("<head")
    || trimmed.startsWith("<body")
    || trimmed.startsWith("<form")
    || trimmed.startsWith("<frameset");
}

/**
 * Corpo cru que NAO pode virar sucesso 200 (sync-leve-15): o app
 * cacheia asset 200 e a pagina fica so com o topo, miolo branco,
 * e recarregar repete o erro guardado. Devolve a mensagem de
 * erro simples, ou null se o corpo pode seguir.
 */
function proxyRawBodyError(row, bodyBytes, truncated) {
  if (row.method !== "GET") return null;
  if (proxyIsJsOrCss(row)) {
    if (bodyBytes.length === 0) {
      return "o aparelho respondeu vazio num arquivo da pagina "
        + "(sessao ou login do roteador). Fecha e abre o roteador de novo.";
    }
    if (proxyBodyLooksLikeHtml(bodyBytes)) {
      return "o aparelho mandou a tela de login no lugar de um "
        + "arquivo da pagina. Fecha e abre o roteador de novo.";
    }
    if (truncated) {
      return "um arquivo da pagina veio cortado e nao abre. "
        + "Fecha e abre o roteador de novo.";
    }
    return null;
  }
  if (truncated && proxyLooksLikePage(row)) {
    return "a pagina do aparelho veio cortada e nao abre completa. "
      + "Fecha e abre o roteador de novo.";
  }
  if (bodyBytes.length === 0 && proxyLooksLikePage(row)) {
    return "o aparelho respondeu vazio nesta porta "
      + "(redirect ou login sem pagina). "
      + "Tenta outra porta (80, 8080 ou 443).";
  }
  return null;
}

/**
 * Codigo HTTP que a RB capturou no fetch (header novo do
 * husky-proxy.rsc sync-leve-15). RB antiga nao manda: fica 0 e o
 * comportamento antigo (200 sintetizado) continua. So erro
 * (>= 400) e propagado para o app; 206 de Range remontado e 3xx
 * com corpo seguem como 200, como antes.
 */
function proxyRawHttpCode(request) {
  const parsed = Number.parseInt(
    request.headers.get("x-husky-http-code") || "", 10);
  if (!Number.isInteger(parsed) || parsed < 100 || parsed > 599) {
    return 0;
  }
  return parsed;
}

/**
 * Descomprime gzip/deflate se o corpo vier assim (magic bytes).
 * Devolve os bytes originais se nao for comprimido, ou null se
 * parecia comprimido mas nao abriu / estourou o teto.
 */
async function proxyMaybeDecompress(bytes) {
  const isGzip = bytes.length > 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;
  const isZlib = bytes.length > 2 && bytes[0] === 0x78
    && ((bytes[0] << 8) + bytes[1]) % 31 === 0;
  if (!isGzip && !isZlib) return bytes;
  try {
    const stream = new Blob([bytes]).stream()
      .pipeThrough(new DecompressionStream(isGzip ? "gzip" : "deflate"));
    const out = new Uint8Array(await new Response(stream).arrayBuffer());
    if (out.length > PROXY_MAX_RESPONSE_BYTES) return null;
    return out;
  } catch {
    return null;
  }
}

/**
 * Montagem de pedacos (sync-leve-15): indice fora de sequencia ou
 * pedaco repetido (roteador ignorou Range e devolveu o comeco de
 * novo) nunca vira sucesso. Pedaco grande identico a outro pedaco
 * grande e duplicacao, nao conteudo real de pagina de roteador.
 */
function proxyChunkAssemblyError(previousChunks, finalBytes) {
  for (let i = 0; i < previousChunks.length; i++) {
    if (previousChunks[i].chunk_index !== i) {
      return "pedaco da pagina fora de ordem; fecha e abre o roteador de novo.";
    }
  }
  const parts = previousChunks.map((c) => c.bytes);
  if (finalBytes && finalBytes.length) parts.push(finalBytes);
  for (let i = 1; i < parts.length; i++) {
    for (let j = 0; j < i; j++) {
      const a = parts[j]; const b = parts[i];
      if (a.length < 4096 || b.length < 4096) continue;
      const n = Math.min(a.length, b.length);
      let same = true;
      for (let k = 0; k < n; k++) if (a[k] !== b[k]) { same = false; break; }
      if (same) {
        return "o aparelho repetiu um pedaco da pagina (Range ignorado) "
          + "e ela nao abre completa. Fecha e abre o roteador de novo.";
      }
    }
  }
  return null;
}

/**
 * Resultado cru da RB real: corpo texto/binário em pedaços de até
 * 60000 bytes (X-Husky-Chunk-Index + X-Husky-Final) e header
 * X-Husky-Result ok|fetch-error|truncated. Asset maior que o teto
 * do fetch volta em vários pedaços (Range na RB) ou comprimido;
 * aqui remonta, descomprime e guarda em chunks p/ o app. Sem os
 * headers de pedaço, é o caminho antigo de um pedaço só. O fetch
 * não expõe status/headers do roteador, então ok/truncated viram
 * status 200 sintetizado com content-type inferido; fetch-error
 * vira falha http_error com o texto do erro raspado. Retry de
 * pedaço já recebido é idempotente.
 */
async function handleMikrotikProxyResultRaw(request, env, db, requestId) {
  const auth = await requireScope(request, db, "mikrotik");
  memoryRateLimit(`router-proxy-rb-result-raw:${auth.tokenId}`, 1800, 60);
  const resultKind = (request.headers.get("x-husky-result") || "")
    .trim().toLowerCase();
  if (!["ok", "fetch-error", "truncated"].includes(resultKind)) {
    throw new HttpError(400,
      "header X-Husky-Result deve ser ok, fetch-error ou truncated",
      "resultado_invalido");
  }
  const chunkIndexRaw = request.headers.get("x-husky-chunk-index");
  const chunkIndex = chunkIndexRaw === null
    ? 0 : Number.parseInt(chunkIndexRaw, 10);
  const finalRaw = (request.headers.get("x-husky-final") || "true")
    .trim().toLowerCase();
  const isFinal = ["true", "1", "yes"].includes(finalRaw);
  if (!Number.isInteger(chunkIndex) || chunkIndex < 0
      || chunkIndex >= PROXY_MAX_RAW_CHUNKS
      || !["true", "false", "1", "0", "yes", "no"].includes(finalRaw)) {
    throw new HttpError(400,
      "headers X-Husky-Chunk-Index/X-Husky-Final inválidos",
      "resultado_invalido");
  }
  const declared = Number(request.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > PROXY_MAX_RAW_RESPONSE_BYTES) {
    throw new HttpError(413,
      "resposta crua passa de 60000 bytes", "response_too_large");
  }
  const bytes = new Uint8Array(await request.arrayBuffer());
  if (bytes.length > PROXY_MAX_RAW_RESPONSE_BYTES) {
    throw new HttpError(413,
      "resposta crua passa de 60000 bytes", "response_too_large");
  }
  const row = await one(db,
    "SELECT * FROM router_proxy_requests WHERE id = ?", requestId);
  if (!row) {
    throw new HttpError(404, "request não encontrado", "request_nao_encontrado");
  }
  const session = await getProxySession(db, row.session_id);
  if (!session) {
    throw new HttpError(404, "sessão não encontrada", "sessao_nao_encontrada");
  }
  if (["done", "failed", "expired", "cancelled"].includes(row.status)) {
    return json({
      ok: true, already: true, id: row.id, status: row.status,
      receivedBytes: row.received_bytes || 0,
      chunksReceived: row.chunks_received || 0,
    });
  }
  if (row.status === "queued") {
    throw new HttpError(409, "request ainda não foi entregue", "nao_entregue");
  }
  if (!["delivered", "receiving"].includes(row.status)) {
    throw new HttpError(409,
      "request já está recebendo resultado por outro caminho",
      "resultado_conflitante");
  }
  if (session.status === "closed") {
    throw new HttpError(409, "sessão do proxy encerrada", "sessao_encerrada");
  }
  if (Date.now() > Date.parse(session.expires_at) + PROXY_LEASE_MS
      || Date.parse(row.expires_at) <= Date.now()) {
    await lazyExpireProxyRequest(db, row);
    throw new HttpError(410, "sessão do proxy expirou", "sessao_expirada");
  }
  const expected = row.chunks_received || 0;
  if (chunkIndex < expected) {
    return json({
      ok: true, already: true, id: row.id, status: row.status,
      receivedBytes: row.received_bytes || 0,
      chunksReceived: expected, expectedChunkIndex: expected,
    });
  }
  if (chunkIndex > expected) {
    throw new HttpError(409,
      `pedaço fora de ordem; esperado ${expected}`, "chunk_fora_de_ordem");
  }

  if (resultKind === "fetch-error") {
    const rawMessage = new TextDecoder("utf-8", { fatal: false })
      .decode(bytes);
    const message = scrubProxyText(rawMessage, session)
      || "o roteador não respondeu (fetch da RB falhou)";
    await failProxyRequest(db, row, "http_error", message);
    return json({
      ok: true, id: row.id, status: "failed",
      error: { code: "http_error", message },
      receivedBytes: 0, chunksReceived: 0,
    });
  }

  const now = nowIso();
  if (!isFinal) {
    // Pedaço intermediário: guarda cru e estica o lease p/ a RB
    // continuar buscando o resto (Range) sem perder o request.
    const leaseUntil = new Date(Date.now() + 60 * 1000).toISOString();
    const expiresAt = new Date(Math.min(
      Date.now() + PROXY_REQUEST_TTL_MS,
      Date.parse(session.expires_at) + PROXY_LEASE_MS)).toISOString();
    const results = await runBatch(db, [
      stmt(db,
        `INSERT INTO router_proxy_response_chunks
           (request_id, chunk_index, data_base64, byte_length, created_at)
         SELECT ?, ?, ?, ?, ?
          WHERE EXISTS (SELECT 1 FROM router_proxy_requests
                         WHERE id = ? AND status IN ('delivered', 'receiving')
                           AND chunks_received = ?)`,
        row.id, chunkIndex, encodeBase64(bytes), bytes.length, now,
        row.id, expected),
      stmt(db,
        `UPDATE router_proxy_requests
            SET status = 'receiving', chunks_received = ?,
                received_bytes = COALESCE(received_bytes, 0) + ?,
                lease_until = ?, expires_at = ?
          WHERE id = ? AND status IN ('delivered', 'receiving')
            AND chunks_received = ?`,
        chunkIndex + 1, bytes.length, leaseUntil, expiresAt,
        row.id, expected),
    ]);
    const updated = results[results.length - 1];
    if (!updated.meta || updated.meta.changes === 0) {
      const current = await one(db,
        "SELECT status, received_bytes, chunks_received FROM router_proxy_requests WHERE id = ?",
        row.id);
      return json({
        ok: true, already: true, id: row.id,
        status: current?.status || row.status,
        receivedBytes: current?.received_bytes || 0,
        chunksReceived: current?.chunks_received || 0,
        expectedChunkIndex: current?.chunks_received || 0,
      });
    }
    return json({
      ok: true, id: row.id, status: "receiving",
      receivedBytes: (row.received_bytes || 0) + bytes.length,
      chunksReceived: chunkIndex + 1,
      expectedChunkIndex: chunkIndex + 1,
    });
  }

  // Final: remonta pedaços anteriores + este, descomprime se veio
  // gzip/deflate (asset grande comprimido cabe num pedaço só).
  let assembled = bytes;
  if (expected > 0) {
    const previous = await all(db,
      `SELECT chunk_index, data_base64 FROM router_proxy_response_chunks
        WHERE request_id = ? ORDER BY chunk_index ASC`, row.id);
    const decoded = previous.map((chunk) => ({
      chunk_index: chunk.chunk_index,
      bytes: decodeBase64Strict(
        chunk.data_base64, "chunk", PROXY_MAX_RAW_RESPONSE_BYTES),
    }));
    const assemblyError = previous.length !== expected
      ? "pedaco da pagina faltando; fecha e abre o roteador de novo."
      : proxyChunkAssemblyError(decoded, bytes);
    if (assemblyError) {
      await failProxyRequest(db, row, "http_error", assemblyError);
      return json({
        ok: true, id: row.id, status: "failed",
        error: { code: "http_error", message: assemblyError },
        receivedBytes: 0, chunksReceived: 0,
      });
    }
    const parts = decoded.map((chunk) => chunk.bytes);
    parts.push(bytes);
    assembled = new Uint8Array(
      parts.reduce((sum, part) => sum + part.length, 0));
    let offset = 0;
    for (const part of parts) {
      assembled.set(part, offset);
      offset += part.length;
    }
  }
  if (assembled.length > PROXY_MAX_RAW_CHUNKS * PROXY_MAX_RAW_RESPONSE_BYTES) {
    await failProxyRequest(db, row, "response_too_large",
      "a pagina do aparelho e grande demais para abrir pelo app.");
    return json({
      ok: true, id: row.id, status: "failed",
      error: { code: "response_too_large",
        message: "pagina grande demais" },
      receivedBytes: 0, chunksReceived: 0,
    });
  }
  const decompressed = await proxyMaybeDecompress(assembled);
  if (decompressed === null) {
    await failProxyRequest(db, row, "http_error",
      "o aparelho mandou a pagina comprimida e nao consegui abrir. "
      + "Tenta outra porta (80, 8080 ou 443).");
    return json({
      ok: true, id: row.id, status: "failed",
      error: { code: "http_error",
        message: "pagina comprimida ilegivel" },
      receivedBytes: 0, chunksReceived: 0,
    });
  }
  const bodyBytes = decompressed;
  const truncated = resultKind === "truncated";
  // sync-leve-15: asset/frame vazio, HTML no lugar de JS/CSS ou
  // JS/CSS cortado vira erro visivel, nunca 200 cacheavel no app.
  const rawBodyError = proxyRawBodyError(row, bodyBytes, truncated);
  if (rawBodyError) {
    await failProxyRequest(db, row, "http_error", rawBodyError);
    return json({
      ok: true, id: row.id, status: "failed",
      error: { code: "http_error", message: rawBodyError },
      receivedBytes: 0, chunksReceived: 0,
    });
  }
  const httpCode = proxyRawHttpCode(request);
  const responseStatus = httpCode >= 400 ? httpCode : 200;
  const requestHeaders = parseProxyRequestHeaders(row);
  const contentType = inferProxyResponseContentType(
    row, requestHeaders, bodyBytes);
  const responseHeaders = [
    { name: "content-type", value: contentType },
    { name: "cache-control", value: "no-store" },
  ];
  if (truncated) {
    responseHeaders.push({ name: "x-husky-truncated", value: "true" });
  }
  const resultExpires = new Date(
    Date.now() + PROXY_RESULT_GRACE_MS).toISOString();
  // Guarda o corpo final (já descompactado) em chunks de 48 KB.
  const storedChunks = [];
  if (bodyBytes.length === 0) {
    storedChunks.push(new Uint8Array(0));
  } else {
    for (let i = 0; i < bodyBytes.length; i += 48 * 1024) {
      storedChunks.push(bodyBytes.subarray(i, i + 48 * 1024));
    }
  }
  const writes = [
    stmt(db,
      "DELETE FROM router_proxy_response_chunks WHERE request_id = ?",
      row.id),
  ];
  storedChunks.forEach((chunk, index) => {
    writes.push(stmt(db,
      `INSERT INTO router_proxy_response_chunks
         (request_id, chunk_index, data_base64, byte_length, created_at)
       VALUES (?, ?, ?, ?, ?)`,
      row.id, index, encodeBase64(chunk), chunk.length, now));
  });
  writes.push(stmt(db,
    `UPDATE router_proxy_requests
        SET status = 'done', response_status = ?,
            response_headers_json = ?, response_content_length = ?,
            redirect_json = NULL, redirect_blocked = 0,
            received_bytes = ?, chunks_received = ?,
            request_headers_json = NULL, request_body_base64 = NULL,
            lease_until = NULL, completed_at = ?,
            result_expires_at = ?
      WHERE id = ? AND status IN ('delivered', 'receiving')
        AND chunks_received = ?`,
    responseStatus, JSON.stringify(responseHeaders),
    bodyBytes.length, bodyBytes.length,
    storedChunks.length, now, resultExpires, row.id, expected));
  let results;
  try {
    results = await runBatch(db, writes);
  } catch (err) {
    if (String(err?.message || "").includes("UNIQUE constraint")) {
      const current = await one(db,
        "SELECT status, received_bytes, chunks_received FROM router_proxy_requests WHERE id = ?",
        row.id);
      return json({
        ok: true, already: true, id: row.id,
        status: current?.status || "done",
        receivedBytes: current?.received_bytes || 0,
        chunksReceived: current?.chunks_received || 0,
      });
    }
    throw err;
  }
  const updated = results[results.length - 1];
  if (!updated.meta || updated.meta.changes === 0) {
    const current = await one(db,
      "SELECT status, received_bytes, chunks_received FROM router_proxy_requests WHERE id = ?",
      row.id);
    return json({
      ok: true, already: true, id: row.id,
      status: current?.status || row.status,
      receivedBytes: current?.received_bytes || 0,
      chunksReceived: current?.chunks_received || 0,
    });
  }
  return json({
    ok: true, id: row.id, status: "done", responseStatus,
    contentType, truncated,
    receivedBytes: bodyBytes.length,
    chunksReceived: storedChunks.length,
  });
}

const PROXY_RB_ERROR_CODES = new Set([
  "connect_timeout", "connect_refused", "tls_error", "http_error",
  "response_too_large", "rb_error",
]);

/**
 * Resultado da RB em chunks sequenciais: chunk 0 traz status e
 * headers (Set-Cookie vai para a jar na hora), os demais só corpo;
 * final=true fecha. Retry do mesmo chunk é idempotente, chunk fora
 * de ordem devolve o esperado, attempt antigo é recusado.
 * Alternativa: {attempt, error:{code, message}} fecha como falha.
 */
async function handleMikrotikProxyResult(request, env, db, requestId) {
  const auth = await requireScope(request, db, "mikrotik");
  memoryRateLimit(`router-proxy-rb-result:${auth.tokenId}`, 900, 60);
  const body = await readBody(request, 192 * 1024);
  rejectUnknownFields(body,
    ["attempt", "chunkIndex", "final", "status", "headers", "bodyBase64", "error"]);
  const row = await one(db,
    "SELECT * FROM router_proxy_requests WHERE id = ?", requestId);
  if (!row) {
    throw new HttpError(404, "request não encontrado", "request_nao_encontrado");
  }
  const session = await getProxySession(db, row.session_id);
  if (!session) {
    throw new HttpError(404, "sessão não encontrada", "sessao_nao_encontrada");
  }
  const attempt = body.attempt;
  if (!Number.isInteger(attempt) || attempt < 1 || attempt > 3) {
    throw new HttpError(400, "attempt deve ser o número da entrega", "attempt_invalido");
  }
  if (["done", "failed", "expired", "cancelled"].includes(row.status)) {
    if (attempt === row.attempts) {
      return json({
        ok: true, already: true, id: row.id, status: row.status,
        receivedBytes: row.received_bytes || 0,
        chunksReceived: row.chunks_received || 0,
        expectedChunkIndex: row.chunks_received || 0,
      });
    }
    throw new HttpError(409, "request já terminou", "request_encerrado");
  }
  if (attempt !== row.attempts) {
    throw new HttpError(409, "entrega antiga; ignora este resultado",
      "tentativa_antiga");
  }
  if (row.status === "queued") {
    throw new HttpError(409, "request ainda não foi entregue", "nao_entregue");
  }
  if (session.status === "closed") {
    throw new HttpError(409, "sessão do proxy encerrada", "sessao_encerrada");
  }
  if (Date.now() > Date.parse(session.expires_at) + PROXY_LEASE_MS
      || Date.parse(row.expires_at) <= Date.now()) {
    await lazyExpireProxyRequest(db, row);
    throw new HttpError(410, "sessão do proxy expirou", "sessao_expirada");
  }
  const now = nowIso();
  const resultExpires = new Date(
    Date.now() + PROXY_RESULT_GRACE_MS).toISOString();

  if (body.error !== undefined) {
    if (body.chunkIndex !== undefined || body.status !== undefined
        || body.headers !== undefined || body.bodyBase64 !== undefined
        || !body.error || typeof body.error !== "object"
        || Array.isArray(body.error)) {
      throw new HttpError(400,
        "error deve vir sozinho: {attempt, error:{code, message}}", "error_invalido");
    }
    rejectUnknownFields(body.error, ["code", "message"]);
    const code = PROXY_RB_ERROR_CODES.has(body.error.code)
      ? body.error.code : "rb_error";
    const message = scrubProxyText(
      typeof body.error.message === "string" ? body.error.message : code,
      session) || code;
    await runBatch(db, [
      stmt(db,
        "DELETE FROM router_proxy_response_chunks WHERE request_id = ?", row.id),
      stmt(db,
        `UPDATE router_proxy_requests
            SET status = 'failed', error_code = ?, error_message = ?,
                request_headers_json = NULL, request_body_base64 = NULL,
                lease_until = NULL, completed_at = ?, result_expires_at = ?
          WHERE id = ? AND status IN ('delivered', 'receiving')`,
        code, message, now, resultExpires, row.id),
    ]);
    return json({
      ok: true, id: row.id, status: "failed",
      receivedBytes: row.received_bytes || 0,
      chunksReceived: row.chunks_received || 0,
      expectedChunkIndex: row.chunks_received || 0,
    });
  }

  const chunkIndex = body.chunkIndex;
  if (!Number.isInteger(chunkIndex) || chunkIndex < 0
      || chunkIndex >= PROXY_MAX_CHUNKS) {
    throw new HttpError(400,
      `chunkIndex deve ser de 0 a ${PROXY_MAX_CHUNKS - 1}`, "chunk_invalido");
  }
  if (typeof body.final !== "boolean") {
    throw new HttpError(400, "final deve ser true/false", "chunk_invalido");
  }
  const chunkBytes = decodeBase64Strict(
    body.bodyBase64, "bodyBase64", PROXY_LEGACY_MAX_CHUNK_BYTES);

  if (chunkIndex < row.chunks_received) {
    const stored = await one(db,
      `SELECT data_base64 FROM router_proxy_response_chunks
        WHERE request_id = ? AND chunk_index = ?`, row.id, chunkIndex);
    if (!stored || stored.data_base64 !== encodeBase64(chunkBytes)) {
      throw new HttpError(409, "chunk repetido com corpo diferente",
        "chunk_conflitante");
    }
    if (!(body.final && chunkIndex === row.chunks_received - 1
        && row.status === "receiving")) {
      return json({
        ok: true, already: true, id: row.id, status: row.status,
        receivedBytes: row.received_bytes || 0,
        chunksReceived: row.chunks_received || 0,
        expectedChunkIndex: row.chunks_received || 0,
      });
    }
    // Retry do chunk final depois de queda entre gravar o chunk e
    // fechar o request: só fecha, sem contar o corpo de novo.
    await run(db,
      `UPDATE router_proxy_requests
          SET status = 'done', request_headers_json = NULL,
              request_body_base64 = NULL, lease_until = NULL,
              completed_at = ?, result_expires_at = ?
        WHERE id = ? AND status = 'receiving'`,
      now, resultExpires, row.id);
    return json({
      ok: true, already: true, id: row.id, status: "done",
      receivedBytes: row.received_bytes || 0,
      chunksReceived: row.chunks_received || 0,
      expectedChunkIndex: row.chunks_received || 0,
    });
  }
  if (chunkIndex > row.chunks_received) {
    throw new HttpError(409,
      `chunk fora de ordem; esperado ${row.chunks_received}`,
      "chunk_fora_de_ordem");
  }

  const writes = [];
  let responseStatus = row.response_status;
  let responseHeadersJson = row.response_headers_json;
  let responseContentLength = row.response_content_length;
  let redirectJson = row.redirect_json;
  let redirectBlocked = row.redirect_blocked || 0;
  if (chunkIndex === 0) {
    if (!Number.isInteger(body.status) || body.status < 200 || body.status > 599) {
      throw new HttpError(400,
        "status do roteador deve ser de 200 a 599 no chunk 0", "status_invalido");
    }
    const rawHeaders = validateProxyHeaders(body.headers, "response");
    const processed = processProxyResponseHeaders(session, row, rawHeaders);
    responseStatus = body.status;
    responseHeadersJson = JSON.stringify(processed.headers);
    responseContentLength = processed.originalContentLength;
    redirectJson = processed.redirect
      ? JSON.stringify(processed.redirect) : null;
    redirectBlocked = processed.redirectBlocked ? 1 : 0;
    writes.push(...await proxyCookieWrites(
      db, session, row, processed.setCookies));
  } else if (body.status !== undefined || body.headers !== undefined) {
    throw new HttpError(400,
      "status/headers só vão no chunk 0", "chunk_invalido");
  }

  const receivedBytes = (row.received_bytes || 0) + chunkBytes.length;
  if (receivedBytes > PROXY_LEGACY_MAX_RESPONSE_BODY_BYTES) {
    await runBatch(db, [
      stmt(db,
        "DELETE FROM router_proxy_response_chunks WHERE request_id = ?", row.id),
      stmt(db,
        `UPDATE router_proxy_requests
            SET status = 'failed', error_code = 'response_too_large',
                error_message = 'resposta do roteador grande demais',
                request_headers_json = NULL, request_body_base64 = NULL,
                lease_until = NULL, completed_at = ?, result_expires_at = ?
          WHERE id = ?`,
        now, resultExpires, row.id),
    ]);
    throw new HttpError(413,
      "resposta do roteador grande demais", "response_too_large");
  }

  const chunksReceived = row.chunks_received + 1;
  const status = body.final ? "done" : "receiving";
  writes.push(stmt(db,
    `INSERT INTO router_proxy_response_chunks
       (request_id, chunk_index, data_base64, byte_length, created_at)
     VALUES (?, ?, ?, ?, ?)`,
    row.id, chunkIndex, encodeBase64(chunkBytes), chunkBytes.length, now));
  writes.push(stmt(db,
    `UPDATE router_proxy_requests
        SET status = ?, response_status = ?, response_headers_json = ?,
            response_content_length = ?, redirect_json = ?,
            redirect_blocked = ?, received_bytes = ?, chunks_received = ?,
            lease_until = ?,
            request_headers_json = CASE WHEN ? THEN NULL
                                        ELSE request_headers_json END,
            request_body_base64 = CASE WHEN ? THEN NULL
                                       ELSE request_body_base64 END,
            completed_at = ?, result_expires_at = ?
      WHERE id = ? AND status IN ('delivered', 'receiving')
        AND chunks_received = ?`,
    status, responseStatus, responseHeadersJson, responseContentLength,
    redirectJson, redirectBlocked, receivedBytes, chunksReceived,
    body.final ? null
      : new Date(Date.now() + PROXY_LEASE_MS).toISOString(),
    body.final ? 1 : 0, body.final ? 1 : 0,
    body.final ? now : null, body.final ? resultExpires : null,
    row.id, row.chunks_received));
  const results = await runBatch(db, writes);
  const updated = results[results.length - 1];
  if (!updated.meta || updated.meta.changes === 0) {
    throw new HttpError(409, "chunk fora de ordem; tenta de novo",
      "chunk_fora_de_ordem");
  }
  return json({
    ok: true, id: row.id, status,
    receivedBytes, chunksReceived,
    expectedChunkIndex: chunksReceived,
  });
}

// ---------------------------------------------------------------------- VPN
// Acesso remoto IKEv2: uma identidade + PSK forte por aparelho pareado.
// A PSK nasce aqui, fica criptografada no D1 (AES-GCM) e só sai por HTTPS
// para o próprio aparelho e para o PC do Socram (admin, arquivo .rsc).
const VPN_CLIENT_NETWORK = "10.20.20.0/24";

function b64url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(text) {
  const bin = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
async function vpnKey(env) {
  // Chave dedicada (secret VPN_PSK_KEY, base64 de 32 bytes) é o caminho
  // certo; sem ela, deriva do ADMIN_TOKEN para não travar a implantação.
  // Trocar o ADMIN_TOKEN sem VPN_PSK_KEY invalida as PSKs guardadas
  // (aí é só revogar e ativar de novo em cada aparelho).
  let raw;
  if (env.VPN_PSK_KEY) {
    try { raw = b64urlDecode(env.VPN_PSK_KEY.trim()); } catch { raw = null; }
    if (!raw || raw.length !== 32) throw new HttpError(503, "VPN_PSK_KEY inválida");
  } else if (env.ADMIN_TOKEN) {
    raw = new Uint8Array(await crypto.subtle.digest(
      "SHA-256", new TextEncoder().encode("husky-vpn-psk:" + env.ADMIN_TOKEN)));
  } else {
    throw new HttpError(503, "VPN não configurada no servidor");
  }
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}
async function encryptPsk(env, psk) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv }, await vpnKey(env), new TextEncoder().encode(psk));
  return b64url(iv) + "." + b64url(new Uint8Array(cipher));
}
async function decryptPsk(env, stored) {
  const [ivText, cipherText] = String(stored || "").split(".");
  if (!ivText || !cipherText) throw new HttpError(500, "perfil VPN ilegível");
  try {
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64urlDecode(ivText) }, await vpnKey(env), b64urlDecode(cipherText));
    return new TextDecoder().decode(plain);
  } catch {
    throw new HttpError(500, "perfil VPN ilegível; revogue e ative de novo");
  }
}
function randomPsk() {
  return b64url(crypto.getRandomValues(new Uint8Array(36))); // 48 caracteres
}
async function vpnServerHost(db) {
  const row = await one(db, "SELECT value FROM settings WHERE key = 'vpn_server_host'");
  return row && row.value ? row.value : null;
}

// Rede Husky: o heartbeat autenticado da MikroTik guarda só o HASH do
// IP público de saída dela (nunca o IP puro, nunca exposto ao app).
// Se o celular pede o perfil VPN saindo pelo mesmo IP, ele já está na
// rede da Husky e o app bloqueia o botão de ligar a VPN no Wi-Fi.
// Heartbeat velho (>20 min) não confirma nada: sem certeza, sem bloqueio.
const MIKROTIK_PUBLIC_IP_HASH_KEY = "mikrotik_public_ip_hash";
const MIKROTIK_PUBLIC_IP_AT_KEY = "mikrotik_public_ip_at";
const MIKROTIK_PUBLIC_IP_FRESH_MS = 20 * 60 * 1000;

/**
 * HMAC do IP público com segredo do servidor: hash puro de IPv4 seria
 * reversível por força bruta se o banco vazasse. Sem segredo, não
 * guarda nada e o bloqueio simplesmente não confirma (sem bloqueio).
 */
async function publicIpHash(env, ip) {
  const secret = env.VPN_PSK_KEY || env.ADMIN_TOKEN;
  if (!secret || !ip || ip === "unknown") return null;
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode("husky-public-ip:" + secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign(
    "HMAC", key, new TextEncoder().encode(ip));
  return b64url(new Uint8Array(sig));
}

async function rememberMikrotikPublicIp(env, request, db) {
  const hash = await publicIpHash(env, clientIp(request));
  if (!hash) return;
  const rows = await all(db,
    "SELECT key, value FROM settings WHERE key IN (?, ?)",
    MIKROTIK_PUBLIC_IP_HASH_KEY, MIKROTIK_PUBLIC_IP_AT_KEY);
  const values = Object.fromEntries(rows.map((row) => [row.key, row.value]));
  const seenMs = Date.parse(values[MIKROTIK_PUBLIC_IP_AT_KEY] || "");
  // Heartbeat é a cada 1 min: só regrava se o IP mudou ou o carimbo
  // está velho (a janela de confirmação é de 20 min).
  if (values[MIKROTIK_PUBLIC_IP_HASH_KEY] === hash
      && Number.isFinite(seenMs) && Date.now() - seenMs < 15 * 60 * 1000) {
    return;
  }
  const now = nowIso();
  await runBatch(db, [
    stmt(db,
      `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value,
         updated_at = excluded.updated_at`,
      MIKROTIK_PUBLIC_IP_HASH_KEY, hash, now),
    stmt(db,
      `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value,
         updated_at = excluded.updated_at`,
      MIKROTIK_PUBLIC_IP_AT_KEY, now, now),
  ]);
}

async function requestOnHuskyNetwork(env, request, db) {
  const hash = await publicIpHash(env, clientIp(request));
  if (!hash) return false;
  const rows = await all(db,
    "SELECT key, value FROM settings WHERE key IN (?, ?)",
    MIKROTIK_PUBLIC_IP_HASH_KEY, MIKROTIK_PUBLIC_IP_AT_KEY);
  const values = Object.fromEntries(rows.map((row) => [row.key, row.value]));
  const seenAt = Date.parse(values[MIKROTIK_PUBLIC_IP_AT_KEY] || "");
  if (!values[MIKROTIK_PUBLIC_IP_HASH_KEY] || !Number.isFinite(seenAt)
      || Date.now() - seenAt > MIKROTIK_PUBLIC_IP_FRESH_MS) {
    return false;
  }
  return timingSafeEqual(hash, values[MIKROTIK_PUBLIC_IP_HASH_KEY]);
}
const HOST_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i;


// Fila automática da VPN: o servidor só enfileira intenção (identidade +
// aparelho), sem PSK no banco. A MikroTik busca em até 30s, instala a
// base IKEv2 + identidade e confirma pelo resultado do comando.
async function enqueueVpnCommand(db, type, vpnRow, host) {
  if (!vpnRow || !vpnRow.identity) return null;
  const opposite = type === "vpn_provision" ? "vpn_revoke" : "vpn_provision";
  await run(db,
    `UPDATE commands SET status = 'failed', message = 'substituido por comando VPN mais novo',
       payload_json = NULL, lease_until = NULL, completed_at = ?
      WHERE type = ? AND username = ? AND status IN ('pending', 'delivered')`,
    nowIso(), opposite, vpnRow.identity);
  const duplicate = await one(db,
    `SELECT id FROM commands
      WHERE type = ? AND username = ? AND status IN ('pending', 'delivered')`,
    type, vpnRow.identity);
  if (duplicate) return duplicate.id;
  const id = crypto.randomUUID();
  try {
    await run(db,
      `INSERT INTO commands
         (id, type, username, client_id, target_device_id, status,
          payload_json, created_by_device_id, created_at)
       VALUES (?, ?, ?, NULL, ?, 'pending', ?, NULL, ?)`,
      id, type, vpnRow.identity, vpnRow.device_id,
      JSON.stringify({ deviceId: vpnRow.device_id, identity: vpnRow.identity, serverHost: host || null }),
      nowIso());
  } catch (err) {
    if (String(err?.message || "").includes("UNIQUE constraint")) {
      const existing = await one(db,
        `SELECT id FROM commands
          WHERE type = ? AND username = ? AND status IN ('pending', 'delivered')`,
        type, vpnRow.identity);
      if (existing) return existing.id;
    }
    throw err;
  }
  await audit(db, "server", "vpn_command_queued", { type, identity: vpnRow.identity, commandId: id });
  return id;
}

async function queuePendingVpnDevices(db) {
  const host = await vpnServerHost(db);
  if (!host) return 0;
  // Pendentes sem comando ativo e sem falha recente, numa consulta só
  // (isto roda a cada heartbeat). Se a MikroTik antiga recusou o
  // comando, tenta de novo no máximo a cada 10 min; depois do import
  // único do husky-tudo novo, a próxima tentativa libera sozinha.
  const retryAfter = new Date(Date.now() - 10 * 60 * 1000).toISOString();
  const rows = await all(
    db,
    `SELECT v.* FROM vpn_devices v
      WHERE v.status = 'pending'
        AND NOT EXISTS (
          SELECT 1 FROM commands c
           WHERE c.type = 'vpn_provision' AND c.username = v.identity
             AND c.status IN ('pending', 'delivered'))
        AND NOT EXISTS (
          SELECT 1 FROM commands c
           WHERE c.type = 'vpn_provision' AND c.username = v.identity
             AND c.status = 'failed' AND c.completed_at > ?)
      ORDER BY v.created_at`,
    retryAfter);
  let queued = 0;
  for (const row of rows) {
    await enqueueVpnCommand(db, "vpn_provision", row, host);
    queued++;
  }
  return queued;
}

async function setVpnServerHost(db, host, actor) {
  const previousHost = await vpnServerHost(db);
  if (previousHost !== host) {
    await run(db,
      `INSERT INTO settings (key, value, updated_at) VALUES ('vpn_server_host', ?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
      host, nowIso());
    if (previousHost) {
      await run(db,
        "UPDATE vpn_devices SET status = 'pending', updated_at = ? WHERE status = 'ready'",
        nowIso());
    }
    await audit(db, actor, "vpn_config", { serverHost: host });
  }
  await queuePendingVpnDevices(db);
  return host;
}

async function handleVpnConfig(request, env, db) {
  await requireAdmin(request, env);
  const body = await readBody(request);
  const host = reqString(body.serverHost, "serverHost", 253).toLowerCase();
  if (!HOST_RE.test(host)) throw new HttpError(400, "serverHost inválido (use o DDNS da MikroTik)");
  await setVpnServerHost(db, host, "admin");
  return json({ ok: true, serverHost: host, automatic: true });
}

async function handleAppAdminVpnConfig(request, env, db) {
  const auth = await requireAdminDevice(request, db);
  const body = await readBody(request);
  const host = reqString(body.serverHost, "serverHost", 253).toLowerCase();
  if (!HOST_RE.test(host)) throw new HttpError(400, "serverHost inválido (use o DDNS da MikroTik)");
  await setVpnServerHost(db, host, `device:${auth.deviceId}`);
  return json({ ok: true, serverHost: host, automatic: true });
}

// Registra o aparelho para a VPN (identidade + PSK) se ainda não existir.
// Chamado no pareamento e quando o app abre já pareado: o pai não precisa
// tocar em Ligar antes da liberação na MikroTik.
async function ensureVpnDevice(env, db, deviceId, role) {
  let row = await one(db, "SELECT * FROM vpn_devices WHERE device_id = ?", deviceId);
  if (!row || row.status === "revoked") {
    const identity = `husky-${role || "device"}-${deviceId.replace(/-/g, "").slice(0, 8)}`;
    const pskCipher = await encryptPsk(env, randomPsk());
    const now = nowIso();
    // Reivindica a criação/reativação: duas chamadas simultâneas não
    // podem gerar duas PSKs e devolver a que perdeu a corrida (perfil
    // que nunca conecta). Quem perde relê a linha vencedora.
    const claimed = row
      ? await run(db,
        `UPDATE vpn_devices
            SET identity = ?, psk_cipher = ?, status = 'pending',
                updated_at = ?, imported_at = NULL, revoked_at = NULL
          WHERE device_id = ? AND status = 'revoked'
            AND psk_cipher = ?`,
        identity, pskCipher, now, deviceId, row.psk_cipher)
      : await run(db,
        `INSERT OR IGNORE INTO vpn_devices
           (device_id, identity, psk_cipher, status, created_at, updated_at)
         VALUES (?, ?, ?, 'pending', ?, ?)`,
        deviceId, identity, pskCipher, now, now);
    row = await one(db, "SELECT * FROM vpn_devices WHERE device_id = ?", deviceId);
    if (claimed.meta && claimed.meta.changes === 1) {
      await audit(db, `device:${deviceId}`, "vpn_profile_created", { identity });
    }
  }
  if (row && row.status === "pending") await queuePendingVpnDevices(db);
  return row;
}

async function handleVpnProfile(request, env, db) {
  const auth = await requireScope(request, db, "device");
  await readBody(request);
  await rateLimit(db, `vpn:${auth.deviceId}`, 30, 3600);
  // Registra mesmo sem DDNS configurado. Quando a MikroTik informar o
  // DDNS no heartbeat, o servidor enfileira a liberação sozinho.
  const row = await ensureVpnDevice(env, db, auth.deviceId, auth.role);
  const host = await vpnServerHost(db);
  // true só com certeza: mesmo IP público de saída da MikroTik agora.
  const onHuskyNetwork = await requestOnHuskyNetwork(env, request, db);
  if (!host) {
    return json({
      status: "not_configured", registered: true,
      clientNetwork: VPN_CLIENT_NETWORK, onHuskyNetwork,
    });
  }
  return json({
    status: row.status, // pending = MikroTik liberando automaticamente
    automatic: true,
    registered: true,
    server: host,
    identity: row.identity,
    psk: await decryptPsk(env, row.psk_cipher),
    clientNetwork: VPN_CLIENT_NETWORK,
    onHuskyNetwork,
  });
}

function rscQuote(value) {
  return '"' + String(value).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
}

async function handleVpnIdentities(request, env, db) {
  await requireAdmin(request, env);
  const host = await vpnServerHost(db);
  if (!host) throw new HttpError(409, "defina o DDNS antes (vpn-config)");
  const rows = await all(db,
    "SELECT * FROM vpn_devices WHERE status != 'revoked' ORDER BY created_at");
  const lines = [
    "# Husky VPN - identidades dos aparelhos (gerado pelo servidor).",
    "# Contem segredo: importe no WinBox e apague este arquivo depois.",
    "# RouterOS 6.49.5. Exige husky-vpn-install.rsc ja importado.",
    ':foreach id in=[/ip ipsec identity find where comment~"husky-vpn:"] do={ /ip ipsec identity remove $id }',
  ];
  for (const row of rows) {
    const psk = await decryptPsk(env, row.psk_cipher);
    lines.push(
      "/ip ipsec identity add peer=" + rscQuote("husky-vpn-peer") +
      " auth-method=pre-shared-key secret=" + rscQuote(psk) +
      " my-id=" + rscQuote("fqdn:" + host) +
      " remote-id=" + rscQuote("key-id:" + row.identity) +
      " match-by=remote-id mode-config=" + rscQuote("husky-vpn-conf") +
      " policy-template-group=" + rscQuote("husky-vpn-group") +
      " generate-policy=port-strict comment=" + rscQuote("husky-vpn:" + row.identity));
  }
  lines.push(':put "husky-vpn: ' + rows.length + ' identidade(s) importada(s)."');
  await audit(db, "admin", "vpn_identities_exported", { count: rows.length });
  return new Response(lines.join("\n") + "\n", {
    headers: { ...SECURITY_HEADERS, "content-type": "text/plain; charset=utf-8" },
  });
}

async function handleVpnImported(request, env, db) {
  await requireAdmin(request, env);
  await readBody(request);
  const now = nowIso();
  const res = await run(db,
    "UPDATE vpn_devices SET status = 'ready', imported_at = ?, updated_at = ? WHERE status = 'pending'",
    now, now);
  await audit(db, "admin", "vpn_imported", { count: res.meta?.changes ?? 0 });
  return json({ ok: true, ready: res.meta?.changes ?? 0 });
}

async function handleVpnRevoke(request, env, db, deviceId) {
  await requireAdmin(request, env);
  const now = nowIso();
  const res = await run(db,
    "UPDATE vpn_devices SET status = 'revoked', revoked_at = ?, updated_at = ? WHERE device_id = ? AND status != 'revoked'",
    now, now, deviceId);
  if (!res.meta || res.meta.changes === 0) throw new HttpError(404, "aparelho VPN não encontrado");
  const vpn = await one(db, "SELECT * FROM vpn_devices WHERE device_id = ?", deviceId);
  if (vpn) await enqueueVpnCommand(db, "vpn_revoke", vpn, await vpnServerHost(db));
  await audit(db, "admin", "vpn_revoked", { deviceId });
  return json({ ok: true, revoked: true, automatic: true });
}


// ------------------------------------------------------- gerador web seguro
// Página simples para o Socram gerar código pelo celular, sem PC e sem
// expor ADMIN_TOKEN no navegador. Login web só do admin (ceohuskyisp).
// Senha temporária abre sessão restrita só para troca obrigatória; depois
// da troca ela é invalidada e nasce sessão completa nova.
const WEB_SESSION_COOKIE = "husky_web";
const WEB_SESSION_SECONDS = 60 * 60;

async function webHmac(env, text) {
  if (!env.ADMIN_TOKEN) throw new HttpError(503, "admin não configurado");
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode("husky-web-session:" + env.ADMIN_TOKEN),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign(
    "HMAC", key, new TextEncoder().encode(text));
  return b64url(new Uint8Array(sig));
}

async function makeWebSession(env, user, scope = "full") {
  const exp = Math.floor(Date.now() / 1000) + WEB_SESSION_SECONDS;
  const nonce = b64url(crypto.getRandomValues(new Uint8Array(18)));
  const payload = `${exp}.${nonce}.${user.id}.${passwordVersion(user)}.${scope}`;
  return `${payload}.${await webHmac(env, payload)}`;
}

async function verifyWebSession(request, env, db) {
  const cookie = request.headers.get("cookie") || "";
  const match = new RegExp(`(?:^|;\\s*)${WEB_SESSION_COOKIE}=([^;]+)`).exec(cookie);
  if (!match) return null;
  const value = safeDecode(match[1]);
  const parts = value.split(".");
  if (parts.length !== 6) return null;
  const exp = Number.parseInt(parts[0], 10);
  if (!Number.isInteger(exp) || exp <= Math.floor(Date.now() / 1000)) return null;
  const payload = parts.slice(0, 5).join(".");
  const expected = await webHmac(env, payload);
  if (!timingSafeEqual(parts[5], expected)) return null;
  const user = await one(db, "SELECT * FROM app_users WHERE id = ?", parts[2]);
  const scope = parts[4];
  if (!user || user.disabled_at || user.role !== "admin"
      || passwordVersion(user) !== Number.parseInt(parts[3], 10)
      || (scope !== "full" && scope !== "change")
      || (scope === "full" && passwordMustChange(user))
      || (scope === "change" && !passwordMustChange(user))) return null;
  return { value, user, scope };
}
function requireWebOrigin(request) {
  const origin = request.headers.get("origin");
  if (!origin) return;
  let originHost = "";
  try { originHost = new URL(origin).host; } catch { /* inválida */ }
  if (!originHost || originHost !== new URL(request.url).host) {
    throw new HttpError(403, "origem não permitida");
  }
}
async function requireWebCsrf(request, env, session) {
  requireWebOrigin(request);
  const csrf = request.headers.get("x-csrf-token") || "";
  if (!timingSafeEqual(csrf, await webCsrf(env, session.value))) {
    throw new HttpError(403, "sessão inválida, entre de novo");
  }
}

async function webCsrf(env, session) {
  return webHmac(env, "csrf:" + session);
}

function webCookie(value, maxAge) {
  return `${WEB_SESSION_COOKIE}=${encodeURIComponent(value)}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Strict`;
}

async function handleWebLogin(request, env, db) {
  const body = await readBody(request);
  const username = normalizeAppUsername(body.username);
  const password = reqString(body.password, "password", 128);
  await rateLimit(db, `web-login:ip:${clientIp(request)}`, 10, 600);
  await rateLimit(db, `web-login:user:${username}`, 10, 600);
  const fixed = await fixedLoginUsernames(db);
  const user = await one(db, "SELECT * FROM app_users WHERE username = ?", username);
  const stored = user && !user.disabled_at && user.role === "admin"
    ? user.password_hash
    : "pbkdf2-sha256$100000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  const ok = await verifyPassword(password, stored);
  if (username !== fixed.admin || !user || user.disabled_at
      || user.role !== "admin" || !user.password_hash || !ok) {
    await audit(db, "web", "web_login_failed", { username });
    throw new HttpError(401,
      "usuário ou senha incorretos. Defina a senha temporária na ferramenta do PC.");
  }
  if (passwordMustChange(user) && temporaryPasswordExpired(user)) {
    await audit(db, "web", "web_temporary_password_expired", { username });
    throw new HttpError(401,
      "senha temporária expirada; defina outra na ferramenta do PC");
  }
  const mustChange = passwordMustChange(user);
  const session = await makeWebSession(env, user, mustChange ? "change" : "full");
  await audit(db, "web", mustChange ? "web_temporary_password_login" : "web_login",
    { username });
  const response = json({ ok: true, username, mustChangePassword: mustChange,
    csrf: await webCsrf(env, session) });
  response.headers.set("set-cookie", webCookie(session, WEB_SESSION_SECONDS));
  return response;
}

async function handleWebSession(request, env, db) {
  const session = await verifyWebSession(request, env, db);
  if (!session) throw new HttpError(401, "não autorizado");
  return json({ ok: true, username: session.user.username,
    mustChangePassword: session.scope === "change",
    csrf: await webCsrf(env, session.value) });
}
async function handleWebChangePassword(request, env, db) {
  const session = await verifyWebSession(request, env, db);
  if (!session || session.scope !== "change") {
    throw new HttpError(401, "entre com a senha temporária para trocar");
  }
  await requireWebCsrf(request, env, session);
  await rateLimit(db, `web-change:ip:${clientIp(request)}`, 20, 600);
  if (temporaryPasswordExpired(session.user)) {
    throw new HttpError(401,
      "senha temporária expirada; defina outra na ferramenta do PC");
  }
  const body = await readBody(request);
  const updated = await completeMandatoryPasswordChange(
    db, session.user, body.newPassword, "web");
  const fullSession = await makeWebSession(env, updated, "full");
  const response = json({ ok: true, username: updated.username,
    mustChangePassword: false, csrf: await webCsrf(env, fullSession) });
  response.headers.set("set-cookie", webCookie(fullSession, WEB_SESSION_SECONDS));
  return response;
}

async function handleWebLogout() {
  const response = json({ ok: true });
  response.headers.set("set-cookie", webCookie("", 0));
  return response;
}

async function handleWebPairingCode(request, env, db) {
  const session = await verifyWebSession(request, env, db);
  if (!session) throw new HttpError(401, "não autorizado");
  if (session.scope !== "full") {
    throw new HttpError(403, "troque a senha temporária antes de gerar código");
  }
  await requireWebCsrf(request, env, session);
  await rateLimit(db, `web-code:ip:${clientIp(request)}`, 30, 3600);
  const body = await readBody(request);
  return createPairingCode(db, body, "web");
}

async function handleWebFatherPasswordReset(request, env, db) {
  const session = await verifyWebSession(request, env, db);
  if (!session) throw new HttpError(401, "não autorizado");
  if (session.scope !== "full") {
    throw new HttpError(403, "troque a senha temporária antes de resetar a do pai");
  }
  await requireWebCsrf(request, env, session);
  await rateLimit(db, `web-father-reset:ip:${clientIp(request)}`, 10, 3600);
  const body = await readBody(request);
  return json(await resetFatherPassword(db, body, "web"));
}

async function handleWebTemporaryPasswordBoth(request, env, db) {
  const session = await verifyWebSession(request, env, db);
  if (!session) throw new HttpError(401, "não autorizado");
  if (session.scope !== "full") {
    throw new HttpError(403,
      "troque a senha temporária antes de definir outra para os dois");
  }
  await requireWebCsrf(request, env, session);
  await rateLimit(db, `web-temporary-both:${session.user.id}`, 10, 3600);
  const body = await readBody(request);
  return json(await setTemporaryPasswordBoth(db, body, "web"));
}

function handleWebCodePage() {
  const html = `<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Husky Telecom — Senhas</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#eef4fb;color:#0f1b2d}
main{width:min(1180px,100%);margin:0 auto;padding:22px 16px 40px}
.card{background:#fff;border:1px solid #d9e4f2;border-radius:24px;padding:22px;box-shadow:0 8px 28px rgba(15,27,45,.08)}
#loginBox,#changeBox{max-width:520px;margin:0 auto}
.panel{background:#f8fbff;border:1px solid #d9e4f2;border-radius:20px;padding:20px}
.panel h2{margin:0 0 8px;font-size:22px}.panel .note{text-align:left}
#genBox{display:grid;grid-template-columns:1fr;gap:16px;align-items:start}
#logoutBtn{grid-column:1/-1}
#genBox.hidden{display:none}
@media(min-width:760px){
 main{padding:34px 28px 56px}.card{padding:34px;border-radius:30px}
 #genBox{grid-template-columns:1fr 1fr;gap:20px}
 h1{font-size:34px}.sub{font-size:17px}
}
@media(min-width:1100px){
 main{padding-top:48px}.card{padding:42px}
 .badge{width:84px;height:84px;font-size:40px}
 h1{font-size:40px}.panel{padding:26px}.panel h2{font-size:25px}
 input{padding:17px 18px}button{padding:18px;font-size:18px}
 .code{font-size:48px}
}
@media(max-width:430px){
 main{padding:14px 10px 28px}.card{padding:18px 14px;border-radius:20px}
 .grid{grid-template-columns:1fr}.code{font-size:34px;letter-spacing:.08em}
 h1{font-size:25px}.panel{padding:16px}
}
.badge{width:72px;height:72px;border-radius:50%;background:#0b1b33;color:#fff;display:grid;place-items:center;font-size:34px;margin:0 auto 12px}
h1{text-align:center;margin:0;font-size:28px}.sub{text-align:center;color:#52657d;margin:8px 0 20px;line-height:1.45}
label{display:block;font-weight:700;color:#52657d;margin:14px 0 7px}
input,select{width:100%;font-size:18px;padding:15px 16px;border:1px solid #d9e4f2;border-radius:14px;background:#f4f8fc;color:#0f1b2d}
button{width:100%;border:0;border-radius:16px;padding:16px;font-size:17px;font-weight:800;cursor:pointer;margin-top:12px}
button:disabled{opacity:.55;cursor:wait}
.primary{background:#16a34a;color:#fff}.blue{background:#2563eb;color:#fff}.light{background:#e8eef7;color:#0f1b2d}
.check{display:flex;gap:10px;align-items:flex-start;margin:16px 0;font-weight:700;color:#0f1b2d}.check input{width:auto;margin-top:3px;transform:scale(1.25)}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:10px}.hidden{display:none}
.code{font-size:42px;letter-spacing:.14em;text-align:center;font-weight:900;background:#f4f8fc;border:1px dashed #b9cbe2;border-radius:18px;padding:18px 8px;margin:16px 0 8px}
.note{color:#52657d;text-align:center;line-height:1.45}
.status{display:none;text-align:center;font-weight:800;line-height:1.45;border-radius:14px;padding:13px 14px;margin:14px 0 0}
.status.show{display:block}
.status.error{color:#991b1b;background:#fee2e2;border:1px solid #fecaca}
.status.ok{color:#166534;background:#dcfce7;border:1px solid #bbf7d0}
.status.info{color:#1e40af;background:#dbeafe;border:1px solid #bfdbfe}
.small{font-size:13px;color:#71839b;text-align:center;line-height:1.45;margin-top:14px}
</style></head><body><main>
<div class="card">
<div class="badge">🐺</div>
<h1>Husky Telecom</h1>
<p class="sub">Redefinir senhas pelo celular, sem PC. Login só com usuário e senha.</p>
<section id="loginBox">
<form id="loginForm" novalidate>
<label for="username">Usuário do Socram</label>
<input id="username" name="username" value="ceohuskyisp" autocomplete="username" autocapitalize="none" spellcheck="false" required>
<label for="password">Senha</label>
<input id="password" name="password" type="password" autocomplete="current-password" placeholder="Senha temporária ou fixa" required>
<button class="primary" id="loginBtn" type="submit">Entrar</button>
<p class="status" id="loginStatus" role="alert" aria-live="assertive"></p>
<p class="small">Se for senha temporária, o site pede para trocar no primeiro acesso.</p>
</form>
</section>
<section id="changeBox" class="hidden">
<form id="changeForm" novalidate>
<p class="note"><b>Troque a senha temporária</b><br>Escolha uma senha nova com pelo menos 8 caracteres. A temporária deixa de funcionar.</p>
<label for="newPassword">Nova senha</label>
<input id="newPassword" name="newPassword" type="password" autocomplete="new-password" placeholder="Nova senha" required>
<label for="confirmPassword">Repita a nova senha</label>
<input id="confirmPassword" name="confirmPassword" type="password" autocomplete="new-password" placeholder="Repita a nova senha" required>
<button class="primary" id="changeBtn" type="submit">Salvar nova senha e entrar</button>
<p class="status" id="changeStatus" role="alert" aria-live="assertive"></p>
<button class="light" id="changeLogoutBtn" type="button">Sair</button>
</form>
</section>
<section id="genBox" class="hidden">
<div class="panel">
<h2>Senhas temporárias</h2>
<p class="note">Defina uma temporária ou deixe em branco para gerar uma. Dá para usar a mesma para ti e para o pai, válida por <b>2 dias</b>. Os dois trocam no primeiro acesso e as sessões antigas caem.</p>
<label for="fatherTempPassword">Nova senha temporária (opcional)</label>
<input id="fatherTempPassword" type="password" autocomplete="new-password" placeholder="Deixe em branco para gerar">
<label for="fatherTempConfirm">Repita a temporária</label>
<input id="fatherTempConfirm" type="password" autocomplete="new-password" placeholder="Repita, se digitou">
<label for="tempValidity">Validade para primeiro acesso</label>
<select id="tempValidity">
<option value="24">1 dia</option>
<option value="48" selected>2 dias</option>
<option value="72">3 dias</option>
<option value="168">7 dias</option>
</select>
<label class="check" for="sameForBoth"><input id="sameForBoth" type="checkbox"> Mesma senha temporária para mim e para o pai</label>
<button class="blue" type="button" id="fatherResetBtn">Definir senha temporária</button>
<div id="result" class="hidden">
<div class="code" id="codeText"></div>
<p class="note" id="codeInfo"></p>
<div class="grid">
<button class="light" type="button" id="copyBtn">Copiar</button>
<button class="light" type="button" id="shareBtn">Compartilhar</button>
</div>
</div>
</div>
<p class="status" id="genStatus" role="alert" aria-live="assertive"></p>
<button class="light" type="button" id="logoutBtn">Sair</button>
</section>
</div></main>
<script>
let csrf="",lastText="";
const $=id=>document.getElementById(id);
function status(id,msg,kind){
  const el=$(id);if(!el)return;
  el.textContent=msg||"";
  el.className="status"+(msg?" show "+(kind||"error"):"");
  if(msg)el.scrollIntoView({block:"nearest",behavior:"smooth"});
}
function clearStatus(){status("loginStatus","");status("changeStatus","");status("genStatus","")}
async function api(path,body){
  const ctrl=("AbortController" in window)?new AbortController():null;
  const timer=ctrl?setTimeout(()=>ctrl.abort(),15000):null;
  let r;
  try{
    r=await fetch(path,{method:"POST",credentials:"same-origin",cache:"no-store",
      headers:{"content-type":"application/json","x-csrf-token":csrf},
      body:JSON.stringify(body||{}),signal:ctrl?ctrl.signal:undefined});
  }catch(e){
    if(e&&e.name==="AbortError")throw new Error("O servidor demorou demais para responder. Confere a internet e tenta de novo.");
    throw new Error("Sem internet ou servidor fora do ar. Confere a conexão e tenta de novo.");
  }finally{if(timer)clearTimeout(timer)}
  const text=await r.text();
  let d={};try{d=text?JSON.parse(text):{}}catch(e){}
  if(!r.ok){
    if(r.status===429)throw new Error(d.error||"Muitas tentativas. Espera alguns minutos e tenta de novo.");
    if(r.status===401||r.status===403)throw new Error(d.error||"Usuário ou senha incorretos.");
    throw new Error(d.error||("O servidor respondeu com erro "+r.status+". Tenta de novo."));
  }
  return d;
}
async function busy(btn,label,fn){
  if(!btn||btn.disabled)return;
  const old=btn.textContent;
  btn.disabled=true;btn.textContent=label;
  try{return await fn()}finally{btn.disabled=false;btn.textContent=old}
}
function showGen(){$("loginBox").classList.add("hidden");$("changeBox").classList.add("hidden");$("genBox").classList.remove("hidden")}
function showChange(){$("loginBox").classList.add("hidden");$("genBox").classList.add("hidden");$("changeBox").classList.remove("hidden");$("newPassword").focus()}
function showLogin(){$("changeBox").classList.add("hidden");$("genBox").classList.add("hidden");$("loginBox").classList.remove("hidden")}
fetch("/v1/web/session",{credentials:"same-origin",cache:"no-store"}).then(async r=>{
  if(r.ok){const d=await r.json();csrf=d.csrf||"";if(d.mustChangePassword)showChange();else showGen()}
  else if(r.status!==401)status("loginStatus","O servidor respondeu com erro "+r.status+". Tenta entrar mesmo assim ou atualiza a página.");
}).catch(()=>status("loginStatus","Não consegui falar com o servidor agora. Confere a internet e tenta entrar."));
$("loginForm").addEventListener("submit",async ev=>{
  ev.preventDefault();clearStatus();
  const username=$("username").value.trim().toLowerCase();
  const password=$("password").value;
  if(username.length<3){status("loginStatus","Digite o usuário certinho.");$("username").focus();return}
  if(!password){status("loginStatus","Digite a senha.");$("password").focus();return}
  await busy($("loginBtn"),"Entrando…",async()=>{
    status("loginStatus","Conferindo usuário e senha…","info");
    try{
      const d=await api("/v1/web/login",{username:username,password:password});
      csrf=d.csrf||"";$("password").value="";
      if(d.mustChangePassword){showChange();status("changeStatus","Senha temporária aceita. Agora escolhe uma senha nova.","info")}
      else{showGen();status("genStatus","Entrou ✓","ok")}
    }catch(e){status("loginStatus",e.message||"Não consegui entrar. Tenta de novo.");$("password").focus();$("password").select()}
  });
});
$("changeForm").addEventListener("submit",async ev=>{
  ev.preventDefault();clearStatus();
  const next=$("newPassword").value,confirm=$("confirmPassword").value;
  if(next.length<8){status("changeStatus","A nova senha precisa ter pelo menos 8 caracteres.");$("newPassword").focus();return}
  if(next!==confirm){status("changeStatus","As senhas não conferem.");$("confirmPassword").focus();return}
  await busy($("changeBtn"),"Salvando…",async()=>{
    status("changeStatus","Salvando a senha nova…","info");
    try{
      const d=await api("/v1/web/change-password",{newPassword:next});
      csrf=d.csrf||"";$("newPassword").value="";$("confirmPassword").value="";
      showGen();status("genStatus","Senha trocada ✓","ok");
    }catch(e){status("changeStatus",e.message||"Não consegui trocar a senha. Tenta de novo.")}
  });
});
$("changeLogoutBtn").addEventListener("click",async()=>{
  await busy($("changeLogoutBtn"),"Saindo…",async()=>{
    await api("/v1/web/logout",{}).catch(()=>{});csrf="";showLogin();
    status("loginStatus","Saiu. Entra de novo quando quiser.","info");
  });
});
$("fatherResetBtn").addEventListener("click",async()=>{
  clearStatus();
  const p=$("fatherTempPassword").value,c=$("fatherTempConfirm").value;
  const both=$("sameForBoth").checked,hours=Number($("tempValidity").value);
  if((p||c)&&p!==c){status("genStatus","As senhas temporárias não conferem.");return}
  if(p&&p.trim().length<6){status("genStatus","A temporária precisa ter pelo menos 6 caracteres.");return}
  if(!confirm(both
   ? "Definir a mesma temporária para ti e para o pai por "+(hours/24)+" dia(s)? As sessões antigas vão cair e este site vai pedir login de novo."
   : "Resetar a senha do pai por "+(hours/24)+" dia(s)? As sessões antigas dele vão cair."))return;
  await busy($("fatherResetBtn"),"Definindo…",async()=>{
    status("genStatus","Definindo a senha temporária…","info");
    try{
      const body={expiresInHours:hours};if(p)body.password=p;
      const d=await api(both?"/v1/web/temporary-password-both":"/v1/web/father-password-reset",body);
      $("fatherTempPassword").value="";$("fatherTempConfirm").value="";
      if(d.temporaryPassword){
       $("codeText").textContent=d.temporaryPassword;
       $("codeInfo").textContent=both
        ? "Senha temporária dos dois · usuários ceohuskyisp e antonioadminisp · os dois trocam no primeiro acesso."
        : "Senha temporária do pai · usuário antonioadminisp · ele troca no primeiro acesso.";
       lastText=both
        ? "Husky Telecom\\nUsuários: ceohuskyisp e antonioadminisp\\nSenha temporária: "+d.temporaryPassword+"\\nOs dois trocam no primeiro acesso."
        : "Husky Telecom\\nUsuário: antonioadminisp\\nSenha temporária: "+d.temporaryPassword+"\\nEle troca no primeiro acesso.";
       $("result").classList.remove("hidden");
      }else{$("result").classList.add("hidden");lastText=""}
      status("genStatus",both
       ? "Temporária dos dois definida ✓ entra de novo com ela e troca a tua senha"
       : "Senha do pai resetada ✓ sessões antigas derrubadas","ok");
      if(both){csrf="";setTimeout(()=>{showLogin();status("loginStatus","Entra com a senha temporária nova e troca a tua senha.","info")},1200)}
    }catch(e){status("genStatus",e.message||"Não consegui definir a senha temporária.")}
  });
});
$("copyBtn").addEventListener("click",async()=>{
  try{await navigator.clipboard.writeText(lastText);status("genStatus","Copiado ✓","ok")}
  catch(e){status("genStatus","Não consegui copiar. Segura no texto e copia na mão.")}
});
$("shareBtn").addEventListener("click",async()=>{
  try{
    if(navigator.share)await navigator.share({title:"Senha Husky",text:lastText});
    else{await navigator.clipboard.writeText(lastText);status("genStatus","Copiado ✓","ok")}
  }catch(e){}
});
$("logoutBtn").addEventListener("click",async()=>{
  await busy($("logoutBtn"),"Saindo…",async()=>{
    await api("/v1/web/logout",{}).catch(()=>{});csrf="";showLogin();
    status("loginStatus","Saiu. Entra de novo quando quiser.","info");
  });
});
</script></body></html>`;
  return new Response(html, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "x-frame-options": "DENY",
      "content-security-policy":
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    },
  });
}

function handleCodeLoginDisabled() {
  return json({
    error: "Login só com usuário e senha. Esqueceu a senha? Procure o Socram para redefinir pelo app admin ou pela ferramenta no PC.",
    code: "codigo_desativado",
    serverVersion: SERVER_VERSION,
  }, 410);
}

// -------------------------------------------------------------------- rotas

const ROUTES = [
  ["GET", /^\/v1\/health$/, async (req, env, db) => {
    // Health é o termômetro do atualizador: consulta secundária da
    // VPN falhar não pode derrubar a resposta nem esconder a versão.
    let vpnConfigured = false;
    try { vpnConfigured = !!(await vpnServerHost(db)); } catch { /* segue leve */ }
    return json({ ok: true, serverTime: nowIso(),
      serverVersion: SERVER_VERSION, vpnConfigured });
  }],
  ["POST", /^\/v1\/admin\/pairing-codes$/, () => handleCodeLoginDisabled()],
  ["POST", /^\/v1\/app\/pairing-codes$/, () => handleCodeLoginDisabled()],
  // Código desativado: login só usuário e senha.
  ["POST", /^\/v1\/app\/admin\/pairing-codes$/, () => handleCodeLoginDisabled()],
  ["GET", /^\/gerar-codigo$/, () => handleWebCodePage()],
  ["POST", /^\/v1\/web\/login$/, (req, env, db) => handleWebLogin(req, env, db)],
  ["POST", /^\/v1\/web\/change-password$/, (req, env, db) => handleWebChangePassword(req, env, db)],
  ["GET", /^\/v1\/web\/session$/, (req, env, db) => handleWebSession(req, env, db)],
  ["POST", /^\/v1\/web\/logout$/, () => handleWebLogout()],
  ["POST", /^\/v1\/web\/pairing-codes$/, () => handleCodeLoginDisabled()],
  ["POST", /^\/v1\/web\/father-password-reset$/, (req, env, db) => handleWebFatherPasswordReset(req, env, db)],
  ["POST", /^\/v1\/web\/temporary-password-both$/, (req, env, db) => handleWebTemporaryPasswordBoth(req, env, db)],
  ["POST", /^\/v1\/admin\/mikrotik-token$/, (req, env, db) => handleMikrotikToken(req, env, db)],
  ["POST", /^\/v1\/pair$/, () => handleCodeLoginDisabled()],
  ["POST", /^\/v1\/login$/, (req, env, db) => handleLogin(req, env, db)],
  ["POST", /^\/v1\/password\/forgot$/, (req, env, db, ctx) => handleForgotPassword(req, env, db, ctx)],
  ["POST", /^\/v1\/password\/reset$/, (req, env, db) => handleResetPassword(req, env, db)],
  ["GET", /^\/redefinir-senha$/, () => handleResetPasswordPage()],
  ["POST", /^\/v1\/admin\/user-email$/, (req, env, db) => handleAdminSetUserEmail(req, env, db)],
  ["POST", /^\/v1\/app\/admin\/user-email$/, (req, env, db) => handleAppAdminSetUserEmail(req, env, db)],
  ["POST", /^\/v1\/login\/change-password$/, (req, env, db) => handleLoginChangePassword(req, env, db)],
  ["POST", /^\/v1\/admin\/users$/, (req, env, db) => handleAdminUpsertUser(req, env, db)],
  ["POST", /^\/v1\/admin\/users\/temporary-both$/, (req, env, db) => handleAdminTemporaryPasswordBoth(req, env, db)],
  ["POST", /^\/v1\/app\/admin\/users$/, (req, env, db) => handleAppAdminUpsertUser(req, env, db)],
  ["POST", /^\/v1\/app\/admin\/father-password-reset$/, (req, env, db) => handleAppAdminFatherPasswordReset(req, env, db)],
  ["POST", /^\/v1\/app\/admin\/temporary-password-both$/, (req, env, db) => handleAppAdminTemporaryPasswordBoth(req, env, db)],
  ["GET", /^\/v1\/app\/admin\/users$/, (req, env, db) => handleAppAdminListUsers(req, env, db)],
  ["GET", /^\/v1\/app\/admin\/login-usernames$/, (req, env, db) => handleAppAdminLoginUsernames(req, env, db)],
  ["POST", /^\/v1\/app\/admin\/login-usernames$/, (req, env, db) => handleAppAdminLoginUsernames(req, env, db)],
  ["POST", /^\/v1\/admin\/app-update$/, (req, env, db) => handleAdminAppUpdate(req, env, db)],
  ["POST", /^\/v1\/app\/admin\/app-update$/, (req, env, db) => handleAppAdminAppUpdate(req, env, db)],
  ["POST", /^\/v1\/app\/error-reports$/, (req, env, db) => handleCreateErrorReport(req, env, db)],
  ["GET", /^\/v1\/app\/admin\/error-reports$/, (req, env, db) => handleAdminErrorReports(req, env, db)],
  ["POST", /^\/v1\/app\/admin\/error-reports\/([^/]+)\/resolve$/,
    (req, env, db, ctx, m) => handleResolveErrorReport(req, env, db, safeDecode(m[1]))],
  ["GET", /^\/v1\/app\/sync$/, (req, env, db) => handleSync(req, env, db)],
  ["GET", /^\/v1\/app\/traffic$/, (req, env, db) => handleTraffic(req, env, db)],
  ["POST", /^\/v1\/app\/clients$/, (req, env, db) => handleUpsertClient(req, env, db)],
  ["POST", /^\/v1\/app\/clients\/([^/]+)\/payment$/,
    (req, env, db, ctx, m) => handlePayment(req, env, db, ctx, safeDecode(m[1]))],
  ["POST", /^\/v1\/app\/import$/, (req, env, db) => handleImport(req, env, db)],
  ["POST", /^\/v1\/app\/commands$/, (req, env, db) => handleCreateCommand(req, env, db)],
  ["POST", /^\/v1\/app\/device-checks\/all$/, (req, env, db) => handleCheckAllDevices(req, env, db)],
  ["GET", /^\/v1\/app\/commands\/status$/, (req, env, db) => handleAppCommandStatus(req, env, db)],
  ["POST", /^\/v1\/app\/fcm-token$/, (req, env, db) => handleFcmToken(req, env, db)],
  ["POST", /^\/v1\/app\/vpn-profile$/, (req, env, db) => handleVpnProfile(req, env, db)],
  ["POST", /^\/v1\/admin\/vpn-config$/, (req, env, db) => handleVpnConfig(req, env, db)],
  ["POST", /^\/v1\/app\/admin\/vpn-config$/, (req, env, db) => handleAppAdminVpnConfig(req, env, db)],
  ["GET", /^\/v1\/admin\/vpn-identities\.rsc$/, (req, env, db) => handleVpnIdentities(req, env, db)],
  ["POST", /^\/v1\/admin\/vpn-imported$/, (req, env, db) => handleVpnImported(req, env, db)],
  ["DELETE", /^\/v1\/admin\/vpn-devices\/([^/]+)$/,
    (req, env, db, ctx, m) => handleVpnRevoke(req, env, db, safeDecode(m[1]))],
  ["GET", /^\/v1\/app\/export$/, (req, env, db) => handleExport(req, env, db)],
  ["POST", /^\/v1\/app\/router-proxy\/sessions$/,
    (req, env, db) => handleCreateProxySession(req, env, db)],
  ["GET", /^\/v1\/app\/router-proxy\/sessions\/([^/]+)$/,
    (req, env, db, ctx, m) => handleGetProxySession(req, env, db, safeDecode(m[1]))],
  ["DELETE", /^\/v1\/app\/router-proxy\/sessions\/([^/]+)$/,
    (req, env, db, ctx, m) => handleCloseProxySession(req, env, db, safeDecode(m[1]))],
  ["POST", /^\/v1\/app\/router-proxy\/sessions\/([^/]+)\/requests$/,
    (req, env, db, ctx, m) => handleCreateProxyRequest(req, env, db, safeDecode(m[1]))],
  ["GET", /^\/v1\/app\/router-proxy\/sessions\/([^/]+)\/requests$/,
    (req, env, db, ctx, m, url) => handleProxyRequestBatch(req, env, db, safeDecode(m[1]), url)],
  ["GET", /^\/v1\/app\/router-proxy\/sessions\/([^/]+)\/requests\/([^/]+)$/,
    (req, env, db, ctx, m) => handleGetProxyRequest(req, env, db, safeDecode(m[1]), safeDecode(m[2]))],
  ["POST", /^\/v1\/mikrotik\/heartbeat$/, (req, env, db) => handleHeartbeat(req, env, db)],
  ["POST", /^\/v1\/mikrotik\/events$/, (req, env, db, ctx) => handleEvents(req, env, db, ctx)],
  ["POST", /^\/v1\/mikrotik\/snapshot$/, (req, env, db, ctx) => handleSnapshot(req, env, db, ctx)],
  ["POST", /^\/v1\/mikrotik\/optical$/, (req, env, db) => handleOptical(req, env, db)],
  ["GET", /^\/v1\/mikrotik\/commands$/,
    (req, env, db, ctx, m, url) => handleGetCommands(req, env, db, url)],
  ["GET", /^\/v1\/mikrotik\/commands\/wait$/,
    (req, env, db, ctx, m, url) => handleWaitCommands(req, env, db, url)],
  ["POST", /^\/v1\/mikrotik\/commands\/([^/]+)\/result$/,
    (req, env, db, ctx, m) => handleCommandResult(req, env, db, ctx, safeDecode(m[1]))],
  ["GET", /^\/v1\/mikrotik\/router-proxy\/next-rsc$/,
    (req, env, db) => handleMikrotikProxyNextRsc(req, env, db)],
  ["POST", /^\/v1\/mikrotik\/router-proxy\/requests\/([^/]+)\/result-raw$/,
    (req, env, db, ctx, m) => handleMikrotikProxyResultRaw(req, env, db, safeDecode(m[1]))],
  // Legado JSON/base64/chunks: a RB real não usa, fica por compatibilidade.
  ["GET", /^\/v1\/mikrotik\/router-proxy\/poll$/,
    (req, env, db) => handleMikrotikProxyPoll(req, env, db)],
  ["POST", /^\/v1\/mikrotik\/router-proxy\/requests\/([^/]+)\/result$/,
    (req, env, db, ctx, m) => handleMikrotikProxyResult(req, env, db, safeDecode(m[1]))],
];

export default {
  // Madrugada (03:00 America/Sao_Paulo): renova o teste de todos os
  // PPPoE online p/ o cache (ping/acesso remoto/porta) acordar
  // fresco. Só enfileira; a RB drena aos poucos, sem pesar.
  async scheduled(event, env, ctx) {
    if (!env.DB) return;
    ctx.waitUntil(enqueueDeviceChecks(env.DB, {
      force: true, source: "nightly",
    }).catch(() => {}));
  },
  async fetch(request, env, ctx) {
    const db = env.DB;
    try {
      if (!db) throw new HttpError(503, "banco não configurado");
      const url = new URL(request.url);
      const path = url.pathname.replace(/\/+$/, "") || "/";

      // Rate limit geral por IP. Health e páginas estáticas ficam fora:
      // são leitura barata, o atualizador confere o health em sequência
      // e cada escrita de rate limit no D1 custa.
      const publicPage = request.method === "GET"
        && ["/v1/health", "/gerar-codigo", "/redefinir-senha"].includes(path);
      if (!publicPage) {
        memoryRateLimit(`ip:${clientIp(request)}`, 600, 60);
      }

      let pathMatched = false;
      for (const [method, pattern, handler] of ROUTES) {
        const match = pattern.exec(path);
        if (!match) continue;
        pathMatched = true;
        if (method !== request.method) continue;
        return await handler(request, env, db, ctx, match, url);
      }
      if (pathMatched) throw new HttpError(405, "método não permitido");
      throw new HttpError(404, "rota não encontrada");
    } catch (err) {
      if (err instanceof HttpError) {
        const response = json({ error: err.message, code: err.code || "erro",
          serverVersion: SERVER_VERSION }, err.status);
        if (err.headers) {
          for (const [name, value] of Object.entries(err.headers)) {
            response.headers.set(name, value);
          }
        }
        return response;
      }
      // Sem detalhe interno (e sem segredo) na resposta/log: só o nome
      // do erro no log e uma orientação útil para quem está usando.
      console.error("erro interno", err && err.name);
      if (db) {
        const capture = captureServerError(db, request, err);
        if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(capture);
        else await capture;
      }
      return json({
        error: "erro interno no servidor. Atualiza o servidor Husky e tenta de novo; se repetir, manda print desta tela.",
        code: "erro_interno",
        serverVersion: SERVER_VERSION,
      }, 500);
    }
  },
};
