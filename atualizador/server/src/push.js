// Push via FCM HTTP v1, sem dependências: JWT OAuth2 assinado com WebCrypto
// a partir do JSON da service account guardado em env (secret do Worker).
//
// Env necessárias (secrets, nunca no código):
//   FCM_SERVICE_ACCOUNT_JSON  JSON completo da service account do Firebase
//   FCM_PROJECT_ID            id do projeto Firebase
// Se qualquer uma faltar, sendPush é um no-op documentado: retorna
// { sent: 0, skipped: true } e o resto do backend funciona normalmente
// (os alertas continuam salvos no D1 e aparecem no /v1/app/sync).
// Erros de rede/FCM nunca são propagados: retornam { sent, errors }.

function base64UrlEncode(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function pemToDer(pem) {
  const b64 = pem
    .replace(/-----BEGIN [^-]+-----/, "")
    .replace(/-----END [^-]+-----/, "")
    .replace(/\s+/g, "");
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

// Cache do token OAuth na isolate: sem isto, cada alerta fazia uma
// chamada extra ao Google antes de enviar o push.
let cachedAccessToken = null; // {key, token, expiresAtMs}

async function getAccessToken(serviceAccount) {
  const cacheKey = serviceAccount.client_email;
  if (cachedAccessToken && cachedAccessToken.key === cacheKey
      && cachedAccessToken.expiresAtMs > Date.now() + 5 * 60 * 1000) {
    return cachedAccessToken.token;
  }
  const now = Math.floor(Date.now() / 1000);
  const enc = new TextEncoder();
  const header = base64UrlEncode(enc.encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const claims = base64UrlEncode(enc.encode(JSON.stringify({
    iss: serviceAccount.client_email,
    scope: "https://www.googleapis.com/auth/firebase.messaging",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600,
  })));
  const unsigned = `${header}.${claims}`;
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pemToDer(serviceAccount.private_key),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, enc.encode(unsigned));
  const jwt = `${unsigned}.${base64UrlEncode(new Uint8Array(signature))}`;

  const res = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    signal: AbortSignal.timeout(10_000),
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: jwt,
    }),
  });
  if (!res.ok) throw new Error(`oauth ${res.status}`);
  const data = await res.json();
  if (!data.access_token) throw new Error("oauth sem access_token");
  cachedAccessToken = {
    key: cacheKey,
    token: data.access_token,
    expiresAtMs: Date.now() + (Number(data.expires_in) || 3600) * 1000,
  };
  return data.access_token;
}

/**
 * Envia push para todos os aparelhos pareados que têm fcmToken.
 * Nunca lança exceção.
 */
export async function sendPush(env, db, title, body, data = {}) {
  try {
    if (!env || !env.FCM_SERVICE_ACCOUNT_JSON || !env.FCM_PROJECT_ID || !db) {
      return { sent: 0, skipped: true };
    }
    // Só aparelho com sessão ativa: senha trocada/resetada revoga o
    // token e esse celular não pode continuar recebendo avisos com
    // nome de cliente só porque o FCM antigo ficou gravado.
    const { results } = await db
      .prepare(
        `SELECT d.id AS device_id, d.fcm_token
           FROM devices d
           JOIN api_tokens t
             ON t.device_id = d.id AND t.scope = 'device'
            AND t.revoked_at IS NULL
           LEFT JOIN app_users u ON u.id = d.user_id
          WHERE d.fcm_token IS NOT NULL AND d.fcm_token != ''
            AND (d.user_id IS NULL
              OR (u.id IS NOT NULL AND u.disabled_at IS NULL))`,
      )
      .all();
    const byToken = new Map();
    for (const row of results || []) {
      if (!row.fcm_token) continue;
      if (!byToken.has(row.fcm_token)) byToken.set(row.fcm_token, []);
      byToken.get(row.fcm_token).push(row.device_id);
    }
    const tokens = [...byToken.keys()];
    if (tokens.length === 0) return { sent: 0, skipped: false };

    const serviceAccount = JSON.parse(env.FCM_SERVICE_ACCOUNT_JSON);
    if (!serviceAccount.client_email || !serviceAccount.private_key) {
      return { sent: 0, skipped: true };
    }
    const accessToken = await getAccessToken(serviceAccount);
    const url = `https://fcm.googleapis.com/v1/projects/${encodeURIComponent(env.FCM_PROJECT_ID)}/messages:send`;
    const dataStrings = {};
    for (const [k, v] of Object.entries(data || {})) dataStrings[k] = String(v);
    const urgent = dataStrings.kind === "mass_drop" || dataStrings.urgent === "true";

    // Envia em paralelo (poucos aparelhos) com timeout: um FCM lento
    // não segura o alerta dos outros nem a resposta ao app/MikroTik.
    const outcomes = await Promise.allSettled(tokens.map(async (token) => {
      const res = await fetch(url, {
        method: "POST",
        signal: AbortSignal.timeout(10_000),
        headers: {
          authorization: `Bearer ${accessToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          message: {
            token,
            notification: { title, body },
            data: dataStrings,
            // Cliente individual é silencioso a pedido do Socram.
            // Queda em massa é a exceção destacada: prioridade alta e
            // canal próprio com som/vibração no app.
            android: {
              priority: urgent ? "high" : "normal",
              notification: {
                channel_id: urgent
                  ? "husky_queda_massa"
                  : "husky_avisos_silenciosos",
              },
            },
          },
        }),
      });
      if (res.ok) return true;
      if (res.status === 404) {
        // Token morto (app desinstalado/reinstalado): limpa para não
        // tentar de novo em todo alerta.
        for (const deviceId of byToken.get(token) || []) {
          await db.prepare(
            "UPDATE devices SET fcm_token = NULL WHERE id = ? AND fcm_token = ?",
          ).bind(deviceId, token).run().catch(() => {});
        }
      }
      return false;
    }));
    const sent = outcomes.filter((o) => o.status === "fulfilled" && o.value).length;
    const errors = outcomes.length - sent;
    return { sent, errors, skipped: false };
  } catch {
    // Push é acessório: falha aqui nunca derruba a resposta principal.
    return { sent: 0, errors: 1, skipped: false };
  }
}
