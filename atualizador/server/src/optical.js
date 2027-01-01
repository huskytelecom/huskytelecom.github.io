// Núcleo puro do sinal óptico V-SOL EPON (sem rede e sem segredos).
// A MikroTik lê a OLT por SNMP somente leitura e manda leituras já
// separadas por PON/ONU; este módulo valida, classifica e casa a ONU
// com o cliente sem adivinhar quando há ambiguidade.

export const VSOL_EPON_OIDS = Object.freeze({
  authPon: "1.3.6.1.4.1.37950.1.1.5.12.1.12.1.2",
  authOnu: "1.3.6.1.4.1.37950.1.1.5.12.1.12.1.3",
  authLineStatus: "1.3.6.1.4.1.37950.1.1.5.12.1.12.1.5",
  authMac: "1.3.6.1.4.1.37950.1.1.5.12.1.12.1.6",
  authDescription: "1.3.6.1.4.1.37950.1.1.5.12.1.12.1.10",
  opmTxPower: "1.3.6.1.4.1.37950.1.1.5.12.2.1.8.1.6",
  opmRxPower: "1.3.6.1.4.1.37950.1.1.5.12.2.1.8.1.7",
});

export function normalizeMac(value) {
  if (typeof value !== "string") return null;
  const hex = value.trim().toLowerCase().replace(/[^0-9a-f]/g, "");
  if (!/^[0-9a-f]{12}$/.test(hex) || hex === "000000000000"
      || hex === "ffffffffffff") return null;
  return hex.match(/../g).join(":");
}

/** Aceita "-21.08", "-21,08 dBm" e "0.03 mW (-14.61 dBm)". */
export function parseDbm(value) {
  if (typeof value === "number") {
    return Number.isFinite(value) ? value : null;
  }
  if (typeof value !== "string") return null;
  const text = value.trim().replace(",", ".");
  const inParens = text.match(/\(\s*([+-]?\d+(?:\.\d+)?)\s*dBm\s*\)/i);
  const plain = text.match(/^([+-]?\d+(?:\.\d+)?)(?:\s*dBm)?$/i);
  const raw = inParens?.[1] ?? plain?.[1];
  if (raw === undefined) return null;
  const dbm = Number(raw);
  // 0.00 é o valor que a OLT usa para leitura indisponível em várias
  // tabelas; não transformar isso em sinal perfeito.
  if (!Number.isFinite(dbm) || dbm === 0 || dbm < -60 || dbm > 20) {
    return null;
  }
  return Math.round(dbm * 100) / 100;
}

export function opticalQuality(rxDbm, txDbm = null) {
  if (rxDbm === null || rxDbm === undefined) return "unknown";
  if (rxDbm < -28) return "critical";
  if (rxDbm < -25 || rxDbm > -8) return "attention";
  if (txDbm !== null && txDbm !== undefined && (txDbm < 0 || txDbm > 4)) {
    return "attention";
  }
  return "good";
}

export function normalizeReading(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const pon = Number(raw.pon);
  const onu = Number(raw.onu);
  if (!Number.isInteger(pon) || pon < 1 || pon > 16) return null;
  if (!Number.isInteger(onu) || onu < 1 || onu > 65535) return null;
  const rxDbm = parseDbm(raw.rxDbm ?? raw.rxPower);
  const txDbm = parseDbm(raw.txDbm ?? raw.txPower);
  return {
    pon,
    onu,
    mac: normalizeMac(raw.mac),
    description: typeof raw.description === "string"
      ? raw.description.trim().slice(0, 120) : "",
    rxDbm,
    txDbm,
    quality: opticalQuality(rxDbm, txDbm),
  };
}

function canonical(value) {
  return String(value || "").trim().toLowerCase()
    .normalize("NFD").replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-z0-9]/g, "");
}

/**
 * Casa leituras com clientes somente por evidência única:
 * 1) descrição da ONU igual ao username PPPoE;
 * 2) MAC da ONU igual ao caller-id PPPoE;
 * 3) vínculo aprendido antes (mesmo PON/ONU/MAC).
 * MAC vizinho (+1/-1) NÃO é usado: isso seria chute.
 */
export function matchOpticalReadings(clients, readings) {
  const cleanReadings = readings.map(normalizeReading).filter(Boolean);
  const byDescription = new Map();
  const byMac = new Map();
  const byPosition = new Map();
  const add = (map, key, reading) => {
    if (!key) return;
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(reading);
  };
  for (const reading of cleanReadings) {
    add(byDescription, canonical(reading.description), reading);
    add(byMac, reading.mac, reading);
    add(byPosition, `${reading.pon}:${reading.onu}`, reading);
  }

  const matches = [];
  const unmatchedClients = [];
  const candidatesByClient = [];
  for (const client of clients) {
    const candidates = [];
    const desc = byDescription.get(canonical(client.username)) || [];
    if (desc.length === 1) candidates.push([desc[0], "description"]);
    const mac = normalizeMac(client.pppoeMac || client.callerId);
    const macRows = mac ? byMac.get(mac) || [] : [];
    if (macRows.length === 1) candidates.push([macRows[0], "mac"]);
    if (client.opticalPon && client.opticalOnu && client.opticalMac) {
      const rows = byPosition.get(
        `${client.opticalPon}:${client.opticalOnu}`) || [];
      const learned = rows.filter(
        (r) => r.mac && r.mac === normalizeMac(client.opticalMac));
      if (learned.length === 1) candidates.push([learned[0], "learned"]);
    }

    const unique = [...new Map(
      candidates.map(([reading, method]) => [
        `${reading.pon}:${reading.onu}`, { reading, method },
      ])).values()];
    candidatesByClient.push({ client, unique });
  }
  // Leitura que é a única candidata de dois clientes (ex.: mesmo MAC
  // gravado em dois cadastros) é ambígua para os dois: o primeiro da
  // lista não pode ganhar o sinal do outro por ordem de leitura.
  const claimCount = new Map();
  for (const { unique } of candidatesByClient) {
    if (unique.length !== 1) continue;
    const key = `${unique[0].reading.pon}:${unique[0].reading.onu}`;
    claimCount.set(key, (claimCount.get(key) || 0) + 1);
  }
  const claimed = new Set();
  for (const { client, unique } of candidatesByClient) {
    if (unique.length !== 1) {
      unmatchedClients.push({
        username: client.username,
        reason: unique.length > 1 ? "ambiguous" : "not_found",
      });
      continue;
    }
    const { reading, method } = unique[0];
    const key = `${reading.pon}:${reading.onu}`;
    if (claimCount.get(key) > 1) {
      unmatchedClients.push({ username: client.username, reason: "ambiguous" });
      continue;
    }
    claimed.add(key);
    matches.push({ username: client.username, method, ...reading });
  }
  return {
    matches,
    unmatchedClients,
    unmatchedReadings: cleanReadings.filter(
      (r) => !claimed.has(`${r.pon}:${r.onu}`)),
  };
}
