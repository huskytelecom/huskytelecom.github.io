// Interpretação conservadora do username PPPoE da Husky.
// O pai vê nome/endereço legíveis; o login técnico fica só para admin.
// Formatos reais variam: nome colado com bairro, qd/lt abreviados ou
// deformados, sem bairro, sufixo curto. Só monta quadra/lote quando o
// padrão é reconhecível; quando ambíguo, extrai o nome e não inventa
// endereço.

// Contas internas/família: exceção fácil de ampliar aqui, sem espalhar
// hardcode pelo servidor/app. Não contam como cliente pagante/online.
export const INTERNAL_ACCOUNTS = {
  ceohusky: "Socram (CEO Husky)",
  gabriel: "Socram",
  testecliente: "Teste (conta interna)",
  rotareahusky: "Conta interna Husky",
  pophusky: "POP Husky (interno)",
};

const BAIRROS = [
  ["cidadejardimmarilia", "Cidade Jardim Marilia"],
  ["jardimmarilia", "Jardim Marilia"],
  ["cidadejardim", "Cidade Jardim"],
  ["umuarama", "Umuarama"],
  ["brasilia", "Brasilia"],
  ["gardenia", "Gardenia"],
  ["marilia", "Marilia"],
  ["alvorada", "Alvorada"],
  ["bandeirantes", "Bandeirantes"],
  ["centro", "Centro"],
];

const FIRST_NAMES = new Set([
  "ana", "maria", "joao", "jose", "antonio", "francisco", "carlos",
  "paulo", "pedro", "lucas", "luiz", "luis", "marcos", "rafael",
  "daniel", "marcelo", "bruno", "eduardo", "felipe", "rodrigo",
  "fernando", "andre", "alex", "adriana", "alessandra", "amanda",
  "beatriz", "camila", "carla", "claudia", "cristina", "daniela",
  "debora", "eliane", "fernanda", "gabriela", "juliana", "karoline",
  "caroline", "larissa", "leticia", "luciana", "mariana", "patricia",
  "rafaela", "renata", "roberta", "sandra", "simone", "tatiane",
  "vanessa", "vitoria", "claudio", "ricardo", "roberto", "sergio",
  "fabio", "fabiana", "aline", "bruna", "carolina", "daniele",
  "elaine", "fabiane", "gisele", "jacqueline", "janaina", "jessica",
  "karina", "kelly", "laura", "leandro", "leonardo", "lidiane",
  "liliane", "livia", "lorena", "luana", "lucelia", "lucimara",
  "luiza", "manuela", "marcela", "marcia", "margarete", "marilene",
  "marina", "marlene", "marta", "mauricio", "mayara", "michele",
  "michelle", "milena", "miriam", "monica", "nadia", "natalia",
  "natasha", "nathalia", "neusa", "nilza", "patrik", "patrick",
  "paula", "priscila", "rachel", "raquel", "regiane", "regina",
  "reinaldo", "renan", "renato", "ricardo", "rita", "rogerio",
  "romario", "ronaldo", "ronan", "rosana", "rosangela", "roseli",
  "rosemeire", "rosilene", "rosimeire", "rosinei", "rosinete",
  "rosivaldo", "rosivania", "rosivone", "rosivânia",
]);
const SECOND_NAMES = new Set([
  "claudia", "karoline", "caroline", "maria", "clara", "pedro",
  "fernando", "eduardo", "henrique", "gabriel", "rafael", "lucas",
  "felipe", "augusto", "cesar", "vinicius", "vinicio", "vitoria",
  "beatriz", "cristina", "aparecida", "fatima", "conceicao",
  "socorro", "graca", "gracas", "luz", "jesus", "santos", "silva",
  "oliveira", "souza", "sousa", "costa", "pereira", "rodrigues",
  "almeida", "nascimento", "lima", "araujo", "fernandes", "carvalho",
  "gomes", "martins", "rocha", "ribeiro", "alves", "monteiro",
  "mendes", "barros", "freitas", "barbosa", "pinto", "castro",
  "cardoso", "teixeira", "moreira", "correia", "cavalcanti",
  "dias", "campos", "farias", "sales", "macedo", "moraes", "morais",
]);

export function capitalize(s) {
  if (!s) return "";
  return s.charAt(0).toUpperCase() + s.slice(1).toLowerCase();
}

export function capitalizeWords(s) {
  return String(s || "").split(/\s+/).filter(Boolean).map(capitalize).join(" ");
}

function splitName(raw) {
  const name = String(raw || "").replace(/[^a-z]/g, "");
  if (name.length < 2) return "";
  for (const first of FIRST_NAMES) {
    if (name.startsWith(first) && name.length > first.length) {
      const rest = name.slice(first.length);
      if (SECOND_NAMES.has(rest) || FIRST_NAMES.has(rest)) {
        return `${capitalize(first)} ${capitalize(rest)}`;
      }
    }
  }
  return capitalize(name);
}

function stripKnownBairro(u) {
  for (const [suffix, display] of BAIRROS) {
    if (u.length > suffix.length + 2 && u.endsWith(suffix)) {
      return { rest: u.slice(0, -suffix.length), bairro: display };
    }
  }
  return { rest: u, bairro: "" };
}

function cleanNamePart(raw) {
  let s = String(raw || "").replace(/[^a-z0-9]/g, "");
  // Sufixos curtos reais: f8, jm, cs13, numeros soltos no fim.
  s = s.replace(/[bcdfghjklmnpqrstvwxyz]\d+$/, "");
  s = s.replace(/(?:cs|qd|lt)?\d+$/, "");
  if (/^[a-z]+(?:jm|jf|cs|qd|lt)$/.test(s)) {
    const base = s.replace(/(?:jm|jf|cs|qd|lt)$/, "");
    if (FIRST_NAMES.has(base) || base.length >= 4) s = base;
  }
  s = s.replace(/\d+$/, "");
  return splitName(s);
}

function build(nameRaw, quadra = "", lote = "", bairro = "") {
  const name = cleanNamePart(nameRaw);
  if (!name || name.length < 2) return null;
  const parts = [];
  if (quadra) parts.push(`Quadra ${quadra}`);
  if (lote) parts.push(`Lote ${lote}`);
  if (bairro) parts.push(bairro);
  return {
    name,
    quadra: quadra || "",
    lote: lote || "",
    bairro: bairro || "",
    address: parts.length ? parts.join(", ") : null,
    internal: false,
  };
}

/** Retorna {name, quadra, lote, bairro, address} ou null se ilegível. */
export function parseUsername(username) {
  if (typeof username !== "string") return null;
  const original = username.trim().toLowerCase();
  if (!original) return null;
  if (INTERNAL_ACCOUNTS[original]) {
    return {
      name: INTERNAL_ACCOUNTS[original], quadra: "", lote: "",
      bairro: "", address: null, internal: true,
    };
  }

  // Separadores claros: maria.gardenia, joao.silva, ana-claudia.
  const tokens = original.split(/[._-]+/).filter(Boolean);
  if (tokens.length >= 2 && tokens.every((t) => /^[a-z]+$/.test(t))) {
    const last = BAIRROS.find(([suffix]) => suffix === tokens[tokens.length - 1]);
    if (last && tokens.length >= 2) {
      return build(tokens.slice(0, -1).join(""), "", "", last[1]);
    }
    if (tokens.length === 2 && tokens[0].length >= 2 && tokens[1].length >= 2) {
      return build(tokens.join(""));
    }
  }

  const u = original.replace(/[._-]/g, "");

  // Padrão completo ou quase: nome qdN ltN bairro?
  let m = /^([a-z]+?)(?:quadra|qd+)(\d+)(?:lote|lt+)(\d+)([a-z]*)$/.exec(u);
  if (m) {
    const tail = stripKnownBairro(m[4] ? `x${m[4]}` : "");
    const bairro = m[4]
      ? (BAIRROS.find(([suffix]) => suffix === m[4])?.[1] || capitalize(m[4]))
      : "";
    return build(m[1], m[2], m[3], bairro);
  }

  // Só quadra ou só lote reconhecível.
  m = /^([a-z]+?)(?:quadra|qd+)(\d+)([a-z]*)$/.exec(u);
  if (m && !/^(?:lote|lt)/.test(m[3])) {
    const bairro = BAIRROS.find(([suffix]) => suffix === m[3])?.[1] || "";
    return build(m[1], m[2], "", bairro);
  }
  m = /^([a-z]+?)(?:lote|lt+)(\d+)([a-z]*)$/.exec(u);
  if (m) {
    const bairro = BAIRROS.find(([suffix]) => suffix === m[3])?.[1] || "";
    return build(m[1], "", m[2], bairro);
  }

  // Marcador deformado depois do nome (ex.: admiltonqdd0cs13jm):
  // fica só o nome, sem inventar quadra/lote.
  m = /^([a-z]{3,})(?:quadra|qd|cs)[a-z]*\d.*$/.exec(u)
    || /^([a-z]{3,}?)(?:lote|lt)\d.*$/.exec(u);
  if (m) return build(m[1]);

  // Nome colado com bairro conhecido.
  const stripped = stripKnownBairro(u);
  if (stripped.bairro) return build(stripped.rest, "", "", stripped.bairro);

  // Nome com sufixo curto/número.
  if (/^[a-z]{2,}(?:[a-z]\d+|\d+|jm|jf)$/.test(u)) return build(u);

  // Nome simples legível.
  if (/^[a-z]{2,}$/.test(u)) return build(u);
  return null;
}
