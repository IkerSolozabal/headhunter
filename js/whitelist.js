// Lista blanca: IOC que se muestran deshabilitados y nunca se copian.
//
// Formato (una regla por línea, # para comentarios):
//   google.com            dominio: el propio dominio y sus subdominios (ni URLs ni emails)
//   *.google.com          igual que la anterior (el *. es opcional)
//   google.com +url       además, las URLs de esos hosts
//   @empresa.com          todos los emails de ese dominio (y subdominios)
//   8.8.8.8               IP exacta (10.0.0.0/8 +url: también URLs con esas IPs)
//   10.0.0.0/8            rango CIDR (IPv4 o IPv6)
//   alguien@empresa.com   email exacto
//   https://empresa.com/  prefijo de URL
//   d41d8cd98f00b204…     hash exacto (MD5/SHA1/SHA256)
//   /regex/i              expresión regular sobre el valor del IOC
//   cualquier otra cosa   coincidencia exacta (sin distinguir mayúsculas), p. ej. un X-Mailer

const LOCAL_KEY = "hh.whitelist.local";

const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* modo privado */ } },
};

export const getLocalText = () => store.get(LOCAL_KEY) || "";
export const setLocalText = (t) => store.set(LOCAL_KEY, t);

/** Descarga whitelist.txt del propio sitio (si no existe, lista vacía). */
export async function fetchSiteText() {
  try {
    const res = await fetch("whitelist.txt", { cache: "no-cache" });
    return res.ok ? await res.text() : "";
  } catch {
    return "";
  }
}

// ------------------------------------------------------------------ IPs

function ipToBigInt(ip) {
  if (ip.includes(".") && !ip.includes(":")) {
    const p = ip.split(".").map(Number);
    if (p.length !== 4 || p.some((n) => !(n >= 0 && n <= 255))) return null;
    return { v: 4, n: p.reduce((a, o) => (a << 8n) + BigInt(o), 0n) };
  }
  let host;
  try { host = new URL(`http://[${ip}]/`).hostname.slice(1, -1); } catch { return null; }
  const [head, tail] = host.split("::");
  const h = head ? head.split(":") : [];
  const t = tail !== undefined ? (tail ? tail.split(":") : []) : [];
  const groups = tail !== undefined ? [...h, ...Array(8 - h.length - t.length).fill("0"), ...t] : h;
  if (groups.length !== 8) return null;
  return { v: 6, n: groups.reduce((a, g) => (a << 16n) + BigInt(parseInt(g, 16)), 0n) };
}

function parseCidr(s) {
  const [addr, bitsStr] = s.split("/");
  const ip = ipToBigInt(addr);
  if (!ip) return null;
  const max = ip.v === 4 ? 32 : 128;
  const bits = bitsStr === undefined ? max : Number(bitsStr);
  if (!Number.isInteger(bits) || bits < 0 || bits > max) return null;
  const mask = bits === 0 ? 0n : ((1n << BigInt(bits)) - 1n) << BigInt(max - bits);
  return { v: ip.v, net: ip.n & mask, mask };
}

// ------------------------------------------------------------------ reglas

const HOST_RE = /^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$/i;
const HASH_RE = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i;

function parseRule(line, origin) {
  const full = line.trim();
  const flag = /\s+\+url$/i.exec(full);
  const raw = flag ? full.slice(0, flag.index).trim() : full;
  const r = parseRuleBody(raw, origin);
  if (r) { r.raw = full; r.urls = !!flag; }
  return r;
}

function parseRuleBody(raw, origin) {
  const re = /^\/(.+)\/([a-z]*)$/.exec(raw);
  if (re) {
    try { return { type: "regex", raw, origin, re: new RegExp(re[1], re[2].replace(/g/g, "")) }; }
    catch { return null; }
  }
  const lower = raw.toLowerCase();
  if (/^(https?|ftp):\/\//.test(lower)) return { type: "urlprefix", raw, origin, value: lower };
  if (/^[0-9a-f:.]+(\/\d{1,3})?$/i.test(raw) && (raw.includes(".") || raw.includes(":")) && !HOST_RE.test(raw)) {
    const cidr = parseCidr(raw);
    if (cidr) return { type: "cidr", raw, origin, ...cidr };
  }
  if (HASH_RE.test(raw)) return { type: "exact", raw, origin, value: lower };
  if (/^[^@\s]+@[^@\s]+$/.test(raw)) return { type: "exact", raw, origin, value: lower };
  const at = /^\*?@(.+)$/.exec(lower);
  if (at && HOST_RE.test(at[1])) return { type: "emaildomain", raw, origin, value: at[1].replace(/^\*\./, "") };
  if (HOST_RE.test(lower)) return { type: "domain", raw, origin, value: lower.replace(/^\*\./, "") };
  return { type: "exact", raw, origin, value: lower };
}

export function parseRules(text, origin) {
  const rules = [];
  for (const line of (text || "").split(/\r?\n/)) {
    const l = line.replace(/(^|\s)#.*$/, "").trim();
    if (!l) continue;
    const r = parseRule(l, origin);
    if (r) rules.push(r);
  }
  return rules;
}

const underDomain = (host, dom) => host === dom || host.endsWith("." + dom);

function hostOfUrl(u) {
  try { return new URL(u).hostname.replace(/^\[|\]$/g, "").toLowerCase(); } catch { return ""; }
}

function ruleMatches(r, it) {
  const v = it.value.toLowerCase();
  switch (r.type) {
    case "regex": return r.re.test(it.value);
    case "exact": return v === r.value;
    case "urlprefix": return it.cat === "url" && v.startsWith(r.value);
    case "domain":
      if (it.cat === "domain" || it.cat === "hostname") return underDomain(v, r.value);
      // Ni emails ni URLs se cubren por defecto: gmail.com no debe ocultar la cuenta del
      // atacante en Gmail, ni googleapis.com el phishing alojado en storage.googleapis.com.
      // Para emails está @dominio; para URLs, el sufijo +url.
      if (it.cat === "url") return r.urls && underDomain(hostOfUrl(it.value), r.value);
      if (it.cat === "other" && /^<[^>]+@[^>]+>$/.test(v)) return underDomain(v.slice(v.lastIndexOf("@") + 1, -1), r.value);
      return false;
    case "emaildomain":
      return it.cat === "email" && underDomain(v.slice(v.lastIndexOf("@") + 1), r.value);
    case "cidr": {
      let ip = null;
      if (it.cat === "ip") ip = ipToBigInt(it.value);
      else if (it.cat === "url" && r.urls) ip = ipToBigInt(hostOfUrl(it.value));
      return !!ip && ip.v === r.v && (ip.n & r.mask) === r.net;
    }
    default: return false;
  }
}

/** Devuelve la primera regla que cubre el IOC, o null. */
export function matchRule(rules, it) {
  for (const r of rules) if (ruleMatches(r, it)) return r;
  return null;
}

/** Regla sugerida al añadir un IOC desde la interfaz. */
export function suggestRule(it) {
  // Conservador: el valor exacto. Para cubrir un dominio entero, escríbelo a mano.
  return it.value;
}
