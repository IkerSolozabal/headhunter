// "Desenvuelve" URLs que llevan la URL real dentro: reescrituras de pasarelas de
// seguridad (SafeLinks, Proofpoint, Barracuda…), redirectores conocidos (Google,
// Facebook…) y parámetros de redirección abiertos (?url=, ?redirect=…).
// Todo offline: no se visita ninguna URL.

const PARAM_NAMES = ["url", "u", "q", "target", "redirect", "redirect_url", "redirect_uri", "redirecturl", "redir",
  "dest", "destination", "link", "goto", "go", "to", "next", "continue", "returnurl", "return_url", "return",
  "r", "out", "ref", "uri", "href", "location", "forward", "path", "data", "a"];

function tryParse(u) { try { return new URL(u); } catch { return null; } }

const isHttp = (s) => /^(https?|ftp):\/\/[^\s/]+\.[^\s]/i.test(s || "");

function decodeAll(s) {
  // Hasta tres pasadas de percent-decoding (dobles codificaciones son habituales).
  for (let i = 0; i < 3 && /%[0-9a-f]{2}/i.test(s); i++) {
    try { s = decodeURIComponent(s); } catch { break; }
  }
  return s;
}

function b64url(s) {
  try {
    const norm = s.replace(/-/g, "+").replace(/_/g, "/");
    const pad = norm + "===".slice((norm.length + 3) % 4);
    const bin = atob(pad);
    return new TextDecoder("utf-8").decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
  } catch {
    return "";
  }
}

// --- Proofpoint URL Defense v1/v2/v3 ---------------------------------------

const V3_RUN = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

function proofpoint(url) {
  const v3 = /urldefense(?:\.proofpoint)?\.com\/v3\/__(.+?)__;([^!]*)!/i.exec(url);
  if (v3) {
    const embedded = decodeAll(v3[1]);
    const bytes = b64url(v3[2]);
    const chars = [...bytes];
    let pos = 0;
    return embedded.replace(/\*(\*.)?/g, (tok) => {
      if (tok === "*") return chars[pos++] ?? "";
      const len = V3_RUN.indexOf(tok[2]) + 2;
      const run = chars.slice(pos, pos + len).join("");
      pos += len;
      return run;
    });
  }
  const p = tryParse(url);
  if (!p || !/urldefense(\.proofpoint)?\.com$/i.test(p.hostname)) return null;
  const u = p.searchParams.get("u");
  if (!u) return null;
  if (/\/v2\//.test(p.pathname)) return decodeAll(u.replace(/-/g, "%").replace(/_/g, "/"));
  return decodeAll(u);
}

// --- Reglas específicas ------------------------------------------------------

const SPECIFIC = [
  // Microsoft Defender SafeLinks
  { host: /safelinks\.protection\.outlook\.com$|safelinks\.protection\.office365\.us$/i, param: "url" },
  // Google
  { host: /(^|\.)google\.[a-z.]+$/i, path: /^\/url$/, param: ["q", "url"] },
  // Facebook / Instagram / LinkedIn / Slack / YouTube / Skype…
  { host: /^l[m]?\.facebook\.com$|^l\.instagram\.com$/i, param: "u" },
  { host: /(^|\.)linkedin\.com$/i, path: /redir|safety\/go/i, param: ["url"] },
  { host: /(^|\.)youtube\.com$/i, path: /^\/redirect$/, param: "q" },
  { host: /slack-redir\.net$/i, param: "url" },
  { host: /(^|\.)skype\.com$|^go\.skype\.com$/i, param: "url" },
  // Barracuda
  { host: /linkprotect\.cudasvc\.com$/i, param: "a" },
  // Trend Micro
  { host: /trendmicro\.com$/i, path: /clicktime/i, param: "url" },
  // Sophos (u= en base64)
  { host: /protection\.sophos\.com$/i, param: "u", b64: true },
  // Cisco Secure Email (la URL va al final del path)
  { host: /^secure-web\.cisco\.com$/i, fromPath: true },
  // Symantec / Broadcom click-time
  { host: /clicktime\.symantec\.com$/i, param: "u" },
  // FireEye / Trellix
  { host: /protect2\.fireeye\.com$/i, param: "u" },
];

function specific(p) {
  for (const r of SPECIFIC) {
    if (!r.host.test(p.hostname)) continue;
    if (r.path && !r.path.test(p.pathname)) continue;
    if (r.fromPath) {
      const m = /\/(https?(?:%3A|:)[^?#]*)$/i.exec(p.pathname + p.search);
      if (m) return decodeAll(m[1]);
      continue;
    }
    for (const name of [].concat(r.param)) {
      const v = p.searchParams.get(name);
      if (!v) continue;
      const out = r.b64 ? b64url(v) : decodeAll(v);
      if (isHttp(out)) return out;
    }
  }
  return null;
}

// --- Parámetros genéricos ----------------------------------------------------

function generic(p) {
  const out = [];
  for (const [k, v] of p.searchParams) {
    if (!v) continue;
    const name = k.toLowerCase();
    let cand = decodeAll(v).trim();
    if (!isHttp(cand) && /^aHR0c/.test(v)) cand = b64url(v.split(/[&#]/)[0]); // "http" en base64
    if (!isHttp(cand) && /^\/\/[^/]+\.[a-z]{2,}/i.test(cand)) cand = "https:" + cand;
    if (isHttp(cand) && (PARAM_NAMES.includes(name) || /url|redir|link|target|dest|goto|return|next/.test(name) || /^aHR0c/.test(v))) {
      out.push(cand);
    }
  }
  // También fragmentos tipo #https://… o #url=https://…
  if (p.hash) {
    const h = decodeAll(p.hash.slice(1)).replace(/^[a-z_]+=/i, "");
    if (isHttp(h)) out.push(h);
  }
  return out;
}

/** Devuelve las URLs incrustadas en `url` (puede ser una lista vacía). */
export function unwrapUrl(url) {
  const found = new Set();
  const pp = proofpoint(url);
  if (pp && isHttp(pp)) found.add(pp);
  const p = tryParse(url);
  if (p) {
    const s = specific(p);
    if (s) found.add(s);
    for (const g of generic(p)) found.add(g);
  }
  found.delete(url);
  return [...found].map((u) => u.trim().replace(/[\s"'<>]+$/, ""));
}
