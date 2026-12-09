// headhunter-redirects: Cloudflare Worker que sigue las redirecciones de una URL
// y devuelve la cadena completa. El navegador no puede hacerlo por sí mismo
// (CORS oculta las cabeceras Location de otros dominios).
//
//   GET /?url=https://bit.ly/xyz
//   -> { input, final, hops, chain: [{ url, status, via, location? }], error? }
//
// Sigue redirecciones HTTP 3xx, <meta http-equiv="refresh"> y los
// window.location / location.replace más simples. Nunca devuelve el contenido
// de las páginas visitadas.

const MAX_HOPS = 10;
const TIMEOUT_MS = 8000;
const MAX_BODY = 512 * 1024;
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    const allowed = (env.ALLOWED_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean);
    const originOk = !origin || allowed.includes("*") || allowed.includes(origin);
    const cors = {
      "Access-Control-Allow-Origin": originOk && origin ? origin : allowed[0] || "null",
      "Access-Control-Allow-Methods": "GET, OPTIONS",
      "Access-Control-Max-Age": "86400",
      Vary: "Origin",
    };

    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    if (request.method !== "GET") return json({ error: "Método no permitido" }, 405, cors);
    if (!originOk) return json({ error: "Origen no permitido" }, 403, cors);

    const target = new URL(request.url).searchParams.get("url");
    if (!target) return json({ error: "Falta el parámetro url" }, 400, cors);

    const result = await follow(target);
    return json(result, 200, { ...cors, "Cache-Control": "public, max-age=600" });
  },
};

function json(body, status, headers) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...headers },
  });
}

function blockedHost(u) {
  const h = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) return true;
  if (/^(0|10|127)\./.test(h) || /^169\.254\./.test(h) || /^192\.168\./.test(h) || /^172\.(1[6-9]|2\d|3[01])\./.test(h)) return true;
  if (/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(h)) return true;
  if (h === "::1" || /^f[cd][0-9a-f]{2}:/.test(h) || /^fe[89ab][0-9a-f]:/.test(h)) return true;
  return false;
}

export async function follow(input) {
  const chain = [];
  const seen = new Set();
  let current;
  try {
    current = new URL(input);
  } catch {
    return { input, final: input, hops: 0, chain, error: "URL no válida" };
  }

  let via = "inicio";
  for (let i = 0; i <= MAX_HOPS; i++) {
    if (!/^https?:$/.test(current.protocol)) {
      chain.push({ url: current.href, status: null, via, note: "Esquema no HTTP" });
      break;
    }
    if (blockedHost(current)) {
      chain.push({ url: current.href, status: null, via, note: "Host interno bloqueado" });
      break;
    }
    if (seen.has(current.href)) {
      chain.push({ url: current.href, status: null, via, note: "Bucle de redirección" });
      break;
    }
    seen.add(current.href);

    let res;
    try {
      res = await fetch(current.href, {
        method: "GET",
        redirect: "manual",
        headers: { "User-Agent": UA, Accept: "text/html,application/xhtml+xml,*/*;q=0.8", "Accept-Language": "es-ES,es;q=0.9,en;q=0.8" },
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
    } catch (err) {
      chain.push({ url: current.href, status: null, via, note: err?.name === "TimeoutError" ? "Tiempo agotado" : "Error de conexión" });
      break;
    }

    const hop = { url: current.href, status: res.status, via };
    chain.push(hop);

    const loc = res.headers.get("Location");
    if (res.status >= 300 && res.status < 400 && loc) {
      hop.location = loc;
      try { current = new URL(loc, current); } catch { hop.note = "Location no válido"; break; }
      via = "http";
      cancel(res);
      continue;
    }

    const ct = res.headers.get("Content-Type") || "";
    const refresh = res.headers.get("Refresh");
    let next = refresh ? refreshTarget(refresh) : null;
    let nextVia = next ? "refresh" : null;
    if (!next && res.ok && /html/i.test(ct)) {
      const html = await readLimited(res, MAX_BODY);
      next = metaRefresh(html);
      nextVia = next ? "meta" : null;
      if (!next) { next = jsRedirect(html); nextVia = next ? "js" : null; }
    } else {
      cancel(res);
    }
    if (!next) break;
    try {
      const n = new URL(decodeEntities(next), current);
      if (n.href === current.href) break;
      current = n;
      via = nextVia;
    } catch {
      break;
    }
  }

  const last = chain[chain.length - 1];
  return {
    input,
    final: last ? last.url : input,
    hops: Math.max(0, chain.length - 1),
    chain,
    truncated: chain.length > MAX_HOPS,
  };
}

function cancel(res) {
  try { res.body?.cancel(); } catch { /* ignore */ }
}

async function readLimited(res, max) {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const chunks = [];
  let size = 0;
  while (size < max) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    size += value.length;
  }
  try { reader.cancel(); } catch { /* ignore */ }
  const buf = new Uint8Array(Math.min(size, max));
  let off = 0;
  for (const c of chunks) {
    const part = c.subarray(0, Math.min(c.length, buf.length - off));
    buf.set(part, off);
    off += part.length;
    if (off >= buf.length) break;
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(buf);
}

function refreshTarget(value) {
  const m = /url\s*=\s*['"]?([^'";]+)/i.exec(value);
  return m ? m[1].trim() : null;
}

function metaRefresh(html) {
  for (const m of html.matchAll(/<meta\b[^>]*>/gi)) {
    const tag = m[0];
    if (!/http-equiv\s*=\s*["']?refresh/i.test(tag)) continue;
    const c = /content\s*=\s*(["'])(.*?)\1/i.exec(tag) || /content\s*=\s*([^\s>]+)/i.exec(tag);
    const t = c && refreshTarget(c[2] ?? c[1]);
    if (t) return t;
  }
  return null;
}

function jsRedirect(html) {
  const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)].map((m) => m[1]).join("\n");
  const m =
    /(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=\s*(["'`])([^"'`]+)\1/i.exec(scripts) ||
    /location\.(?:replace|assign)\(\s*(["'`])([^"'`]+)\1\s*\)/i.exec(scripts);
  return m ? m[2] : null;
}

function decodeEntities(s) {
  return s.replace(/&amp;/g, "&").replace(/&#x2f;/gi, "/").replace(/&#47;/g, "/").replace(/&quot;/g, '"');
}
