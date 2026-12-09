// Cliente del Worker headhunter-redirects (ver worker/).

const ENDPOINT_KEY = "hh.redirects.endpoint";
const AUTO_KEY = "hh.redirects.auto";
export const DEFAULT_ENDPOINT = "https://redirects.sogra.es/";
const CONCURRENCY = 3;

const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* modo privado */ } },
  del(k) { try { localStorage.removeItem(k); } catch { /* */ } },
};

export const getEndpoint = () => (store.get(ENDPOINT_KEY) ?? DEFAULT_ENDPOINT).trim();
export const setEndpoint = (v) => store.set(ENDPOINT_KEY, (v || "").trim());
// Por defecto NO se resuelven solas: visitar la URL puede avisar al atacante.
export const getAuto = () => store.get(AUTO_KEY) === "1";
export const setAuto = (on) => store.set(AUTO_KEY, on ? "1" : "0");

const cache = new Map();

export async function resolve(url, endpoint = getEndpoint()) {
  if (cache.has(url)) return cache.get(url);
  if (!endpoint) throw new Error("Sin resolvedor configurado");
  const u = new URL(endpoint);
  u.searchParams.set("url", url);
  let res;
  try {
    res = await fetch(u, { headers: { Accept: "application/json" } });
  } catch {
    throw new Error("No se pudo contactar con el resolvedor");
  }
  if (res.status === 403) throw new Error("Origen no permitido por el Worker");
  if (!res.ok) throw new Error(`El resolvedor respondió ${res.status}`);
  const data = await res.json();
  cache.set(url, data);
  return data;
}

export async function resolveMany(urls, onResult) {
  const queue = [...urls];
  let fatal = null;
  const worker = async () => {
    while (queue.length) {
      const url = queue.shift();
      if (fatal) { onResult(url, null, fatal); continue; }
      try {
        onResult(url, await resolve(url), null);
      } catch (err) {
        if (/contactar|Origen|Sin resolvedor/.test(err.message)) fatal = err;
        onResult(url, null, err);
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, queue.length) }, worker));
  return fatal;
}
