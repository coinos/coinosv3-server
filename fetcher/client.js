// The registrar's side of fetcher/server.js. What comes back was written by a
// stranger (or by a fetcher a stranger has taken over), so it is size-capped
// and only the expected fields of the expected types are passed on.
import { lstatSync } from 'node:fs';

const MAX = 64 * 1024;
const str = (v, n) => (typeof v === 'string' ? v.slice(0, n) : '');
const webUrl = (v) => (typeof v === 'string' && v.length <= 2048 && /^https?:\/\//i.test(v) ? v : '');

export function cleanPreview(r) {
  if (!r || typeof r !== 'object') return null;
  const out = { url: webUrl(r.url), title: str(r.title, 200), description: str(r.description, 300), image: webUrl(r.image), site: str(r.site, 80) };
  return out.url && (out.title || out.image) ? out : null;
}

// `base` is an http address, or the path of the socket file the two containers
// share instead of a network: the host can't filter traffic inside one docker
// network, so a taken-over fetcher would otherwise reach the registrar's port.
export function fetcherClient(base, fetchFn = fetch) {
  const unix = base.startsWith('/') ? base : null;
  async function ask(job, body, ms = 32_000) {
    // The folder is the fetcher's to write in: a link there could lead to
    // another service's socket.
    if (unix && !lstatSync(unix).isSocket()) throw new Error('fetcher socket is not a socket');
    const res = await fetchFn(`${unix ? 'http://fetcher' : base}/${job}`, {
      ...(unix ? { unix } : {}),
      method: 'POST', redirect: 'error', decompress: false, signal: AbortSignal.timeout(ms),
      headers: { 'content-type': 'application/json', 'accept-encoding': 'identity' }, body: JSON.stringify(body),
    });
    if (!res.ok) { await res.body?.cancel().catch(() => {}); throw new Error(`fetcher answered ${res.status}`); }
    const reader = res.body.getReader(); const parts = []; let n = 0;
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if ((n += value.length) > MAX) { await reader.cancel().catch(() => {}); throw new Error('fetcher answer too big'); }
      parts.push(value);
    }
    return JSON.parse(Buffer.concat(parts).toString('utf8')).result ?? null;
  }
  const object = (r) => (r && typeof r === 'object' && !Array.isArray(r) ? r : null);
  return {
    fetchPreview: async (url) => cleanPreview(await ask('preview', { url })),
    fetchLnurlPay: async (url) => object(await ask('lnurlpay', { url })),
    fetchLnurlInvoice: async (params, q) => object(await ask('lnurlinvoice', { params, q })),
    postWebhook: async (url, body) => str(await ask('webhook', { url, body }), 120) || 'error: no answer',
    vetWebhookUrl: async (url) => { const r = await ask('vet', { url }); return r == null ? null : str(r, 120) || 'invalid url'; },
  };
}
