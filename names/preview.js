// Link previews for the wallet's feed: the Open Graph card a page describes
// for itself (title, one line of description, a picture, the site's name).
// A browser can't read another site's HTML, so the registrar fetches it
// once on the reader's behalf and hands back only what a card needs.
//
// The server sees more than the internet does (containers, the LAN), so a
// URL is fetched only after its host resolves to public addresses — and
// again after every redirect. Bodies are capped, and only HTML is read.
import { promises as dns } from 'node:dns';

const MAX_BODY = 512 * 1024;
const TIMEOUT_MS = 7000;
const MAX_HOPS = 4;
// Never unpack a stranger's compressed body: a broken Brotli page ran code in
// this process on 2027-01-01 (CVE-2026-111497, Bun <= 1.4.3). We ask for plain
// bytes and leave anything else packed, whatever version of Bun runs this.
export const RAW = { decompress: false };
const PLAIN = { 'accept-encoding': 'identity' };
const isPacked = (res) => !/^(|identity)$/i.test((res.headers.get('content-encoding') || '').trim());
const UA = 'Mozilla/5.0 (compatible; coinos-link-preview/1.0; +https://coinos.io)';

const isPrivate4 = (ip) => {
  const p = ip.split('.').map(Number);
  return p[0] === 10 || p[0] === 127 || p[0] === 0
    || (p[0] === 172 && p[1] >= 16 && p[1] <= 31)
    || (p[0] === 192 && p[1] === 168)
    || (p[0] === 169 && p[1] === 254)
    || (p[0] === 100 && p[1] >= 64 && p[1] <= 127)
    || p[0] >= 224;
};
const isPrivate6 = (ip) => {
  const s = ip.toLowerCase();
  if (s === '::1' || s === '::') return true;
  if (s.startsWith('::ffff:')) return isPrivate4(s.slice(7));
  return /^(fc|fd|fe[89ab])/.test(s);
};
export const isPrivateIp = (ip) => (ip.includes(':') ? isPrivate6(ip) : isPrivate4(ip));

// A URL the server may fetch: http(s), a default port, a public host.
async function publicUrl(str) {
  let u;
  try { u = new URL(str); } catch { return null; }
  if (!/^https?:$/.test(u.protocol)) return null;
  if (u.port && u.port !== '80' && u.port !== '443') return null;
  if (u.username || u.password) return null;
  const host = u.hostname.replace(/^\[|\]$/g, '');
  if (!host || host === 'localhost' || /\.(local|internal|localhost)$/i.test(host)) return null;
  let addrs;
  try { addrs = await dns.lookup(host, { all: true }); } catch { return null; }
  if (!addrs.length || addrs.some((a) => isPrivateIp(a.address))) return null;
  return u;
}

const ENTITIES = { amp: '&', quot: '"', apos: "'", lt: '<', gt: '>', nbsp: ' ', ndash: '–', mdash: '—', hellip: '…',
  lsquo: '‘', rsquo: '’', ldquo: '“', rdquo: '”', laquo: '«', raquo: '»', copy: '©', reg: '®', trade: '™', middot: '·', bull: '•', euro: '€', pound: '£' };
const decodeEntities = (s) => String(s || '')
  .replace(/&#x([0-9a-f]+);/gi, (_, h) => { try { return String.fromCodePoint(parseInt(h, 16)); } catch { return ''; } })
  .replace(/&#(\d+);/g, (_, d) => { try { return String.fromCodePoint(Number(d)); } catch { return ''; } })
  .replace(/&([a-z]+);/gi, (m, e) => ENTITIES[e.toLowerCase()] ?? m);
const tidy = (s, max) => decodeEntities(s).replace(/\s+/g, ' ').trim().slice(0, max);

// Every <meta> in the head, whichever way its attributes are ordered.
function metaTags(html) {
  const out = [];
  const re = /<meta\s+([^>]*?)\/?>/gi;
  let m;
  while ((m = re.exec(html))) {
    const attrs = {};
    const ar = /([a-zA-Z:_-]+)\s*=\s*("([^"]*)"|'([^']*)'|([^\s"'>]+))/g;
    let a;
    while ((a = ar.exec(m[1]))) attrs[a[1].toLowerCase()] = a[3] ?? a[4] ?? a[5] ?? '';
    const key = (attrs.property || attrs.name || attrs.itemprop || '').toLowerCase();
    if (key && attrs.content != null) out.push([key, attrs.content]);
  }
  return out;
}

// What a card shows, from a page's HTML. Exported for the tests.
export function parsePreview(html, baseUrl) {
  const head = html.slice(0, MAX_BODY);
  const meta = new Map();
  for (const [k, v] of metaTags(head)) if (!meta.has(k) && v.trim()) meta.set(k, v);
  const pick = (...keys) => { for (const k of keys) if (meta.get(k)) return meta.get(k); return ''; };
  const titleTag = (head.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || '';
  const title = tidy(pick('og:title', 'twitter:title') || titleTag, 200);
  const description = tidy(pick('og:description', 'twitter:description', 'description'), 300);
  let image = pick('og:image:secure_url', 'og:image', 'twitter:image', 'twitter:image:src');
  if (image) {
    try { image = new URL(decodeEntities(image).trim(), baseUrl).href; } catch { image = ''; }
    if (!/^https?:/.test(image)) image = '';
  }
  let site = tidy(pick('og:site_name'), 80);
  if (!site) { try { site = new URL(baseUrl).hostname.replace(/^www\./, ''); } catch {} }
  if (!title && !image) return null;
  return { url: baseUrl, title, description, image, site };
}

// Read at most MAX_BODY bytes of a response.
async function readCapped(res) {
  const reader = res.body?.getReader();
  if (!reader) return '';
  const chunks = []; let got = 0;
  while (got < MAX_BODY) {
    const { value, done } = await reader.read();
    if (done) break;
    chunks.push(value); got += value.length;
  }
  try { await reader.cancel(); } catch {}
  return new TextDecoder('utf-8', { fatal: false }).decode(Buffer.concat(chunks.map((c) => Buffer.from(c))));
}

// Fetch a page and describe it, or null when there is nothing to show
// (not HTML, unreachable, a private host, no title or picture).
export async function fetchPreview(str) {
  let u = await publicUrl(str);
  for (let hop = 0; u && hop < MAX_HOPS; hop++) {
    let res;
    try {
      res = await fetch(u.href, {
        redirect: 'manual',
        signal: AbortSignal.timeout(TIMEOUT_MS),
        ...RAW,
        headers: { ...PLAIN, 'user-agent': UA, accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.1', 'accept-language': 'en' },
      });
    } catch { return null; }
    if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
      let next;
      try { next = new URL(res.headers.get('location'), u.href).href; } catch { return null; }
      try { await res.body?.cancel(); } catch {}
      u = await publicUrl(next);
      continue;
    }
    if (!res.ok || isPacked(res)) { try { await res.body?.cancel(); } catch {} return null; }
    const type = (res.headers.get('content-type') || '').toLowerCase();
    if (!/text\/html|application\/xhtml/.test(type)) { try { await res.body?.cancel(); } catch {} return null; }
    const html = await readCapped(res);
    return parsePreview(html, u.href);
  }
  return null;
}

// A Lightning address's pay parameters (LUD-16 step one), for the wallet when
// the browser can't fetch them itself: some hosts answer
// /.well-known/lnurlp/<name> with a redirect that carries no CORS header
// (speed.app → appapi.tryspeed.com, 2026-12-04), and a browser refuses to
// follow it. Same guards as previews: public hosts only, rechecked after every
// redirect, a capped body. Only that one path, only JSON; null when unusable.
export const LNURLP_PATH = /^\/\.well-known\/lnurlp\/[A-Za-z0-9._+-]{1,64}$/;
// GET a JSON object with those guards; null when unusable.
async function guardedJson(u, fetchFn, resolve) {
  for (let hop = 0; u && hop < MAX_HOPS; hop++) {
    let res;
    try {
      res = await fetchFn(u.href, {
        redirect: 'manual',
        signal: AbortSignal.timeout(TIMEOUT_MS),
        ...RAW,
        headers: { ...PLAIN, 'user-agent': 'Mozilla/5.0 (compatible; coinos-lnurl/1.0; +https://coinos.io)', accept: 'application/json' },
      });
    } catch { return null; }
    if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
      let next;
      try { next = new URL(res.headers.get('location'), u.href).href; } catch { return null; }
      try { await res.body?.cancel(); } catch {}
      u = await resolve(next);
      if (u && u.protocol !== 'https:') return null;
      continue;
    }
    if (isPacked(res)) { try { await res.body?.cancel(); } catch {} return null; }
    try {
      const d = JSON.parse(await readCapped(res));
      return d && typeof d === 'object' ? d : null;
    } catch { return null; }
  }
  return null;
}
const lnurlError = (d) => (String(d.status).toUpperCase() === 'ERROR' ? { status: 'ERROR', reason: String(d.reason || 'error').slice(0, 300) } : null);

export async function fetchLnurlPay(str, fetchFn = fetch, resolve = publicUrl) {
  const u = await resolve(str);
  if (!u || u.protocol !== 'https:' || !LNURLP_PATH.test(u.pathname)) return null;
  const d = await guardedJson(u, fetchFn, resolve);
  if (!d) return null;
  if (d.tag === 'payRequest' && typeof d.callback === 'string' && /^https:\/\//.test(d.callback)) return d;
  return lnurlError(d);
}

// Step two, the invoice, for a host whose callback the browser can't read
// either (api.shakepay.com sends no CORS header, 2026-12-24). `params` are
// what fetchLnurlPay got, so the only URL ever asked is the one the address
// itself names; the caller chooses just the standard LUD-06/12, NIP-57 fields.
export async function fetchLnurlInvoice(params, q, fetchFn = fetch, resolve = publicUrl) {
  const amount = Number(q.amount);
  if (!Number.isSafeInteger(amount) || amount <= 0 || amount < Number(params.minSendable) || amount > Number(params.maxSendable))
    return { status: 'ERROR', reason: 'amount out of range' };
  const u = await resolve(params.callback);
  if (!u || u.protocol !== 'https:') return null;
  u.searchParams.set('amount', String(amount));
  for (const [k, max] of [['nostr', 6000], ['lnurl', 1000], ['comment', Math.min(1000, Number(params.commentAllowed) || 0)]])
    if (q[k] && q[k].length <= max) u.searchParams.set(k, q[k]);
  const d = await guardedJson(u, fetchFn, resolve);
  if (!d) return null;
  return lnurlError(d) || (typeof d.pr === 'string' && /^ln[a-z0-9]{20,4000}$/i.test(d.pr) ? { pr: d.pr } : null);
}

// A webhook address its owner typed in: https, and a public host only.
export async function vetWebhookUrl(raw) {
  let u;
  try { u = new URL(String(raw)); } catch { return 'invalid url'; }
  if (u.protocol !== 'https:') return 'url must be https';
  if (u.username || u.password) return 'no credentials in the url';
  if (u.hostname.length > 253 || /^(localhost|.*\.(local|internal|lan|home|arpa))$/i.test(u.hostname)) return 'private host';
  let addrs;
  try { addrs = await dns.lookup(u.hostname.replace(/^\[|\]$/g, ''), { all: true }); } catch { return 'host does not resolve'; }
  if (!addrs.length) return 'host does not resolve';
  return addrs.some((a) => isPrivateIp(a.address)) ? 'host resolves to a private address' : null;
}

// Deliver one webhook; says how it went. The answer's body is never read.
export async function postWebhook(raw, body) {
  const bad = await vetWebhookUrl(raw);
  if (bad) return 'refused: ' + bad;
  try {
    const res = await fetch(raw, {
      method: 'POST', redirect: 'error', ...RAW, signal: AbortSignal.timeout(10_000),
      headers: { ...PLAIN, 'content-type': 'application/json' }, body: JSON.stringify(body),
    });
    res.body?.cancel().catch(() => {});
    return res.ok ? 'ok' : `http ${res.status}`;
  } catch (e) { return 'error: ' + String(e.message || 'fetch failed').slice(0, 80); }
}
