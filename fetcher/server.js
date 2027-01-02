// Opens strangers' addresses for the registrar: link previews, Lightning
// address lookups, webhook deliveries. A page took over the process that read
// it on 2027-01-01, and that process was names, which held keys and the
// Lightning sockets. So this runs by itself, in a container with no secrets,
// no data and no way to our other machines (compose.yml, fetcher/README.md);
// whatever a page does to it, there is nothing here to take.
import { fetchPreview, fetchLnurlPay, fetchLnurlInvoice, postWebhook, vetWebhookUrl } from '../names/preview.js';

const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
export const JOBS = {
  preview: (b) => fetchPreview(String(b.url)),
  lnurlpay: (b) => fetchLnurlPay(String(b.url)),
  lnurlinvoice: (b) => fetchLnurlInvoice(obj(b.params), obj(b.q)),
  webhook: (b) => postWebhook(String(b.url), obj(b.body)),
  vet: (b) => vetWebhookUrl(String(b.url)),
};
const MAX_ACTIVE = 40;
let active = 0;

export async function handle(req, jobs = JOBS) {
  const url = new URL(req.url);
  if (url.pathname === '/health') return Response.json({ ok: true, active });
  const name = url.pathname.slice(1);
  if (req.method !== 'POST' || !Object.hasOwn(jobs, name)) return Response.json({ error: 'not found' }, { status: 404 });
  if (active >= MAX_ACTIVE) return Response.json({ error: 'busy' }, { status: 503 });
  active++;
  try { return Response.json({ result: (await jobs[name](await req.json())) ?? null }); }
  catch { return Response.json({ error: 'failed' }, { status: 502 }); }
  finally { active--; }
}

if (import.meta.main) {
  Bun.serve({ port: Number(process.env.FETCHER_PORT || 8811), idleTimeout: 60, maxRequestBodySize: 64 * 1024, fetch: (req) => handle(req) });
  console.log(new Date().toISOString(), 'fetcher up');
}
