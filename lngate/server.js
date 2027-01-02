// The registrar's only way to the Lightning nodes. A node's rpc socket can do
// anything: send every coin, close channels, load a plugin (a shell inside the
// node, 2027-01-01). This service holds the sockets and passes on only the
// calls names makes, only with the parameters names uses, and only so much
// money out per payment, hour and day. names gets a token for this service.
import { readFileSync } from 'node:fs';
import { timingSafeEqual } from 'node:crypto';
import { lnBackend } from '../bridge/ln.js';

// method -> the parameters it may carry
export const CALLS = {
  getinfo: [], listpeerchannels: [], decode: ['string'],
  invoice: ['amount_msat', 'label', 'description', 'expiry', 'deschashonly', 'preimage', 'exposeprivatechannels', 'cltv'],
  offer: ['amount', 'description', 'issuer', 'label', 'single_use'], disableoffer: ['offer_id'],
  listinvoices: ['payment_hash', 'label', 'index', 'start', 'limit'], waitanyinvoice: ['lastpay_index', 'timeout'],
  listpays: ['payment_hash', 'bolt11', 'status'], listsendpays: ['payment_hash', 'bolt11', 'status'],
  waitsendpay: ['payment_hash', 'timeout', 'partid', 'groupid'],
  getroutes: ['source', 'destination', 'amount_msat', 'layers', 'maxfee_msat', 'final_cltv', 'maxdelay', 'maxparts'],
  pay: ['bolt11', 'maxfee', 'retry_for'],
  sendpay: ['route', 'payment_hash', 'bolt11', 'payment_secret'],
};
const msat = (v) => {
  const n = typeof v === 'number' ? v : /^\d+(msat)?$/.test(String(v?.msat ?? v)) ? parseInt(String(v?.msat ?? v), 10) : NaN;
  return Number.isSafeInteger(n) && n > 0 ? n : NaN;
};
const feeMsat = (v) => { const m = /^(\d+)(sat|msat)?$/.exec(String(v ?? '')); return m ? Number(m[1]) * (m[2] === 'sat' ? 1000 : 1) : NaN; };

export class Refused extends Error {}

export function gate(node, { paySat, hourSat, daySat }, now = Date.now) {
  const out = []; // { at, msat }: everything let out in the last day
  const spent = (ms) => out.reduce((n, x) => n + (x.at > now() - ms ? x.msat : 0), 0);
  function spend(amount) {
    if (!Number.isSafeInteger(amount) || amount <= 0) throw new Refused('amount unknown');
    while (out.length && out[0].at <= now() - 86_400_000) out.shift();
    if (amount > paySat * 1000) throw new Refused(`over the ${paySat} sat limit for one payment`);
    if (spent(3_600_000) + amount > hourSat * 1000) throw new Refused(`over the ${hourSat} sat limit for an hour`);
    if (spent(86_400_000) + amount > daySat * 1000) throw new Refused(`over the ${daySat} sat limit for a day`);
    // counted before it is sent and never given back: a failure we only think
    // happened must not open room for more
    out.push({ at: now(), msat: amount });
  }
  return {
    async call(method, params = {}) {
      if (!Object.hasOwn(CALLS, method)) throw new Refused(`${method} is not allowed`);
      if (!params || typeof params !== 'object' || Array.isArray(params)) throw new Refused('named parameters only');
      for (const k of Object.keys(params)) if (!CALLS[method].includes(k)) throw new Refused(`${method}: ${k} is not allowed`);
      if (method === 'pay') {
        const dec = await node.call('decode', { string: String(params.bolt11) });
        const amount = msat(dec.amount_msat);
        const fee = feeMsat(params.maxfee);
        if (!(fee <= Math.max(10_000, amount * 0.02))) throw new Refused('fee limit missing or too high');
        spend(amount + fee);
      } else if (method === 'sendpay') {
        // what leaves is what the first hop carries
        if (!Array.isArray(params.route) || !params.route.length) throw new Refused('no route');
        spend(msat(params.route[0].amount_msat ?? params.route[0].msatoshi));
      }
      return node.call(method, params);
    },
  };
}

const same = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && timingSafeEqual(x, y); };

export function handler(nodes, token, log = () => {}) {
  return async (req, server) => {
    const url = new URL(req.url);
    if (url.pathname === '/health') return Response.json({ ok: true });
    if (req.method !== 'POST' || url.pathname !== '/call') return Response.json({ error: 'not found' }, { status: 404 });
    if (!token || !same(req.headers.get('x-gate-token') || '', token)) return Response.json({ error: 'unauthorized' }, { status: 401 });
    server?.timeout?.(req, 0); // waitanyinvoice and waitsendpay hold the line for minutes
    let b; try { b = await req.json(); } catch { return Response.json({ error: 'bad request' }, { status: 400 }); }
    const node = Object.hasOwn(nodes, b?.node) ? nodes[b.node] : null;
    if (!node) return Response.json({ error: 'no such node' }, { status: 404 });
    try { return Response.json({ result: await node.call(String(b.method), b.params ?? {}) }); }
    catch (e) {
      if (e instanceof Refused) { log(`REFUSED ${b.node} ${String(b.method).slice(0, 40)}: ${e.message}`); return Response.json({ error: `refused: ${e.message}` }, { status: 403 }); }
      return Response.json({ error: String(e.message || e).slice(0, 400), code: e.code }, { status: 502 });
    }
  };
}

if (import.meta.main) {
  const CFG = JSON.parse(readFileSync(process.env.LNGATE_CONFIG, 'utf8'));
  const log = (...a) => console.log(new Date().toISOString(), ...a);
  const nodes = {};
  for (const [name, n] of Object.entries(CFG.nodes)) {
    nodes[name] = gate(lnBackend({
      kind: 'socket', path: n.path,
      // a restarted node makes a new socket file and the mount goes stale:
      // exit, and docker's restart mounts the new one
      onDead: (e) => { log(`${name}: socket dead (${e.message}); exiting for a fresh mount`); process.exit(1); },
    }), n.limits);
  }
  if (!CFG.token || CFG.token.length < 32) throw new Error('lngate needs a token');
  Bun.serve({ port: Number(process.env.LNGATE_PORT || 8810), idleTimeout: 255, maxRequestBodySize: 256 * 1024, fetch: handler(nodes, CFG.token, log) });
  log('lngate up:', Object.keys(nodes).join(', '));
}
