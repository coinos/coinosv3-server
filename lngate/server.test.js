import { test, expect } from 'bun:test';
import { gate, handler, Refused, CALLS } from './server.js';
import { lnBackend } from '../bridge/ln.js';

const fake = (amount = 100_000_000) => { const sent = []; return { sent, call: async (m, p) => { if (m === 'decode') return { amount_msat: amount }; sent.push([m, p]); return { ok: m }; } }; };
const LIM = { paySat: 200_000, hourSat: 250_000, daySat: 300_000 };

test('refuses everything names has no use for', async () => {
  const n = fake(); const g = gate(n, LIM);
  for (const m of ['withdraw', 'close', 'plugin', 'fundchannel', 'keysend', 'exposesecret', 'setconfig', 'txprepare', 'xpay', 'sendonion', 'injectpaymentonion', 'stop', 'constructor', '__proto__', 'toString'])
    await expect(g.call(m, {})).rejects.toThrow(Refused);
  await expect(g.call('pay', { bolt11: 'x', maxfee: '1sat', partial_msat: 1 })).rejects.toThrow('partial_msat');
  await expect(g.call('pay', ['x'])).rejects.toThrow('named');
  expect(n.sent).toEqual([]);
});
test('caps per payment, hour and day, counting fees', async () => {
  let t = 1e12; const n = fake(); const g = gate(n, LIM, () => t);
  const pay = () => g.call('pay', { bolt11: 'x', maxfee: '500sat', retry_for: 60 });
  await pay(); await pay();
  await expect(pay()).rejects.toThrow('hour');
  t += 3_600_001;
  await expect(pay()).rejects.toThrow('day');
  t += 86_400_001; await pay();
  await expect(gate(fake(200_000_001), LIM).call('pay', { bolt11: 'x', maxfee: '1sat' })).rejects.toThrow('one payment');
  expect(n.sent.length).toBe(3);
});
test('a pay needs a known amount and a sane fee limit', async () => {
  await expect(gate(fake(undefined === 1), LIM).call('pay', { bolt11: 'x', maxfee: '1sat' })).rejects.toThrow(Refused);
  for (const maxfee of [undefined, '50000sat', '1btc', '-1sat']) await expect(gate(fake(), LIM).call('pay', { bolt11: 'x', maxfee })).rejects.toThrow('fee');
});
test('sendpay counts the first hop', async () => {
  const g = gate(fake(), LIM);
  await g.call('sendpay', { route: [{ amount_msat: 1000 }, { amount_msat: 900 }], payment_hash: 'h' });
  await expect(g.call('sendpay', { route: [{ amount_msat: 999_000_000 }, { amount_msat: 1 }], payment_hash: 'h' })).rejects.toThrow('one payment');
  await expect(g.call('sendpay', { route: [{}], payment_hash: 'h' })).rejects.toThrow('unknown');
  await expect(g.call('sendpay', { route: [], payment_hash: 'h' })).rejects.toThrow('route');
});
test('over http: token, node and error passing, through the registrar client', async () => {
  const s = Bun.serve({ port: 0, hostname: '127.0.0.1', fetch: handler({ main: gate(fake(), LIM) }, 't'.repeat(32)) });
  const url = `http://127.0.0.1:${s.port}`;
  const ln = (token, node = 'main') => lnBackend({ kind: 'gate', url, token, node });
  expect(await ln('t'.repeat(32)).call('getinfo')).toEqual({ ok: 'getinfo' });
  await expect(ln('wrong').call('getinfo')).rejects.toThrow('unauthorized');
  await expect(ln('t'.repeat(32), 'constructor').call('getinfo')).rejects.toThrow('no such node');
  await expect(ln('t'.repeat(32)).call('withdraw', { destination: 'x' })).rejects.toThrow('refused');
  s.stop(true);
});
test('every call the registrar makes is on the list, with its parameters', async () => {
  const src = (await Promise.all(['names/server.js', 'names/withdraw.js', 'bridge/ln.js'].map((f) => Bun.file(new URL('../' + f, import.meta.url)).text()))).join('\n');
  const used = [...src.matchAll(/\.call\('([a-z]+)'/g)].map((m) => m[1]);
  expect(used.length).toBeGreaterThan(20);
  for (const m of used) expect(CALLS).toHaveProperty(m);
});
