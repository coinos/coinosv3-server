// bun test names/lnurl-proxy.test.js
import { test, expect } from 'bun:test';
import { fetchLnurlPay } from './preview.js';

const ok = async (s) => { try { const u = new URL(s); return /internal/.test(u.hostname) ? null : u; } catch { return null; } };
const pay = { tag: 'payRequest', callback: 'https://api.example/cb', minSendable: 1000, maxSendable: 1e9, metadata: '[]' };
const site = (routes) => async (url) => {
  const r = routes[url];
  if (!r) return new Response('nope', { status: 404 });
  if (r.to) return new Response('', { status: 301, headers: { location: r.to } });
  return Response.json(r.body, { status: r.status || 200 });
};

test('follows a redirect to the pay parameters (speed.app)', async () => {
  const f = site({ 'https://speed.example/.well-known/lnurlp/bob': { to: 'https://api.example/.well-known/lnurlp/*/speed/bob' },
    'https://api.example/.well-known/lnurlp/*/speed/bob': { body: pay } });
  expect(await fetchLnurlPay('https://speed.example/.well-known/lnurlp/bob', f, ok)).toEqual(pay);
});
test('only a Lightning address path, only https', async () => {
  const f = site({ 'https://a.example/anything': { body: pay } });
  expect(await fetchLnurlPay('https://a.example/anything', f, ok)).toBeNull();
  expect(await fetchLnurlPay('http://a.example/.well-known/lnurlp/bob', f, ok)).toBeNull();
});
test('a redirect into a private host is refused', async () => {
  const f = site({ 'https://a.example/.well-known/lnurlp/bob': { to: 'https://x.internal/secret' } });
  expect(await fetchLnurlPay('https://a.example/.well-known/lnurlp/bob', f, ok)).toBeNull();
});
test("the host's own error comes back as an error", async () => {
  const f = site({ 'https://a.example/.well-known/lnurlp/bob': { body: { status: 'ERROR', reason: 'no such user' }, status: 404 } });
  expect(await fetchLnurlPay('https://a.example/.well-known/lnurlp/bob', f, ok)).toEqual({ status: 'ERROR', reason: 'no such user' });
});
test('anything that is not pay parameters is dropped', async () => {
  const f = site({ 'https://a.example/.well-known/lnurlp/bob': { body: { hello: 1 } } });
  expect(await fetchLnurlPay('https://a.example/.well-known/lnurlp/bob', f, ok)).toBeNull();
});

// step two: the invoice, for a callback the browser can't read (Shakepay)
import { fetchLnurlInvoice } from './preview.js';
const PR = 'lnbc10n1p' + 'q'.repeat(60);
test('asks only the callback the address names, with the standard fields', async () => {
  let asked; const f = async (u) => { asked = new URL(u); return Response.json({ pr: PR, extra: 1 }); };
  expect(await fetchLnurlInvoice({ ...pay, callback: 'https://api.example/cb?id=7', commentAllowed: 5 },
    { amount: '5000', comment: 'hi', lnurl: 'lnurl1x', nostr: '{}', url: 'https://evil.example', id: '8' }, f, ok)).toEqual({ pr: PR });
  expect(asked.origin + asked.pathname).toBe('https://api.example/cb');
  expect(Object.fromEntries(asked.searchParams)).toEqual({ id: '7', amount: '5000', comment: 'hi', lnurl: 'lnurl1x', nostr: '{}' });
});
test('no invoice for a bad amount, a private callback or a non-invoice', async () => {
  let n = 0; const f = async () => { n++; return Response.json({ pr: PR }); };
  for (const amount of [undefined, '0', '-1', '1.5', '999', '1000000001', 'x']) expect((await fetchLnurlInvoice(pay, { amount }, f, ok)).status).toBe('ERROR');
  expect(await fetchLnurlInvoice({ ...pay, callback: 'https://x.internal/cb' }, { amount: '5000' }, f, ok)).toBeNull();
  expect(n).toBe(0);
  expect(await fetchLnurlInvoice(pay, { amount: '5000' }, async () => Response.json({ secret: 1 }), ok)).toBeNull();
  expect(await fetchLnurlInvoice(pay, { amount: '5000' }, async () => Response.json({ status: 'ERROR', reason: 'limit' }), ok)).toEqual({ status: 'ERROR', reason: 'limit' });
});
