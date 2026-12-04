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
