import { test, expect } from 'bun:test';
import { fetchLnurlPay } from './preview.js';
// A real server whose answers are packed, valid or broken: neither is unpacked.
const good = JSON.stringify({ tag: 'payRequest', callback: 'https://x.test/cb' });
const asked = [];
const srv = Bun.serve({ port: 0, fetch(req) {
  asked.push(req.headers.get('accept-encoding'));
  const kind = new URL(req.url).pathname.split('/').pop();
  if (kind === 'plain') return new Response(good);
  if (kind === 'gzip') return new Response(Bun.gzipSync(Buffer.from(good)), { headers: { 'content-encoding': 'gzip' } });
  return new Response(new Uint8Array([0xff, 0xfe, 0x13, 0x37, 0, 1, 2]), { headers: { 'content-encoding': 'br' } });
} });
const via = (u, o) => fetch(`http://127.0.0.1:${srv.port}${new URL(u).pathname}`, o);
const get = (k) => fetchLnurlPay('https://x.test/.well-known/lnurlp/' + k, via, async (s) => new URL(s));
test('a plain answer is read', async () => expect((await get('plain'))?.tag).toBe('payRequest'));
test('a packed answer is refused, never unpacked', async () => {
  expect(await get('gzip')).toBe(null); expect(await get('broken')).toBe(null);
  expect(asked.every((a) => a === 'identity')).toBe(true); srv.stop(true);
});
