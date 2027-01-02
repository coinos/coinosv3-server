import { test, expect } from 'bun:test';
import { rmSync, symlinkSync } from 'node:fs';
import { handle } from './server.js';
import { fetcherClient, cleanPreview } from './client.js';
import { vetWebhookUrl, postWebhook } from '../names/preview.js';

const serve = (fetch) => { const s = Bun.serve({ port: 0, hostname: '127.0.0.1', fetch }); return [fetcherClient(`http://127.0.0.1:${s.port}`), () => s.stop(true)]; };
test('a job goes through and its answer comes back', async () => {
  const jobs = { preview: async (b) => ({ url: b.url, title: 'T', image: 'javascript:alert(1)', extra: 'x' }), vet: async () => null, webhook: async () => 'ok', lnurlpay: async () => ({ tag: 'payRequest' }) };
  const [c, stop] = serve((r) => handle(r, jobs));
  expect(await c.fetchPreview('https://a.b/')).toEqual({ url: 'https://a.b/', title: 'T', description: '', image: '', site: '' });
  expect(await c.vetWebhookUrl('https://a.b/')).toBe(null);
  expect(await c.postWebhook('https://a.b/', {})).toBe('ok');
  expect(await c.fetchLnurlPay('https://a.b/')).toEqual({ tag: 'payRequest' });
  stop();
});
test('unknown jobs and failures', async () => {
  const [c, stop] = serve((r) => handle(r, { preview: async () => { throw new Error('secret detail'); } }));
  await expect(c.fetchPreview('x')).rejects.toThrow('502');
  await expect(c.vetWebhookUrl('x')).rejects.toThrow('404');
  stop();
});
test('a huge answer is dropped', async () => {
  const [c, stop] = serve(() => Response.json({ result: { title: 'x'.repeat(100_000) } }));
  await expect(c.fetchPreview('x')).rejects.toThrow('too big');
  stop();
});
test('cleanPreview passes on nothing odd', () => {
  expect(cleanPreview('x')).toBe(null);
  expect(cleanPreview({ url: 'file:///etc/passwd', title: 'x' })).toBe(null);
});
test('webhooks only go to public https hosts', async () => {
  for (const u of ['http://example.com/', 'https://127.0.0.1/', 'https://[::1]/', 'https://10.0.0.1/', 'https://a:b@example.com/', 'https://x.local/', 'nonsense'])
    { expect(await vetWebhookUrl(u)).toBeTruthy(); expect(await postWebhook(u, {})).toStartWith('refused'); }
});
test('the two talk over a socket file, and a link in its place is not followed', async () => {
  const sock = `/tmp/fetcher-${crypto.randomUUID()}.sock`, link = `${sock}.link`;
  const s = Bun.serve({ unix: sock, fetch: (r) => handle(r, { webhook: async () => 'ok' }) });
  symlinkSync(sock, link);
  expect(await fetcherClient(sock).postWebhook('https://a.b/', {})).toBe('ok');
  await expect(fetcherClient(link).postWebhook('https://a.b/', {})).rejects.toThrow('not a socket');
  await expect(fetcherClient('/tmp/nosuch.sock').postWebhook('https://a.b/', {})).rejects.toThrow();
  s.stop(true); rmSync(link); rmSync(sock, { force: true });
});
