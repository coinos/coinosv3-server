// bun test names/offers.test.js — the real server.js over a pretend node and float
import { test, expect, mock } from 'bun:test';
import { createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { finalizeEvent, generateSecretKey, getPublicKey } from 'nostr-tools/pure';
import { offerIsOf, offerName, offerPayee } from './offers.js';

test('a name offer goes under', () => {
  const names = { '00@x': { pubkey: 'mallory', manager: 'victor' }, 'victor@x': { pubkey: 'victor' }, 'zoe@x': { pubkey: 'login', manager: 'wallet' } };
  expect(offerName(names, 'victor').name).toBe('victor@x');
  expect(offerName(names, 'wallet').name).toBe('zoe@x');
  expect(offerName(names, 'nobody').status).toBe(400);
  names['01@x'] = { pubkey: 'mallory', manager: 'wallet' };
  expect(offerName(names, 'wallet').status).toBe(409);
  expect(offerName(names, 'wallet', 'zoe@x').name).toBe('zoe@x');
  for (const n of ['victor@x', 'none@x', '__proto__']) expect(offerName(names, 'wallet', n).status).toBe(403);
});

test('who an offer pays', () => {
  const names = { 'alice@x': { pubkey: 'nina' }, 'alicia@y': { pubkey: 'alice' }, 'alicia@x': { pubkey: 'alice' } };
  expect(offerPayee(names, { key: 'alice@x', pubkey: 'alice' })).toBe('alicia@x');
  expect(offerPayee(names, { key: 'alice@x', pubkey: 'gone' })).toBe('alice@x'); // delivery checks the key and parks it
  expect(offerPayee(names, { key: 'alice@x' })).toBe('alice@x');
  expect(offerIsOf({ key: 'alice@x', pubkey: 'alice' }, 'nina', 'alice@x')).toBe(false);
});

const queue = [], paid = {}, minted = {}, disabled = new Set(), sent = [];
let n = 0, handler;
const node = { async call(m, p = {}) {
  if (m === 'offer') { const c = `${p.description}|${p.issuer || ''}`, id = (minted[c] ||= `offer${++n}`); return { offer_id: id, bolt12: `lno1${id}` }; }
  if (m === 'disableoffer') { disabled.add(p.offer_id); return {}; }
  if (m === 'invoice') return { payment_hash: createHash('sha256').update(`i${++n}`).digest('hex'), bolt11: `lnbc${n}` };
  if (m === 'waitanyinvoice') { while (!queue.length) await Bun.sleep(5); return queue.shift(); }
  if (m === 'listinvoices') return { invoices: paid[p.payment_hash] ? [paid[p.payment_hash]] : [] };
  if (m === 'listpays') return { pays: [] };
  if (m === 'listpeerchannels') return { channels: [] };
  if (m === 'getinfo') return { id: '02' };
  throw new Error(m);
} };

test('payments follow the key, not the name', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'names-'));
  writeFileSync(join(dir, 'c.json'), JSON.stringify({ domain: 'coinos.io', domains: { 'coinos.io': { dns: false, welcome: false } }, ln: {},
    forwarder: { mnemonic: 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about', ark: 'x', esplora: 'x' },
    stateFile: join(dir, 'none.json'), dbFile: join(dir, 'n.db') }));
  process.env.NAMES_CONFIG = join(dir, 'c.json');
  mock.module('../bridge/ln.js', () => ({ lnBackend: () => node }));
  mock.module('../coinosv3/src/ark/manager.js', () => ({ ArkManager: class {
    state = { actions: [], vtxos: [] }; serverPub = new Uint8Array(33); chain = { tipHeight: async () => 1 };
    async init() { return this; } async sync() {} balance() { return { spendableSat: 1e6 }; } address() { return 'ark1float'.padEnd(40, 'x'); }
    _capDepth() { return 100; } deepCoins() { return []; } refreshFee() { return 0; }
    async send(dest, sat) { sent.push([dest, sat]); }
  } }));
  const proto = await import('../coinosv3/src/ark/proto.js');
  mock.module('../coinosv3/src/ark/proto.js', () => ({ ...proto, decodeAddress: () => ({ arkId: 'aa' }), arkIdFromServerPubkey: () => Uint8Array.of(0xaa) }));
  const realFetch = globalThis.fetch, realServe = Bun.serve;
  globalThis.fetch = async () => new Response('', { status: 404 });
  Bun.serve = (o) => ((handler = o.fetch), { port: 0 });
  await import('./server.js');
  Bun.serve = realServe;

  let ip = 0;
  const call = async (sk, method, path, body) => {
    const u = `https://names.test${path}`, text = body ? JSON.stringify(body) : '';
    const ev = finalizeEvent({ kind: 27235, created_at: Math.floor(Date.now() / 1000), content: '', tags: [['u', u], ['method', method], ['payload', createHash('sha256').update(text).digest('hex')]] }, sk);
    const r = await handler(new Request(u, { method, headers: { authorization: `Nostr ${Buffer.from(JSON.stringify(ev)).toString('base64')}`, 'x-forwarded-for': `10.0.0.${++ip}` }, ...(text ? { body: text } : {}) }), {});
    return { status: r.status, ...(await r.json()) };
  };
  const [victor, mallory, alice, nina, login, wallet] = Array.from({ length: 6 }, generateSecretKey);
  const reg = async (sk, name, dest, manager) => expect((await call(sk, 'POST', '/register', { name, domain: 'coinos.io', uri: `bitcoin:?ark=ark1${dest}`, ...(manager ? { manager } : {}) })).status).toBe(200);
  const settle = async (x, sat) => {
    const before = sent.length;
    const inv = { status: 'paid', payment_hash: createHash('sha256').update(`p${++n}`).digest('hex'), pay_index: n, amount_received_msat: sat * 1000, ...x };
    paid[inv.payment_hash] = inv; queue.push(inv);
    await Bun.sleep(60);
    return sent.length > before ? sent.at(-1).join(' ') : 'not delivered';
  };
  const pay = (id, sat) => settle({ local_offer_id: id }, sat);

  // a stranger names Victor's key as manager, and deletes their account
  await reg(victor, 'victor', 'VICTOR');
  const pool = (await call(victor, 'POST', '/offer', { memo: 'pool' })).offerId;
  expect(await pay(pool, 1000)).toBe('ark1VICTOR 1000');
  await reg(mallory, 'aaa', 'MALLORY', getPublicKey(victor));
  expect((await call(mallory, 'POST', '/account/delete', {})).status).toBe(200);
  expect(disabled.has(pool)).toBe(false);
  await reg(mallory, 'aaa', 'MALLORY', getPublicKey(victor));
  expect(await pay((await call(victor, 'POST', '/offer', { memo: 'pool2' })).offerId, 50_000)).toBe('ark1VICTOR 50000');
  expect((await call(victor, 'GET', '/offer')).offers.length).toBe(2);

  // Alice renames and Nina takes the old name: offers and open invoices stay Alice's
  await reg(alice, 'alice', 'ALICE');
  const payroll = (await call(alice, 'POST', '/offer', { memo: 'payroll' })).offerId;
  const inv = await handler(new Request('https://names.test/lnurlp/alice/cb?domain=coinos.io&amount=5000000', { headers: { 'x-forwarded-for': '10.1.0.1' } }), {}).then((r) => r.json());
  expect(inv.pr).toBeTruthy();
  const hash = createHash('sha256').update(`i${inv.pr.slice(4)}`).digest('hex');
  await reg(alice, 'alicia', 'ALICE2');
  expect((await call(alice, 'DELETE', '/register', { name: 'alice', domain: 'coinos.io' })).status).toBe(200);
  await reg(nina, 'alice', 'NINA');
  expect(await pay(payroll, 30_000)).toBe('ark1ALICE2 30000');
  expect(await settle({ payment_hash: hash }, 5000)).toBe('ark1ALICE2 5000');
  expect((await call(nina, 'GET', '/offer')).offers).toEqual([]);
  expect((await call(nina, 'POST', '/offer', { memo: 'payroll' })).status).toBe(409);
  expect(await pay((await call(nina, 'POST', '/offer', { memo: 'mine' })).offerId, 7000)).toBe('ark1NINA 7000');

  // a wallet key that manages a login's name says which name it means
  await reg(login, 'zoe', 'ZOE', getPublicKey(wallet));
  await reg(mallory, 'bbb', 'MALLORY', getPublicKey(wallet));
  expect((await call(wallet, 'POST', '/offer', { memo: 'z' })).status).toBe(409);
  const z = await call(wallet, 'POST', '/offer', { memo: 'z', name: 'zoe@coinos.io' });
  expect(await pay(z.offerId, 4000)).toBe('ark1ZOE 4000');
  expect((await call(wallet, 'GET', '/offer?name=zoe%40coinos.io')).offers.length).toBe(1);
  // nobody holds the key's name any more: the money waits, it doesn't go to the new holder
  expect((await call(alice, 'DELETE', '/register', { name: 'alicia', domain: 'coinos.io' })).status).toBe(200);
  expect(await pay(payroll, 900)).toBe('not delivered');
  globalThis.fetch = realFetch;
});
