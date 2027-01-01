// BIP-353 name registrar for halwallet.app — gives every hal user a
// ₿name@halwallet.app payment address.
//
// Auth on every write is NIP-98 (HTTP Auth, kind 27235).
//
// A name is a DNSSEC-signed TXT record at
//   <name>.user._bitcoin-payment.halwallet.app
// whose content is a BIP-21 `bitcoin:` URI (for hal users: an ark address,
// extensible later with lno= etc). This service is the write path: it
// validates a claim signed by the wallet's nostr key, enforces first-come
// ownership by that key, and mirrors the record into Cloudflare DNS.
//
// WHAT THIS SERVICE LEARNS: name ↔ nostr pubkey ↔ payment URI. All of it is
// public by construction (DNS is public). It cannot spend anything.
//
// Deliberately dumb: one SQLite file (store.js), no accounts, no email.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { verifyEvent, finalizeEvent, generateSecretKey, getPublicKey } from 'nostr-tools/pure';
import * as nip44 from 'nostr-tools/nip44';
import { wrapManyEvents } from 'nostr-tools/nip17';
import { SimplePool } from 'nostr-tools/pool';
import { npubEncode, decode as nip19Decode } from 'nostr-tools/nip19';
import { createHash, randomBytes } from 'node:crypto';
import { HDKey } from '@scure/bip32';
import { mnemonicToSeedSync } from '@scure/bip39';
import { lnBackend } from '../bridge/ln.js';
import { ArkManager } from '../coinosv3/src/ark/manager.js';
import { fetchPreview, fetchLnurlPay, fetchLnurlInvoice } from './preview.js';
import { dnsUpdate } from './dns-update.js';
import { translate, translateDeepl, languages } from './translate.js';
import { decodeAddress, arkIdFromServerPubkey } from '../coinosv3/src/ark/proto.js';
import { decodeNoffer } from '../coinosv3/src/noffer.js';
import { decodeBolt11 } from '../coinosv3/src/ark/lightning.js';
import { decodeOffer } from '../coinosv3/src/bolt12.js';
import { registrationIdentity } from './ownership.js';
import { openStore } from './store.js';
import { withdrawService } from './withdraw.js';
import { accountOf, accountBlockers, forgetAccount } from './forget.js';
import { tolerantParams } from './lnurl-params.js';
import { migrateGrantRefusal } from './migrate-check.js';

const CFG = JSON.parse(readFileSync(process.env.NAMES_CONFIG
  || join(import.meta.dir, 'config.json'), 'utf8'));
// { port, domains: { '<domain>': { zoneId, welcome?, dns? } }, domain (default), cfEmail, cfKey,
//   dbFile (SQLite state), stateFile (the old JSON state, imported once),
//   ln: { kind:'socket', path } — the ASP's CLN, for per-name bolt12 offers,
//   forwarder: { mnemonic, ark, esplora, network } — a small float ark wallet
//     that forwards settled offer payments to the name's ark address }

const DOMAIN = CFG.domain || 'coinos.io'; // the default domain for claims
const PUBLIC_BASE = CFG.publicBase || 'https://names.coinos.io';
const DOMAINS = CFG.domains || { [DOMAIN]: { zoneId: CFG.zoneId } };
const STATE = CFG.stateFile || join(import.meta.dir, 'data', 'names.json');
const DB = CFG.dbFile || STATE.replace(/\.json$/, '') + '.db';
const TTL = 300;                 // record TTL: BIP-353 wallets cache by this

const log = (...a) => console.log(new Date().toISOString(), ...a);

// addresses refused outright (config `blockedIps`, kept out of the repo)
const BLOCKED_IPS = new Set(CFG.blockedIps || []);

// names that must never be claimable
const RESERVED = new Set([
  'admin', 'administrator', 'root', 'hal', 'halwallet', 'www', 'mail', 'help',
  'support', 'info', 'pay', 'payments', 'wallet', 'staging', 'names', 'api',
  'user', 'users', 'coinos', 'nostr', 'ark', 'test', 'dev', 'security', 'abuse',
]);
// Names that read as an official coinos account ("coinossecurity" was taken on
// 2026-12-30 to phish the operator under a genuine coinos.io address). Nobody
// may newly take one; an account that already holds one keeps it.
const OFFICIAL = 'admin|administrator|support|security|secure|help|helpdesk|team|official|staff|service|services|verify|verification|verified|mod|moderator|info|contact|recovery|recover|refund|refunds|alert|alerts|billing|system|root|owner|dev|ops|abuse|legal|compliance|update|updates|notice|bot';
const OFFICIAL_RE = new RegExp(`^(the)?(c[o0][i1l]n[o0]s(io)?(${OFFICIAL})|(${OFFICIAL})c[o0][i1l]n[o0]s(io)?)[0-9]*$`);
const official = (name) => OFFICIAL_RE.test(name.replace(/[._-]/g, ''));
const NAME_RE = /^[a-z0-9][a-z0-9._-]{0,29}$/;
// What a NEW name may be: letters and digits, 2–24 — coinos v2's rule
// (/^[\p{L}\p{N}]{2,24}$/u there), held to ASCII because a name is a DNS
// label here. NAME_RE stays the wider test for names that already exist
// (a dozen claimed before the rule: bitcoin-education, barefoot.strider…),
// v2 migrations carrying their own name, and npub-shaped defaults.
const NEW_NAME_RE = /^[a-z0-9]{2,24}$/;
const NEW_NAME_ERR = 'names can only have letters and numbers (2–24)';

// State lives in SQLite: each persist() is one transaction that rewrites only
// the records that changed. On the first start the old JSON state file is
// imported (a corrupt one stops startup rather than importing nothing).
const store = openStore(DB, { legacyJson: STATE });
const state = store.state;
function persist() { store.persist(); }

// ---------------------------------------------------------------------------
// Cloudflare DNS
// ---------------------------------------------------------------------------

const CF = 'https://api.cloudflare.com/client/v4';
const cfHeaders = {
  'X-Auth-Email': CFG.cfEmail, 'X-Auth-Key': CFG.cfKey, 'content-type': 'application/json',
};
const recordName = (name, domain) => `${name}.user._bitcoin-payment.${domain}`;

// A domain with `knot` in its config keeps its BIP-353 records on our own
// DNS server (dns/: Knot on cs, signed, served from ovh2), the subtree
// user._bitcoin-payment.<domain> delegated there — Cloudflare's per-zone
// record quota (3,500 on Pro) can't hold one record per name. Records are
// replaced whole (recordId 'knot'); a Cloudflare record a name still has
// from before is removed as it's rewritten.
const KNOT_ID = 'knot';
async function knotWrite(name, domain, uri, existingId) {
  await dnsUpdate(DOMAINS[domain].knot, [{ name: recordName(name, domain), value: uri }], TTL);
  if (existingId && existingId !== KNOT_ID) await cfDeleteRecord(domain, existingId).catch((e) => log(`old cloudflare record ${existingId} stayed: ${e.message}`));
  return KNOT_ID;
}
async function cfWrite(name, domain, uri, existingId) {
  if (DOMAINS[domain]?.knot) return knotWrite(name, domain, uri, existingId);
  // A domain whose config says dns: false gets no BIP-353 records: its names
  // are LNURL and NIP-05 only. paff.club: every browser's tipping wallet
  // claims a name there, the zone hit Cloudflare's record quota ("Record quota
  // exceeded", 81045) and claims failed, while its records were never usable
  // (DNSSEC is off there). A record kept from before goes as its name updates.
  if (DOMAINS[domain]?.dns === false) {
    if (existingId) await cfDelete(domain, existingId).catch((e) => log(`dns record ${existingId} stayed: ${e.message}`));
    return null;
  }
  // TXT character-strings cap at 255 bytes; BIP-353 readers concatenate the
  // chunks in order, so a long ark+lno URI just spans several quoted strings.
  const zoneId = DOMAINS[domain]?.zoneId;
  if (!zoneId) throw new Error('unknown domain');
  const chunks = uri.match(/.{1,255}/g).map((c) => `"${c}"`).join(' ');
  const body = JSON.stringify({
    type: 'TXT', name: recordName(name, domain), content: chunks, ttl: TTL,
  });
  const url = existingId
    ? `${CF}/zones/${zoneId}/dns_records/${existingId}`
    : `${CF}/zones/${zoneId}/dns_records`;
  const r = await fetch(url, { method: existingId ? 'PUT' : 'POST', headers: cfHeaders, body });
  const j = await r.json();
  if (!j.success) throw new Error('dns write failed: ' + JSON.stringify(j.errors).slice(0, 200));
  return j.result.id;
}
async function cfDelete(domain, recordId, name) {
  if (!recordId) return; // a name on a domain without records (dns: false)
  if (DOMAINS[domain]?.knot) {
    if (name) await dnsUpdate(DOMAINS[domain].knot, [{ name: recordName(name, domain), value: null }], TTL);
    if (recordId !== KNOT_ID) await cfDeleteRecord(domain, recordId).catch(() => {});
    return;
  }
  return cfDeleteRecord(domain, recordId);
}
async function cfDeleteRecord(domain, recordId) {
  const zoneId = DOMAINS[domain]?.zoneId;
  if (!zoneId) throw new Error('unknown domain');
  const r = await fetch(`${CF}/zones/${zoneId}/dns_records/${recordId}`, {
    method: 'DELETE', headers: cfHeaders,
  });
  const j = await r.json();
  if (!j.success) throw new Error('dns delete failed');
}

// ---------------------------------------------------------------------------
// bolt12 offers + the settle forwarder
// ---------------------------------------------------------------------------
// Each name gets a static BOLT 12 offer on the ASP's CLN, published in the
// DNS record as lno=. Offer payments land on the ASP node, so a forwarder
// pushes each settled payment on to the name's ark address from a small
// float wallet (an ordinary arkoor send — free). Custody window: the seconds
// between LN settle and the ark send. The float must be topped up by the
// operator; LN income accrues on the node as the offset.

// ---------------------------------------------------------------------------
// LNURL-pay: the same address, payable by wallets that have never heard of
// DNS payment instructions (which is most of them).
//
// Two ways to produce the invoice, preferring the one that touches no funds:
//   1. ASK THE RECIPIENT. If their wallet published a CLINK offer key we send
//      it a kind-21001 request over nostr; their wallet (or its service
//      worker) mints an invoice against their own balance and we just hand it
//      back. Nothing passes through us.
//   2. MINT HERE. Otherwise our node issues the invoice and the settle
//      forwarder pushes the money on to their address, exactly like the
//      BOLT 12 offer path — custodial for the seconds in between.
const OFFER_KIND = 21001;
const LNURL_RELAYS = ['wss://relay.coinos.io', 'wss://relay.damus.io', 'wss://nos.lol'];
const pool = new SimplePool();

// Our own nostr identity: used to ask recipients for invoices, and to sign
// NIP-57 zap receipts for payments we mint ourselves.
if (!state.serviceSk) { state.serviceSk = Buffer.from(generateSecretKey()).toString('hex'); persist(); }
const SERVICE_SK = Uint8Array.from(Buffer.from(state.serviceSk, 'hex'));
const SERVICE_PK = getPublicKey(SERVICE_SK);

// ---------------------------------------------------------------------------
// Welcome DM — every first-time registrant gets a NIP-17 DM from Adam.
// config: welcome: { sk: '<hex privkey>', message: '…' }. The registration is
// the one moment we reliably know a new user's npub, so it doubles as the
// "new user" signal. One per pubkey, ever (state.welcomed).
// ---------------------------------------------------------------------------

const WELCOME = CFG.welcome && /^[0-9a-f]{64}$/.test(CFG.welcome.sk || '') ? {
  sk: Uint8Array.from(Buffer.from(CFG.welcome.sk, 'hex')),
  message: CFG.welcome.message || 'Welcome to coinos!',
} : null;

async function inboxRelaysOf(pubkey) {
  try {
    const evs = await pool.querySync(LNURL_RELAYS, { kinds: [10002, 10050], authors: [pubkey] }, { maxWait: 4000 });
    const newest = (kind) => evs.filter((e) => e.kind === kind).sort((a, b) => b.created_at - a.created_at)[0];
    const dm = newest(10050);
    if (dm) { const r = dm.tags.filter((t) => t[0] === 'relay' && t[1]).map((t) => t[1]); if (r.length) return r.slice(0, 4); }
    const rl = newest(10002);
    if (rl) return rl.tags.filter((t) => t[0] === 'r' && (!t[2] || t[2] === 'read')).map((t) => t[1]).slice(0, 4);
  } catch {}
  return [];
}

async function sendWelcome(pubkey, linkedKeys = []) {
  if (!WELCOME) return;
  state.welcomed ||= {};
  // One welcome per PERSON, not per key: a Google sign-up claims twice —
  // the wallet key takes the placeholder name, then the real npub takes
  // its own with the wallet key as manager — and greeting each pubkey put
  // two identical DMs in the same inbox.
  const keys = [pubkey, ...linkedKeys].filter((k) => /^[0-9a-f]{64}$/.test(k || ''));
  const seen = keys.some((k) => state.welcomed[k]);
  for (const k of keys) state.welcomed[k] ||= Date.now();
  persist();
  if (seen) return;
  try {
    // wrapManyEvents returns [sender-copy, recipient] — publish ONLY the
    // recipient's wrap. A sender copy per registrant flooded Adam's own
    // clients with an endless stream of his own welcome message.
    const [, toPeer] = wrapManyEvents(WELCOME.sk, [{ publicKey: pubkey }], WELCOME.message);
    const inbox = await inboxRelaysOf(pubkey);
    const relays = [...new Set([...inbox, ...LNURL_RELAYS])];
    // Count acknowledgements, not attempts: a socket that died under the
    // pool (the home uplink drops every connection at once) swallows a
    // publish without a word, and four welcomes on 2026-10-07 went nowhere
    // while the log said "sent". Nobody heard it → drop those sockets and
    // try again on fresh ones, then say what really happened.
    let acked = await publishAcked(relays, toPeer);
    for (let i = 1; !acked.length && i <= 3; i++) {
      try { pool.close(relays); } catch {}
      await new Promise((r) => setTimeout(r, 5000 * i));
      acked = await publishAcked(relays, toPeer);
    }
    if (acked.length) log(`welcome DM sent to ${pubkey.slice(0, 12)} (${acked.join(', ')})`);
    else {
      for (const k of keys) delete state.welcomed[k]; persist(); // undelivered: the next claim may try again
      log(`welcome DM to ${pubkey.slice(0, 12)} FAILED: no relay accepted it`);
    }
  } catch (e) {
    log('welcome DM failed: ' + e.message);
  }
}

// Publish and return the relays that answered OK within the time limit.
async function publishAcked(relays, ev, ms = 10000) {
  const timeout = new Promise((_, j) => setTimeout(() => j(new Error('timeout')), ms));
  const res = await Promise.allSettled(pool.publish(relays, ev).map((p) => Promise.race([p, timeout])));
  return relays.filter((_, i) => res[i].status === 'fulfilled').map((r) => r.replace(/^wss:\/\//, ''));
}

const lnurlMeta = (address) => JSON.stringify([
  ['text/plain', `Paying ${address}`],
  ['text/identifier', address],
]);

// Ask the recipient's own CLINK service for an invoice (kind 21001).
// dest: { pubkey, relays, offerId } — a hal wallet listening on our relays,
// or an external service (Lightning.Pub beside the user's own node) on the
// relay its noffer names.
function requestInvoiceFromWallet(dest, { amountSat, description, zap }) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => { if (!done) { done = true; try { sub.close(); } catch {} resolve(v); } };
    const key = nip44.getConversationKey(SERVICE_SK, dest.pubkey);
    const payload = { offer: dest.offerId, amount_sats: amountSat };
    if (description) payload.description = description.slice(0, 100);
    if (zap) payload.zap = zap;
    const req = finalizeEvent({
      kind: OFFER_KIND, created_at: Math.floor(Date.now() / 1000),
      tags: [['p', dest.pubkey], ['clink_version', '1']],
      content: nip44.encrypt(JSON.stringify(payload), key),
    }, SERVICE_SK);
    const sub = pool.subscribeMany(dest.relays,
      { kinds: [OFFER_KIND], '#e': [req.id], since: Math.floor(Date.now() / 1000) - 5 },
      {
        onevent: (ev) => {
          try {
            const body = JSON.parse(nip44.decrypt(ev.content, key));
            if (body.bolt11) return finish(body.bolt11);
          } catch {}
        },
      });
    Promise.allSettled(pool.publish(dest.relays, req)).catch(() => {});
    setTimeout(() => finish(null), 6000); // services that aren't listening
  });
}

// Where CLINK invoice requests for this name go. An external noffer the
// owner registered wins over the hal wallet's own offer key — pointing the
// name at their node is an explicit choice.
const clinkDest = (rec) => (rec?.noffer
  ? { pubkey: rec.noffer.pubkey, relays: [...new Set([rec.noffer.relay, ...LNURL_RELAYS])], offerId: rec.noffer.offerId || '' }
  : rec?.offerPk ? { pubkey: rec.offerPk, relays: LNURL_RELAYS, offerId: 'zap_default' } : null);

// An invoice a CLINK service hands back is only usable if it demands exactly
// the sats owed on the right network — paying (or relaying) one on trust
// would let a hostile service name any amount.
// An invoice a payer can actually pay: the right amount, the right network,
// and not about to expire — an Ark server answers a payment hash it already
// holds with THAT invoice, and a wallet whose receive counter slipped once
// handed back a days-old one; the payer saw "invoice expired".
function usableInvoice(pr, sat, network = null) {
  try {
    const dec = decodeBolt11(pr);
    if (dec.amountMsat !== BigInt(sat) * 1000n) return false;
    if (network && dec.network !== network) return false;
    if (dec.expiresAt && dec.expiresAt < Date.now() + 60_000) return false;
    return true;
  } catch { return false; }
}

// The node's socket file is mounted into this container; when the node is
// restarted the mount goes stale and every invoice fails until this process
// is restarted too (2026-11-12, 2026-11-20). Exit and let docker do that.
const ln = CFG.ln ? lnBackend({
  ...CFG.ln,
  onDead: (e) => {
    console.error(`lightning socket dead for a minute (${e.message}); exiting so the restart mounts the new one`);
    process.exit(1);
  },
}) : null;
// The first ASP's CLN (bcln), whose key was stolen on 2026-12-04, kept
// running only for the offers already out in the world: mining-pool payout
// addresses, the lno= in BIP-353 records. It mints nothing new. Payments to
// those offers settle here like any other, and its takings are swept on to
// the float within a minute (sweepLegacy), so all that ever sits on a node
// whose key someone else holds is what arrived since the last sweep.
const lnLegacy = CFG.lnLegacy ? lnBackend({
  ...CFG.lnLegacy,
  onDead: (e) => {
    console.error(`legacy lightning socket dead for a minute (${e.message}); exiting so the restart mounts the new one`);
    process.exit(1);
  },
}) : null;
// Optional mutinynet CLN — lets staging sell (play-money) hats. Nothing else
// uses it: names, offers and forwards remain mainnet affairs.
const lnMut = CFG.lnMut ? lnBackend(CFG.lnMut) : null;

// -- routing-fee quotes (the /lnquote endpoint) ------------------------------

// Ark locks are sat-granular and the locked surplus IS xpay's maxfee, which
// binds hard — a 9 msat route under a 0 budget fails outright (verified live:
// "Could not find route without excessive cost", then the +1-sat retry paid).
// So sub-sat fees round UP: the honest minimum a client can bring is 1 sat.
// Making those truly free needs the ASP to bring the msats itself (captaind
// patch: floor max_routing_fee at 1 sat), not a rounder-down here.
const quoteSat = (msat) => Math.ceil(msat / 1000);

const _nodeIds = new Map();
async function ourNodeId(lnq = ln) {
  if (!_nodeIds.has(lnq)) _nodeIds.set(lnq, (await lnq.call('getinfo')).id);
  return _nodeIds.get(lnq);
}

// Ask askrene (the router xpay itself uses) what delivering amountMsat to
// dest would cost from here. The maxfee passed in is only the SEARCH cap —
// generous on purpose, since the user sees and approves the quoted fee
// before anything is locked.
async function routeFeeMsat(our, dest, amountMsat, finalCltv, lnq = ln) {
  const cap = Math.max(50_000, Math.ceil(amountMsat * 0.05));
  const r = await lnq.call('getroutes', {
    source: our, destination: dest, amount_msat: amountMsat,
    // localchans FIRST: it re-adds our channels with their advertised fees,
    // so sourcefree must come after it to zero our own hops (verified live —
    // the other order quotes 1 sat on a direct-peer payment).
    layers: ['auto.localchans', 'auto.sourcefree'],
    maxfee_msat: cap, final_cltv: finalCltv,
  });
  if (!r.routes || !r.routes.length) throw new Error('no route found');
  const sent = r.routes.reduce((s, rt) => s + Number(rt.path[0].amount_msat), 0);
  const delivered = r.routes.reduce((s, rt) => s + Number(rt.amount_msat), 0);
  return Math.max(0, sent - delivered);
}
let fwd = null; // the float ark wallet
// where the float's state lives: one key per float, since a new float (new
// seed, new server) must never load another's coins ('fwdArk2' = ark2's)
const FWD_KEY = ['fwdArk', 'fwdArk2'].includes(CFG.forwarder?.stateKey) ? CFG.forwarder.stateKey : 'fwdArk';
if (CFG.forwarder?.mnemonic) {
  const account = HDKey.fromMasterSeed(mnemonicToSeedSync(CFG.forwarder.mnemonic)).derive("m/86'/0'/9'");
  fwd = await new ArkManager({
    account,
    storage: {
      load: () => state[FWD_KEY] || null,
      save: (s) => { state[FWD_KEY] = s; persist(); },
    },
    arkUrl: CFG.forwarder.ark, esploraUrl: CFG.forwarder.esplora, network: CFG.forwarder.network || 'mainnet',
  }).init();
  // Read the mailbox before reporting: a top-up sent while we were down (or
  // between syncs) lives there, and balance() only counts what state has seen.
  await fwd.sync().catch(() => {});
  log(`forwarder ark wallet ready — float ${fwd.balance().spendableSat} sat, receive ${fwd.address().slice(0, 24)}…`);
  // The wallet code must know the server's exit-depth cap: a send from a coin
  // at it is refused at the cosign. The submodule pinned from 10-16 didn't,
  // and picked a 13,661-sat coin at depth 100 for every forward under that
  // from 2026-11-24 00:09Z ("reports of missing deposits", Adam). Say so
  // loudly if the server ever stops publishing it.
  if (!fwd._capDepth?.()) log('forwarder: the ark server publishes no exit-depth cap — deep coins will not be skipped or flattened');
}

// Is this name's wallet on another network than this registrar's node? Then
// nothing payable may be minted for it here: a mainnet offer for a mutinynet
// wallet takes real sats that have no route onward (2,092 sat parked
// 2026-10-22, paid through staging names' mainnet offers). The ark address
// decides; without one, a staging name is a mutinynet wallet.
const REGISTRAR_TESTNET = (CFG.forwarder?.network || 'mainnet') !== 'mainnet';
function otherNetwork(uri, domain) {
  const ark = arkParamOf(uri || '');
  if (ark) return ark.startsWith('tark') !== REGISTRAR_TESTNET;
  return domain === 'staging.coinos.io' && !REGISTRAR_TESTNET;
}

// Ark servers we've left (the first one, ark.coinos.io, retired 2026-12-04):
// their addresses can't take a float send from ours.
const RETIRED_ARK_IDS = new Set(CFG.forwarder?.retiredArkIds || []);
function arkIdOf(uri) {
  const a = arkParamOf(uri || '');
  try { return a ? decodeAddress(a).arkId : null; } catch { return null; }
}
function isOurArk(uri) {
  try { return !!fwd?.serverPub && arkIdOf(uri) === Buffer.from(arkIdFromServerPubkey(fwd.serverPub)).toString('hex'); } catch { return false; }
}

// Offers minted before 2026-12-04 live on the legacy node, newer ones on the
// ASP's: retire one wherever it is. "Unknown" on one node is the normal case.
async function disableOffer(id) {
  const gone = (e) => /unknown offer|already disabled|not found/i.test(e.message);
  let err = null;
  for (const node of [ln, lnLegacy]) {
    if (node) await node.call('disableoffer', { offer_id: id }).catch((e) => { if (!gone(e)) err ||= e; });
  }
  if (err) throw err;
}

async function makeOffer(address) { // "name@domain"
  if (!ln) return null;
  const o = await ln.call('offer', { amount: 'any', description: address });
  return { offerId: o.offer_id, bolt12: o.bolt12 };
}

const arkParamOf = (uri) => {
  const m = String(uri).match(/[?&]ark=([^&]+)/);
  return m ? decodeURIComponent(m[1]) : null;
};

// A float arkoor delivery is indistinguishable from any other ark receive on
// the wallet's side (the mailbox protocol carries no memo), so remember each
// LN settlement we forwarded that way: the wallet asks /lnreceipts and
// matches by amount + delivery time to put the ⚡ on the right history rows.
// Bounded per name; entries age out on the invoice-retention horizon. Only
// float deliveries are recorded — a viaClink delivery runs the wallet's own
// LN-receive flow, which tags itself.
function recordLnReceipt(name, sat, hash) {
  const all = state.lnReceipts ||= {};
  const cutoff = Date.now() - 7 * 86400_000;
  all[name] = [...(all[name] || []).filter((r) => r.ts > cutoff),
    { sat, ts: Date.now(), ...(hash ? { hash } : {}) }].slice(-50);
}

// Deliver a settled payment to the name's owner. Two ways, and we try the
// one that works while they're asleep first:
//   1. an arkoor send from the float — instant, free, needs no cooperation
//   2. ask their wallet for an invoice and pay it over Lightning — needs no
//      float at all, but only works while something of theirs is listening
// Failing both, it queues and retries; nothing is ever dropped silently.
// Keys whose forwards are set aside for a person to look at instead of paid:
// the scripted wallet that held its Lightning claims to be paid twice
// (2026-10-27, see `inflight` below). Parked, not dropped — state.parked.
const HOLD_KEYS = new Set(['a7fc7e2cbc16949c411a982fe6cecec0c1674fb4dabbdce5702757de90386d67',
  '42a0887a748f535f0796a55601bb3d2a3bfa537b13869e9185fba26222a0a005']);

// One payment, one delivery, whoever asks: the settle loop, the retry tick
// and the operator's /admin/forward all come through here. A sale being
// delivered right now refuses a second caller (it stays queued), and a sale
// delivered once is never delivered again — the record is saved before
// anything else happens.
const delivering = new Set();
// Our invoice for a payment hash, on whichever of our nodes holds it: the
// ASP's (new offers, LNURL) or the legacy one (offers minted before 12-04).
async function paidInvoiceOf(hash) {
  for (const node of [ln, lnLegacy]) {
    if (!node) continue;
    const inv = (await node.call('listinvoices', { payment_hash: hash })).invoices?.[0];
    if (inv) return inv;
  }
  return null;
}
// Past this many sats delivered to one key within an hour, the next ones
// wait in the queue for a person (the monitor pages on a queue older than
// 30 min): a bug we haven't found yet costs at most this much per key.
const VELOCITY = { windowMs: 3600_000, maxSat: 1_500_000 };
async function forward(name, sat, hash, pubkey) {
  if (!hash) throw Object.assign(new Error('no payment hash — refusing to deliver'), { permanent: true });
  if (state.delivered?.[hash]) { log(`forward: ${hash.slice(0, 12)} was already delivered — not again`); return; }
  if (delivering.has(hash)) throw new Error('already being delivered');
  delivering.add(hash);
  try {
    // Every delivery is backed by a payment that really arrived: our node's
    // own invoice for this hash, paid, for at least this much. Whatever
    // path got here (settle loop, retry, operator), nothing goes out that
    // didn't come in.
    const inv = await paidInvoiceOf(hash);
    const got = Math.floor(Number(inv?.amount_received_msat?.msat ?? inv?.amount_received_msat ?? 0) / 1000);
    if (!inv || inv.status !== 'paid' || got < sat) {
      throw Object.assign(new Error(`no paid invoice of ${sat} sat behind ${hash.slice(0, 12)} (${inv ? inv.status + ' ' + got : 'none'}) — refusing`), { permanent: true });
    }
    const key = pubkey || state.names[name]?.pubkey || name;
    const recent = Object.values(state.deliveredTo?.[key] || {}).filter((x) => x.at > Date.now() - VELOCITY.windowMs);
    const lastHour = recent.reduce((n, x) => n + x.sat, 0);
    if (lastHour + sat > VELOCITY.maxSat) {
      log(`ALERT forward velocity: ${key.slice(0, 12)} (${name}) got ${lastHour} sat in the last hour; ${sat} more waits for a person`);
      throw new Error(`velocity hold: ${lastHour} sat delivered to this key in the last hour`);
    }
    await forwardOnce(name, sat, hash, pubkey);
    const all = state.delivered ||= {};
    all[hash] = Date.now();
    const cutoff = Date.now() - 60 * 86400_000;
    for (const [h, t] of Object.entries(all)) if (t < cutoff) delete all[h];
    const mine = (state.deliveredTo ||= {})[key] ||= {};
    mine[hash] = { sat, at: Date.now() };
    for (const [h, x] of Object.entries(mine)) if (x.at < Date.now() - VELOCITY.windowMs) delete mine[h];
    persist();
  } finally { delivering.delete(hash); }
}

async function forwardOnce(name, sat, hash, pubkey) {
  let rec = state.names[name];
  if (HOLD_KEYS.has(pubkey) || HOLD_KEYS.has(rec?.pubkey)) {
    throw Object.assign(new Error(`${name} is held for review (double-payout claims, 2026-10-27)`), { permanent: true });
  }
  // Released since the payment settled — a v2 migration swaps its throwaway
  // npub name for the real one seconds later, and payments stranded that
  // way on 2026-10-10. The money is the key's, not the name's: deliver to
  // whatever name the same key holds now.
  if (!rec && pubkey) {
    const keyed = Object.keys(state.names).filter((n) => state.names[n].pubkey === pubkey);
    const now = keyed.find((n) => n.endsWith('@' + name.split('@')[1])) || keyed[0];
    if (now) { log(`forward: ${name} is gone — ${sat} sat goes to ${now}, the same key's name now`); name = now; rec = state.names[now]; }
  }
  // released and no key to follow it by: nothing will ever answer, so it
  // waits for a person in the parked ledger instead of paging every 30 min
  if (!rec) throw Object.assign(new Error(`${name} was released and no key holds a name now`), { permanent: true });
  // A name whose ark= still names the retired server goes to wherever the
  // same key's wallet lives now. A wallet that moved to ark2 republishes its
  // address under the name it knows locally, which isn't always every name
  // its key holds: on 2026-12-09 richmartin22 (paid by a mining pool through
  // its old offer) still carried the first server's address while the same
  // key's npub1x3y5m5q carried its ark2 one. Same key, same owner, and the
  // old address can only strand the money.
  let destUri = rec.uri;
  const recKey = rec.pubkey || pubkey;
  if (arkIdOf(rec.uri) && RETIRED_ARK_IDS.has(arkIdOf(rec.uri)) && recKey) {
    const sib = Object.keys(state.names).find((n) => state.names[n].pubkey === recKey && isOurArk(state.names[n].uri));
    if (sib) {
      log(`forward: ${name}'s address is on the retired ark server — delivering to ${sib}, the same key's address on ours`);
      destUri = state.names[sib].uri;
    }
  }
  const dest = arkParamOf(destUri);
  const clink = clinkDest(rec);
  // stays queued (and loud): a returned "success" here once dropped a payment
  if (!dest && !clink) throw new Error(`nowhere to send ${sat} sat for ${name}`);
  // Where the name's wallet lives decides the routes. The float can only
  // arkoor-send on its own server; a wallet on another one (Second, say) is
  // reachable by its own Lightning invoice alone — the float step used to
  // throw first and the Lightning step never ran (manna, rogerv3: 100 tries
  // each since 10-18). A wallet on another NETWORK (a staging name's tark
  // address, paid real sats through its mainnet offer) can't be reached at all.
  let destArk = null, ownServer = false;
  try { destArk = dest && decodeAddress(dest); } catch {}
  const wrongNetwork = !!destArk && (dest.startsWith('tark') !== ((CFG.forwarder?.network || 'mainnet') !== 'mainnet'));
  try { ownServer = !!destArk && !!fwd?.serverPub && destArk.arkId === Buffer.from(arkIdFromServerPubkey(fwd.serverPub)).toString('hex'); } catch {}

  // A Lightning delivery already sent for this payment decides what happens
  // now. Waiting on it can time out while its HTLC is still out (the wallet
  // claims when it likes); a retry that paid again then paid twice — a
  // scripted wallet did exactly that, holding its claims past our 240 s, on
  // 2026-10-27 ("crit1 … double payout", ~5M). So: done is done, still out
  // is wait, and only a payment that really failed is tried again.
  const sent = hash && state.inflight?.[hash];
  // ...and the same for a float send: one that threw can still have moved
  // the coins (the cosign landed, the answer didn't). The float wallet keeps
  // every send as an action; the one made for this payment says what it did.
  if (sent?.float) {
    const acts = (fwd?.state?.actions || []).filter((a) => a.type === 'send' && a.destAddress === sent.dest
      && a.amountSat === sent.sat && Number(String(a.id).slice(5).replace(/-+$/, '')) >= sent.after);
    if (acts.some((a) => a.step === 'done')) {
      delete state.inflight[hash];
      recordLnReceipt(name, sat, hash);
      persist();
      log(`delivered ${sat} sat to ${name}: the earlier float send completed`);
      return;
    }
    // The coins went (the server cosigned and registered the arkoor to the
    // recipient's key) but the mailbox refuses the notice for good: an
    // address whose blinded mailbox id isn't a point (satoshi@coinos.io,
    // 2026-11-14: "invalid a blinded VTXO mailbox identifier", logged every
    // minute). Nothing more can be done from here — paying again would pay
    // twice — so the send is finished, the payment counts as delivered, and
    // the float's upkeep (held while any action is open) can run again.
    const refused = acts.find((a) => a.step === 'registered' && /PostArkoorMessage: status 3\b/.test(a.lastError || ''));
    if (refused) {
      refused.step = 'done';
      refused.undelivered = refused.lastError;
      fwd._save();
      delete state.inflight[hash];
      recordLnReceipt(name, sat, hash);
      persist();
      log(`delivered ${sat} sat to ${name} without a mailbox notice: the recipient's address can't receive one (${refused.lastError})`);
      return;
    }
    if (acts.some((a) => a.step !== 'failed')) throw new Error('float send for this payment still unresolved — not paying again');
    log(`forward: the earlier float send for ${name} ${acts.length ? 'failed' : 'never started'} — trying again`);
    delete state.inflight[hash];
    persist();
  } else if (sent) {
    const pays = (await ln.call('listpays', { payment_hash: sent.paymentHash })).pays || [];
    if (pays.some((x) => x.status === 'complete')) {
      delete state.inflight[hash];
      persist();
      log(`delivered ${sat} sat to ${name}: the earlier lightning payment ${sent.paymentHash.slice(0, 12)} completed`);
      return;
    }
    // (no record at all: the send never left — fine to go again)
    if (pays.some((x) => x.status === 'pending')) {
      throw new Error(`lightning delivery ${sent.paymentHash.slice(0, 12)} still in flight — not paying again`);
    }
    log(`forward: the earlier lightning payment for ${name} ${pays.length ? 'failed' : 'never left'} — trying again`);
    delete state.inflight[hash];
    persist();
  }
  const markSent = (paymentHash) => {
    if (!hash) return;
    (state.inflight ||= {})[hash] = { paymentHash, name, sat, at: Date.now() };
    persist();
  };
  const settled = () => { if (hash && state.inflight?.[hash]) { delete state.inflight[hash]; persist(); } };

  const viaFloat = async () => {
    if (!ownServer || fwd.balance().spendableSat < sat) return false;
    if (hash) { (state.inflight ||= {})[hash] = { float: true, dest, sat, name, after: Date.now() }; persist(); }
    try { await fwd.send(dest, sat); settled(); }
    catch (e) {
      // enough sats, too many coins: merge them, and the queue's next try goes
      if (/too many coins/.test(e.message)) consolidateFloat().catch((x) => log('float consolidate failed: ' + x.message));
      throw e;
    }
    recordLnReceipt(name, sat, hash);
    persist();
    log(`forwarded ${sat} sat to ${name}`);
    return true;
  };
  const viaClink = async () => {
    if (!clink || !ln) return false;
    const pr = await requestInvoiceFromWallet(clink, { amountSat: sat, description: `${name} payment` });
    if (!pr) return false;
    if (!usableInvoice(pr, sat, 'mainnet')) {
      log(`forward: ${name}'s service returned an unusable invoice — refusing to pay it`);
      return false;
    }
    // A coinos wallet's invoice is minted by our own ASP on this very node, so
    // a plain pay is a self-payment that never reaches the hold plugin: every
    // retry of a 124k forward failed that way for 12 hours on 2026-10-21.
    // Go out and back in over a channel pair instead, then wait for the
    // wallet to claim.
    const dec = await ln.call('decode', { string: pr });
    if (dec.payee === (await ln.call('getinfo')).id) {
      const pick = await circularPick();
      if (!pick || pick.cap < sat) return false;
      markSent(dec.payment_hash);
      const { paymentHash } = await payCircular(pr, pick);
      const r = await ln.call('waitsendpay', { payment_hash: paymentHash, timeout: 240 });
      if (r.status !== 'complete') throw new Error(`circular delivery ${r.status}`);
      settled();
      log(`delivered ${sat} sat to ${name} over lightning via a circular route (no float needed)`);
      return true;
    }
    markSent(dec.payment_hash);
    await ln.pay(pr, { maxfeeSat: Math.max(2, Math.ceil(sat * 0.005)) });
    settled();
    log(`delivered ${sat} sat to ${name} over lightning (no float needed)`);
    return true;
  };
  // A name pointed at its owner's own node delivers there first; the float
  // is the fallback. Everyone else gets the instant free arkoor send first.
  for (const step of rec?.noffer ? [viaClink, viaFloat] : [viaFloat, viaClink]) {
    if (await step()) return;
  }
  if (wrongNetwork) {
    throw Object.assign(new Error(`${name}'s wallet is on another network (${dest.slice(0, 5)}…) — no route for mainnet sats`), { permanent: true });
  }
  if (destArk && !ownServer) {
    throw Object.assign(new Error(`${name}'s wallet is on another ark server and isn't listening`), { foreign: true });
  }
  throw new Error(fwd && dest ? 'insufficient float and the wallet is not listening' : 'no delivery route');
}

// A queued forward that can never go (the wallet is on another network) is
// set aside with its reason instead of retried forever: the sats stay on the
// node, and state.parked is the ledger to refund or write them off from.
function queueFailedForward(p, e) {
  if (e.permanent) {
    (state.parked ||= []).push({ ...p, reason: e.message, parkedAt: Date.now() });
    log(`forward parked for ${p.name} (${p.sat} sat): ${e.message}`);
    return false;
  }
  p.lastError = e.message;
  p.foreign = !!e.foreign;
  return true;
}

// ---------------------------------------------------------------------------
// Point of sale — a coinos POS terminal (coinos-pos, an ESP32 keypad) works
// against a name with a bearer token its owner mints from Settings. The
// terminal can ring up sales (mint invoices for the name) and learn when they
// settle; it can never spend. POS invoices are always minted HERE, never via
// CLINK, so the settle loop sees them and the merchant's phone can be off;
// delivery is the ordinary forward path (float arkoor), so the sats reach the
// name's ark address seconds after settlement.
// ---------------------------------------------------------------------------
const POS_INVOICE_TTL = 5 * 60_000; // an LNURL tap serves the newest unpaid sale this young
let ratesCache = { at: 0, rates: null };
async function fiatRates() {
  if (ratesCache.rates && Date.now() - ratesCache.at < 60_000) return ratesCache.rates;
  const r = await fetch('https://coinos.io/api/rates', { signal: AbortSignal.timeout(5000) });
  if (!r.ok) throw new Error('rates unavailable');
  ratesCache = { at: Date.now(), rates: await r.json() };
  return ratesCache.rates;
}
const posTokens = () => (state.posTokens ||= {});     // token -> { key, currency, created }
const posInvoices = () => (state.posInvoices ||= {}); // payment_hash -> { key, sat, fiat, currency, rate, bolt11, created, paid?, received? }
function posAuth(req, url) {
  const h = req.headers.get('authorization') || '';
  const tok = (h.match(/^Bearer\s+(.+)$/i) || [])[1] || url.searchParams.get('token') || '';
  const rec = tok && posTokens()[tok];
  if (!rec || !state.names[rec.key]) return null; // a released name takes its tokens with it
  return { token: tok, ...rec };
}
function posMintToken(key, currency) {
  const token = randomBytes(32).toString('hex');
  posTokens()[token] = { key, currency: /^[A-Z]{3}$/.test(String(currency || '')) ? currency : 'USD', created: Date.now() };
  persist();
  log(`pos token minted for ${key}`);
  return token;
}
// the newest unpaid sale the terminal rang up in the last five minutes, if any
function posPendingInvoice(key) {
  let best = null;
  for (const [hash, v] of Object.entries(posInvoices())) {
    if (v.key !== key || v.paid || Date.now() - v.created > POS_INVOICE_TTL) continue;
    if (!best || v.created > best.created) best = { hash, ...v };
  }
  return best;
}
function sweepPos() {
  const cutoff = Date.now() - 7 * 86400_000;
  for (const [h, v] of Object.entries(posInvoices())) if (v.created < cutoff) delete posInvoices()[h];
}
const posSockets = new Set();
const posPaymentMsg = (hash, v) => JSON.stringify({ type: 'payment', data: { iid: hash, amount: v.received ?? v.sat, tip: 0 } });
function posSettled(hash, sat) {
  const v = posInvoices()[hash];
  if (!v) return;
  v.paid = Date.now();
  v.received = sat;
  persist();
  for (const ws of posSockets) {
    if (ws.data.key !== v.key || (ws.data.hash && ws.data.hash !== hash)) continue;
    try { ws.send(posPaymentMsg(hash, v)); } catch {}
  }
  log(`pos ${v.key}: ${sat} sat paid`);
}

// NIP-57: a zap we invoiced is only "a zap" once we publish the receipt,
// signed by the key our LNURL response advertises.
async function publishZapReceipt(pending, inv) {
  try {
    const zapReq = JSON.parse(pending.zap);
    const tags = [
      ...zapReq.tags.filter((t) => t[0] === 'p' || t[0] === 'e' || t[0] === 'a'),
      ['P', zapReq.pubkey],
      ['bolt11', pending.bolt11],
      ['description', pending.zap],
    ];
    if (inv.payment_preimage) tags.push(['preimage', inv.payment_preimage]);
    const receipt = finalizeEvent({ kind: 9735, created_at: Math.floor(Date.now() / 1000), tags, content: '' }, SERVICE_SK);
    const relayTag = zapReq.tags.find((t) => t[0] === 'relays');
    const relays = [...new Set([...(relayTag ? relayTag.slice(1) : []), ...LNURL_RELAYS])].slice(0, 8);
    await Promise.allSettled(pool.publish(relays, receipt));
    log(`published a zap receipt for ${pending.key}`);
  } catch (e) { log('zap receipt failed: ' + e.message); }
}

// ---------------------------------------------------------------------------
// Hats — cosmetic supporter hats, shown above the buyer's avatar in coinos.
// Ownership is a paid CLN invoice; the registry here is what clients trust
// (a kind-0 field would be self-asserted). Money stays on the node: it IS
// the support. The crown is Adam's and is not for sale.
// ---------------------------------------------------------------------------

const HAT_ADMIN_PK = '98ae4da926c471c23fd12d1ebdd5839ba82917baa618e184e0c9916d93dcf4f7';
const HAT_PRICES = {
  beanie: 21, trucker: 2100, cowboy: 21000, fedora: 21000,
  bowler: 210000, top: 210000, wizard: 2100000,
};

// Mutinynet runs a parallel hat economy (invoices minted on the mutinynet
// CLN, grants in their own registry) so play-money purchases can exercise
// the whole flow on staging without ever buying a hat mainnet users see.
const hatNetOf = (v) => (v === 'mutinynet' ? 'mutinynet' : 'mainnet');
const hatStore = (net) => (net === 'mutinynet' ? (state.hatsMut ||= {}) : (state.hats ||= {}));
const hatLn = (net) => (net === 'mutinynet' ? lnMut : ln);

// Free seasonal hats: anyone may take one while its season is on, and keeps
// it afterwards. The Santa hat is December's — from the first moment it is
// December 1st anywhere on Earth (UTC+14) to the last moment it is still
// December 31st anywhere (UTC−12), so every time zone gets the whole month.
const HAT_FREE = {
  santa: (now) => {
    const y = new Date(now - 13 * 86400_000).getUTCFullYear(); // early January belongs to last December
    const from = Date.UTC(y, 11, 1) - 14 * 3600_000;
    const to = Date.UTC(y + 1, 0, 1) + 12 * 3600_000;
    return now >= from && now < to;
  },
};
const freeHatsNow = (now = Date.now()) => Object.keys(HAT_FREE).filter((id) => HAT_FREE[id](now));

function hatRec(pk, net = 'mainnet') {
  const r = hatStore(net)[pk];
  const owned = r ? [...(r.owned || [])] : [];
  if (pk === HAT_ADMIN_PK && !owned.includes('crown')) owned.push('crown');
  const equipped = r ? (r.equipped || null) : (pk === HAT_ADMIN_PK ? 'crown' : null);
  return { owned, equipped };
}

function grantHat(pk, hat, net = 'mainnet', { equip = true } = {}) {
  const r = hatStore(net)[pk] ||= { owned: [], equipped: null };
  if (!r.owned.includes(hat)) r.owned.push(hat);
  // a fresh purchase goes straight on the head; a GIFT only crowns a bare
  // one — knocking off a hat someone paid for is no way to say thanks
  if (equip || !r.equipped) r.equipped = hat;
}

// Prepaid LNURL-withdraw links (withdraw.js): funded on the same node as the
// hats, mainnet or mutinynet; a mainnet claim to a coinos wallet's own
// Lightning receive goes round the float top-up's circular route.
const withdraws = withdrawService({
  state, persist, log, lnFor: hatLn, ourNodeId,
  payCircular, circularPick, canCircular: (node) => node === ln,
  publicBase: PUBLIC_BASE,
});
setInterval(() => { withdraws.settlePending().catch((e) => log('withdraw settle check failed: ' + e.message)); }, 60_000);

// One loop per node. Each node numbers its settlements on its own, so each
// keeps its own place (indexKey); a node this registrar has never watched
// starts at its newest settlement, not at the start of its history.
async function settleLoop(node, indexKey) {
  if (!node || !fwd) return;
  if (state[indexKey] == null) {
    const all = (await node.call('listinvoices')).invoices || [];
    state[indexKey] = all.reduce((n, i) => Math.max(n, i.pay_index || 0), 0);
    persist();
    log(`settle loop ${indexKey}: first watch, starting after pay index ${state[indexKey]}`);
  }
  for (;;) {
    let inv;
    try {
      inv = await node.call('waitanyinvoice', { lastpay_index: state[indexKey], timeout: 120 });
    } catch (e) {
      if (!/timed out|Timed out/i.test(e.message)) await new Promise((r) => setTimeout(r, 5000));
      continue;
    }
    state[indexKey] = inv.pay_index || state[indexKey];
    persist();
    if (withdraws.onSettled(inv.payment_hash)) continue; // a withdraw link's funding: it stays here
    // hat purchases settle here too — grant and keep the sats (that's the point)
    const hatPending = state.hatInvoices && state.hatInvoices[inv.payment_hash];
    if (hatPending) {
      grantHat(hatPending.pubkey, hatPending.hat, hatNetOf(hatPending.net));
      delete state.hatInvoices[inv.payment_hash];
      persist();
      log(`hat sold: ${hatPending.hat} (${hatNetOf(hatPending.net)}) to ${hatPending.pubkey.slice(0, 12)}`);
      continue;
    }
    const offerId = inv.local_offer_id;
    let name = offerId && Object.keys(state.names).find((n) => state.names[n].offerId === offerId);
    // custom offers (a memo'd bolt12 the user minted for e.g. a mining pool)
    if (!name && offerId && state.offers && state.offers[offerId]) name = state.offers[offerId].key;
    // LNURL invoices we minted: recorded against their payment hash
    const pending = state.invoices && state.invoices[inv.payment_hash];
    if (!name && pending) name = pending.key;
    if (!name) {
      // Usually genuinely not ours (the ASP's and boltz's invoices settle on
      // this node too) — but log it, so a lost mapping is an audit-grep away
      // instead of an archaeology project.
      log(`settle without a name: ${inv.payment_hash} ${inv.amount_received_msat || ''}`);
      continue;
    }
    const sat = Math.floor((inv.amount_received_msat?.msat ?? inv.amount_received_msat ?? 0) / 1000);
    if (!sat) continue;
    if (pending?.pos) posSettled(inv.payment_hash, sat);
    // money has arrived for this name — push-notify their devices (best effort)
    if (CFG.push && CFG.push.url && state.names[name]) {
      fetch(`${CFG.push.url}/notify`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        // this registrar's own network, so the notifier delivers only to the
        // payee's devices on it (a seed makes the same pubkey on both nets)
        body: JSON.stringify({ token: CFG.push.token, pubkey: state.names[name].pubkey, amountSat: sat, net: CFG.forwarder?.network || 'mainnet' }),
      }).catch(() => {});
    }
    // ...and POST to their webhook, if they registered one
    if (state.names[name] && state.names[name].webhook) {
      queueWebhook(name, {
        type: 'payment',
        address: name,
        amount: sat,
        hash: inv.payment_hash,
        ...(inv.payment_preimage ? { preimage: inv.payment_preimage } : {}),
        ...(inv.description ? { memo: String(inv.description).slice(0, 640) } : {}),
        ...(inv.bolt11 ? { bolt11: inv.bolt11 } : {}),
        ts: Date.now(),
      });
    }
    if (pending) {
      if (pending.zap) publishZapReceipt(pending, inv).catch(() => {});
      delete state.invoices[inv.payment_hash];
      persist();
    }
    // a released name's custom offer still knows its owner's key
    const pubkey = state.names[name]?.pubkey || (offerId && state.offers?.[offerId]?.pubkey) || undefined;
    // on the queue BEFORE the first try: a restart mid-delivery used to lose
    // the payment (the settle index had moved on, nothing was queued); the
    // queue's retry now finds it, and forward()'s records keep that from
    // paying twice
    const p = { name, sat, hash: inv.payment_hash, pubkey, ts: Date.now() };
    (state.pending ||= []).push(p);
    persist();
    try {
      await forward(name, sat, inv.payment_hash, pubkey);
      state.pending = (state.pending || []).filter((x) => x !== p);
    } catch (e) {
      if (queueFailedForward(p, e)) log(`forward failed for ${name} (${sat} sat): ${e.message} — queued`);
      else state.pending = (state.pending || []).filter((x) => x !== p);
    }
    persist();
  }
}
// -- float self-top-up -------------------------------------------------------
// The float drains toward recipients while LN settlements pile up on the CLN
// — money that can't reach the float by a normal payment, because the top-up
// invoice lives on the very node holding it (a self-payment the hold plugin
// never sees). The refill that works is a circular route: out one channel to
// a peer, straight back in on another, arriving as a real HTLC the ASP
// intercepts. Costs the peer's forwarding fee (well under 1%).
// chunkSat caps one attempt: an ASP receive is funded from the vtxo pool,
// and asking for more than its fresh buckets hold fails whole ("vtxo pool is
// empty") where two smaller asks would land. Ticks accumulate to the target.
const TOPUP = { lowWaterSat: 100_000, targetSat: 500_000, chunkSat: 200_000, minChunkSat: 20_000, ...(CFG.floatTopup || {}) };
let topupCoolUntil = 0;
// A chunk that doesn't settle is usually one the ASP's vtxo pool can't fund
// whole (it ran dry for 35 hours on 2026-10-20/22 and 79 top-ups of 200k all
// failed while smaller ones could have landed): halve the next ask, down to
// minChunkSat, and go back to full size after one settles. /health reports
// the streak so the desk monitor can page us when it doesn't recover.
let topupChunk = TOPUP.chunkSat;
const topupStatus = { failStreak: 0, lastAt: null, lastOk: null, lastError: null };
function topupFailed(why) {
  topupStatus.failStreak++;
  topupStatus.lastAt = Date.now();
  topupStatus.lastOk = false;
  topupStatus.lastError = why;
  topupChunk = Math.max(TOPUP.minChunkSat, Math.floor(topupChunk / 2));
}

// The widest same-peer pair of live channels with room for amountSat: out on
// one, back in on the other.
async function circularPick() {
  const chans = ((await ln.call('listpeerchannels')).channels || [])
    .filter((c) => c.state === 'CHANNELD_NORMAL' && c.peer_connected);
  let pick = null;
  for (const out of chans) {
    for (const back of chans) {
      if (out === back || out.peer_id !== back.peer_id) continue;
      // the peer's fee on the way back in: a channel priced to keep outsiders
      // off (v2ln's toward us: 100 sat + 5%) is no route for a top-up
      const r = back.updates?.remote;
      if (!r || Number(r.fee_proportional_millionths) > 2_000 || Number(r.fee_base_msat) > 10_000) continue;
      const cap = Math.min(
        Math.floor((out.spendable_msat ?? 0) / 1000) - 10_000,
        Math.floor((back.receivable_msat ?? 0) / 1000) - 10_000);
      if (!pick || cap > pick.cap) pick = { out, back, cap };
    }
  }
  return pick;
}

// Pay an invoice that lives on this very node — the ASP's, so a float top-up
// or a coinos wallet's own Lightning receive — over a circular route: a plain
// pay of it is a self-payment the hold plugin never sees ("Destination said it
// doesn't know invoice"). Starts the payment and returns; the caller decides
// how to tell it settled. Costs the peer's forwarding fee on the way back in.
async function payCircular(bolt11, pick) {
  const info = await ln.call('getinfo');
  const dec = await ln.call('decode', { string: bolt11 });
  const amtMsat = Number(dec.amount_msat?.msat ?? dec.amount_msat);
  if (!amtMsat) throw new Error('circular pay needs an amount');
  // the return hop's fee and delay from the channel itself (the peer's last
  // channel_update), not gossip: an unannounced channel has none
  const r = pick.back.updates?.remote;
  if (!r) throw new Error('no channel_update from the peer for the return channel');
  const ret = { delay: Number(r.cltv_expiry_delta) };
  const feeMsat = Number(r.fee_base_msat) + Math.ceil((amtMsat * Number(r.fee_proportional_millionths)) / 1e6);
  const finalDelay = dec.min_final_cltv_expiry || 18;
  await ln.call('sendpay', {
    route: [
      { id: pick.out.peer_id, channel: pick.out.short_channel_id, amount_msat: amtMsat + feeMsat, delay: finalDelay + ret.delay, style: 'tlv' },
      { id: info.id, channel: pick.back.short_channel_id, amount_msat: amtMsat, delay: finalDelay, style: 'tlv' },
    ],
    payment_hash: dec.payment_hash, bolt11, payment_secret: dec.payment_secret,
  });
  return { feeMsat, paymentHash: dec.payment_hash };
}

// ark2's node has one channel per peer, so no circular route; the legacy
// node is its own way round: the ASP's node pays an invoice on the legacy one
// (an ordinary payment between two nodes), and the next sweep carries it on
// to the float. The sats sit on the legacy node for one sweep, as an old
// offer's payment does.
async function topupViaLegacy(floatSat, queuedSat) {
  if (sweepInflight) return; // one movement at a time through the legacy node
  const legacyId = (await lnLegacy.call('getinfo')).id;
  const chans = ((await ln.call('listpeerchannels')).channels || [])
    .filter((c) => c.peer_id === legacyId && c.state === 'CHANNELD_NORMAL' && c.peer_connected);
  const cap = chans.reduce((n, c) => n + Math.floor((c.spendable_msat ?? 0) / 1000), 0) - 1_000;
  if (cap < TOPUP.minChunkSat) { log('float top-up: no room toward the legacy node'); topupFailed('no room toward the legacy node'); return; }
  const amountSat = Math.min(Math.max(TOPUP.targetSat, queuedSat + TOPUP.lowWaterSat) - floatSat, cap, topupChunk);
  if (amountSat < TOPUP.minChunkSat) return;
  const inv = await lnLegacy.call('invoice', { amount_msat: amountSat * 1000, label: `float-topup-${Date.now()}`, description: 'float top-up via the legacy node', expiry: 600 });
  await ln.pay(inv.bolt11, { maxfeeSat: 10 });
  log(`float top-up: ${amountSat} sat paid to the legacy node; the next sweep carries it to the float`);
  topupCoolUntil = 0;
  topupChunk = TOPUP.chunkSat;
  Object.assign(topupStatus, { failStreak: 0, lastAt: Date.now(), lastOk: true, lastError: null });
  await sweepLegacy().catch((e) => log('legacy sweep after top-up failed: ' + e.message));
}

async function autoTopupFloat() {
  if (!fwd || !ln || Date.now() < topupCoolUntil) return;
  const floatSat = fwd.balance().spendableSat;
  const queuedSat = (state.pending || []).reduce((n, p) => n + p.sat, 0);
  if (floatSat >= TOPUP.lowWaterSat && floatSat >= queuedSat) return;
  topupCoolUntil = Date.now() + 10 * 60_000; // one attempt, then cool off
  const pick = await circularPick();
  if ((!pick || pick.cap < TOPUP.minChunkSat) && lnLegacy) return topupViaLegacy(floatSat, queuedSat);
  if (!pick || pick.cap < TOPUP.minChunkSat) { log('float top-up: no circular route capacity'); topupFailed('no circular route capacity'); return; }
  const amountSat = Math.min(Math.max(TOPUP.targetSat, queuedSat + TOPUP.lowWaterSat) - floatSat, pick.cap, topupChunk);
  const a = await fwd.createLnInvoice(amountSat, 'float auto top-up');
  const { feeMsat } = await payCircular(a.invoice, pick);
  // the HTLC sits held until the float wallet claims — drive it through
  for (let i = 0; i < 30; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    await fwd.sync().catch(() => {});
    if (fwd.balance().spendableSat > floatSat) break;
  }
  const after = fwd.balance().spendableSat;
  if (after > floatSat) {
    log(`float self-top-up: +${after - floatSat} sat via circular route (fee ${Math.ceil(feeMsat / 1000)} sat) — float now ${after}`);
    for (const p of state.pending || []) p.next = 0; // the queue can go again now
    persist();
    topupCoolUntil = 0;
    topupChunk = TOPUP.chunkSat;
    Object.assign(topupStatus, { failStreak: 0, lastAt: Date.now(), lastOk: true, lastError: null });
  } else {
    log(`float self-top-up of ${amountSat} sat did not settle — cooling off, next ask ${Math.max(TOPUP.minChunkSat, Math.floor(topupChunk / 2))} sat`);
    topupFailed(`${amountSat} sat did not settle`);
  }
}

// -- float coin upkeep -------------------------------------------------------
// The float's coins arrive mostly from the ASP's vtxo pool, whose short
// lifetimes (~3 days) expire long before the app's monthly renewal cadence —
// and an expired coin forwarded onward strands money the recipient's wallet
// refuses (a 100k forward died this way on 2026-08-24). Nothing here runs the
// app's upkeep layer, so renew explicitly: refresh any coin inside a day of
// its expiry into a fresh round output.
let floatRefreshAt = 0;
const REFRESH_MARGIN_BLOCKS = 144;
// A send the server cosigned and registered whose mailbox notice is refused
// for good (status 3, e.g. "invalid a blinded VTXO mailbox identifier") is as
// done as it will ever be: the coins went. forwardOnce closes the ones made
// for a payment; these close the rest (five 1-sat sends from 2026-10-27 sat
// 'registered' for four weeks and held every upkeep and consolidation round).
function closeRefusedSends() {
  let n = 0;
  for (const a of fwd.state.actions || []) {
    if (a.type === 'send' && a.step === 'registered' && /PostArkoorMessage: status 3\b/.test(a.lastError || '')) {
      a.step = 'done'; a.undelivered = a.lastError; n++;
    }
  }
  if (n) { fwd._save(); log(`float upkeep: closed ${n} sends whose mailbox notice was refused for good`); }
}

async function floatUpkeep() {
  if (!fwd) return;
  closeRefusedSends();
  const spendables = (fwd.state?.vtxos || []).filter((v) => v.state === 'spendable');
  // never start a round while another action is still in flight
  if (!spendables.length || (fwd.state.actions || []).some((a) => !['done', 'failed'].includes(a.step))) return;
  const tip = await fwd.chain.tipHeight();
  // not one already past its expiry: the server's sweeper has taken that
  // coin, and a refresh of it never settles — it sat 'submitted' from
  // 2026-09-16 (a large coin, swept two blocks after expiry) and blocked
  // every round after it
  const live = (v) => !(v.expiryHeight && v.expiryHeight <= tip);
  // Deep coins first, in a round of their own: each arkoor hop adds one to a
  // coin's depth, the server refuses to cosign one at its cap (100), and it
  // waives the base fee on a refresh whose every input is at its waiver depth
  // (60) — so flatten them there, for the ppm alone, long before the cap.
  // Deep dust rides along with a bigger deep coin; alone it can't make a round.
  const deep = fwd.deepCoins().filter(live);
  const deepSat = deep.reduce((n, v) => n + v.amountSat, 0);
  const deepWorth = deepSat - fwd.refreshFee(deep, tip) >= 330;
  if (Date.now() - floatRefreshAt < (deepWorth ? 2 * 60_000 : 30 * 60_000)) return;
  const expiring = spendables.filter((v) =>
    live(v) && v.expiryHeight && v.expiryHeight - tip < REFRESH_MARGIN_BLOCKS && v.amountSat >= 330);
  const coins = deepWorth ? deep : expiring;
  if (!coins.length) return;
  floatRefreshAt = Date.now();
  const sat = coins.reduce((n, v) => n + v.amountSat, 0);
  log(`float upkeep: refreshing ${coins.length} coins (${sat} sat) ${deepWorth ? `at exit depth ≥ ${fwd._waiverDepth() || fwd._capDepth() - 8}` : 'nearing expiry'}`);
  await fwd.refresh(coins.map((v) => v.id));
  log(`float upkeep: refresh submitted — float now ${fwd.balance().spendableSat} sat`);
}

// A float fed by many small receives can hold enough sats yet too many coins
// for one send (the 48-input cap in _selectInputs). Merge the smallest into
// one fresh round output; floatUpkeep also does it before a send has to fail.
const CONSOLIDATE_AT = 64, CONSOLIDATE_MAX = 64, CONSOLIDATE_SMALL = 5000;
let consolidating = false;
// the coins worth merging: live (an expired one is the sweeper's) and small —
// never the float's big coins, which would leave it at 0 until the round
// confirms (it did, once, on 2026-10-14)
async function smallCoins() {
  const tip = await fwd.chain.tipHeight();
  return (fwd.state?.vtxos || [])
    .filter((v) => v.state === 'spendable' && !(v.expiryHeight && v.expiryHeight <= tip) && v.amountSat < CONSOLIDATE_SMALL)
    .sort((a, b) => a.amountSat - b.amountSat);
}
async function consolidateFloat() {
  if (!fwd || consolidating) return;
  if ((fwd.state.actions || []).some((a) => !['done', 'failed'].includes(a.step))) return;
  const small = (await smallCoins()).slice(0, CONSOLIDATE_MAX);
  if (small.length < 2) return;
  const sat = small.reduce((n, v) => n + v.amountSat, 0);
  // a heap of dust can't pay for its own round (64 coins, 259 sat, 301 sat
  // fee, 2026-11-24 — refused every minute once upkeep ran again); sends
  // gather largest-first, so dust never decides whether one fits anyway
  if (sat - fwd.refreshFee(small, await fwd.chain.tipHeight()) < 330) return;
  consolidating = true;
  try {
    log(`float consolidate: merging ${small.length} coins (${sat} sat)`);
    await fwd.refresh(small.map((v) => v.id));
    log(`float consolidate: submitted — it settles once the round confirms`);
    for (const p of state.pending || []) p.next = 0;
    persist();
  } finally { consolidating = false; }
}

// retry queued forwards (e.g. after the float is topped up). Each failure
// backs off exponentially (1m → 1h cap): a stuck forward must not fire an
// offer request — and push-wake the recipient's devices — every minute
// forever. One tick at a time: a top-up or a circular delivery can outlast
// the interval, and an overlapping tick would forward the same queued
// payment twice.
// What /health reports about the queue. Payments for wallets on another ark
// server only go when that wallet answers, so they wait without paging;
// parked ones (another network) need a person, not a top-up.
function pendingSummary() {
  const q = state.pending || [], parked = state.parked || [];
  const ours = q.filter((p) => !p.foreign), foreign = q.filter((p) => p.foreign);
  const sum = (a) => a.reduce((n, p) => n + p.sat, 0);
  return {
    pendingSat: sum(ours),
    oldestPendingAt: ours.reduce((m, p) => (p.ts && (!m || p.ts < m) ? p.ts : m), null),
    waitingOnWallet: { count: foreign.length, sat: sum(foreign) },
    parked: { count: parked.length, sat: sum(parked) },
  };
}

let retryTicking = false, retryAgain = false;
async function tick() {
  if (!fwd || retryTicking) return;
  retryTicking = true;
  try { do { retryAgain = false; await retryTick(); } while (retryAgain); }
  finally { retryTicking = false; }
}
setInterval(tick, 60_000);
// A wallet that just told us it is listening must not wait for the next
// minute — or for a tick that already looked past its entry: run again as
// soon as the current pass is done.
function kickRetry() { if (retryTicking) retryAgain = true; else tick().catch(() => {}); }
// -- legacy node sweep --------------------------------------------------------
// Whatever the legacy node (bcln) takes in leaves it within a minute: the
// float mints an invoice on its ark server and bcln pays it over its one
// channel, straight to the ASP's node. So nothing waits on a node whose key
// someone else holds, and the old offers' income is the float's refill: in
// on bcln, out of the float to the payee's ark address.
const SWEEP = { minSat: 1_000, ...(CFG.lnLegacy?.sweep || {}) };
let sweepInflight = null; // { hash, sat, at }
let asLnId = null; // the ASP's own Lightning node
const legacyStatus = { spendableSat: null, lastSweepAt: null, lastError: null };
async function sweepLegacy() {
  if (!lnLegacy || !fwd) return;
  // Only a channel to the ASP's node leads to the float, and the payment goes
  // down one of them. Adding up every channel jammed the sweep from 12-21 to
  // 12-23: bcln's channel to cl held 88k, so each try asked for 525k down a
  // 437k channel, bcln stayed full, and the OCEAN payouts behind it failed.
  asLnId ||= (await ln.call('getinfo')).id;
  const chans = ((await lnLegacy.call('listpeerchannels')).channels || [])
    .filter((c) => c.state === 'CHANNELD_NORMAL' && c.peer_connected && c.peer_id === asLnId);
  const spendable = Math.max(0, ...chans.map((c) => Math.floor((c.spendable_msat ?? 0) / 1000)));
  legacyStatus.spendableSat = spendable;
  if (sweepInflight) {
    // the HTLC sits until the float claims it, which its sync drives
    const pays = (await lnLegacy.call('listpays', { payment_hash: sweepInflight.hash })).pays || [];
    if (pays.some((x) => x.status === 'complete')) {
      log(`legacy sweep: ${sweepInflight.sat} sat moved from the legacy node to the float`);
      legacyStatus.lastSweepAt = Date.now();
      for (const p of state.pending || []) p.next = 0; // the float can cover them now
      persist();
    } else if (pays.some((x) => x.status === 'pending') && Date.now() - sweepInflight.at < 30 * 60_000) {
      return;
    } else {
      log(`legacy sweep of ${sweepInflight.sat} sat ${pays.length ? 'failed' : 'never left'}`);
      legacyStatus.lastError = 'sweep did not complete';
    }
    sweepInflight = null;
    return;
  }
  // a few sats stay behind for the channel's own fee wiggle
  const sat = spendable - 10;
  if (sat < SWEEP.minSat) return;
  const a = await fwd.createLnInvoice(sat, 'legacy node sweep');
  const dec = await lnLegacy.call('decode', { string: a.invoice });
  sweepInflight = { hash: dec.payment_hash, sat, at: Date.now() };
  log(`legacy sweep: paying ${sat} sat from the legacy node to the float`);
  // pay() returns only once the float has claimed, so don't wait on it here
  lnLegacy.call('pay', { bolt11: a.invoice, retry_for: 60, maxfee: '10sat' })
    .catch((e) => { legacyStatus.lastError = e.message.slice(0, 200); log('legacy sweep pay: ' + e.message.slice(0, 200)); });
}

async function retryTick() {
  // always sync: it reads ark mail AND drives pending actions (a board
  // waiting out its confirmations, an ln-recv mid-claim, a queued top-up)
  await fwd.sync().catch(() => {});
  await sweepLegacy().catch((e) => { legacyStatus.lastError = e.message.slice(0, 200); log('legacy sweep failed: ' + e.message); });
  await autoTopupFloat().catch((e) => { log('float self-top-up failed: ' + e.message); topupFailed(e.message); });
  await floatUpkeep().catch((e) => log('float upkeep failed: ' + e.message));
  if ((await smallCoins().catch(() => [])).length > CONSOLIDATE_AT) {
    await consolidateFloat().catch((e) => log('float consolidate failed: ' + e.message));
  }
  const q = [...(state.pending || [])];
  if (!q.length) return;
  const still = [];
  for (const p of q) {
    // A top-up that "didn't settle" in its 60 s window can land later (two
    // did, 2026-10-22, once the ASP's pool refilled), and nothing resets the
    // backoff then: a payment the float can now cover goes now.
    const floatCovers = !p.foreign && fwd.balance().spendableSat >= p.sat;
    if (p.next && Date.now() < p.next && !floatCovers) { still.push(p); continue; }
    try { await forward(p.name, p.sat, p.hash, p.pubkey); }
    catch (e) {
      log(`forward retry failed for ${p.name} (${p.sat} sat, try ${(p.tries || 0) + 1}): ${e.message}`);
      p.tries = (p.tries || 0) + 1;
      p.next = Date.now() + Math.min(3_600_000, 60_000 * 2 ** Math.min(p.tries - 1, 6));
      if (queueFailedForward(p, e)) still.push(p);
    }
  }
  // (only the ones this tick looked at: the settle loop may have queued more
  // while it ran, and a plain `= still` dropped those)
  state.pending = (state.pending || []).filter((p) => !q.includes(p) || still.includes(p));
  persist();
}

// ---------------------------------------------------------------------------
// claims
// ---------------------------------------------------------------------------

// NIP-98 HTTP Auth (kind 27235). The signature covers this exact URL, method
// and body hash, so a captured header is useless anywhere else.
async function checkNip98(req, url, bodyText) {
  const h = req.headers.get('authorization') || '';
  const m = h.match(/^Nostr\s+(.+)$/i);
  if (!m) return { error: 'missing Nostr authorization' };
  let evt;
  try { evt = JSON.parse(Buffer.from(m[1], 'base64').toString('utf8')); } catch { return { error: 'bad auth encoding' }; }
  if (evt.kind !== 27235) return { error: 'auth must be kind 27235' };
  if (Math.abs(Date.now() / 1000 - (evt.created_at || 0)) > 60) return { error: 'auth event expired' };
  if (!verifyEvent(evt)) return { error: 'bad signature' };
  const tag = (k) => (evt.tags.find((x) => x[0] === k) || [])[1];
  if ((tag('method') || '').toUpperCase() !== req.method) return { error: 'method mismatch' };
  let got;
  try { got = new URL(tag('u') || ''); } catch { return { error: 'bad url tag' }; }
  if (got.pathname !== url.pathname) return { error: 'url mismatch' };
  if (bodyText) {
    const want = createHash('sha256').update(bodyText).digest('hex');
    if (tag('payload') !== want) return { error: 'payload hash mismatch' };
  }
  return { pubkey: evt.pubkey };
}

// npub-prefix names are the free default everyone gets, so they must not be
// squattable: a name that looks like one may only be claimed by that very
// identity — or by a key that identity nominated as its manager (the wallet
// key, which is always available, even offline and in the service worker).
const npubPrefixOwner = (name) => (/^npub1[a-z0-9]+$/.test(name) ? name : null);

// coinos.io names that belong to existing coinos users are reserved for
// them until the migration gives those users a way to claim their own.
async function takenByCoinosUser(domain, name, claimantPubkey = null) {
  if (domain !== 'coinos.io') return false;
  try {
    const r = await fetch(`https://coinos.io/api/users/${encodeURIComponent(name)}`);
    if (r.status !== 200) return false;
    const u = await r.json().catch(() => null);
    if (!u) return false;
    // An existing coinos.io account owns its name. The `migrated` flag once
    // gated this and proved meaningless (poppy got squatted through it) —
    // identity is the proof: only a claim SIGNED by the old account's own
    // nostr key may take the name over.
    return !(u.npub && claimantPubkey && u.npub === npubEncode(claimantPubkey));
  } catch { return true; } // can't verify → refuse rather than squat
}

const validUri = (u) => typeof u === 'string' && /^bitcoin:/i.test(u) && u.length <= 480
  && !/[\s"\\]/.test(u);

// ---------------------------------------------------------------------------
// webhooks — POST-on-payment for a name (the coinos.io-style merchant notify)
// ---------------------------------------------------------------------------
// A name's owner registers a URL (and optional shared secret); every Lightning
// settlement for that name then POSTs a small JSON body there. Fires on the
// SETTLEMENT — the money has arrived on our node for that name — independent
// of how the onward ark delivery goes.
//
// The URL is attacker-supplied and we fetch it from inside our own network,
// so it is vetted hard: https only, no credentials, and every address the
// host resolves to must be public unicast (loopback, RFC1918, CGNAT/tailscale
// 100.64/10, link-local, multicast and their v6 kin all refused) — checked at
// registration AND before every delivery, since DNS can change between them.

const privV4 = (ip) => {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => Number.isNaN(n))) return true;
  return p[0] === 0 || p[0] === 10 || p[0] === 127
    || (p[0] === 100 && p[1] >= 64 && p[1] <= 127)
    || (p[0] === 169 && p[1] === 254)
    || (p[0] === 172 && p[1] >= 16 && p[1] <= 31)
    || (p[0] === 192 && p[1] === 168) || (p[0] === 192 && p[1] === 0)
    || (p[0] === 198 && (p[1] === 18 || p[1] === 19))
    || p[0] >= 224;
};
const privAddr = (addr) => {
  const a = addr.toLowerCase();
  if (a.includes(':')) {
    const v4 = a.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (v4) return privV4(v4[1]);
    return a === '::1' || a === '::' || /^f[cd]/.test(a) || /^fe[89ab]/.test(a) || /^ff/.test(a);
  }
  return privV4(a);
};
async function vetWebhookUrl(raw) {
  let u;
  try { u = new URL(String(raw)); } catch { return 'invalid url'; }
  if (u.protocol !== 'https:') return 'url must be https';
  if (u.username || u.password) return 'no credentials in the url';
  if (u.hostname.length > 253 || /^(localhost|.*\.(local|internal|lan|home|arpa))$/i.test(u.hostname)) return 'private host';
  try {
    const { lookup } = await import('node:dns/promises');
    const addrs = await lookup(u.hostname, { all: true });
    if (!addrs.length) return 'host does not resolve';
    for (const a of addrs) if (privAddr(a.address)) return 'host resolves to a private address';
  } catch { return 'host does not resolve'; }
  return null;
}

// Delivery: immediate attempt, then 30s / 5min / 30min retries, then dropped.
// The queue is persisted so a restart finishes what it owed.
const WEBHOOK_BACKOFF = [0, 30_000, 300_000, 1_800_000];
function queueWebhook(key, payload) {
  const rec = state.names[key];
  if (!rec || !rec.webhook || !rec.webhook.url) return;
  state.webhookQueue = state.webhookQueue || [];
  state.webhookQueue.push({ key, payload, tries: 0, nextAt: Date.now() });
  if (state.webhookQueue.length > 500) state.webhookQueue.splice(0, state.webhookQueue.length - 500);
  persist();
  drainWebhooks();
}
let webhookDraining = false;
async function drainWebhooks() {
  if (webhookDraining) return;
  webhookDraining = true;
  try {
    for (;;) {
      const q = state.webhookQueue || [];
      const now = Date.now();
      const item = q.find((x) => x.nextAt <= now);
      if (!item) break;
      const rec = state.names[item.key];
      const hook = rec && rec.webhook;
      if (!hook || !hook.url) { q.splice(q.indexOf(item), 1); persist(); continue; }
      let outcome;
      const bad = await vetWebhookUrl(hook.url);
      if (bad) outcome = 'refused: ' + bad;
      else {
        try {
          const ctl = new AbortController();
          const t = setTimeout(() => ctl.abort(), 10_000);
          const res = await fetch(hook.url, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ ...item.payload, ...(hook.secret ? { secret: hook.secret } : {}) }),
            redirect: 'error', decompress: false,
            signal: ctl.signal,
          });
          clearTimeout(t);
          outcome = res.ok ? 'ok' : `http ${res.status}`;
        } catch (e) { outcome = 'error: ' + (e.message || 'fetch failed').slice(0, 80); }
      }
      rec.webhook.last = { ts: Date.now(), result: outcome, hash: item.payload.hash };
      if (outcome === 'ok' || outcome.startsWith('refused')) {
        q.splice(q.indexOf(item), 1);
        log(`webhook ${item.key} ${item.payload.hash?.slice(0, 12)}: ${outcome}`);
      } else {
        item.tries += 1;
        if (item.tries >= WEBHOOK_BACKOFF.length) {
          q.splice(q.indexOf(item), 1);
          log(`webhook ${item.key} ${item.payload.hash?.slice(0, 12)}: gave up after ${item.tries} tries (${outcome})`);
        } else {
          item.nextAt = Date.now() + WEBHOOK_BACKOFF[item.tries];
          log(`webhook ${item.key}: ${outcome} — retry ${item.tries}/${WEBHOOK_BACKOFF.length - 1}`);
        }
      }
      persist();
    }
  } finally { webhookDraining = false; }
}
setInterval(() => { drainWebhooks().catch(() => {}); }, 30_000);

// crude per-IP limiter
const rate = new Map();
const previews = new Map(); // url -> { meta, until }
// rateExempt: IPs (e.g. the operator's own, while testing sign-ups) the
// per-minute limits never apply to
const RATE_EXEMPT = new Set(CFG.rateExempt || []);
function rateOk(ip, limit = 10) {
  if (RATE_EXEMPT.has(ip)) return true;
  const now = Date.now();
  const arr = (rate.get(ip) || []).filter((t) => t > now - 60_000);
  if (arr.length >= limit) return false;
  arr.push(now);
  rate.set(ip, arr);
  if (rate.size > 1000) for (const [k, v] of rate) { if (!v.some((t) => t > now - 60_000)) rate.delete(k); }
  return true;
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

const lnurlFetches = new Map(); // /lnurlp-fetch: url → { d, until }
const json = (body, status = 200) => {
  if (status >= 400) log(`→ ${status} ${JSON.stringify(body).slice(0, 120)}`);
  return new Response(JSON.stringify(body), {
  status,
  headers: {
    'content-type': 'application/json',
    'access-control-allow-origin': '*',
    'access-control-allow-headers': 'content-type,authorization,x-deepl-key',
    'access-control-allow-methods': 'GET,POST,DELETE,OPTIONS',
  },
  });
};

Bun.serve({
  port: CFG.port || 8798,
  async fetch(req, server) {
    const url = new URL(req.url);
    // "cb?domain=coinos.io?amount=…" from clients that append with a second "?"
    if (/^\/(?:\.well-known\/)?lnurlp\//.test(url.pathname) && url.search.indexOf('?', 1) > 0) url.search = tolerantParams(url.search).toString();
    if (req.method === 'OPTIONS') return json({});
    const ip = req.headers.get('cf-connecting-ip') || req.headers.get('x-forwarded-for') || 'local';
    if (BLOCKED_IPS.has(ip)) return new Response('blocked', { status: 403 });

    // ---- point of sale (helpers above settleLoop) ----
    if (url.pathname === '/pos/ws') {
      const a = posAuth(req, url);
      if (!a) return json({ error: 'bad token' }, 401);
      if (server.upgrade(req, { data: { key: a.key, hash: null } })) return undefined;
      return json({ error: 'websocket expected' }, 400);
    }
    // The name's owner mints (POST) or revokes all (DELETE) terminal tokens.
    if (url.pathname === '/pos/token' && (req.method === 'POST' || req.method === 'DELETE')) {
      if (!rateOk(ip)) return json({ error: 'rate limited' }, 429);
      const bodyText = await req.text();
      const a = await checkNip98(req, url, bodyText);
      if (a.error) return json({ error: a.error }, 401);
      let body = {};
      try { body = JSON.parse(bodyText || '{}'); } catch { return json({ error: 'bad body' }, 400); }
      const name = String(body.name || '').toLowerCase();
      const domain = String(body.domain || DOMAIN).toLowerCase();
      const key = `${name}@${domain}`;
      const rec = state.names[key];
      if (!rec) return json({ error: 'unknown name' }, 404);
      if (rec.pubkey !== a.pubkey && rec.manager !== a.pubkey) return json({ error: 'not your name' }, 403);
      if (req.method === 'DELETE') {
        let n = 0;
        for (const [t, v] of Object.entries(posTokens())) if (v.key === key) { delete posTokens()[t]; n++; }
        persist();
        log(`pos tokens revoked for ${key} (${n})`);
        return json({ ok: true, revoked: n });
      }
      const token = posMintToken(key, body.currency);
      // Currency is the merchant's, not the token's: a new token in CAD moves
      // the terminals already paired to this name to CAD as well.
      const { currency } = posTokens()[token];
      for (const v of Object.values(posTokens())) if (v.key === key) v.currency = currency;
      persist();
      return json({ token, name, domain, currency });
    }
    // Operator bootstrap: mint a terminal token for any name.
    if (url.pathname === '/admin/pos/token' && req.method === 'POST') {
      if (!CFG.adminToken || req.headers.get('x-admin-token') !== CFG.adminToken) return json({ error: 'unauthorized' }, 401);
      const body = await req.json().catch(() => ({}));
      const key = `${String(body.name || '').toLowerCase()}@${String(body.domain || DOMAIN).toLowerCase()}`;
      if (!state.names[key]) return json({ error: 'unknown name' }, 404);
      return json({ token: posMintToken(key, body.currency), key });
    }
    // Everything else under /pos/ is the terminal itself, by bearer token.
    if (url.pathname.startsWith('/pos/')) {
      const a = posAuth(req, url);
      if (!a) return json({ error: 'unauthorized' }, 401);
      const [name] = a.key.split('@');
      if (url.pathname === '/pos/me' && req.method === 'GET') {
        return json({ username: name, address: a.key, currency: a.currency });
      }
      // One sale's state. The terminal polls this while it waits, so a
      // socket that stays open but goes deaf (seen in the field) can't
      // strand a paid sale on "Waiting for payment".
      const pi = url.pathname.match(/^\/pos\/invoice\/([0-9a-f]{64})$/);
      if (pi && req.method === 'GET') {
        const v = posInvoices()[pi[1]];
        if (!v || v.key !== a.key) return json({ error: 'not found' }, 404);
        return json({ id: pi[1], amount: v.sat, tip: 0, received: v.received ?? 0, paid: v.paid || null, created: v.created });
      }
      // Ring up a sale: {invoice:{fiat}} (the terminal's shape) or {amount} in sats.
      if (url.pathname === '/pos/invoice' && req.method === 'POST') {
        if (otherNetwork(state.names[a.key]?.uri, state.names[a.key]?.domain)) {
          return json({ error: 'this name\'s wallet is on another network' }, 400);
        }
        if (!rateOk(ip, 60)) return json({ error: 'rate limited' }, 429);
        if (!ln) return json({ error: 'invoicing is closed right now' }, 503);
        const body = await req.json().catch(() => ({}));
        const inv = body.invoice || body;
        const currency = /^[A-Z]{3}$/.test(String(inv.currency || '')) ? inv.currency : a.currency;
        let rates = null;
        try { rates = await fiatRates(); } catch {}
        const rate = rates ? rates[currency] : null;
        let sat = Math.floor(Number(inv.amount) || 0);
        let fiat = Number(inv.fiat) || null;
        if (!sat) {
          if (!(fiat > 0)) return json({ error: 'fiat or amount required' }, 400);
          if (!rate) return json({ error: `no rate for ${currency}` }, 503);
          sat = Math.round((fiat / rate) * 1e8);
        } else if (rate && fiat == null) {
          fiat = Math.round((sat / 1e8) * rate * 100) / 100;
        }
        if (sat < 1) return json({ error: 'amount too small' }, 400);
        try {
          const r = await ln.call('invoice', {
            amount_msat: sat * 1000,
            label: `pos-${a.key}-${Date.now()}`,
            description: lnurlMeta(a.key),
            deschashonly: true, // LUD-06: the tap's lnurlp metadata hashes to this
            expiry: 900,
          });
          const created = Date.now();
          state.invoices ||= {};
          state.invoices[r.payment_hash] = { key: a.key, bolt11: r.bolt11, ts: created, pos: true };
          posInvoices()[r.payment_hash] = { key: a.key, sat, fiat, currency, rate, bolt11: r.bolt11, created };
          sweepPos();
          persist();
          log(`pos ${a.key}: sale ${sat} sat${fiat ? ` (${fiat} ${currency})` : ''}`);
          return json({ id: r.payment_hash, hash: r.bolt11, amount: sat, fiat, currency, rate, created });
        } catch (e) {
          log('pos invoice failed: ' + e.message);
          return json({ error: 'could not create an invoice' }, 500);
        }
      }
      // Paid sales, newest first, in the shape the terminal's history browser reads.
      if (url.pathname === '/pos/payments' && req.method === 'GET') {
        const limit = Math.min(50, parseInt(url.searchParams.get('limit') || '10', 10) || 10);
        const payments = Object.entries(posInvoices())
          .filter(([, v]) => v.key === a.key && v.paid)
          .sort((x, y) => y[1].paid - x[1].paid)
          .slice(0, limit)
          .map(([hash, v]) => ({ id: hash, amount: v.received ?? v.sat, tip: 0, created: v.paid, currency: v.currency, rate: v.rate }));
        return json({ payments, count: payments.length });
      }
      return json({ error: 'not found' }, 404);
    }

    // A link in a post, as the card its page describes for itself (Open
    // Graph). Cached a day either way: a page with nothing to show is asked
    // again only after an hour. Public data; the CDN may cache it too.
    // A Lightning address's pay parameters fetched for the wallet when the
    // browser can't (a redirect without CORS: speed.app). GET ?url=https://
    // host/.well-known/lnurlp/name → the host's JSON, or 502.
    if (url.pathname === '/lnurlp-fetch' && req.method === 'GET') {
      if (!rateOk(ip, 60)) return json({ error: 'rate limited' }, 429);
      const target = (url.searchParams.get('url') || '').trim();
      if (!/^https:\/\/\S{4,300}$/.test(target)) return json({ error: 'bad url' }, 400);
      let hit = lnurlFetches.get(target);
      if (!hit || Date.now() > hit.until) {
        const d = await fetchLnurlPay(target).catch(() => null);
        hit = { d, until: Date.now() + (d?.tag ? 300_000 : 30_000) };
        lnurlFetches.set(target, hit);
        if (lnurlFetches.size > 2000) lnurlFetches.delete(lnurlFetches.keys().next().value);
      }
      // With &amount= (msat): the invoice too, from the callback those
      // parameters name. Never cached, each one is a payment of its own.
      if (hit.d?.tag && url.searchParams.has('amount')) {
        const q = Object.fromEntries(url.searchParams);
        const r = await fetchLnurlInvoice(hit.d, q).catch(() => null);
        return new Response(JSON.stringify(r || { status: 'ERROR', reason: "couldn't get an invoice from that address" }), {
          status: r?.pr ? 200 : r ? 400 : 502,
          headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*', 'cache-control': 'no-store' },
        });
      }
      return new Response(JSON.stringify(hit.d || { status: 'ERROR', reason: "couldn't reach that address" }), {
        status: hit.d?.tag ? 200 : hit.d ? 404 : 502,
        headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*', 'cache-control': 'no-store' },
      });
    }

    if (url.pathname === '/preview' && req.method === 'GET') {
      if (!rateOk(ip, 120)) return json({ error: 'rate limited' }, 429);
      const target = (url.searchParams.get('url') || '').trim();
      if (!/^https?:\/\/\S{4,2000}$/.test(target)) return json({ error: 'bad url' }, 400);
      const now = Date.now();
      let hit = previews.get(target);
      if (!hit || now > hit.until) {
        const meta = await fetchPreview(target).catch(() => null);
        hit = { meta, until: now + (meta ? 24 : 1) * 3600_000 };
        previews.set(target, hit);
        if (previews.size > 5000) previews.delete(previews.keys().next().value);
      }
      return new Response(JSON.stringify(hit.meta || {}), {
        headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*',
          'cache-control': 'public, max-age=' + (hit.meta ? 86400 : 3600) },
      });
    }

    // A post in another language, in the reader's (LibreTranslate behind a
    // cache — see translate.js). POST { text, target, source? } →
    // { text, source }; GET /translate/languages lists what it can do.
    if (url.pathname === '/translate/languages' && req.method === 'GET') {
      try { return new Response(JSON.stringify(await languages()), { headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*', 'cache-control': 'public, max-age=3600' } }); }
      catch { return json({ error: 'translation unavailable' }, 503); }
    }
    if (url.pathname === '/translate' && req.method === 'POST') {
      if (!rateOk(ip, 60)) return json({ error: 'rate limited' }, 429);
      let body = null;
      try { body = await req.json(); } catch {}
      if (!body || typeof body.text !== 'string' || typeof body.target !== 'string') return json({ error: 'bad request' }, 400);
      // a reader's own DeepL key rides in a header: passed on, never kept or logged
      const dk = (req.headers.get('x-deepl-key') || '').trim();
      try { return json(dk ? await translateDeepl(body.text, body.target, dk) : await translate(body.text, body.target, body.source)); }
      catch (e) { return json({ error: e.message || 'translation failed' }, e.status || 503); }
    }

    if (url.pathname === '/health') {
      return json({
        ok: true, domain: DOMAIN, names: Object.keys(state.names).length,
        offers: !!ln, floatSat: fwd ? fwd.balance().spendableSat : null,
        floatAddress: fwd ? fwd.address() : null,
        pendingForwards: (state.pending || []).length,
        // for the desk monitor (scripts/float-monitor.ts): stuck money and a
        // float that can't refill are what page us
        ...pendingSummary(),
        floatTopup: { ...topupStatus, nextChunkSat: topupChunk },
        // the legacy node's balance should hover near 0: a sweep a minute
        ...(lnLegacy ? { legacy: { ...legacyStatus, sweepInflight: !!sweepInflight } } : {}),
      });
    }

    // Routing-fee quote for an outgoing lightning payment. The wallet locks
    // amount + this fee into its HTLC and the ASP hands the whole surplus to
    // CLN as the routing budget, so the number returned here is exactly what
    // the user pays — zero for invoices minted on our own node (every
    // coinos-to-coinos payment) and for direct peers. Informational only:
    // a wrong quote fails the payment (refunded in full) or overpays a route,
    // it can never spend more than the user chose to lock.
    if (url.pathname === '/lnquote' && req.method === 'GET') {
      // network=mutinynet quotes from the staging ASP's CLN (the same node
      // lnMut points at) so staging wallets get the quoted-route-fee model
      // mainnet has, instead of a flat schedule
      const lnq = (url.searchParams.get('network') || '') === 'mutinynet' ? lnMut : ln;
      if (!lnq) return json({ error: 'no lightning backend' }, 503);
      if (!rateOk(ip, 30)) return json({ error: 'rate limited' }, 429);
      try {
        const invoice = (url.searchParams.get('invoice') || '').trim().toLowerCase();
        if (!invoice || invoice.length > 4000) return json({ error: 'invoice required' }, 400);
        const dec = await lnq.call('decode', { string: invoice });
        if (dec.valid === false) return json({ error: 'invalid invoice' }, 400);
        const dest = dec.payee || dec.invoice_node_id;
        const amountMsat = Math.floor(Number(url.searchParams.get('amount_msat')) || 0)
          || Number(dec.amount_msat || dec.invoice_amount_msat || 0);
        if (!dest) return json({ error: 'no destination in invoice' }, 400);
        if (!amountMsat || amountMsat < 0) return json({ error: 'amount required' }, 400);
        const our = await ourNodeId(lnq);
        if (dest === our) return json({ feeMsat: 0, feeSat: 0, direct: true });
        const finalCltv = dec.min_final_cltv_expiry || 18;
        try {
          const feeMsat = await routeFeeMsat(our, dest, amountMsat, finalCltv, lnq);
          return json({ feeMsat, feeSat: quoteSat(feeMsat), direct: false });
        } catch (e) {
          // A bolt12 invoice with blinded paths: its node id is a blinded
          // key no router knows. Quote = route to a path's public entry
          // node + the blinded segment's advertised payinfo fees.
          const paths = dec.invoice_paths || [];
          let best = null;
          for (const p of paths) {
            const pay = p.payinfo || {};
            const entry = p.first_node_id;
            if (!entry) continue;
            const f = (pay.fee_base_msat || 0) + Math.ceil(amountMsat * (pay.fee_proportional_millionths || 0) / 1_000_000);
            try {
              const toEntry = entry === our ? 0 : await routeFeeMsat(our, entry, amountMsat + f, finalCltv, lnq);
              if (best == null || toEntry + f < best) best = toEntry + f;
            } catch {}
          }
          if (best != null) return json({ feeMsat: best, feeSat: quoteSat(best), direct: false, blinded: true });
          // Private bolt11 recipient: not in gossip, reachable only via the
          // invoice's route hints. Quote = route to the hint's public entry
          // node + the hint hops' advertised fees.
          const hint = (dec.routes || [])[0];
          if (!hint || !hint.length) throw e;
          let hintFeeMsat = 0;
          let carried = amountMsat;
          for (const hop of [...hint].reverse()) {
            const f = (hop.fee_base_msat || 0) + Math.ceil(carried * (hop.fee_proportional_millionths || 0) / 1_000_000);
            hintFeeMsat += f; carried += f;
          }
          const entry = hint[0].pubkey;
          const toEntry = entry === our ? 0
            : await routeFeeMsat(our, entry, amountMsat + hintFeeMsat, finalCltv, lnq);
          const feeMsat = toEntry + hintFeeMsat;
          return json({ feeMsat, feeSat: quoteSat(feeMsat), direct: false, hinted: true });
        }
      } catch (e) {
        return json({ error: e.message || 'no route found' }, 404);
      }
    }

    // Recent LN settlements forwarded to the caller's name(s) as float
    // arkoors — the wallet matches them against its receive movements to
    // mark which ones actually arrived over Lightning. NIP-98 authed and
    // owner-only: this is a feed of incoming amounts.
    if (url.pathname === '/lnreceipts' && req.method === 'GET') {
      if (!rateOk(ip, 30)) return json({ error: 'rate limited' }, 429);
      const a = await checkNip98(req, url, '');
      if (a.error) return json({ error: a.error }, 401);
      const receipts = [];
      for (const [key, rec] of Object.entries(state.names)) {
        if (rec.pubkey !== a.pubkey && rec.manager !== a.pubkey) continue;
        for (const r of (state.lnReceipts || {})[key] || []) {
          receipts.push({ name: key, sat: r.sat, ts: r.ts, hash: r.hash || null });
        }
      }
      receipts.sort((x, y) => y.ts - x.ts);
      return json({ receipts: receipts.slice(0, 100) });
    }

    // A wallet on another ark server (Second, a custom captaind) can only be
    // paid over Lightning, and only while it is open to answer our offer
    // request; the queue's hourly retry with its six-second window rarely
    // overlapped a short phone session (manna's 52 sats: 449 tries from
    // 2026-10-18). The wallet says so once its offer listener is up, and
    // whatever is queued for its names goes now. NIP-98 authed: only the
    // owner (or manager) can hurry their own payments along.
    if (url.pathname === '/listening' && req.method === 'POST') {
      if (!rateOk(ip, 30)) return json({ error: 'rate limited' }, 429);
      const bodyText = await req.text();
      const a = await checkNip98(req, url, bodyText);
      if (a.error) return json({ error: a.error }, 401);
      const mine = (state.pending || []).filter((p) => {
        const rec = state.names[p.name];
        return p.pubkey === a.pubkey || rec?.pubkey === a.pubkey || rec?.manager === a.pubkey;
      });
      for (const p of mine) p.next = 0;
      if (mine.length) {
        log(`${mine.map((p) => p.name).join(', ')} is listening — ${mine.length} queued forward(s) go now`);
        persist();
        kickRetry();
      }
      return json({ waiting: mine.length, sat: mine.reduce((n, p) => n + p.sat, 0) });
    }

    // Prefix search over registered names — powers recipient search in the
    // wallet's DMs. Public data (every name is a public DNS record).
    if (url.pathname === '/search' && req.method === 'GET') {
      if (!rateOk(ip, 60)) return json({ error: 'rate limited' }, 429);
      const q = (url.searchParams.get('q') || '').toLowerCase().trim();
      if (q.length < 2 || q.length > 30) return json({ results: [] });
      const results = Object.entries(state.names)
        .filter(([key]) => key.split('@')[0].startsWith(q))
        .sort(([a], [b]) => a.length - b.length || (a < b ? -1 : 1))
        .slice(0, 10)
        .map(([key, r]) => ({ address: key, name: key.split('@')[0], pubkey: r.pubkey }));
      return json({ results });
    }

    // A user's own BOLT 12 offers with a custom memo — what a mining pool or
    // payroll wants to send to. Settled payments ride the same forwarder as
    // the name's default offer, so they land in the user's Spending balance.
    if (url.pathname === '/offer' && (req.method === 'POST' || req.method === 'GET')) {
      if (!rateOk(ip)) return json({ error: 'rate limited' }, 429);
      const bodyText = req.method === 'POST' ? await req.text() : '';
      const a = await checkNip98(req, url, bodyText);
      if (a.error) return json({ error: a.error }, 401);
      const key = Object.keys(state.names)
        .find((k) => state.names[k].pubkey === a.pubkey || state.names[k].manager === a.pubkey);
      if (!key) return json({ error: 'claim a name first' }, 400);
      state.offers = state.offers || {};
      if (req.method === 'GET') {
        return json({ offers: Object.entries(state.offers)
          .filter(([, o]) => o.key === key)
          .map(([offerId, o]) => ({ offerId, memo: o.memo, bolt12: o.bolt12, created: o.created })) });
      }
      if (!ln) return json({ error: 'offers unavailable' }, 503);
      let body;
      try { body = JSON.parse(bodyText); } catch { return json({ error: 'bad body' }, 400); }
      const memo = String(body.memo || '').slice(0, 120).trim();
      const mine = Object.entries(state.offers).filter(([, o]) => o.key === key);
      const dup = mine.find(([, o]) => o.memo === memo);
      if (dup) return json({ ok: true, offerId: dup[0], memo, bolt12: dup[1].bolt12, existing: true });
      if (mine.length >= 10) return json({ error: 'too many offers' }, 400);
      if (otherNetwork(state.names[key]?.uri, state.names[key]?.domain)) {
        return json({ error: 'this name\'s wallet is on another network — mint the offer in the wallet' }, 400);
      }
      let o;
      try {
        // `issuer` keeps two users' identical memos from collapsing onto one
        // CLN offer (it dedupes by the offer's contents).
        o = await ln.call('offer', { amount: 'any', description: memo || key, issuer: key });
      } catch (e) {
        return json({ error: e.message }, 500);
      }
      // the owner's key rides along: if the name is released (a v2 migration
      // swaps a throwaway npub name for the real one) the offer's payments
      // follow the key to its name now, like the name's own offer does
      state.offers[o.offer_id] = { key, memo, bolt12: o.bolt12, created: Date.now(), pubkey: state.names[key]?.pubkey };
      persist();
      log(`offer for ${key}: ${memo ? JSON.stringify(memo) : '(no memo)'}`);
      return json({ ok: true, offerId: o.offer_id, memo, bolt12: o.bolt12 });
    }

    // --- NIP-05 --------------------------------------------------------
    // Every claimed name doubles as a nostr identifier: name@domain verifies
    // against the owner's key. Public data, CORS comes with json().
    if ((url.pathname === '/.well-known/nostr.json' || url.pathname === '/nostr.json') && req.method === 'GET') {
      const name = (url.searchParams.get('name') || '').toLowerCase();
      const domain = (url.searchParams.get('domain') || DOMAIN).toLowerCase();
      if (!NAME_RE.test(name)) return json({ names: {} });
      const rec = state.names[`${name}@${domain}`];
      return json(rec ? { names: { [name]: rec.pubkey } } : { names: {} });
    }

    // Availability / lookup. Public data (it's DNS).
    const m = url.pathname.match(/^\/name\/([a-z0-9._-]{1,30})$/);
    if (m && req.method === 'GET') {
      const domain = (url.searchParams.get('domain') || DOMAIN).toLowerCase();
      const rec = state.names[`${m[1]}@${domain}`];
      // granted: the record's holder is where the legacy coinos.io account's
      // own session sent the name (/migrate-grant) — coinos.io's v3 bridge
      // forwards that account's incoming payments here only on such proof
      if (rec) {
        const g = domain === 'coinos.io' && (state.migrations || {})[`${m[1]}@coinos.io`];
        const keys = [rec.pubkey, rec.manager].filter(Boolean);
        const granted = !!g && (keys.includes(g.pubkey) || (!!g.manager && keys.includes(g.manager)));
        return json({ name: m[1], domain, taken: true, pubkey: rec.pubkey, manager: rec.manager || null, created: rec.created || rec.updated || null, uri: rec.uri, noffer: rec.noffer?.raw || null, lno: rec.lno || null, granted });
      }
      const invalid = !NEW_NAME_RE.test(m[1]) && !npubPrefixOwner(m[1]);
      const reserved = RESERVED.has(m[1]) || official(m[1]) || !NAME_RE.test(m[1]) || invalid || await takenByCoinosUser(domain, m[1]);
      return json({ name: m[1], domain, taken: reserved, reserved, ...(invalid ? { invalid: true } : {}) });
    }

    // Which name(s) does a wallet key own? Lets an imported seed find its
    // username again without the user retyping it. Public data (DNS is public).
    const pm = url.pathname.match(/^\/pubkey\/([0-9a-f]{64})$/);
    if (pm && req.method === 'GET') {
      // optional domain filter, so a staging claim can't shadow a mainnet
      // name (or vice versa) when a wallet asks who it is
      const domFilter = (url.searchParams.get('domain') || '').toLowerCase();
      const mine = Object.entries(state.names)
        .filter(([k, r]) => r.pubkey === pm[1] && (!domFilter || k.endsWith('@' + domFilter)))
        // a custom name outranks the free npub placeholder regardless of
        // which record is fresher — a placeholder re-claimed on a new device
        // must not shadow the name the user actually chose
        .sort((a, b) => {
          const ph = ([k]) => (/^npub1/.test(k.split('@')[0]) ? 1 : 0);
          return ph(a) - ph(b) || (b[1].updated || 0) - (a[1].updated || 0);
        });
      if (!mine.length) return json({});
      const [key, r] = mine[0];
      const [name, domain] = key.split('@');
      return json({ name, domain, uri: r.uri, noffer: r.noffer?.raw || null, lno: r.lno || null });
    }

    // --- hats ------------------------------------------------------------

    // Batched display lookup: which hat is each of these heads wearing?
    // Public data (a hat is worn in public by construction).
    if (url.pathname === '/hats' && req.method === 'GET') {
      const net = hatNetOf(url.searchParams.get('net'));
      const pks = (url.searchParams.get('pks') || '')
        .split(',').filter((p) => /^[0-9a-f]{64}$/.test(p)).slice(0, 100);
      const hats = {};
      for (const pk of pks) hats[pk] = hatRec(pk, net).equipped;
      return json({ hats });
    }

    // Every head wearing a hat, in one go (a couple of dozen today): the
    // client holds the whole list, so a face it has never seen gets its hat
    // in the first paint instead of after a lookup.
    if (url.pathname === '/hats/worn' && req.method === 'GET') {
      const net = hatNetOf(url.searchParams.get('net'));
      const hats = {};
      for (const pk of [...Object.keys(hatStore(net)), HAT_ADMIN_PK]) {
        const e = hatRec(pk, net).equipped;
        if (e) hats[pk] = e;
      }
      return json({ hats });
    }

    // The shop view: everything one pubkey owns, plus the price list (the
    // client shows what the server would actually charge).
    const hm = url.pathname.match(/^\/hats\/([0-9a-f]{64})$/);
    if (hm && req.method === 'GET') {
      return json({ ...hatRec(hm[1], hatNetOf(url.searchParams.get('net'))), prices: HAT_PRICES, free: freeHatsNow() });
    }

    // A free seasonal hat, taken while its season is on: straight onto the
    // head, like a purchase. NIP-98 so it lands on the taker's own key.
    if (url.pathname === '/hats/free' && req.method === 'POST') {
      if (!rateOk(ip)) return json({ error: 'rate limited' }, 429);
      const bodyText = await req.text();
      const a = await checkNip98(req, url, bodyText);
      if (a.error) return json({ error: a.error }, 401);
      let body;
      try { body = JSON.parse(bodyText); } catch { return json({ error: 'bad body' }, 400); }
      const hat = String(body.hat || '');
      const net = hatNetOf(body.net);
      if (!(hat in HAT_FREE)) return json({ error: 'no such hat' }, 400);
      if (!HAT_FREE[hat](Date.now())) return json({ error: 'that hat is out of season' }, 400);
      if (!hatRec(a.pubkey, net).owned.includes(hat)) {
        grantHat(a.pubkey, hat, net);
        persist();
        log(`hat taken: ${hat} (${net}) by ${a.pubkey.slice(0, 12)}`);
      }
      return json(hatRec(a.pubkey, net));
    }

    // Operator gift: drop a hat into someone's rack (x-admin-token). Takes
    // hex or npub; giftable ids only — the crown stays singular. The gift
    // sits in the rack rather than force-equipping over a paid hat.
    if (url.pathname === '/hats/grant' && req.method === 'POST') {
      if (!CFG.adminToken || req.headers.get('x-admin-token') !== CFG.adminToken) {
        return json({ error: 'unauthorized' }, 401);
      }
      let b;
      try { b = await req.json(); } catch { return json({ error: 'bad body' }, 400); }
      let pk = String(b.pubkey || '');
      if (/^npub1/.test(pk)) {
        try { pk = nip19Decode(pk).data; } catch { return json({ error: 'bad npub' }, 400); }
      }
      if (!/^[0-9a-f]{64}$/.test(pk)) return json({ error: 'bad pubkey' }, 400);
      const hat = String(b.hat || '');
      // giftable but never sold: the beta hard hat, and the knight's helm
      if (!(hat in HAT_PRICES) && !(hat in HAT_FREE) && !['construction', 'knight'].includes(hat)) return json({ error: 'no such hat' }, 400);
      const net = hatNetOf(b.net);
      // the operator may say the gift goes straight on the head (a hat made
      // for this one person); by default it only crowns a bare one
      grantHat(pk, hat, net, { equip: b.equip === true });
      persist();
      log(`hat gifted: ${hat} (${net}) to ${pk.slice(0, 12)}${b.equip === true ? ', worn' : ''}`);
      return json(hatRec(pk, net));
    }

    // ---- prepaid withdraw links (withdraw.js) ----
    {
      const m = url.pathname.match(/^\/w\/([A-Za-z0-9_-]{16,32})(\/cb)?$/);
      if (m && req.method === 'GET') {
        const nocache = (body) => { const r = json(body); r.headers.set('cache-control', 'no-store'); return r; };
        if (!m[2]) return nocache(withdraws.params(m[1]));
        if (!rateOk(ip, 20)) return nocache({ status: 'ERROR', reason: 'Too many attempts, try again in a minute' });
        return nocache(await withdraws.callback(m[1], url.searchParams.get('k1') || '', url.searchParams.get('pr') || ''));
      }
    }
    if (url.pathname.startsWith('/withdraw/')) {
      const bodyText = req.method === 'POST' ? await req.text() : '';
      const a = await checkNip98(req, url, bodyText);
      if (a.error) return json({ error: a.error }, 401);
      let body = {};
      if (bodyText) { try { body = JSON.parse(bodyText); } catch { return json({ error: 'bad body' }, 400); } }
      const fail = (e) => { log(`withdraw ${url.pathname}: ${e.message}`); return json({ error: e.message }, e.status || 500); };
      try {
        if (url.pathname === '/withdraw/mine' && req.method === 'GET') return json({ links: withdraws.mine(a.pubkey) });
        if (url.pathname === '/withdraw/new' && req.method === 'POST') {
          if (!rateOk(ip)) return json({ error: 'rate limited' }, 429);
          return json(await withdraws.create({ pubkey: a.pubkey, sat: body.sat, uses: body.uses, note: body.note, net: hatNetOf(body.net) }));
        }
        if (url.pathname === '/withdraw/funded' && req.method === 'POST') return json(await withdraws.confirmFunded(String(body.id || ''), a.pubkey));
        if (url.pathname === '/withdraw/reclaim' && req.method === 'POST') return json(await withdraws.reclaim(String(body.id || ''), a.pubkey, body.invoice));
      } catch (e) { return fail(e); }
      return json({ error: 'not found' }, 404);
    }

    if (url.pathname === '/hats/invoice' && req.method === 'POST') {
      if (!rateOk(ip)) return json({ error: 'rate limited' }, 429);
      const bodyText = await req.text();
      const a = await checkNip98(req, url, bodyText);
      if (a.error) return json({ error: a.error }, 401);
      let body;
      try { body = JSON.parse(bodyText); } catch { return json({ error: 'bad body' }, 400); }
      const hat = String(body.hat || '');
      const net = hatNetOf(body.net);
      const sat = HAT_PRICES[hat];
      if (!sat) return json({ error: 'no such hat' }, 400);
      if (hatRec(a.pubkey, net).owned.includes(hat)) return json({ error: 'you already own that hat' }, 400);
      const node = hatLn(net);
      if (!node) return json({ error: 'the hat stand is closed right now' }, 503);
      try {
        const inv = await node.call('invoice', {
          amount_msat: sat * 1000,
          label: `hat-${hat}-${a.pubkey.slice(0, 8)}-${Date.now()}`,
          description: `coinos hat: ${hat}`,
          expiry: 900,
        });
        state.hatInvoices ||= {};
        state.hatInvoices[inv.payment_hash] = { pubkey: a.pubkey, hat, sat, net, ts: Date.now() };
        for (const [h2, v] of Object.entries(state.hatInvoices)) {
          if (Date.now() - v.ts > 7 * 86400_000) delete state.hatInvoices[h2];
        }
        persist();
        log(`hat invoice: ${hat} (${sat} sat, ${net}) for ${a.pubkey.slice(0, 12)}`);
        return json({ invoice: inv.bolt11, paymentHash: inv.payment_hash, sat });
      } catch (e) {
        log('hat invoice failed: ' + e.message);
        return json({ error: 'could not create an invoice' }, 500);
      }
    }

    // The buyer pings us right after paying, so the hat appears without
    // waiting on the settle loop. Idempotent with it: whoever runs first
    // grants, the other finds it done.
    if (url.pathname === '/hats/claim' && req.method === 'POST') {
      const bodyText = await req.text();
      const a = await checkNip98(req, url, bodyText);
      if (a.error) return json({ error: a.error }, 401);
      let body;
      try { body = JSON.parse(bodyText); } catch { return json({ error: 'bad body' }, 400); }
      const hash = String(body.paymentHash || '');
      const hat = String(body.hat || '');
      const net = hatNetOf(body.net);
      const pending = (state.hatInvoices || {})[hash];
      if (!pending) {
        // the settle loop may have beaten us to it
        if (hat && hatRec(a.pubkey, net).owned.includes(hat)) return json(hatRec(a.pubkey, net));
        return json({ error: 'unknown invoice' }, 404);
      }
      if (pending.pubkey !== a.pubkey) return json({ error: 'not your invoice' }, 403);
      const node = hatLn(hatNetOf(pending.net));
      if (!node) return json({ error: 'the hat stand is closed right now' }, 503);
      try {
        const r = await node.call('listinvoices', { payment_hash: hash });
        if ((r.invoices || [])[0]?.status !== 'paid') return json({ error: 'invoice not paid yet' }, 402);
      } catch (e) {
        return json({ error: 'could not check the invoice' }, 500);
      }
      grantHat(pending.pubkey, pending.hat, hatNetOf(pending.net));
      delete state.hatInvoices[hash];
      persist();
      log(`hat sold (claim): ${pending.hat} (${hatNetOf(pending.net)}) to ${pending.pubkey.slice(0, 12)}`);
      return json(hatRec(a.pubkey, hatNetOf(pending.net)));
    }

    if (url.pathname === '/hats/equip' && req.method === 'POST') {
      const bodyText = await req.text();
      const a = await checkNip98(req, url, bodyText);
      if (a.error) return json({ error: a.error }, 401);
      let body;
      try { body = JSON.parse(bodyText); } catch { return json({ error: 'bad body' }, 400); }
      const hat = body.hat ? String(body.hat) : null;
      const net = hatNetOf(body.net);
      if (hat && !hatRec(a.pubkey, net).owned.includes(hat)) return json({ error: 'you do not own that hat' }, 403);
      const r = hatStore(net)[a.pubkey] ||= { owned: [], equipped: null };
      r.equipped = hat;
      persist();
      return json(hatRec(a.pubkey, net));
    }

    // --- LNURL-pay (LUD-06/16, NIP-57 zaps) ------------------------------
    const lm = url.pathname.match(/^\/(?:\.well-known\/lnurlp|lnurlp)\/([a-z0-9._-]{1,30})$/i);
    if (lm && req.method === 'GET') {
      const name = lm[1].toLowerCase();
      const domain = (url.searchParams.get('domain') || DOMAIN).toLowerCase();
      const rec = state.names[`${name}@${domain}`];
      if (!rec) return json({ status: 'ERROR', reason: 'unknown address' }, 404);
      const address = `${name}@${domain}`;
      // A terminal that just rang up a sale: the tap pays exactly that
      // invoice (coinos.io's /p/<name> rule — newest unpaid sale under five
      // minutes old). Otherwise the payer picks the amount.
      const pos = posPendingInvoice(address);
      if (pos) return json({
        tag: 'payRequest',
        callback: `${PUBLIC_BASE}/lnurlp/${name}/cb?domain=${encodeURIComponent(domain)}&pos=${pos.hash}`,
        minSendable: pos.sat * 1000,
        maxSendable: pos.sat * 1000,
        metadata: lnurlMeta(address),
        commentAllowed: 0,
        allowsNostr: false,
      });
      return json({
        tag: 'payRequest',
        callback: `${PUBLIC_BASE}/lnurlp/${name}/cb?domain=${encodeURIComponent(domain)}`,
        minSendable: 1000,
        maxSendable: 1000000000, // 1M sat (was 500k; 2026-12-18: v2ln→ark2-ln 5M channel, v2 migrations up to 1M)
        metadata: lnurlMeta(address),
        commentAllowed: 200,
        allowsNostr: true,
        nostrPubkey: SERVICE_PK,
      });
    }

    // LUD-21 verify for an invoice our node minted for a name (see below)
    const vm = url.pathname.match(/^\/lnurlp\/verify\/([0-9a-f]{64})$/);
    if (vm && req.method === 'GET') {
      if (!rateOk(ip, 120)) return json({ status: 'ERROR', reason: 'rate limited' }, 429);
      const rec = (state.invoices || {})[vm[1]];
      if (!rec || !ln) return json({ status: 'ERROR', reason: 'Not found' }, 404);
      try {
        const inv = (await ln.call('listinvoices', { payment_hash: vm[1] })).invoices?.[0];
        if (!inv) return json({ status: 'ERROR', reason: 'Not found' }, 404);
        const settled = inv.status === 'paid';
        return json({ status: 'OK', settled, preimage: settled ? inv.payment_preimage || null : null, pr: inv.bolt11 || rec.bolt11 });
      } catch {
        return json({ status: 'ERROR', reason: 'could not check the invoice' }, 500);
      }
    }
    const cb = url.pathname.match(/^\/lnurlp\/([a-z0-9._-]{1,30})\/cb$/i);
    if (cb && req.method === 'GET') {
      const name = cb[1].toLowerCase();
      const domain = (url.searchParams.get('domain') || DOMAIN).toLowerCase();
      const key = `${name}@${domain}`;
      const rec = state.names[key];
      if (!rec) return json({ status: 'ERROR', reason: 'unknown address' }, 404);
      const msat = parseInt(url.searchParams.get('amount') || '0', 10);
      // a POS sale: hand back the invoice the terminal minted, nothing else
      const posHash = url.searchParams.get('pos');
      if (posHash) {
        const v = posInvoices()[posHash];
        if (!v || v.key !== key || v.paid || Date.now() - v.created > POS_INVOICE_TTL)
          return json({ status: 'ERROR', reason: 'that sale has expired — tap again' }, 410);
        if (msat !== v.sat * 1000) return json({ status: 'ERROR', reason: 'amount must match the sale' }, 400);
        return json({ pr: v.bolt11, routes: [] });
      }
      if (!msat || msat < 1000) return json({ status: 'ERROR', reason: 'amount too small' }, 400);
      const sat = Math.floor(msat / 1000);
      const zap = url.searchParams.get('nostr') || null;
      const comment = (url.searchParams.get('comment') || '').slice(0, 200);

      // 1. the recipient's own wallet or node service, if it is listening
      const clink = clinkDest(rec);
      if (clink) {
        // staging wallets mint signet invoices — only mainnet is checked
        const net = domain === 'staging.coinos.io' ? null : 'mainnet';
        // asked twice: a wallet that handed back a stale invoice (its Ark
        // server re-serving an old payment hash) usually gets it right on
        // the next index
        for (let attempt = 0; attempt < 2; attempt++) {
          const pr = await requestInvoiceFromWallet(clink, { amountSat: sat, description: comment, zap });
          if (!pr) break;
          if (usableInvoice(pr, sat, net)) {
            let hash = '', exp = '';
            try { const d = decodeBolt11(pr); hash = String(d.paymentHash || '').slice(0, 12); exp = d.expiresAt ? new Date(d.expiresAt).toISOString().slice(0, 16) : ''; } catch {}
            log(`lnurl ${key}: recipient minted ${sat} sat (hash ${hash}, expires ${exp})`);
            return json({ pr, routes: [] });
          }
          let why = 'unusable';
          try { const d = decodeBolt11(pr); if (d.expiresAt && d.expiresAt < Date.now() + 60_000) why = 'expired ' + new Date(d.expiresAt).toISOString().slice(0, 16); } catch {}
          log(`lnurl ${key}: recipient returned an ${why} invoice${attempt ? ' again — minting instead' : ' — asking again'}`);
        }
      }
      // Staging names are mutinynet wallets: only their own wallet can mint a
      // right-network invoice. Minting on our mainnet node would take real
      // sats for play money and strand them (the forwarder can't deliver to
      // a testnet ark address).
      if (domain === 'staging.coinos.io') return json({ status: 'ERROR', reason: 'recipient is offline' }, 503);
      // 2. our node, forwarded on settle
      if (!ln || !fwd) return json({ status: 'ERROR', reason: 'recipient is offline' }, 503);
      try {
        const description = zap || lnurlMeta(key);
        const inv = await ln.call('invoice', {
          amount_msat: msat,
          label: `lnurl-${key}-${Date.now()}`,
          description,
          deschashonly: true, // LUD-06: the invoice carries sha256(metadata)
          expiry: 900,
        });
        state.invoices = state.invoices || {};
        state.invoices[inv.payment_hash] = { key, zap, bolt11: inv.bolt11, ts: Date.now() };
        // forget invoices nobody paid
        // Keep mappings as long as the invoice could possibly settle: a 1h
        // sweep once erased a mapping while the settle loop was catching up
        // after downtime, stranding a paid 1000 sats unattributed (found
        // again only via the description_hash). CLN invoices default to a
        // 7-day expiry — match it.
        for (const [h, v] of Object.entries(state.invoices)) {
          if (Date.now() - v.ts > 7 * 86400_000) delete state.invoices[h];
        }
        persist();
        log(`lnurl ${key}: issued ${sat} sat (forwarding on settle)`);
        // LUD-21: our node knows when its own invoice is paid, so the payer
        // (the v3.coinos.io/<name>/receive page) can be told. An invoice the
        // recipient's wallet minted has no such URL: only that wallet knows.
        return json({ pr: inv.bolt11, routes: [], verify: `${PUBLIC_BASE}/lnurlp/verify/${inv.payment_hash}` });
      } catch (e) {
        log('lnurl invoice failed: ' + e.message);
        return json({ status: 'ERROR', reason: 'could not create an invoice' }, 500);
      }
    }

    // Top up the float over Lightning: it mints an invoice against its own
    // ark balance, which anyone (in practice, the operator's node) can pay.
    // Guarded by a token from the config file — this endpoint is public.
    // Chain relay for wallets whose networks can't reach any public esplora
    // (one tester's ISP blackholes mempool.space AND blockstream — every
    // chain-touching wallet feature died for it). A narrow passthrough to
    // mempool.space: only the four paths the ark manager speaks, the tip
    // briefly cached so polling wallets cost one upstream call per few
    // seconds, not one each.
    if (url.pathname.startsWith('/esplora/')) {
      const sub = url.pathname.slice('/esplora'.length);
      const okPath = sub === '/blocks/tip/height'
        || /^\/tx\/[0-9a-f]{64}\/(hex|status)$/.test(sub)
        || (sub === '/tx' && req.method === 'POST');
      if (!okPath) return json({ error: 'not proxied' }, 404);
      if (!rateOk(ip, 120)) return json({ error: 'rate limited' }, 429);
      try {
        if (sub === '/blocks/tip/height' && globalThis._tipCache && Date.now() - globalThis._tipCache.t < 5000) {
          return new Response(globalThis._tipCache.v, { headers: { 'access-control-allow-origin': '*' } });
        }
        const r = await fetch('https://mempool.space/api' + sub,
          req.method === 'POST' ? { method: 'POST', body: await req.text() } : undefined);
        const body = await r.text();
        if (sub === '/blocks/tip/height' && r.ok) globalThis._tipCache = { v: body, t: Date.now() };
        return new Response(body, {
          status: r.status,
          headers: {
            'access-control-allow-origin': '*',
            'content-type': r.headers.get('content-type') || 'text/plain',
          },
        });
      } catch {
        return json({ error: 'upstream unreachable' }, 502);
      }
    }

    // Legacy migration hand-off. coinos.io's migrate action (running with
    // the OLD account's authenticated session — that session IS the proof of
    // ownership) tells us which v3 identity may claim the released name.
    // Without this the claim guard has nothing to go on: identity-only proof
    // (the old account's npub signing the claim) never matches a v3 wallet's
    // key, so every migrated claim 409'd forever. The grant names either the
    // destination address (we look up its record) or a pubkey directly (the
    // operator-rescue form).
    if (url.pathname === '/migrate-grant' && req.method === 'POST') {
      const tok = (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
      if (!CFG.migrateToken || tok !== CFG.migrateToken) return json({ error: 'unauthorized' }, 401);
      let b;
      try { b = await req.json(); } catch { return json({ error: 'bad body' }, 400); }
      const name = String(b.name || '').toLowerCase();
      if (!NAME_RE.test(name)) return json({ error: 'bad name' }, 400);
      const refused = await migrateGrantRefusal(name);
      if (refused) {
        log(`migrate-grant refused: ${name}@coinos.io (${refused[1]})`);
        return json({ error: refused[1] }, refused[0]);
      }
      let pubkey = /^[0-9a-f]{64}$/.test(String(b.pubkey || '')) ? b.pubkey : null;
      let manager = null;
      if (!pubkey && b.to) {
        const [tn, td] = String(b.to).toLowerCase().split('@');
        const rec = state.names[`${tn}@${td}`];
        if (!rec) return json({ error: 'destination is not registered here' }, 404);
        pubkey = rec.pubkey;
        manager = rec.manager || null;
      }
      if (!pubkey) return json({ error: 'no destination' }, 400);
      (state.migrations ||= {})[`${name}@coinos.io`] = { pubkey, manager, ts: Date.now() };
      persist();
      log(`migrate-grant: ${name}@coinos.io -> ${pubkey.slice(0, 8)}`);
      return json({ ok: true });
    }

    // Operator redelivery of a settled payment that never reached its owner.
    // Keyed by the original payment hash: one hash pays out once, ever.
    if (url.pathname === '/admin/forward' && req.method === 'POST') {
      if (!CFG.adminToken || req.headers.get('x-admin-token') !== CFG.adminToken) return json({ error: 'unauthorized' }, 401);
      let b; try { b = await req.json(); } catch { return json({ error: 'bad body' }, 400); }
      const sat = Number(b.sat), hash = String(b.hash || '');
      if (!state.names[b.name] || !(sat > 0) || !/^[0-9a-f]{64}$/.test(hash)) return json({ error: 'need a current name, sat and the payment hash' }, 400);
      const done = state.adminForwards ||= {};
      if (done[hash]) return json({ error: 'already redelivered', ...done[hash] }, 409);
      if ((state.pending || []).some((p) => p.hash === hash)) return json({ error: 'still queued — it will go by itself' }, 409);
      done[hash] = { name: b.name, sat, ts: Date.now() };
      persist();
      try { await forward(b.name, sat, hash, state.names[b.name].pubkey); }
      // a send can fail after the coins moved: keep the mark, an operator
      // checks the float before clearing it by hand
      catch (e) { done[hash].failed = e.message; persist(); return json({ error: e.message }, 502); }
      log(`admin redelivery: ${sat} sat to ${b.name} for ${hash.slice(0, 12)}`);
      return json({ ok: true, ...done[hash] });
    }

    // Parked payments (state.parked) are settled by a person: delivered to
    // the name their owner holds now, or written off (the sats stay on the
    // node; state.writtenOff keeps the record). Keyed by payment hash.
    if (url.pathname === '/admin/parked' && req.method === 'POST') {
      if (!CFG.adminToken || req.headers.get('x-admin-token') !== CFG.adminToken) return json({ error: 'unauthorized' }, 401);
      let b; try { b = await req.json(); } catch { return json({ error: 'bad body' }, 400); }
      // by hash, or by its `ts` for the few old ones parked without a hash
      const hash = String(b.hash || '');
      const i = (state.parked || []).findIndex((p) => (hash ? p.hash === hash : b.ts && p.ts === Number(b.ts)));
      if (i < 0) return json({ error: 'no parked payment with that hash' }, 404);
      const p = state.parked[i];
      if (b.action === 'writeoff') {
        state.parked.splice(i, 1);
        (state.writtenOff ||= []).push({ ...p, note: String(b.note || '').slice(0, 200), writtenOffAt: Date.now() });
        persist();
        log(`parked ${(p.hash || String(p.ts)).slice(0, 12)} (${p.sat} sat, ${p.name}) written off: ${b.note || ''}`);
        return json({ ok: true, writtenOff: p.sat });
      }
      if (b.action === 'deliver') {
        if (!p.hash) return json({ error: 'a payment parked without its hash can only be written off' }, 400);
        if (!state.names[b.name]) return json({ error: 'need a current name' }, 400);
        try { await forward(b.name, p.sat, hash, state.names[b.name].pubkey); }
        catch (e) { return json({ error: e.message }, 502); }
        state.parked = state.parked.filter((x) => x.hash !== p.hash);
        persist();
        log(`parked ${hash.slice(0, 12)} (${p.sat} sat) delivered to ${b.name} (was ${p.name})`);
        return json({ ok: true, delivered: p.sat, to: b.name });
      }
      return json({ error: 'action is deliver or writeoff' }, 400);
    }

    // Remove everything a key holds here, as "Delete my account" does for its
    // own signer, for a key an operator names: the 528 @coinos.io names an
    // attacker took through the old site's /migrate hole on 2026-11-24 (the
    // grant trusted the form's username), all held by one key. The names go
    // back to unclaimed, their grants and DNS records with them. Refused
    // while sats are owed to the key's names (blockers), as for a user.
    // { pubkey, dryRun } → the records removed, for the operator's file.
    if (url.pathname === '/admin/forget-key' && req.method === 'POST') {
      if (!CFG.adminToken || req.headers.get('x-admin-token') !== CFG.adminToken) return json({ error: 'unauthorized' }, 401);
      let b; try { b = await req.json(); } catch { return json({ error: 'bad body' }, 400); }
      const pubkey = String(b.pubkey || '').toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(pubkey)) return json({ error: 'pubkey is 64 hex' }, 400);
      const acct = accountOf(state, pubkey);
      const hold = accountBlockers(state, acct);
      const grants = Object.entries(state.migrations || {}).filter(([k, g]) => acct.names.includes(k) || g?.pubkey === pubkey || g?.manager === pubkey);
      const snapshot = { names: Object.fromEntries(acct.names.map((k) => [k, state.names[k]])), migrations: Object.fromEntries(grants) };
      if (b.dryRun || hold.any) {
        return json({ dryRun: !!b.dryRun, names: acct.names.length, grants: grants.length, keys: [...acct.keys], blockers: hold, snapshot }, hold.any && !b.dryRun ? 409 : 200);
      }
      const out = forgetAccount(state, acct);
      persist();
      let dnsFailed = 0;
      for (const d of out.dns) await cfDelete(d.domain, d.recordId, d.name).catch((e) => { dnsFailed++; log(`forget-key: dns record for ${d.name} stayed: ${e.message}`); });
      if (ln) for (const id of out.offers) await disableOffer(id).catch(() => {});
      log(`forget-key ${pubkey.slice(0, 12)}…: ${acct.names.length} names released ${JSON.stringify(out.removed)}${dnsFailed ? `, ${dnsFailed} dns records stayed` : ''}${b.note ? ` — ${String(b.note).slice(0, 200)}` : ''}`);
      return json({ ok: true, removed: out.removed, dnsRecords: out.dns.length, dnsFailed, snapshot });
    }

    if (url.pathname === '/admin/topup' && req.method === 'POST') {
      if (!CFG.adminToken || req.headers.get('x-admin-token') !== CFG.adminToken) {
        return json({ error: 'unauthorized' }, 401);
      }
      if (!fwd) return json({ error: 'no forwarder wallet' }, 503);
      const body = await req.json().catch(() => ({}));
      const sat = Math.floor(body.sat || 0);
      if (!sat || sat < 1000) return json({ error: 'amount too small' }, 400);
      try {
        const a = await fwd.createLnInvoice(sat, 'names float top-up');
        log(`float top-up invoice for ${sat} sat`);
        return json({ invoice: a.invoice, paymentHash: a.paymentHash });
      } catch (e) {
        return json({ error: e.message }, 500);
      }
    }

    // Board on-chain sats into the float: returns a P2TR funding address.
    // The funding tx must pay EXACTLY the requested amount to it AT VOUT 0
    // (the board outpoint is fixed to index 0), then /admin/board/complete
    // with the txid; confirmations are waited out by the sync loop.
    if (url.pathname === '/admin/board' && req.method === 'POST') {
      if (!CFG.adminToken || req.headers.get('x-admin-token') !== CFG.adminToken) {
        return json({ error: 'unauthorized' }, 401);
      }
      if (!fwd) return json({ error: 'no forwarder wallet' }, 503);
      const body = await req.json().catch(() => ({}));
      const sat = Math.floor(body.sat || 0);
      if (!sat || sat < 10_000) return json({ error: 'amount too small' }, 400);
      try {
        const b = await fwd.startBoard(sat);
        log(`float board started: ${sat} sat -> ${b.fundingAddress} (fee ${b.feeSat} sat)`);
        return json(b);
      } catch (e) {
        return json({ error: e.message }, 500);
      }
    }
    if (url.pathname === '/admin/board/complete' && req.method === 'POST') {
      if (!CFG.adminToken || req.headers.get('x-admin-token') !== CFG.adminToken) {
        return json({ error: 'unauthorized' }, 401);
      }
      if (!fwd) return json({ error: 'no forwarder wallet' }, 503);
      const body = await req.json().catch(() => ({}));
      if (!body.actionId || !/^[0-9a-f]{64}$/.test(body.txid || '')) {
        return json({ error: 'actionId and txid required' }, 400);
      }
      try {
        const a = await fwd.completeBoard(body.actionId, body.txid);
        return json({ ok: true, step: a.step, confs: a.confs ?? 0, needConfs: a.needConfs ?? null });
      } catch (e) {
        return json({ error: e.message }, 500);
      }
    }

    // Drive an in-flight lightning receive forward (top-ups settle async).
    if (url.pathname === '/admin/drive' && req.method === 'POST') {
      if (!CFG.adminToken || req.headers.get('x-admin-token') !== CFG.adminToken) {
        return json({ error: 'unauthorized' }, 401);
      }
      if (!fwd) return json({ error: 'no forwarder wallet' }, 503);
      for (const a of fwd.pendingActions()) { await fwd.driveLn(a.id).catch(() => {}); }
      await fwd.sync().catch(() => {});
      return json({ ok: true, floatSat: fwd.balance().spendableSat });
    }

    if (url.pathname === '/register' && req.method === 'POST') {
      if (!rateOk(ip)) return json({ error: 'rate limited' }, 429);
      const bodyText = await req.text();
      const a = await checkNip98(req, url, bodyText);
      if (a.error) return json({ error: a.error }, 401);
      let claim;
      try { claim = JSON.parse(bodyText); } catch { return json({ error: 'bad body' }, 400); }
      const auth = { pubkey: a.pubkey };
      const name = String(claim.name || '').toLowerCase();
      const domain = String(claim.domain || 'halwallet.app').toLowerCase();
      if (!DOMAINS[domain]) return json({ error: 'unknown domain' }, 400);
      if (!NAME_RE.test(name)) return json({ error: 'invalid name (a-z, 0-9, . _ -, max 30)' }, 400);
      // A migration grant (the legacy account's authenticated session told
      // us where the name is going) trumps BOTH the reserved list and the
      // legacy reservation: a reserved word that is also a real coinos.io
      // account (the house account `coinos` itself) can only ever arrive
      // here through a migration, and the identity check below can never
      // pass for a v3 wallet key. Reserved without a grant stays reserved.
      const grant = (state.migrations || {})[`${name}@coinos.io`];
      const granted = domain === 'coinos.io' && grant
        && (grant.pubkey === auth.pubkey || (grant.manager && grant.manager === auth.pubkey));
      if (RESERVED.has(name) && !granted) return json({ error: 'name is reserved' }, 400);
      if (!validUri(claim.uri)) return json({ error: 'uri must be a bitcoin: URI' }, 400);

      const key = `${name}@${domain}`;
      const existing = state.names[key];
      if (!existing && !granted && official(name)) return json({ error: 'name is reserved' }, 400);
      // owner OR the manager key the owner nominated may update a record
      if (existing && existing.pubkey !== auth.pubkey && existing.manager !== auth.pubkey) {
        return json({ error: 'name is taken' }, 409);
      }
      if (!existing && !granted && !npubPrefixOwner(name) && !NEW_NAME_RE.test(name)) return json({ error: NEW_NAME_ERR }, 400);
      if (!existing && !granted && await takenByCoinosUser(domain, name, auth.pubkey)) return json({ error: 'name is taken' }, 409);
      // an npub-shaped name belongs to that identity alone
      if (npubPrefixOwner(name)) {
        const managerOk = existing && existing.manager === auth.pubkey;
        if (!npubEncode(auth.pubkey).startsWith(name) && !managerOk) {
          return json({ error: 'that name belongs to another Nostr identity' }, 403);
        }
      }
      if (/[?&]lno=/.test(claim.uri)) return json({ error: 'lno is added by the registrar' }, 400);
      // Delivery noffer: absent = keep, '' = clear, a code = point Lightning
      // delivery at the owner's own CLINK service (their node's invoice
      // minter). Decoded here so a typo can't become a delivery black hole.
      let noffer = existing?.noffer;
      if (claim.noffer !== undefined) {
        if (!claim.noffer) noffer = undefined;
        else {
          try {
            const d = decodeNoffer(String(claim.noffer));
            if (!/^wss?:\/\/./.test(d.relay || '')) throw new Error('offer code names no relay');
            noffer = { pubkey: d.pubkey, relay: d.relay, offerId: d.offerId || '', raw: String(claim.noffer) };
          } catch (e) { return json({ error: 'bad noffer: ' + e.message }, 400); }
        }
      }
      // Own BOLT 12 offer: same absent/''/set semantics. When set, the DNS
      // record carries THEIR lno — senders' fetchinvoice goes straight to
      // their node and no money ever touches this service.
      let lno = existing?.lno;
      if (claim.lno !== undefined) {
        if (!claim.lno) lno = undefined;
        else {
          try {
            const d = decodeOffer(String(claim.lno).trim());
            if (domain !== 'staging.coinos.io' && d.network && d.network !== 'mainnet') {
              throw new Error(`offer is for ${d.network}`);
            }
            lno = String(claim.lno).trim().toLowerCase();
          } catch (e) { return json({ error: 'bad offer: ' + e.message }, 400); }
        }
      }
      // A corrupt ark address recorded here is a payment black hole: forwards
      // fail forever while the sats sit on the node (goyslop's 190k sat sat
      // behind an invalid checksum). Refuse it at the door.
      const arkDest = arkParamOf(claim.uri);
      if (arkDest) {
        try { decodeAddress(arkDest); }
        catch { return json({ error: 'the ark address in the uri does not decode' }, 400); }
      }

      // The record's lno=: the owner's own offer when they set one, else a
      // static offer on our node with the settle forwarder behind it.
      let offer = existing?.offerId ? { offerId: existing.offerId, bolt12: existing.bolt12 } : null;
      if (lno || otherNetwork(claim.uri, domain)) {
        // their node answers fetchinvoice directly now, or their wallet is on
        // another network and our offer could only strand what it takes —
        // retire our stand-in either way
        if (offer && ln) await disableOffer(offer.offerId).catch(() => {});
        offer = null;
      } else if (!offer) {
        try { offer = await makeOffer(key); } catch (e) { log('offer creation failed: ' + e.message); }
      }
      const pubLno = lno || offer?.bolt12;
      const published = pubLno ? `${claim.uri}${claim.uri.includes('?') ? '&' : '?'}lno=${pubLno}` : claim.uri;

      const recordId = await cfWrite(name, domain, published, existing?.recordId);
      state.names[key] = {
        ...registrationIdentity({ existing, signer: auth.pubkey, manager: claim.manager, grant, granted }),
        uri: published, recordId, updated: Date.now(), domain,
        // when its holder claimed it (the live server lets a name stream a
        // day on); a record from before this was kept takes its last update
        created: existing ? (existing.created || existing.updated || Date.now()) : Date.now(),
        // the wallet's CLINK offer key, so LNURL can ask it for invoices
        offerPk: (claim.offerPk && /^[0-9a-f]{64}$/.test(claim.offerPk)) ? claim.offerPk : existing?.offerPk,
        // the owner's own CLINK service / BOLT 12 offer, when they set one
        ...(noffer ? { noffer } : {}),
        ...(lno ? { lno } : {}),
        // a registered webhook survives record updates — it's cleared only
        // through its own endpoint
        ...(existing?.webhook ? { webhook: existing.webhook } : {}),
        offerId: offer?.offerId, bolt12: offer?.bolt12,
      };
      persist();
      log(`${existing ? 'updated' : 'registered'} ${key} for ${auth.pubkey.slice(0, 12)}`);
      // a domain can opt out of the coinos welcome DM (paff.club: a PAFF node
      // claims its name itself, nobody to greet)
      if (!existing && DOMAINS[domain].welcome !== false) sendWelcome(state.names[key].pubkey, [state.names[key].manager]).catch(() => {});
      return json({ ok: true, name, address: key, record: recordName(name, domain) });
    }

    // Webhook management: the name's owner (or nominated manager) points a
    // URL at their own system and every settled payment for the name POSTs
    // there. GET shows the current config plus the last delivery's outcome;
    // an empty/absent url on POST (or DELETE) clears it.
    if (url.pathname === '/webhook' && (req.method === 'POST' || req.method === 'DELETE' || req.method === 'GET')) {
      if (!rateOk(ip)) return json({ error: 'rate limited' }, 429);
      const bodyText = req.method === 'GET' ? '' : await req.text();
      const a = await checkNip98(req, url, bodyText);
      if (a.error) return json({ error: a.error }, 401);
      let body = {};
      if (bodyText) { try { body = JSON.parse(bodyText); } catch { return json({ error: 'bad body' }, 400); } }
      const name = String((req.method === 'GET' ? url.searchParams.get('name') : body.name) || '').toLowerCase();
      const domain = String((req.method === 'GET' ? url.searchParams.get('domain') : body.domain) || 'coinos.io').toLowerCase();
      const key = `${name}@${domain}`;
      const rec = state.names[key];
      if (!rec) return json({ error: 'unknown name' }, 404);
      if (rec.pubkey !== a.pubkey && rec.manager !== a.pubkey) return json({ error: 'not your name' }, 403);
      if (req.method === 'GET') {
        return json({ ok: true, name, domain, webhook: rec.webhook
          ? { url: rec.webhook.url, secret: rec.webhook.secret || null, set: rec.webhook.set, last: rec.webhook.last || null }
          : null });
      }
      if (req.method === 'DELETE' || !body.url) {
        delete rec.webhook;
        persist();
        log(`webhook cleared for ${key}`);
        return json({ ok: true, webhook: null });
      }
      const rawUrl = String(body.url).slice(0, 512);
      const bad = await vetWebhookUrl(rawUrl);
      if (bad) return json({ error: bad }, 400);
      const secret = body.secret != null ? String(body.secret).slice(0, 128) : undefined;
      rec.webhook = { url: rawUrl, ...(secret ? { secret } : {}), set: Date.now() };
      persist();
      log(`webhook set for ${key} → ${new URL(rawUrl).hostname}`);
      return json({ ok: true, webhook: { url: rawUrl, secret: secret || null } });
    }

    // Delete my account: the signer's names are freed and every record filed
    // under them or their keys goes (names/forget.js). Refused while sats are
    // still on their way to them or held in a withdraw link of theirs.
    // { check: true } only reports what would happen.
    if (url.pathname === '/account/delete' && req.method === 'POST') {
      if (!rateOk(ip)) return json({ error: 'rate limited' }, 429);
      const bodyText = await req.text();
      const a = await checkNip98(req, url, bodyText);
      if (a.error) return json({ error: a.error }, 401);
      let body = {};
      if (bodyText) { try { body = JSON.parse(bodyText); } catch { return json({ error: 'bad body' }, 400); } }
      const acct = accountOf(state, a.pubkey);
      const hold = accountBlockers(state, acct);
      if (body.check) return json({ names: acct.names, pendingSat: hold.pendingSat, withdrawSat: hold.withdrawSat, paying: hold.paying, blocked: hold.any });
      if (hold.any) return json({ error: 'funds', pendingSat: hold.pendingSat, withdrawSat: hold.withdrawSat, paying: hold.paying }, 409);
      const out = forgetAccount(state, acct);
      persist();
      for (const d of out.dns) await cfDelete(d.domain, d.recordId, d.name).catch((e) => log(`account delete: dns record ${d.recordId} stayed: ${e.message}`));
      if (ln) for (const id of out.offers) await disableOffer(id).catch(() => {});
      // their devices' push registrations and scheduled posts, at the notifier
      if (CFG.push && CFG.push.url) {
        await fetch(`${CFG.push.url}/forget`, {
          method: 'POST', headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ token: CFG.push.token, pubkeys: [...acct.keys] }),
          signal: AbortSignal.timeout(5000),
        }).catch((e) => log(`account delete: notifier not told: ${e.message}`));
      }
      log(`account deleted: ${acct.names.join(', ') || '(no name)'} ${JSON.stringify(out.removed)}`);
      return json({ ok: true, names: acct.names });
    }

    if (url.pathname === '/register' && req.method === 'DELETE') {
      if (!rateOk(ip)) return json({ error: 'rate limited' }, 429);
      const bodyText = await req.text();
      const a = await checkNip98(req, url, bodyText);
      if (a.error) return json({ error: a.error }, 401);
      let claim;
      try { claim = JSON.parse(bodyText); } catch { return json({ error: 'bad body' }, 400); }
      const auth = { pubkey: a.pubkey };
      const name = String(claim.name || '').toLowerCase();
      const domain = String(claim.domain || 'halwallet.app').toLowerCase();
      const key = `${name}@${domain}`;
      const existing = state.names[key];
      if (!existing) return json({ error: 'unknown name' }, 404);
      if (existing.pubkey !== auth.pubkey && existing.manager !== auth.pubkey) return json({ error: 'not your name' }, 403);
      await cfDelete(domain, existing.recordId, name).catch(() => {});
      if (existing.offerId && ln) await disableOffer(existing.offerId).catch(() => {});
      delete state.names[key];
      persist();
      log(`released ${key}`);
      return json({ ok: true });
    }

    return json({ error: 'not found' }, 404);
  },
  // POS terminals: one socket per device. `subscribe` names the sale it is
  // waiting on; a `payment` message arrives when that sale settles.
  // Heartbeats and anything else are ignored.
  websocket: {
    open(ws) {
      posSockets.add(ws);
      ws.send(JSON.stringify({ type: 'connected', data: ws.data.key }));
    },
    message(ws, raw) {
      let m;
      try { m = JSON.parse(String(raw)); } catch { return; }
      if (m?.type !== 'subscribe') return;
      const id = String(m.data?.id || m.data || '');
      const v = posInvoices()[id];
      if (!v || v.key !== ws.data.key) return;
      ws.data.hash = id;
      // a sale that settled between the mint and this subscribe is still a sale
      if (v.paid) { try { ws.send(posPaymentMsg(id, v)); } catch {} }
    },
    close(ws) { posSockets.delete(ws); },
  },
});

settleLoop(ln, CFG.ln?.payIndexKey || 'lastPayIndex').catch((e) => log('settle loop died:', e.message));
settleLoop(lnLegacy, CFG.lnLegacy?.payIndexKey || 'lastPayIndexLegacy').catch((e) => log('legacy settle loop died:', e.message));
retireOtherNetworkOffers().catch((e) => log('retiring other-network offers failed: ' + e.message));

// Names that got one of our offers before otherNetwork() existed (staging
// names: 83 of them, plus 13 custom offers, retired 2026-10-22): disable the
// offer on the node, take its lno= out of the published record. Idempotent —
// a name it fixed has no offerId left — so every start re-runs it and a name
// that failed (Cloudflare down, say) gets another go.
async function retireOtherNetworkOffers() {
  if (!ln) return;
  let names = 0, customs = 0;
  const gone = (e) => /unknown offer|already disabled|not found/i.test(e.message);
  for (const [key, rec] of Object.entries(state.names)) {
    if (!rec.offerId || !otherNetwork(rec.uri, rec.domain)) continue;
    try {
      await disableOffer(rec.offerId).catch((e) => { if (!gone(e)) throw e; });
      const uri = rec.bolt12 ? withoutLno(rec.uri, rec.bolt12) : rec.uri;
      if (uri !== rec.uri) rec.recordId = await cfWrite(key.split('@')[0], rec.domain, uri, rec.recordId);
      rec.uri = uri;
      delete rec.offerId;
      delete rec.bolt12;
      rec.updated = Date.now();
      persist();
      names++;
    } catch (e) { log(`retiring the offer for ${key} failed: ${e.message}`); }
  }
  // Custom offers: give each its owner's key (they predate the field), then
  // retire the ones that can't reach a wallet — on another network, or
  // orphaned by a released name with no owner to follow. An orphaned
  // npub1xxxxxxx@ name finds its owner by that npub prefix when exactly one
  // current name's key matches (2026-10-22: 27 orphans, rick@ had 4).
  const byNpub = new Map();
  for (const r of Object.values(state.names)) {
    if (!r.pubkey) continue;
    const p = npubEncode(r.pubkey).slice(0, 12);
    byNpub.set(p, byNpub.has(p) && byNpub.get(p) !== r.pubkey ? null : r.pubkey);
  }
  let owned = 0;
  for (const [id, o] of Object.entries(state.offers || {})) {
    const rec = state.names[o.key];
    const domain = rec?.domain || o.key.split('@')[1];
    if (!o.pubkey) {
      o.pubkey = rec?.pubkey || byNpub.get(o.key.split('@')[0].slice(0, 12)) || undefined;
      if (o.pubkey) { persist(); owned++; }
    }
    const retire = rec ? otherNetwork(rec.uri, rec.domain) : (otherNetwork(null, domain) || !o.pubkey);
    if (!retire) continue;
    try {
      await disableOffer(id).catch((e) => { if (!gone(e)) throw e; });
      delete state.offers[id];
      persist();
      customs++;
    } catch (e) { log(`retiring custom offer ${id} for ${o.key} failed: ${e.message}`); }
  }
  if (names || customs || owned) log(`offers: retired ${names} names' and ${customs} custom offers that couldn't reach a wallet; ${owned} custom offers learned their owner's key`);
}

// The published uri minus our lno= parameter (the owner's other params kept).
function withoutLno(uri, bolt12) {
  const [base, query = ''] = uri.split('?');
  const kept = query.split('&').filter((kv) => kv && kv.toLowerCase() !== `lno=${bolt12.toLowerCase()}`);
  return kept.length ? `${base}?${kept.join('&')}` : base;
}
log(`names registrar for ${DOMAIN} on :${CFG.port || 8798} — ${Object.keys(state.names).length} name(s), offers ${ln ? 'on' : 'off'}, forwarder ${fwd ? 'on' : 'off'}`);
