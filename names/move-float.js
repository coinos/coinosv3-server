// Empty an old float into the new one, after the old seed was stolen: reads
// the old config and a copy of the old state, never the running registrar's.
//   OLD_CONFIG=… OLD_DB=… bun names/move-float.js              what is there
//   … bun names/move-float.js --send <ark address of the new float>
// Only the operator runs --send. Safe to repeat: each run sends what is left.
import { readFileSync, existsSync, writeFileSync } from 'node:fs';
import { Database } from 'bun:sqlite';
import { HDKey } from '@scure/bip32';
import { mnemonicToSeedSync } from '@scure/bip39';
import { ArkManager } from '../coinosv3/src/ark/manager.js';

const CFG = JSON.parse(readFileSync(process.env.OLD_CONFIG, 'utf8')).forwarder;
const SAVED = process.env.STATE_FILE; // this tool's own progress
let st = existsSync(SAVED) ? JSON.parse(readFileSync(SAVED, 'utf8')) : null;
if (!st) {
  const row = new Database(process.env.OLD_DB, { readonly: true }).query("SELECT val FROM kv WHERE coll = '' AND key = ?").get(CFG.stateKey);
  if (!row) throw new Error('the old database has no float');
  st = JSON.parse(row.val);
}
const w = await new ArkManager({
  account: HDKey.fromMasterSeed(mnemonicToSeedSync(CFG.mnemonic)).derive("m/86'/0'/9'"),
  storage: { load: () => st, save: (s) => { st = s; writeFileSync(SAVED, JSON.stringify(s), { mode: 0o600 }); } },
  arkUrl: process.env.ARK_URL || CFG.ark, esploraUrl: CFG.esplora, network: CFG.network || 'mainnet',
}).init();
await w.sync();
const have = () => w.balance().spendableSat;
console.log(`old float: ${have()} sats in ${w.state.vtxos.filter((v) => v.state === 'spendable').length} coins`);
const i = process.argv.indexOf('--send');
if (i > 0) {
  const dest = process.argv[i + 1];
  if (!/^ark1[a-z0-9]{40,}$/.test(dest || '') || dest === w.address()) throw new Error('needs the new float\'s ark address');
  let moved = 0;
  // many small coins: one send takes only so many, so go down until it fits
  for (let want = have(), tries = 0; want > 0 && tries < 40; tries++) {
    try { await w.send(dest, want); moved += want; console.log(`sent ${want} sats`); await w.sync(); want = have(); }
    catch (e) { console.log(`${want} sats: ${e.message.slice(0, 160)}`); want = Math.min(have(), Math.floor(want * 0.7)); if (want < 400) break; }
  }
  console.log(`moved ${moved} sats; ${have()} left`);
}
process.exit(0);
