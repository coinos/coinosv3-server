// coinos-guard alert sender: one NIP-17 DM from the host's guard key to Adam.
//
// Runs inside a container that already has bun + nostr-tools (desk: `app`,
// cs: `names`), started by guard.py with:
//   GUARD_SK  hex secret key of this host's guard identity
//   GUARD_TO  recipient hex pubkey
//   GUARD_MSG message text            (or GUARD_PROFILE=<name> to publish a kind 0)
//   GUARD_RELAYS comma-separated relays (the recipient's kind 10050 inbox
//                relays are looked up and added)
// Prints "sent <n>/<m>" (relays that accepted) and exits 0 when at least one did.
import { SimplePool, finalizeEvent, getPublicKey } from "nostr-tools";
import * as nip17 from "nostr-tools/nip17";

const hex = (s) => Uint8Array.from(s.match(/../g).map((b) => parseInt(b, 16)));
const sk = hex(process.env.GUARD_SK);
const to = process.env.GUARD_TO;
const base = (process.env.GUARD_RELAYS || "wss://relay.coinos.io").split(",").filter(Boolean);
const pool = new SimplePool();
const timeout = (p, ms) => Promise.race([p, new Promise((_, j) => setTimeout(() => j(new Error("timeout")), ms))]);

let relays = [...base];
try {
  const inbox = await timeout(pool.querySync(base, { kinds: [10050], authors: [to], limit: 1 }), 6000);
  for (const e of inbox) for (const t of e.tags) if (t[0] === "relay" && t[1]) relays.push(t[1]);
} catch {}
relays = [...new Set(relays.map((r) => r.replace(/\/+$/, "")))].slice(0, 8);

let event;
if (process.env.GUARD_PROFILE) {
  event = finalizeEvent({
    kind: 0, created_at: Math.floor(Date.now() / 1000), tags: [],
    content: JSON.stringify({ name: process.env.GUARD_PROFILE, about: "coinos funds/exploit monitor. Alerts only; replies are not read." }),
  }, sk);
} else {
  event = nip17.wrapEvent(sk, { publicKey: to }, process.env.GUARD_MSG || "(empty)");
}

const results = await Promise.allSettled(pool.publish(relays, event).map((p) => timeout(p, 8000)));
const ok = results.filter((r) => r.status === "fulfilled").length;
console.log(`sent ${ok}/${relays.length} ${getPublicKey(sk).slice(0, 8)}`);
pool.close(relays);
process.exit(ok ? 0 : 1);
