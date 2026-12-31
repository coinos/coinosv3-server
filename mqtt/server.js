// mqtt.coinos.io: the broker coinos printers (coinos-printer) listen on.
//
// coinos v2 publishes each received payment to the topic named after the
// account's username ("pay:<amount>:..."), and the printer prints it. A
// printer logs in with its username and a master password baked into its
// firmware, or with a coinos v2 token.
//
// The master passwords are public (the printer source is on GitHub): strangers
// used them to listen to other accounts' receipts, so since 2026-12-30 they
// work only for the accounts in MQTT_SHARED_OK, the printers already in use,
// until those are updated to log in with a token. A device gets what it needs: read
// its own topic and post heartbeats to it. Commands a printer obeys (pay:,
// creds:, update:, reboot:, msg:) are refused from anyone but the server
// account, which has its own secret: otherwise anyone could print fake
// receipts on a merchant's counter or rewrite a printer's WiFi and account.
//
// Env: MQTT_SERVER_PASSWORD (required, the secret for SERVER_USER),
// MQTT_SHARED_OK (usernames, comma separated; none by default),
// MQTT_PORT (1883), MQTT_HOST (0.0.0.0), COINOS_API (https://coinos.io/api).

import { createServer } from "node:net";
import { timingSafeEqual } from "node:crypto";
import aedesFactory from "aedes";

const SERVER_USER = process.env.MQTT_SERVER_USER || "coinos";
const SERVER_PASSWORD = process.env.MQTT_SERVER_PASSWORD || "";
const PORT = Number(process.env.MQTT_PORT || 1883);
const HOST = process.env.MQTT_HOST || "0.0.0.0";
const API = process.env.COINOS_API || "https://coinos.io/api";

// every spelling devices were flashed with (the firmware has the four-! one)
export const MASTER = ["MPJzfq97", "MPJzfq97ab", "MPJzfq97ab!!", "MPJzfq97ab!!!!"];
export const COMMANDS = /^(pay|creds|update|reboot|msg):/;

if (!SERVER_PASSWORD || SERVER_PASSWORD.length < 24 || MASTER.includes(SERVER_PASSWORD)) {
  console.error("MQTT_SERVER_PASSWORD missing or weak");
  process.exit(1);
}

const log = (...a) => console.log(new Date().toISOString(), ...a);

const same = (a, b) => {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
};

// a v2 username as it can appear as a topic (no wildcards or levels)
const okName = (u) => typeof u === "string" && u.length > 0 && u.length <= 64 && !/[\s/#+\u0000]/.test(u);

// A coinos v2 token (full or the read-only "<id>-ro" kind the POS uses):
// the token's id must be the account named by the username, and v2 must
// accept the token. Results are cached so reconnect loops don't hammer v2.
const tokenCache = new Map();
async function v2Token(username, token) {
  const key = username + "\n" + token;
  const hit = tokenCache.get(key);
  if (hit && hit.until > Date.now()) return hit.ok;
  let ok = false;
  try {
    const parts = token.split(".");
    if (parts.length === 3) {
      const id = String(JSON.parse(Buffer.from(parts[1], "base64url")).id || "").replace(/-ro$/, "");
      const ua = { "user-agent": "coinos-mqtt" };
      const u = await fetch(`${API}/users/${encodeURIComponent(username)}`, { headers: ua, signal: AbortSignal.timeout(8000) });
      const user = u.ok ? await u.json() : null;
      if (id && user?.id === id) {
        const r = await fetch(`${API}/payments?limit=1`, {
          headers: { ...ua, authorization: `Bearer ${token}` },
          signal: AbortSignal.timeout(8000),
        });
        ok = r.ok;
      }
    }
  } catch (e) {
    log("v2 token check failed", username, e.message);
    return false; // not cached: v2 may just be down
  }
  tokenCache.set(key, { ok, until: Date.now() + (ok ? 600_000 : 60_000) });
  if (tokenCache.size > 5000) tokenCache.delete(tokenCache.keys().next().value);
  return ok;
}

const SHARED_OK = (process.env.MQTT_SHARED_OK || "").split(",").map((n) => n.trim()).filter(Boolean);

export function makeBroker({ checkToken = v2Token, sharedOk = SHARED_OK } = {}) {
  const shared = new Set(sharedOk);
  const aedes = aedesFactory({ concurrency: 200, heartbeatInterval: 60_000 });

  aedes.authenticate = (client, username, password, done) => {
    const pw = password ? password.toString() : "";
    const fail = (why) => {
      log("refused", client.conn?.remoteAddress, JSON.stringify(username), why);
      const e = new Error("bad username or password");
      e.returnCode = 4;
      done(e, false);
    };
    if (!okName(username)) return fail("bad name");
    if (username === SERVER_USER) {
      if (!same(pw, SERVER_PASSWORD)) return fail("bad server password");
      client.role = "server";
      return done(null, true);
    }
    client.topic = username;
    if (MASTER.includes(pw)) {
      if (!shared.has(username)) return fail("shared password");
      client.role = "device";
      client.shared = true;
      return done(null, true);
    }
    checkToken(username, pw).then((ok) => {
      if (!ok) return fail("bad token");
      client.role = "device";
      done(null, true);
    });
  };

  aedes.authorizeSubscribe = (client, sub, done) => {
    if (client.role === "server") return done(null, sub);
    // a device hears only its own account's topic
    done(null, sub.topic === client.topic ? sub : null);
  };

  aedes.authorizePublish = (client, packet, done) => {
    if (!client) return done(null); // the broker's own ($SYS) messages
    // a retained message would replay an old receipt to every reconnect
    packet.retain = false;
    if (client.role === "server") return done(null);
    if (packet.topic !== client.topic) return done(new Error("foreign topic"));
    const body = packet.payload ? packet.payload.toString("utf8", 0, 16) : "";
    if (COMMANDS.test(body)) {
      log("refused command", client.conn?.remoteAddress, JSON.stringify(client.topic), body.slice(0, 8));
      return done(new Error("devices cannot send commands"));
    }
    done(null);
  };

  aedes.on("client", (c) => log("connect", c.role, JSON.stringify(c.topic || SERVER_USER), c.conn?.remoteAddress, c.shared ? "shared password" : ""));
  aedes.on("clientDisconnect", (c) => log("disconnect", c.role, JSON.stringify(c.topic || SERVER_USER)));
  return aedes;
}

if (import.meta.main) {
  const aedes = makeBroker();
  const server = createServer(aedes.handle);
  server.maxConnections = 2000;
  server.listen(PORT, HOST, () => log(`mqtt listening on ${HOST}:${PORT}`));
  for (const sig of ["SIGTERM", "SIGINT"]) process.on(sig, () => aedes.close(() => process.exit(0)));
}
