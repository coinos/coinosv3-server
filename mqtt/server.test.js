import { test, expect, beforeAll, afterAll } from "bun:test";
import { createServer } from "node:net";

process.env.MQTT_SERVER_PASSWORD = "test-server-secret-0123456789abcdef";
const { makeBroker } = await import("./server.js");
const mqtt = (await import("mqtt")).default;

let server, port;
const tokens = { "good.token.x": "alice" };
beforeAll(async () => {
  const aedes = makeBroker({ checkToken: async (u, t) => tokens[t] === u, sharedOk: ["alice", "bob"] });
  server = createServer(aedes.handle);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  port = server.address().port;
});
afterAll(() => server.close());

const connect = (username, password) =>
  new Promise((resolve, reject) => {
    const c = mqtt.connect(`mqtt://127.0.0.1:${port}`, { username, password, reconnectPeriod: 0, connectTimeout: 3000 });
    c.on("connect", () => resolve(c));
    c.on("error", (e) => { c.end(true); reject(e); });
  });

const received = (c, ms = 300) => {
  const got = [];
  c.on("message", (t, m) => got.push(`${t} ${m}`));
  return () => new Promise((r) => setTimeout(() => r(got), ms));
};

test("every master password spelling logs a printer in", async () => {
  for (const pw of ["MPJzfq97", "MPJzfq97ab", "MPJzfq97ab!!", "MPJzfq97ab!!!!"]) {
    const c = await connect("alice", pw);
    c.end(true);
  }
});

test("the shared password works only for the printers listed", async () => {
  await expect(connect("carol", "MPJzfq97")).rejects.toThrow();
  await expect(connect("admin", "MPJzfq97ab!!!!")).rejects.toThrow();
});

test("wrong passwords, bad names and the server name with a master password are refused", async () => {
  await expect(connect("alice", "nope")).rejects.toThrow();
  await expect(connect("a/b", "MPJzfq97")).rejects.toThrow();
  await expect(connect("coinos", "MPJzfq97ab!!!!")).rejects.toThrow();
});

test("a v2 token logs in only as its own account", async () => {
  (await connect("alice", "good.token.x")).end(true);
  await expect(connect("bob", "good.token.x")).rejects.toThrow();
});

test("the server's receipt reaches only that account's printer", async () => {
  const alice = await connect("alice", "MPJzfq97ab!!!!");
  const bob = await connect("bob", "MPJzfq97");
  await alice.subscribeAsync("alice", { qos: 1 });
  await expect(bob.subscribeAsync("alice", { qos: 1 })).rejects.toThrow(); // granted 128
  await expect(bob.subscribeAsync("#", { qos: 1 })).rejects.toThrow();
  const ga = received(alice), gb = received(bob);
  const srv = await connect("coinos", process.env.MQTT_SERVER_PASSWORD);
  await srv.publishAsync("alice", "pay:1000:0:1:2:id:memo:", { qos: 1 });
  expect(await ga()).toEqual(["alice pay:1000:0:1:2:id:memo:"]);
  expect(await gb()).toEqual([]);
  for (const c of [alice, bob, srv]) c.end(true);
});

test("a device can post heartbeats but not commands", async () => {
  const printer = await connect("alice", "MPJzfq97ab!!!!");
  await printer.subscribeAsync("alice", { qos: 1 });
  const got = received(printer, 500);
  printer.publish("alice", "heartbeat:1.0:up=5");
  const forger = await connect("alice", "MPJzfq97");
  let closed = false;
  forger.on("close", () => (closed = true));
  forger.publish("alice", "pay:999999:0:1:2:x:fake:");
  forger.publish("alice", "creds:evil:pw:alice:x");
  expect(await got()).toEqual(["alice heartbeat:1.0:up=5"]);
  expect(closed).toBe(true);
  printer.end(true);
  forger.end(true);
});

test("a device cannot publish to another account", async () => {
  const bob = await connect("bob", "MPJzfq97");
  const alice = await connect("alice", "MPJzfq97");
  await alice.subscribeAsync("alice");
  const got = received(alice);
  bob.publish("alice", "heartbeat:x");
  expect(await got()).toEqual([]);
  bob.end(true);
  alice.end(true);
});
