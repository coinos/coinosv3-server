// bun test names/migrate-check.test.js
import { test, expect } from 'bun:test';
import { migrateGrantRefusal } from './migrate-check.js';

const coinos = (users, status) => async (url) => {
  const name = decodeURIComponent(url.split('/').pop());
  if (status) return new Response('', { status });
  const u = users[name.toLowerCase()];
  return u ? Response.json(u) : new Response('{}', { status: 404 });
};
const users = { alice: { username: 'Alice', migrated: true }, victim: { username: 'victim', migrated: false }, bob: { username: 'bob' } };

test('a migrated account may hand its name over', async () => {
  expect(await migrateGrantRefusal('alice', coinos(users))).toBeNull();
});
test("someone else's name, not flagged migrated, is refused", async () => {
  expect((await migrateGrantRefusal('victim', coinos(users)))[0]).toBe(409);
  expect((await migrateGrantRefusal('bob', coinos(users)))[0]).toBe(409);
});
test('a name with no coinos.io account is refused', async () => {
  expect((await migrateGrantRefusal('nobody', coinos(users)))[0]).toBe(404);
});
test("coinos.io down means no grant, and it says to try again", async () => {
  expect((await migrateGrantRefusal('alice', coinos(users, 502)))[0]).toBe(502);
  expect((await migrateGrantRefusal('alice', async () => { throw new Error('net'); }))[0]).toBe(502);
});
