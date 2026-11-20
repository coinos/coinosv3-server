import { test, expect } from 'bun:test';
import { deadSocketWatch } from './ln.js';

const refused = Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' });
const rig = () => {
  let t = 0, dead = 0;
  const w = deadSocketWatch(() => dead++, { now: () => t });
  return { w, at: (ms) => { t = ms; }, dead: () => dead };
};

test('a socket that worked, then refuses for a minute, is reported once', () => {
  const r = rig();
  r.w.ok();
  r.at(1000); r.w.fail(refused);
  r.at(30_000); r.w.fail(refused);
  r.at(59_000); r.w.fail(refused);
  expect(r.dead()).toBe(0);
  r.at(62_000); r.w.fail(refused);
  r.at(120_000); r.w.fail(refused);
  expect(r.dead()).toBe(1);
});

test('a success in between starts the count again', () => {
  const r = rig();
  r.w.ok();
  r.at(1000); r.w.fail(refused);
  r.at(40_000); r.w.fail(refused);
  r.at(50_000); r.w.ok();
  r.at(70_000); r.w.fail(refused);
  r.at(80_000); r.w.fail(refused);
  r.at(90_000); r.w.fail(refused);
  expect(r.dead()).toBe(0);
});

test('a node that was never reached gets ten minutes', () => {
  const r = rig();
  for (let t = 0; t < 590_000; t += 30_000) { r.at(t); r.w.fail(refused); }
  expect(r.dead()).toBe(0);
  r.at(601_000); r.w.fail(refused);
  expect(r.dead()).toBe(1);
});

test('an error from the node itself is not a dead socket', () => {
  const r = rig();
  r.w.ok();
  for (let t = 0; t < 300_000; t += 30_000) { r.at(t); r.w.fail(new Error('{"code":-1}')); }
  expect(r.dead()).toBe(0);
});
