'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { TokenBucket, HourlyCap } = require('../src/ratelimit');

test('token bucket allows a burst, then refuses with a retry time, then refills', () => {
  let t = 0;
  const b = new TokenBucket({ capacity: 3, refillPerSec: 0.1, now: () => t });
  assert.equal(b.take('a').ok, true);
  assert.equal(b.take('a').ok, true);
  assert.equal(b.take('a').ok, true);
  const denied = b.take('a');
  assert.equal(denied.ok, false);
  assert.equal(denied.retryAfterSec, 10);
  t += 10000;
  assert.equal(b.take('a').ok, true);
  assert.equal(b.take('a').ok, false);
});

test('buckets are per key and fractional costs work', () => {
  let t = 0;
  const b = new TokenBucket({ capacity: 1, refillPerSec: 0.1, now: () => t });
  assert.equal(b.take('a', 0.5).ok, true);
  assert.equal(b.take('a', 0.5).ok, true);
  assert.equal(b.take('a', 0.5).ok, false);
  assert.equal(b.take('b', 1).ok, true);
});

test('the bucket never refills past capacity', () => {
  let t = 0;
  const b = new TokenBucket({ capacity: 2, refillPerSec: 1, now: () => t });
  b.take('a');
  t += 1000000;
  assert.equal(b.take('a').ok, true);
  assert.equal(b.take('a').ok, true);
  assert.equal(b.take('a').ok, false);
});

test('idle buckets are pruned and the map stays bounded', () => {
  let t = 0;
  const b = new TokenBucket({ capacity: 2, refillPerSec: 1, now: () => t, maxKeys: 5 });
  for (let i = 0; i < 5; i++) b.take(`ip${i}`);
  assert.equal(b.buckets.size, 5);
  t += 60000;
  b.prune();
  assert.equal(b.buckets.size, 0);
  for (let i = 0; i < 50; i++) b.take(`k${i}`);
  assert.ok(b.buckets.size <= 5);
});

test('hourly cap counts and resets on the hour', () => {
  let t = 3600000 * 10;
  const c = new HourlyCap(2, () => t);
  assert.equal(c.take(), true);
  assert.equal(c.take(), true);
  assert.equal(c.take(), false);
  t += 3600000;
  assert.equal(c.take(), true);
});
