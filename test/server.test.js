'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../server');
const { loadConfig } = require('../src/llm');
const { TokenBucket } = require('../src/ratelimit');

const SECRET = 'super-secret-key-value-123';

function listen(opts = {}) {
  const server = createApp({ env: {}, ...opts });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const base = `http://127.0.0.1:${server.address().port}`;
      resolve({ base, close: () => new Promise((r) => server.close(() => r())) });
    });
  });
}

const post = (base, path, body, init = {}) => fetch(base + path, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: typeof body === 'string' ? body : JSON.stringify(body),
  ...init,
});

function parseSse(text) {
  const events = [];
  for (const block of text.split('\n\n')) {
    const ev = /^event: (.+)$/m.exec(block);
    const data = /^data: (.+)$/m.exec(block);
    if (ev && data) events.push({ event: ev[1], data: JSON.parse(data[1]) });
  }
  return events;
}

const NO_KEY = loadConfig({});
const SAMPLE = 'brightloopmail.example';

test('health reports provider and model and never the key', async () => {
  const withKey = await listen({ llmConfig: loadConfig({ MODEL_API_KEY: SECRET }) });
  try {
    const res = await fetch(withKey.base + '/api/health');
    const text = await res.text();
    assert.equal(res.status, 200);
    assert.ok(!text.includes(SECRET));
    assert.deepEqual(JSON.parse(text), { ok: true, provider: 'Meta Model API', model: 'muse-spark-1.3', llm_configured: true });
  } finally { await withKey.close(); }
  const noKey = await listen({ llmConfig: NO_KEY });
  try {
    assert.equal((await (await fetch(noKey.base + '/api/health')).json()).llm_configured, false);
  } finally { await noKey.close(); }
});

test('security headers are on every response', async () => {
  const app = await listen({ llmConfig: NO_KEY });
  try {
    const res = await fetch(app.base + '/api/health');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.match(res.headers.get('content-security-policy'), /default-src 'self'/);
  } finally { await app.close(); }
});

test('input validation: bad domains, oversize text, wrong types and methods', async () => {
  const app = await listen({ llmConfig: NO_KEY, bucket: new TokenBucket({ capacity: 1000, refillPerSec: 100 }) });
  try {
    for (const domain of ['', 'not a domain', 'localhost', '-bad-.com', 'a'.repeat(300) + '.com', 'http://']) {
      const res = await post(app.base, '/api/diagnose?format=json', { domain });
      assert.equal(res.status, 400, `domain ${JSON.stringify(domain).slice(0, 20)}`);
      assert.ok((await res.json()).error);
    }
    assert.equal((await post(app.base, '/api/diagnose?format=json', 'not json')).status, 400);
    assert.equal((await post(app.base, '/api/diagnose?format=json', '[]')).status, 400);
    assert.equal((await post(app.base, '/api/diagnose?format=json', { domain: SAMPLE, headers: 'x'.repeat(64 * 1024 + 1) })).status, 413);
    assert.equal((await post(app.base, '/api/diagnose?format=json', { domain: SAMPLE, bounce: 'x'.repeat(16 * 1024 + 1) })).status, 413);
    assert.equal((await post(app.base, '/api/diagnose?format=json', { domain: SAMPLE, headers: 42 })).status, 400);
    assert.equal((await post(app.base, '/api/diagnose?format=json', { domain: SAMPLE, selector: 'a b;c' })).status, 400);
    assert.equal((await post(app.base, '/api/diagnose?format=json', 'x'.repeat(200 * 1024))).status, 413);
    assert.equal((await fetch(app.base + '/api/diagnose')).status, 405);
    assert.equal((await fetch(app.base + '/api/recheck')).status, 405);
    assert.equal((await fetch(app.base + '/api/nothing')).status, 404);
  } finally { await app.close(); }
});

test('diagnose as JSON on a sample domain, with no key, is a rules-only report', async () => {
  const app = await listen({ llmConfig: NO_KEY });
  try {
    const res = await post(app.base, '/api/diagnose?format=json', { domain: SAMPLE });
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /application\/json/);
    const r = await res.json();
    assert.equal(r.mode, 'rules-only');
    assert.equal(r.simulated, true);
    assert.equal(r.domain, SAMPLE);
    assert.ok(r.findings.length > 5);
    assert.ok(r.verdict);
    assert.ok(Array.isArray(r.fix_order));
  } finally { await app.close(); }
});

test('diagnose streams step events and then the report over SSE', async () => {
  const app = await listen({ llmConfig: NO_KEY });
  try {
    const res = await post(app.base, '/api/diagnose', { domain: SAMPLE });
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /text\/event-stream/);
    const events = parseSse(await res.text());
    const kinds = events.map((e) => e.event);
    assert.ok(kinds.includes('step'));
    assert.ok(kinds.indexOf('report') > kinds.lastIndexOf('step'), 'the report comes after the steps');
    assert.equal(kinds[kinds.length - 1], 'done');
    assert.ok(events.some((e) => e.event === 'step' && e.data.status === 'running'));
    assert.ok(events.some((e) => e.event === 'step' && e.data.status === 'done'));
    const report = events.find((e) => e.event === 'report').data;
    assert.equal(report.mode, 'rules-only');
  } finally { await app.close(); }
});

test('with a key the model path runs, and a billing failure degrades to rules-only', async () => {
  const { LlmError } = require('../src/llm');
  let calls = 0;
  const app = await listen({
    llmConfig: loadConfig({ MODEL_API_KEY: SECRET }),
    chatImpl: async () => { calls++; throw new LlmError('no billing', { status: 402, code: 'billing_not_configured', kind: 'billing' }); },
  });
  try {
    const res = await post(app.base, '/api/diagnose?format=json', { domain: SAMPLE });
    const text = await res.text();
    assert.ok(!text.includes(SECRET));
    const r = JSON.parse(text);
    assert.equal(calls, 1);
    assert.equal(r.mode, 'rules-only');
    assert.match(r.model_note, /Model unavailable: billing_not_configured/);
  } finally { await app.close(); }
});

test('the hourly model cap turns the model off and says so', async () => {
  let calls = 0;
  const app = await listen({
    llmConfig: loadConfig({ MODEL_API_KEY: SECRET }),
    chatImpl: async () => { calls++; throw new Error('should not be called'); },
    modelCap: { take: () => false },
  });
  try {
    const r = await (await post(app.base, '/api/diagnose?format=json', { domain: SAMPLE })).json();
    assert.equal(calls, 0);
    assert.equal(r.mode, 'rules-only');
    assert.match(r.model_note, /hourly model budget/);
  } finally { await app.close(); }
});

test('rate limit answers 429 with Retry-After', async () => {
  const app = await listen({ llmConfig: NO_KEY, bucket: new TokenBucket({ capacity: 2, refillPerSec: 0.01 }) });
  try {
    assert.equal((await post(app.base, '/api/diagnose?format=json', { domain: SAMPLE })).status, 200);
    assert.equal((await post(app.base, '/api/diagnose?format=json', { domain: SAMPLE })).status, 200);
    const res = await post(app.base, '/api/diagnose?format=json', { domain: SAMPLE });
    assert.equal(res.status, 429);
    assert.ok(Number(res.headers.get('retry-after')) >= 1);
    assert.match((await res.json()).error, /Slow down/);
  } finally { await app.close(); }
});

test('recheck validates its input and returns pass/fail per check', async () => {
  const app = await listen({ llmConfig: NO_KEY, bucket: new TokenBucket({ capacity: 1000, refillPerSec: 100 }) });
  try {
    assert.equal((await post(app.base, '/api/recheck', { domain: SAMPLE })).status, 400);
    assert.equal((await post(app.base, '/api/recheck', { domain: SAMPLE, checks: [] })).status, 400);
    assert.equal((await post(app.base, '/api/recheck', { domain: SAMPLE, checks: ['spf', 'rm -rf'] })).status, 400);
    assert.equal((await post(app.base, '/api/recheck', { domain: 'nope', checks: ['spf'] })).status, 400);
    assert.equal((await post(app.base, '/api/recheck', { domain: SAMPLE, checks: ['spf'], ip: '10.0.0.1' })).status, 400);
    assert.equal((await post(app.base, '/api/recheck', { domain: SAMPLE, checks: ['spf'], ip: 'abc' })).status, 400);
    const res = await post(app.base, '/api/recheck', { domain: SAMPLE, checks: ['spf', 'dmarc', 'spf'], ip: '203.0.113.25' });
    assert.equal(res.status, 200);
    const out = await res.json();
    assert.equal(out.domain, SAMPLE);
    assert.deepEqual(Object.keys(out.results).sort(), ['dmarc', 'spf']);
    assert.equal(out.results.spf.status, 'fail');
    assert.equal(out.results.dmarc.status, 'fail');
    assert.ok(out.checkedAt);
  } finally { await app.close(); }
});

test('static files: the page is served, samples are whitelisted, traversal is refused', async () => {
  const app = await listen({ llmConfig: NO_KEY });
  try {
    const page = await fetch(app.base + '/');
    assert.equal(page.status, 200);
    assert.match(page.headers.get('content-type'), /text\/html/);
    assert.match(await page.text(), /<title>/);
    assert.equal((await fetch(app.base + '/app.js')).status, 200);
    assert.equal((await fetch(app.base + '/style.css')).status, 200);
    assert.equal((await fetch(app.base + '/samples/index.json')).status, 200);
    for (const p of ['/../package.json', '/%2e%2e/package.json', '/..%2fserver.js', '/samples/../server.js', '/.git/config', '/server.js', '/src/agent.js', '/.env']) {
      const res = await fetch(app.base + p);
      assert.equal(res.status, 404, p);
    }
    assert.equal((await fetch(app.base + '/', { method: 'DELETE' })).status, 405);
  } finally { await app.close(); }
});
