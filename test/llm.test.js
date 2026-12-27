'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { chat, loadConfig, configured, LlmError } = require('../src/llm');

const META = loadConfig({ MODEL_API_KEY: 'secret-test-key' });
const FAST = { ...META, backoffMs: 1 };
const OTHER = loadConfig({ LLM_API_KEY: 'k2', LLM_BASE_URL: 'https://api.example.test/v1/', LLM_MODEL: 'stand-in' });

const okJson = (extra = {}) => ({
  ok: true,
  status: 200,
  headers: new Headers(),
  async json() {
    return { model: 'muse-spark-1.3-2026', choices: [{ message: { role: 'assistant', content: 'hi' }, finish_reason: 'stop' }], usage: { prompt_tokens: 3, completion_tokens: 1 }, ...extra };
  },
});
const errRes = (status, body, headers = {}) => ({
  ok: false,
  status,
  headers: new Headers(headers),
  async text() { return typeof body === 'string' ? body : JSON.stringify(body); },
});

function scripted(steps) {
  const seen = [];
  const fetchImpl = async (url, init) => {
    seen.push({ url, init, body: JSON.parse(init.body) });
    const step = steps[Math.min(seen.length - 1, steps.length - 1)];
    if (step instanceof Error) throw step;
    return step;
  };
  return { fetchImpl, seen };
}

const MSGS = [{ role: 'user', content: 'ping' }];

test('defaults point at the Meta Model API and Muse Spark', () => {
  assert.equal(META.baseUrl, 'https://api.meta.ai/v1');
  assert.equal(META.model, 'muse-spark-1.3');
  assert.equal(META.provider, 'Meta Model API');
  assert.equal(META.isMeta, true);
  assert.equal(META.effortTools, 'low');
  assert.equal(META.effortFinal, 'medium');
  assert.equal(configured(META), true);
  assert.equal(configured(loadConfig({})), false);
});

test('config reads the environment: key aliases, base URL trimming, effort overrides', () => {
  assert.equal(OTHER.apiKey, 'k2');
  assert.equal(OTHER.baseUrl, 'https://api.example.test/v1');
  assert.equal(OTHER.model, 'stand-in');
  assert.equal(OTHER.isMeta, false);
  assert.match(OTHER.provider, /OpenAI-compatible API \(api\.example\.test\)/);
  assert.equal(OTHER.effortTools, null, 'reasoning_effort is only sent to other endpoints when asked for');
  const e = loadConfig({ MODEL_API_KEY: 'x', LLM_REASONING_EFFORT: 'high', LLM_REASONING_EFFORT_FINAL: 'minimal' });
  assert.equal(e.effortTools, 'high');
  assert.equal(e.effortFinal, 'minimal');
  assert.equal(loadConfig({ MODEL_API_KEY: 'x', LLM_REASONING_EFFORT: 'bogus' }).effortTools, 'low');
  assert.equal(loadConfig({ MODEL_API_KEY: 'a', LLM_API_KEY: 'b' }).apiKey, 'a');
});

test('the request is OpenAI chat-completions shaped and carries the Meta fields', async () => {
  const { fetchImpl, seen } = scripted([okJson()]);
  const tools = [{ type: 'function', function: { name: 'check_spf', description: 'd', parameters: { type: 'object', properties: {} } } }];
  const out = await chat(META, { messages: MSGS, tools, maxTokens: 4096, effort: 'low', user: 'abc', fetchImpl });
  assert.equal(seen[0].url, 'https://api.meta.ai/v1/chat/completions');
  assert.equal(seen[0].init.method, 'POST');
  assert.equal(seen[0].init.headers.authorization, 'Bearer secret-test-key');
  assert.equal(seen[0].body.model, 'muse-spark-1.3');
  assert.equal(seen[0].body.max_tokens, 4096);
  assert.equal(seen[0].body.reasoning_effort, 'low');
  assert.equal(seen[0].body.safety_identifier, 'abc');
  assert.deepEqual(seen[0].body.tools, tools);
  assert.deepEqual(seen[0].body.messages, MSGS);
  assert.equal(out.message.content, 'hi');
  assert.equal(out.finishReason, 'stop');
  assert.equal(out.model, 'muse-spark-1.3-2026', 'reports the model name the API returned');
  assert.equal(out.usage.prompt_tokens, 3);
});

test('another endpoint gets no safety_identifier and no reasoning_effort unless configured', async () => {
  const { fetchImpl, seen } = scripted([okJson()]);
  await chat(OTHER, { messages: MSGS, maxTokens: 100, effort: OTHER.effortTools, user: 'abc', fetchImpl });
  assert.equal(seen[0].url, 'https://api.example.test/v1/chat/completions');
  assert.ok(!('safety_identifier' in seen[0].body));
  assert.ok(!('reasoning_effort' in seen[0].body));
  assert.ok(!('tools' in seen[0].body));
});

test('429 is retried and then succeeds', async () => {
  const { fetchImpl, seen } = scripted([errRes(429, { error: { message: 'slow down', code: 'rate_limited' } }, { 'retry-after': '0' }), okJson()]);
  const out = await chat(FAST, { messages: MSGS, fetchImpl });
  assert.equal(seen.length, 2);
  assert.equal(out.message.content, 'hi');
});

test('a network error is retried', async () => {
  const { fetchImpl, seen } = scripted([new TypeError('fetch failed'), okJson()]);
  await chat(FAST, { messages: MSGS, fetchImpl });
  assert.equal(seen.length, 2);
});

test('402 billing is not retried and carries a short reason', async () => {
  const { fetchImpl, seen } = scripted([errRes(402, { error: { message: 'Add a billing account.', code: 'billing_not_configured', type: 'billing_error' } })]);
  await assert.rejects(chat(FAST, { messages: MSGS, fetchImpl }), (e) => {
    assert.ok(e instanceof LlmError);
    assert.equal(e.status, 402);
    assert.equal(e.kind, 'billing');
    assert.equal(e.reason, 'Model unavailable: billing_not_configured');
    return true;
  });
  assert.equal(seen.length, 1);
});

test('401 is not retried and does not leak the key', async () => {
  const { fetchImpl, seen } = scripted([errRes(401, { error: { message: 'Invalid API key.' } })]);
  await assert.rejects(chat(FAST, { messages: MSGS, fetchImpl }), (e) => {
    assert.equal(e.kind, 'auth');
    assert.equal(e.reason, 'Model unavailable: auth');
    assert.ok(!JSON.stringify(e).includes('secret-test-key') && !e.message.includes('secret-test-key'));
    return true;
  });
  assert.equal(seen.length, 1);
});

test('400 is not retried', async () => {
  const { fetchImpl, seen } = scripted([errRes(400, { error: { message: 'bad tool schema', code: 'invalid_request' } })]);
  await assert.rejects(chat(FAST, { messages: MSGS, fetchImpl }), (e) => e.kind === 'bad_request' && e.reason === 'Model unavailable: invalid_request');
  assert.equal(seen.length, 1);
});

test('5xx keeps failing: tries once plus the retries, then gives up', async () => {
  const { fetchImpl, seen } = scripted([errRes(504, 'gateway timeout')]);
  await assert.rejects(chat(FAST, { messages: MSGS, fetchImpl }), (e) => e.kind === 'server' && e.status === 504);
  assert.equal(seen.length, FAST.retries + 1);
});

test('a reply with no choices is reported, not crashed on', async () => {
  const { fetchImpl } = scripted([okJson({ choices: [] })]);
  await assert.rejects(chat({ ...FAST, retries: 0 }, { messages: MSGS, fetchImpl }), (e) => e.reason === 'Model unavailable: bad_response');
});

test('no key means no request', async () => {
  const { fetchImpl, seen } = scripted([okJson()]);
  await assert.rejects(chat(loadConfig({}), { messages: MSGS, fetchImpl }), (e) => e.kind === 'not_configured');
  assert.equal(seen.length, 0);
});

test('a hung request times out and is reported as a timeout', async () => {
  const fetchImpl = (url, init) => new Promise((_, reject) => {
    const keep = setTimeout(() => {}, 5000);
    init.signal.addEventListener('abort', () => {
      clearTimeout(keep);
      const e = new Error('aborted');
      e.name = 'TimeoutError';
      reject(e);
    }, { once: true });
  });
  await assert.rejects(chat({ ...FAST, retries: 0, timeoutMs: 30 }, { messages: MSGS, fetchImpl }), (e) => e.kind === 'timeout');
});

test('a cancelled run stops retrying', async () => {
  const ctl = new AbortController();
  ctl.abort();
  const fetchImpl = async (url, init) => { const e = new Error('aborted'); e.name = 'AbortError'; throw e; };
  await assert.rejects(chat(FAST, { messages: MSGS, fetchImpl, signal: ctl.signal }), (e) => e.kind === 'timeout' && /cancelled/.test(e.message));
});
