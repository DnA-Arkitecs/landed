'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { diagnose, extractJson, reconcile, shortenVerdict } = require('../src/agent');
const { LlmError } = require('../src/llm');
const { sampleEnv } = require('../src/fixtures/samples');
const { makeZoneResolver } = require('../src/fixtures/zone-resolver');

const HEADERS = fs.readFileSync(path.join(__dirname, '..', 'samples', 'headers-microsoft-junk.txt'), 'utf8');
const DOMAIN = 'brightloopmail.example';
const CFG = { apiKey: 'test-key', baseUrl: 'https://llm.test/v1', model: 'fake', provider: 'Meta Model API', effortTools: 'low', effortFinal: 'medium', timeoutMs: 1000, retries: 0 };

const toolCall = (id, name, args) => ({ id, type: 'function', function: { name, arguments: typeof args === 'string' ? args : JSON.stringify(args || {}) } });
const toolTurn = (calls) => ({ message: { role: 'assistant', content: null, tool_calls: calls }, model: 'fake-model-1', finishReason: 'tool_calls', usage: { prompt_tokens: 100, completion_tokens: 20 } });
const textTurn = (content, finishReason = 'stop') => ({ message: { role: 'assistant', content }, model: 'fake-model-1', finishReason, usage: { prompt_tokens: 100, completion_tokens: 20 } });

// The Meta API returns HTTP 400 when a tool call has no matching tool message. Enforce the same here.
function assertWellFormed(messages) {
  for (let i = 0; i < messages.length; i++) {
    const m = messages[i];
    if (m.role === 'assistant' && m.tool_calls) {
      const ids = m.tool_calls.map((c) => c.id);
      const answers = [];
      for (let j = i + 1; j < messages.length && messages[j].role === 'tool'; j++) answers.push(messages[j].tool_call_id);
      assert.deepEqual(answers, ids, 'every tool call needs exactly one tool message, in order');
      for (const c of m.tool_calls) assert.equal(typeof c.function.arguments, 'string');
    }
  }
}

function fakeLlm(script) {
  const calls = [];
  const chatImpl = async (cfg, req) => {
    assertWellFormed(req.messages);
    calls.push({ messages: JSON.parse(JSON.stringify(req.messages)), maxTokens: req.maxTokens, effort: req.effort, tools: req.tools });
    const step = script[Math.min(calls.length - 1, script.length - 1)];
    return typeof step === 'function' ? step(req, calls) : step;
  };
  return { chatImpl, calls };
}

function run(script, extra = {}) {
  const env = sampleEnv(DOMAIN);
  const fake = fakeLlm(script);
  const events = [];
  return diagnose({
    inputs: { domain: DOMAIN, headers: HEADERS },
    resolver: env.resolver,
    fetchImpl: env.fetchImpl,
    llmConfig: CFG,
    chatImpl: fake.chatImpl,
    emit: (e) => events.push(e),
    ...extra,
  }).then((report) => ({ report, calls: fake.calls, events }));
}

test('agent loop: parallel tool calls, a follow-up on the sending IP, then a JSON report', async () => {
  const final = JSON.stringify({
    verdict: 'Your SPF record does not list the server that sent the message, so Microsoft treated it as unauthenticated.',
    confidence: 'high',
    cause_category: 'authentication',
    findings: [{ id: 'spf.ip_not_authorized', why: 'Microsoft saw 203.0.113.25 send as your domain, and your SPF record does not allow it.' }],
    fix_order: ['spf.ip_not_authorized', 'made.up.id', 'dkim.none_found'],
    extra_findings: [
      { id: 'x.cross_signal', severity: 'warning', title: 'New domain plus no reverse DNS', evidence: 'registered 12 days ago; no PTR record', why: 'Together these look like a throwaway sender.', fix: { kind: 'sending', note: 'Warm the domain and fix the PTR.' } },
      { id: 'x.no_evidence', severity: 'critical', title: 'Should be dropped', why: 'no evidence given' },
    ],
  });
  const { report, calls, events } = await run([
    toolTurn([
      toolCall('call_1', 'parse_headers'), toolCall('call_2', 'check_spf'), toolCall('call_3', 'check_dmarc'),
      toolCall('call_4', 'check_dkim'), toolCall('call_5', 'check_mx'), toolCall('call_6', 'check_domain_blocklists'),
      toolCall('call_7', 'check_domain_age'),
    ]),
    (req) => {
      const headerResult = req.messages.find((m) => m.role === 'tool' && m.tool_call_id === 'call_1');
      assert.match(headerResult.content, /203\.0\.113\.25/);
      return toolTurn([toolCall('call_8', 'check_ip_blocklists', { ip: '203.0.113.25' }), toolCall('call_9', 'check_reverse_dns', { ip: '203.0.113.25' })]);
    },
    textTurn('```json\n' + final + '\n```'),
  ]);

  assert.equal(calls.length, 3);
  assert.equal(report.mode, 'agent');
  assert.equal(report.model, 'fake-model-1');
  assert.equal(report.llm.calls, 3);
  assert.equal(report.steps.length, 9);
  assert.match(report.verdict, /does not list the server/);
  assert.equal(report.cause_category, 'authentication');
  // the model's ordering is respected, unknown ids are dropped, the rest of the rules' list follows
  assert.equal(report.fix_order[0], 'spf.ip_not_authorized');
  assert.equal(report.fix_order[1], 'dkim.none_found');
  assert.ok(!report.fix_order.includes('made.up.id'));
  assert.ok(report.fix_order.includes('rdns.missing'));
  assert.ok(!report.fix_order.includes('hdr.scl'), 'symptoms are not fixes');
  // evidence and fix values come from the tools, the model only rewords "why"
  const spf = report.findings.find((f) => f.id === 'spf.ip_not_authorized');
  assert.match(spf.why, /Microsoft saw 203\.0\.113\.25/);
  assert.match(spf.evidence, /v=spf1 include:spf\.protection\.outlook\.com ~all/);
  assert.equal(spf.fix.value, 'v=spf1 include:spf.protection.outlook.com ip4:203.0.113.25 ~all');
  const extra = report.findings.find((f) => f.id === 'x.cross_signal');
  assert.equal(extra.source, 'model');
  assert.ok(!report.findings.some((f) => f.id === 'x.no_evidence'));
  // phases: tool rounds at the tool effort, request shape stays strictly OpenAI format
  assert.equal(calls[0].effort, 'low');
  assert.equal(calls[0].messages[0].role, 'system');
  assert.ok(calls[0].tools.every((t) => t.type === 'function' && t.function.name && t.function.parameters.type === 'object'));
  assert.ok(events.some((e) => e.type === 'step' && e.status === 'running'));
  assert.ok(events.some((e) => e.type === 'step' && e.status === 'done' && e.name === 'check_reverse_dns'));
});

test('malformed JSON twice falls back to the rules report with an honest note', async () => {
  const { report, calls } = await run([textTurn('I think your SPF is bad, but here is prose, not JSON.')]);
  assert.equal(calls.length, 2, 'one repair attempt');
  assert.equal(report.mode, 'rules-only');
  assert.equal(report.model, null);
  assert.match(report.model_note, /Model unavailable: unreadable_report/);
  assert.ok(report.findings.some((f) => f.id === 'spf.ip_not_authorized'));
  assert.ok(report.steps.length >= 8, 'the deterministic checks still ran');
});

test('a billing error (HTTP 402) is treated like any model failure', async () => {
  const err = new LlmError('Billing account issue.', { status: 402, code: 'billing_not_configured', kind: 'billing' });
  const { report } = await run([() => { throw err; }]);
  assert.equal(report.mode, 'rules-only');
  assert.equal(report.model_note, 'Model unavailable: billing_not_configured (HTTP 402)');
  assert.ok(report.verdict.length > 20);
  assert.ok(report.findings.length > 5);
});

test('no key configured: the model is never called', async () => {
  const fake = fakeLlm([textTurn('{}')]);
  const env = sampleEnv(DOMAIN);
  const report = await diagnose({ inputs: { domain: DOMAIN }, resolver: env.resolver, fetchImpl: env.fetchImpl, llmConfig: { ...CFG, apiKey: '' }, chatImpl: fake.chatImpl });
  assert.equal(fake.calls.length, 0);
  assert.equal(report.mode, 'rules-only');
  assert.match(report.model_note, /No model API key/);
});

test('bad tool arguments and unknown tools come back as tool errors, and the loop goes on', async () => {
  const final = JSON.stringify({ verdict: 'The sender fails authentication and is brand new, so filters distrust it.', confidence: 'medium', cause_category: 'authentication', fix_order: [] });
  const { report, calls } = await run([
    toolTurn([toolCall('c1', 'check_spf', '{not json'), toolCall('c2', 'delete_everything', {}), toolCall('c3', 'check_ip_blocklists', { ip: '10.0.0.1' })]),
    textTurn(final),
  ]);
  const toolMsgs = calls[1].messages.filter((m) => m.role === 'tool').map((m) => JSON.parse(m.content));
  assert.equal(toolMsgs[0].ok, false);
  assert.match(toolMsgs[0].error, /not valid JSON/);
  assert.equal(toolMsgs[1].ok, false);
  assert.match(toolMsgs[1].error, /unknown tool/);
  assert.equal(toolMsgs[2].ok, false);
  assert.match(toolMsgs[2].error, /private/);
  assert.equal(report.mode, 'agent');
});

test('a reasoning model that runs out of tokens is retried with a larger budget', async () => {
  const final = JSON.stringify({ verdict: 'The message fails SPF and the domain is only twelve days old.', confidence: 'medium', cause_category: 'authentication', fix_order: [] });
  const { report, calls } = await run([
    { message: { role: 'assistant', content: '' }, model: 'fake-model-1', finishReason: 'length', usage: { prompt_tokens: 10, completion_tokens: 4096 } },
    textTurn(final),
  ]);
  assert.equal(calls.length, 2);
  assert.equal(calls[0].maxTokens, 4096);
  assert.equal(calls[1].maxTokens, 8192);
  assert.equal(report.mode, 'agent');
});

test('the checks the model skipped still run as a safety net', async () => {
  const final = JSON.stringify({ verdict: 'Only the headers were read, so this is a partial answer for now.', confidence: 'low', cause_category: 'authentication', fix_order: [] });
  const { report } = await run([toolTurn([toolCall('c1', 'parse_headers')]), textTurn(final)]);
  assert.equal(report.mode, 'agent');
  const names = report.steps.map((s) => s.name);
  for (const n of ['check_spf', 'check_dmarc', 'check_dkim', 'check_mx', 'check_domain_blocklists', 'check_domain_age', 'check_ip_blocklists', 'check_reverse_dns']) assert.ok(names.includes(n), n);
});

test('an already cancelled run still returns a report', async () => {
  const { report } = await run([textTurn('{}')], { signal: AbortSignal.abort() });
  assert.equal(report.mode, 'rules-only');
  assert.ok(report.model_note);
  assert.ok(Array.isArray(report.findings));
});

test('reconcile: confidence cannot jump more than one step above the evidence, and the model note is cleared', () => {
  const base = { verdict: 'base verdict here', confidence: 'low', cause_category: 'config', findings: [], fix_order: [], recheck: [], could_not_read: [], steps: [] };
  const r = reconcile({ verdict: 'A reasonable model verdict.', confidence: 'high', cause_category: 'not_a_category' }, base, { model: 'm', steps: [], usage: { calls: 1 } });
  assert.equal(r.confidence, 'medium');
  assert.equal(r.cause_category, 'config');
  assert.equal(r.mode, 'agent');
  assert.equal(r.model_note, null);
  const r2 = reconcile({ verdict: 'short' }, base, { model: 'm', steps: [], usage: {} });
  assert.equal(r2.verdict, 'base verdict here', 'a too-short verdict falls back to the rules verdict');
});

test('reconcile removes em dashes from model text', () => {
  const base = { verdict: 'v', confidence: 'low', cause_category: 'config', findings: [], fix_order: [], recheck: [], could_not_read: [], steps: [] };
  const r = reconcile({ verdict: 'The record is missing \u2014 so mail is filtered.' }, base, { model: 'm', steps: [], usage: {} });
  assert.ok(!/[\u2014\u2013]/.test(r.verdict));
});

test('extractJson reads fenced, wrapped and nested JSON and rejects the rest', () => {
  assert.deepEqual(extractJson('{"verdict":"a"}'), { verdict: 'a' });
  assert.deepEqual(extractJson('```json\n{"verdict":"a"}\n```'), { verdict: 'a' });
  assert.deepEqual(extractJson('Here you go:\n{"verdict":"has {braces} inside","fix_order":["x"]}\nHope that helps.'), { verdict: 'has {braces} inside', fix_order: ['x'] });
  assert.equal(extractJson('no json here'), null);
  assert.equal(extractJson('[1,2,3]'), null);
  assert.equal(extractJson('{"verdict": "cut off'), null);
  assert.equal(extractJson(null), null);
});

test('shortenVerdict keeps one sentence when the model rambles', () => {
  const long = 'First sentence is the point. ' + 'Then a lot more words follow. '.repeat(30);
  assert.equal(shortenVerdict(long), 'First sentence is the point.');
  assert.equal(shortenVerdict('Short enough.'), 'Short enough.');
});

test('a plain zone with nothing wrong yields a rules report without critical findings', async () => {
  const resolver = makeZoneResolver({
    'TXT clean.example': ['v=spf1 include:_spf.google.com -all'],
    'TXT _spf.google.com': ['v=spf1 ip4:35.190.247.0/24 -all'],
    'MX clean.example': ['1 aspmx.l.google.com.'],
    'TXT _dmarc.clean.example': ['v=DMARC1; p=reject; rua=mailto:r@clean.example; pct=100'],
    'TXT google._domainkey.clean.example': ['v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAn3G0dJ2CWTZcT83iJKQSmdsV85MkGv8t05yZLiB+iRD9+aNKicz6ULGJ9iC7zXvJOVi8rq4cQ3xElA8whOA5DGzg0+PK7ZlWdISOF1O45PvMlbJsrT5p8MQOlv8GkkyJM//bDvBANJ/65Uneat0APEiO4c5dNqVTjehLXI+qq29OMS2qYIJYFg7UrHnozBX0peC4lgOh4zwvx3mOBAmJTrfdxMnOJPIrUxKvipXiEtaSLgK1ixBfi6HefgyqSN2VlxWutEdXSkvnUAV0i/CbXkiTaX2V0sD3FARk8MOazznMQbwXE7IX3Zs1Mi+xzoipgeI3sUT5P9NDtPCz1cxpEQIDAQAB'],
  });
  const rdap = async () => ({ ok: true, status: 200, json: async () => ({ events: [{ eventAction: 'registration', eventDate: '2015-01-01T00:00:00Z' }] }) });
  const report = await diagnose({ inputs: { domain: 'clean.example' }, resolver, fetchImpl: rdap, llmConfig: { ...CFG, apiKey: '' } });
  assert.equal(report.findings.filter((f) => f.severity === 'critical').length, 0);
  assert.equal(report.cause_category, 'no_problem_found');
  assert.equal(report.confidence, 'low');
  assert.match(report.verdict, /Nothing we could read explains/);
  assert.deepEqual(report.fix_order, []);
});
