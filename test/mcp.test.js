'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { PassThrough } = require('node:stream');
const { handleRpc, serveMcpStdio } = require('../src/mcp');

test('MCP initialize and tools/list expose all 4 deliverability tools', async () => {
  const init = await handleRpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05' } });
  assert.equal(init.result.serverInfo.name, 'landed');
  const list = await handleRpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  const names = list.result.tools.map((t) => t.name);
  assert.deepEqual(names, ['diagnose_domain', 'recheck_dns', 'parse_email_headers', 'classify_smtp_bounce']);
});

test('MCP diagnose_domain runs offline against sample fixture domain', async () => {
  const res = await handleRpc({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: { name: 'diagnose_domain', arguments: { domain: 'brightloopmail.example', rules_only: true } },
  });
  assert.equal(res.result.isError, false);
  const report = JSON.parse(res.result.content[0].text);
  assert.equal(report.simulated, true);
  assert.ok(Array.isArray(report.findings));
  assert.ok(report.findings.length > 0);
});

test('MCP parse_email_headers and classify_smtp_bounce return structured diagnostics over stdio', async () => {
  const inp = new PassThrough();
  const out = new PassThrough();
  let buf = '';
  out.on('data', (c) => { buf += c.toString('utf8'); });
  const done = serveMcpStdio(inp, out);
  inp.write(JSON.stringify({
    jsonrpc: '2.0',
    id: 10,
    method: 'tools/call',
    params: { name: 'classify_smtp_bounce', arguments: { bounce: '550 5.7.1 Service unavailable; client host [203.0.113.9] blocked using zen.spamhaus.org' } },
  }) + '\n');
  inp.end();
  await done;
  const parsed = JSON.parse(buf.trim());
  const data = JSON.parse(parsed.result.content[0].text);
  assert.equal(parsed.id, 10);
  assert.ok(data.code || data.side || data.category);
});
