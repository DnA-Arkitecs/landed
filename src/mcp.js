'use strict';

const readline = require('node:readline');
const { createResolver } = require('./tools/dns');
const { parseHeaders } = require('./tools/headers');
const { classifyBounce } = require('./tools/bounce');
const { diagnose, recheck } = require('./agent');
const llm = require('./llm');
const { sampleEnv } = require('./fixtures/samples');
const { cleanDomainInput, isValidDomain } = require('./util');
const pkg = require('../package.json');

const TOOLS = [
  {
    name: 'diagnose_domain',
    description: 'Run live DNS-over-HTTPS SPF (10-lookup counter), DKIM (31 common selectors), DMARC (policy, pct, subdomain sp), MX provider/gateway, blocklist, RDAP domain-age, and optional header/bounce diagnostics with exact copy-paste DNS fixes.',
    inputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Domain name to inspect (e.g. stripe.com or brightloopmail.example).' },
        headers: { type: 'string', description: 'Optional raw email headers from a delivered or junked message.' },
        bounce: { type: 'string', description: 'Optional raw SMTP bounce text or NDR.' },
        selector: { type: 'string', description: 'Optional custom DKIM selector to probe.' },
        rules_only: { type: 'boolean', description: 'Force deterministic rules-only mode with zero LLM calls (default: true when no key set).' },
      },
      required: ['domain'],
    },
  },
  {
    name: 'recheck_dns',
    description: 'Re-read live DNS-over-HTTPS records after a user edits SPF, DKIM, DMARC, MX, or rDNS to verify fixes.',
    inputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Domain name to re-verify.' },
        checks: { type: 'array', items: { type: 'string' }, description: 'Subset of checks: spf, dkim, dmarc, mx, blocklists, rdns, age.' },
        ip: { type: 'string', description: 'Optional sending IPv4 to verify against SPF and rDNS.' },
        selector: { type: 'string', description: 'Optional DKIM selector.' },
      },
      required: ['domain'],
    },
  },
  {
    name: 'parse_email_headers',
    description: 'Parse raw email headers for SPF/DKIM/DMARC Authentication-Results, Microsoft X-Forefront SCL/BCL/CAT spam scores, alignment, List-Unsubscribe, and sending IPv4.',
    inputSchema: {
      type: 'object',
      properties: {
        headers: { type: 'string', description: 'Full raw RFC 5322 email headers.' },
        domain: { type: 'string', description: 'Optional expected From domain.' },
      },
      required: ['headers'],
    },
  },
  {
    name: 'classify_smtp_bounce',
    description: 'Classify an SMTP bounce message or status code by fault side (sender authentication, sender reputation, recipient policy, bad address, or temporary delay).',
    inputSchema: {
      type: 'object',
      properties: {
        bounce: { type: 'string', description: 'Raw SMTP bounce text or 5xx/4xx diagnostic string.' },
      },
      required: ['bounce'],
    },
  },
];

async function callTool(name, args) {
  if (name === 'diagnose_domain') {
    const domain = cleanDomainInput(String(args.domain || ''));
    if (!isValidDomain(domain)) throw new Error(`Invalid domain: ${args.domain}`);
    const sample = sampleEnv(domain);
    const cfg = llm.loadConfig();
    const llmConfig = args.rules_only ? { ...cfg, apiKey: '' } : cfg;
    const inputs = { domain };
    if (args.headers) inputs.headers = String(args.headers);
    if (args.bounce) inputs.bounce = String(args.bounce);
    if (args.selector) inputs.selector = String(args.selector).toLowerCase();
    const report = await diagnose({
      inputs,
      resolver: sample ? sample.resolver : createResolver({}),
      fetchImpl: sample ? sample.fetchImpl : undefined,
      llmConfig,
      deadlineMs: 45000,
      signal: AbortSignal.timeout(45000),
      emit: () => {},
    });
    if (sample) report.simulated = true;
    return report;
  }
  if (name === 'recheck_dns') {
    const domain = cleanDomainInput(String(args.domain || ''));
    if (!isValidDomain(domain)) throw new Error(`Invalid domain: ${args.domain}`);
    const sample = sampleEnv(domain);
    return await recheck({
      domain,
      checks: Array.isArray(args.checks) && args.checks.length ? args.checks : ['spf', 'dmarc', 'dkim', 'mx'],
      ip: args.ip ? String(args.ip) : undefined,
      selector: args.selector ? String(args.selector).toLowerCase() : undefined,
      resolver: sample ? sample.resolver : createResolver({}),
      fetchImpl: sample ? sample.fetchImpl : undefined,
    });
  }
  if (name === 'parse_email_headers') {
    return parseHeaders(String(args.headers || ''), args.domain ? cleanDomainInput(String(args.domain)) : '');
  }
  if (name === 'classify_smtp_bounce') {
    return classifyBounce(String(args.bounce || ''));
  }
  throw new Error(`Unknown tool: ${name}`);
}

async function handleRpc(msg) {
  const method = msg && msg.method ? msg.method : '';
  const id = msg ? msg.id : undefined;
  const params = (msg && msg.params) || {};
  if (method.startsWith('notifications/') || id === undefined || id === null) return null;

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: params.protocolVersion || '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'landed', version: pkg.version },
      },
    };
  }
  if (method === 'ping') return { jsonrpc: '2.0', id, result: {} };
  if (method === 'tools/list') return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
  if (method === 'tools/call') {
    try {
      const data = await callTool(params.name, params.arguments || {});
      return {
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: JSON.stringify(data, null, 2) }], isError: false },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: JSON.stringify({ error: err.message }) }], isError: true },
      };
    }
  }
  return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method}` } };
}

function serveMcpStdio(input = process.stdin, output = process.stdout) {
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  let chain = Promise.resolve();
  rl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    chain = chain.then(async () => {
      let msg;
      try {
        msg = JSON.parse(trimmed);
      } catch (err) {
        output.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } }) + '\n');
        return;
      }
      const resp = await handleRpc(msg);
      if (resp) output.write(JSON.stringify(resp) + '\n');
    });
  });
  return new Promise((resolve) => rl.on('close', () => chain.then(resolve)));
}

module.exports = { TOOLS, handleRpc, serveMcpStdio };
