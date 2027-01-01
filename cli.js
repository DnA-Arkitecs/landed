#!/usr/bin/env node
'use strict';

// node cli.js example.com [--headers file] [--bounce file] [--selector name] [--json] [--rules-only]
// Exit code 0 = no critical findings, 1 = at least one critical finding, 2 = usage or input error.
// Handy in a script before a campaign launch: `node cli.js yourdomain.com --json`.

const fs = require('node:fs');
const { createResolver } = require('./src/tools/dns');
const { diagnose } = require('./src/agent');
const llm = require('./src/llm');
const { sampleEnv } = require('./src/fixtures/samples');
const { cleanDomainInput, isValidDomain } = require('./src/util');

function usage(code) {
  console.error('usage: landed <domain> [--headers file] [--bounce file] [--selector name] [--json] [--rules-only] | landed --mcp');
  process.exit(code);
}

function parseArgs(argv) {
  const out = { json: false, rulesOnly: false, mcp: false };
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') out.json = true;
    else if (a === '--rules-only') out.rulesOnly = true;
    else if (a === '--mcp' || a === 'mcp') out.mcp = true;
    else if (a === '--headers' || a === '--bounce' || a === '--selector') out[a.slice(2)] = argv[++i];
    else if (a === '-h' || a === '--help') usage(0);
    else if (a.startsWith('--')) usage(2);
    else rest.push(a);
  }
  out.domain = rest[0];
  return out;
}

function readFileOrDie(p, label) {
  try {
    return fs.readFileSync(p, 'utf8');
  } catch (err) {
    console.error(`cannot read ${label} file: ${p} (${err.code || err.message})`);
    process.exit(2);
  }
}

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code, s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
const SEV = { critical: (s) => paint('31;1', s), warning: (s) => paint('33;1', s), info: (s) => paint('36', s), pass: (s) => paint('32', s) };

function printReport(r) {
  console.log(paint('1', `\nVerdict: ${r.verdict}`));
  console.log(`Confidence: ${r.confidence}   Likely cause: ${r.cause_category}`);
  console.log(`Mode: ${r.mode}${r.model ? ` (${r.model} on ${r.provider})` : ''}`);
  if (r.model_note) console.log(`Note: ${r.model_note}`);
  const order = new Map(r.fix_order.map((id, i) => [id, i + 1]));
  console.log('\nFindings');
  for (const f of r.findings) {
    const n = order.has(f.id) ? ` [fix ${order.get(f.id)}]` : '';
    console.log(`  ${SEV[f.severity](f.severity.toUpperCase().padEnd(8))} ${f.title}${n}`);
    if (f.severity === 'critical' || f.severity === 'warning') {
      for (const line of String(f.evidence).split('\n')) console.log(`           ${paint('2', line)}`);
      if (f.fix) {
        const target = f.fix.host ? ` ${f.fix.type} ${f.fix.host}` : '';
        console.log(`           Fix (${f.fix.kind})${target}${f.fix.value ? ': ' + f.fix.value.split('\n').join('\n           ') : ''}`);
        if (f.fix.note) console.log(`           ${f.fix.note}`);
      }
    }
  }
  if (r.could_not_read.length) {
    console.log('\nCould not read');
    for (const c of r.could_not_read) console.log(`  - ${c}`);
  }
  console.log('');
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.mcp) {
    const { serveMcpStdio } = require('./src/mcp');
    await serveMcpStdio();
    return;
  }
  if (!args.domain) usage(2);
  const domain = cleanDomainInput(args.domain);
  if (!isValidDomain(domain)) {
    console.error(`"${args.domain}" does not look like a domain name`);
    process.exit(2);
  }
  const inputs = { domain };
  if (args.headers) inputs.headers = readFileOrDie(args.headers, 'headers');
  if (args.bounce) inputs.bounce = readFileOrDie(args.bounce, 'bounce');
  if (args.selector) inputs.selector = args.selector.toLowerCase();

  const cfg = llm.loadConfig();
  const llmConfig = args.rulesOnly ? { ...cfg, apiKey: '' } : cfg;
  const log = (m) => { if (!args.json) process.stderr.write(m + '\n'); };
  const sample = sampleEnv(domain);
  if (sample) log('  sample domain: the DNS answers are canned, nothing is looked up');
  const report = await diagnose({
    inputs,
    resolver: sample ? sample.resolver : createResolver({}),
    fetchImpl: sample ? sample.fetchImpl : undefined,
    llmConfig,
    deadlineMs: 90000,
    signal: AbortSignal.timeout(90000),
    emit: (e) => {
      if (e.type === 'step' && e.status !== 'running') log(`  ${e.name}${e.args && e.args.ip ? ' ' + e.args.ip : ''}: ${e.summary} (${e.ms} ms)`);
      if (e.type === 'note') log(`  ${e.text}`);
    },
  });

  if (sample) report.simulated = true;
  if (args.json) console.log(JSON.stringify(report, null, 2));
  else printReport(report);
  process.exit(report.findings.some((f) => f.severity === 'critical' && !f.symptom) ? 1 : 0);
}

main().catch((err) => {
  console.error('failed:', err.message);
  process.exit(2);
});
