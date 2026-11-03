'use strict';

// Live smoke test: node scripts/smoke.js <domain> [--headers file]
// Always runs the real DNS-over-HTTPS checks (rules-only). Runs the model path only when a key is set.
// Never prints the key; it logs only its length.

const fs = require('node:fs');
const { createResolver } = require('../src/tools/dns');
const { diagnose } = require('../src/agent');
const { loadConfig, configured } = require('../src/llm');

function show(title, report) {
  console.log(`\n=== ${title} ===`);
  console.log(`mode: ${report.mode}${report.model ? ` (${report.model})` : ''}  provider: ${report.provider}`);
  if (report.model_note) console.log(`note: ${report.model_note}`);
  console.log(`verdict: ${report.verdict}`);
  console.log(`confidence: ${report.confidence}  cause: ${report.cause_category}`);
  for (const f of report.findings) console.log(`  [${f.severity.padEnd(8)}] ${f.id}: ${f.title}`);
  console.log(`fix_order: ${report.fix_order.join(', ') || '(none)'}`);
  if (report.could_not_read.length) console.log(`could not read: ${report.could_not_read.length} item(s)`);
  console.log(`steps: ${report.steps.length}${report.llm ? `  model calls: ${report.llm.calls}  tokens in/out: ${report.llm.prompt_tokens}/${report.llm.completion_tokens}` : ''}`);
}

async function main() {
  const args = process.argv.slice(2);
  const domain = args.find((a) => !a.startsWith('--'));
  if (!domain) {
    console.error('usage: node scripts/smoke.js <domain> [--headers file]');
    process.exit(2);
  }
  const hi = args.indexOf('--headers');
  const headers = hi >= 0 ? fs.readFileSync(args[hi + 1], 'utf8') : undefined;
  const inputs = { domain, headers };
  const cfg = loadConfig();
  console.log(`provider: ${cfg.provider}  model: ${cfg.model}  key length=${cfg.apiKey.length}`);

  const t0 = Date.now();
  const resolver = createResolver({});
  const trace = (e) => {
    if (e.type === 'step' && e.status !== 'running') console.log(`  step ${e.id} ${e.name} ${e.ms}ms: ${e.summary}`);
    if (e.type === 'note') console.log(`  note: ${e.text}`);
  };
  const rulesReport = await diagnose({ inputs, resolver, llmConfig: { ...cfg, apiKey: '' }, emit: trace });
  show(`rules-only (${Date.now() - t0} ms)`, rulesReport);
  console.log(`dns stats: ${JSON.stringify(resolver.stats)}`);

  if (!configured(cfg)) {
    console.log('\nLLM path skipped: no MODEL_API_KEY or LLM_API_KEY set.');
    return;
  }
  const t1 = Date.now();
  const agentReport = await diagnose({ inputs, resolver: createResolver({}), llmConfig: cfg, emit: trace });
  show(`agent (${Date.now() - t1} ms)`, agentReport);
}

main().catch((err) => {
  console.error('smoke failed:', err.message);
  process.exit(1);
});
