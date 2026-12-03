'use strict';

// The investigation loop. The model plans which checks to run, calls tools, follows leads and
// writes a verdict. If the model is missing, fails, or returns something unreadable, the same
// evidence is turned into a report by the deterministic rules, so the page never breaks.

const llm = require('./llm');
const rules = require('./rules');
const { createToolkit } = require('./toolkit');
const { truncate } = require('./util');

const MAX_ROUNDS = 12;
const MAX_CALLS_PER_ROUND = 10;
const MAX_CALLS_TOTAL = 30;
const TOOL_ROUND_TOKENS = 4096;
const FINAL_TOKENS = 8192;
const MAX_TOKENS_CAP = 16384;

const CAUSES = ['authentication', 'reputation', 'new_domain', 'content_signals', 'infrastructure', 'recipient_policy', 'bad_address', 'temporary', 'config', 'no_problem_found'];
const SEVERITIES = ['critical', 'warning', 'info', 'pass'];
const FIX_KINDS = ['dns', 'setting', 'sending'];

const SYSTEM_PROMPT = `You are Landed, a deliverability investigator. An operator's mail is failing authentication, landing in junk, or bouncing. You find out why and hand back the exact fix.

How you work:
1. Read the inputs summary and plan which checks to run. Run independent checks together in one turn using parallel tool calls.
2. Always check the sending domain: check_spf, check_dmarc, check_dkim, check_mx, check_domain_blocklists and check_domain_age.
3. If the user pasted headers, call parse_headers first, then follow the leads. A sending IP means check_reverse_dns and check_ip_blocklists on that IP. A DKIM selector in the headers means check_dkim again with that selector. A From domain that differs from the entered domain means checking that domain too.
4. If the user pasted a bounce, call classify_bounce and follow its leads (an IP, a named block list, an authentication failure).
5. Every tool result carries findings with ids. They are verified facts from live lookups. Never invent a record, a header value, an IP or a number. Quote only what tools returned.
6. A block list marked could_not_read is not clean. Say it could not be read.
7. A symptom (SCL, SFV, compauth, DMARC fail) is not a cause. The cause is the root finding behind it, for example an SPF record that does not include the sending IP.
8. When you have enough, stop calling tools and reply with ONLY a JSON object, with no markdown fences and no text around it:
{
  "verdict": "ONE plain sentence of at most 40 words that a founder understands: what is wrong and why the mail lands in spam",
  "confidence": "high" | "medium" | "low",
  "cause_category": "authentication" | "reputation" | "new_domain" | "content_signals" | "infrastructure" | "recipient_policy" | "bad_address" | "temporary" | "config" | "no_problem_found",
  "findings": [ { "id": "<finding id from a tool result>", "why": "optional: why this matters in this case, one or two plain sentences" } ],
  "fix_order": [ "<finding id>", "..." ],
  "extra_findings": [ { "id": "x.short_name", "severity": "critical" | "warning" | "info", "title": "...", "evidence": "text quoted from a tool result", "why": "...", "fix": { "kind": "dns" | "setting" | "sending", "host": null, "type": null, "value": null, "note": "..." } } ]
}
fix_order lists the ids to fix, most important first: the changes that most affect whether mail reaches the inbox. Use only ids that appear in tool results or in your extra_findings. Use extra_findings only for a conclusion you reached by connecting several tool results, and quote the evidence.
Write in plain English a non-technical founder can follow. No em dashes. Do not name sending products.`;

// ---------- JSON extraction ----------

function extractJson(text) {
  if (typeof text !== 'string') return null;
  const cleaned = text.replace(/```(?:json)?/gi, '').trim();
  try {
    const direct = JSON.parse(cleaned);
    if (direct && typeof direct === 'object' && !Array.isArray(direct)) return direct;
  } catch (_) { /* fall through to a brace scan */ }
  for (let start = cleaned.indexOf('{'); start !== -1; start = cleaned.indexOf('{', start + 1)) {
    let depth = 0;
    let inStr = false;
    let esc = false;
    for (let i = start; i < cleaned.length; i++) {
      const ch = cleaned[i];
      if (inStr) {
        if (esc) esc = false;
        else if (ch === '\\') esc = true;
        else if (ch === '"') inStr = false;
        continue;
      }
      if (ch === '"') inStr = true;
      else if (ch === '{') depth++;
      else if (ch === '}') {
        depth--;
        if (depth === 0) {
          try {
            const obj = JSON.parse(cleaned.slice(start, i + 1));
            if (obj && typeof obj === 'object' && ('verdict' in obj || 'findings' in obj || 'fix_order' in obj)) return obj;
          } catch (_) { /* keep scanning */ }
          break;
        }
      }
    }
  }
  return null;
}

// ---------- Planning without the model ----------

const BASELINE = [
  ['check_spf', 'spf'],
  ['check_dmarc', 'dmarc'],
  ['check_dkim', 'dkim'],
  ['check_mx', 'mx'],
  ['check_domain_blocklists', 'domain_blocklists'],
  ['check_domain_age', 'domain_age'],
];

// Run every baseline check that has not run yet, then follow IP leads. Used for the
// rules-only path, and as a safety net after the model so no basic check is skipped.
async function completePlan(toolkit, inputs, signal, note) {
  const ev = toolkit.evidence;
  const jobs = [];
  for (const [tool, key] of BASELINE) {
    if (ev[key] === undefined) jobs.push(toolkit.call(tool, {}, { note }));
  }
  if (inputs.headers && ev.headers === undefined) jobs.push(toolkit.call('parse_headers', {}, { note }));
  if (inputs.bounce && ev.bounce === undefined) jobs.push(toolkit.call('classify_bounce', {}, { note }));
  if (signal && signal.aborted) return;
  await Promise.all(jobs);

  const ips = [];
  if (ev.headers && ev.headers.sendingIp) ips.push(ev.headers.sendingIp);
  if (ev.bounce && ev.bounce.sendingIps) ips.push(...ev.bounce.sendingIps.slice(0, 2));
  const unique = [...new Set(ips)].slice(0, 3);
  const followups = [];
  for (const ip of unique) {
    if (!ev.ip_blocklists[ip]) followups.push(toolkit.call('check_ip_blocklists', { ip }, { note }));
    if (!ev.rdns[ip]) followups.push(toolkit.call('check_reverse_dns', { ip }, { note }));
  }
  if (!(signal && signal.aborted)) await Promise.all(followups);
}

// ---------- Reconciling the model's report with the evidence ----------

const LEVEL = { low: 0, medium: 1, high: 2 };
const sanitize = (s) => String(s == null ? '' : s).replace(/\s*[\u2014\u2013]\s*/g, ', ').trim();

// The verdict is meant to be one plain sentence. If the model rambles, keep the first sentence.
function shortenVerdict(text, max = 420) {
  if (text.length <= max) return text;
  const first = text.split(/(?<=[.!?])\s+/)[0];
  return first.length <= max ? first : truncate(first, max);
}

function validExtraFinding(f) {
  return f && typeof f === 'object'
    && typeof f.id === 'string' && /^[a-z0-9._-]{1,60}$/i.test(f.id)
    && typeof f.title === 'string' && f.title.trim()
    && ['critical', 'warning', 'info'].includes(f.severity)
    && typeof f.evidence === 'string' && f.evidence.trim();
}

function cleanFix(fix) {
  if (!fix || typeof fix !== 'object' || !FIX_KINDS.includes(fix.kind)) return null;
  const s = (v) => (typeof v === 'string' && v.trim() ? sanitize(truncate(v, 600)) : null);
  return { kind: fix.kind, host: s(fix.host), type: s(fix.type), value: typeof fix.value === 'string' && fix.value.trim() ? truncate(fix.value, 800) : null, note: s(fix.note) || '' };
}

// The model decides the verdict, the confidence and the order. Evidence and fix values
// always come from the tools, never from the model.
function reconcile(modelReport, base, meta) {
  const m = modelReport || {};
  const byId = new Map(base.findings.map((f) => [f.id, { ...f }]));
  const extras = [];
  const entries = [...(Array.isArray(m.findings) ? m.findings : []), ...(Array.isArray(m.extra_findings) ? m.extra_findings : [])];
  for (const e of entries) {
    if (!e || typeof e !== 'object' || typeof e.id !== 'string') continue;
    const known = byId.get(e.id);
    if (known) {
      if (typeof e.why === 'string' && e.why.trim().length >= 20) known.why = sanitize(truncate(e.why, 600));
    } else if (validExtraFinding(e) && extras.length < 6) {
      extras.push({
        id: e.id, severity: e.severity, title: sanitize(truncate(e.title, 140)), check: null, category: 'config', priority: 60,
        evidence: truncate(e.evidence, 800), why: sanitize(truncate(e.why || '', 600)), fix: cleanFix(e.fix), symptom: false, source: 'model',
      });
    }
  }
  const findings = rules.sortFindings([...byId.values(), ...extras]);
  const ids = new Set(findings.map((f) => f.id));
  const actionable = new Set(findings.filter((f) => !f.symptom && f.fix && (f.severity === 'critical' || f.severity === 'warning')).map((f) => f.id));
  const order = [];
  for (const id of Array.isArray(m.fix_order) ? m.fix_order : []) {
    if (typeof id === 'string' && ids.has(id) && actionable.has(id) && !order.includes(id)) order.push(id);
  }
  for (const id of base.fix_order) if (!order.includes(id)) order.push(id);

  const verdict = typeof m.verdict === 'string' && m.verdict.trim().length >= 15 ? shortenVerdict(sanitize(m.verdict)) : base.verdict;
  let confidence = ['high', 'medium', 'low'].includes(m.confidence) ? m.confidence : base.confidence;
  // The model cannot claim more certainty than the evidence supports by more than one step.
  if (LEVEL[confidence] > LEVEL[base.confidence] + 1) confidence = Object.keys(LEVEL)[LEVEL[base.confidence] + 1];
  const cause = CAUSES.includes(m.cause_category) ? m.cause_category : base.cause_category;

  return {
    ...base,
    verdict, confidence, cause_category: cause, findings, fix_order: order,
    recheck: base.recheck,
    mode: 'agent',
    model: meta.model,
    steps: meta.steps,
    model_note: null,
    llm: meta.usage,
  };
}

// ---------- The loop ----------

function cleanToolCalls(calls) {
  return calls.map((c) => ({ id: c.id, type: 'function', function: { name: c.function && c.function.name, arguments: (c.function && c.function.arguments) || '{}' } }));
}

function inputSummary(inputs) {
  const hdrLines = inputs.headers ? inputs.headers.split(/\r?\n/).filter((l) => l.trim()).length : 0;
  return [
    'Investigate why mail from this sender fails authentication, lands in junk or fails to arrive.',
    `Domain the user entered: ${inputs.domain}`,
    inputs.headers ? `Pasted email headers: yes (${inputs.headers.length} characters, about ${hdrLines} lines). Call parse_headers to read them.` : 'Pasted email headers: no.',
    inputs.bounce ? `Pasted bounce message: yes (${inputs.bounce.length} characters). Call classify_bounce to read it.` : 'Pasted bounce message: no.',
    inputs.selector ? `DKIM selector the user gave: ${inputs.selector}` : 'DKIM selector the user gave: none.',
  ].join('\n');
}

async function runModelLoop(cfg, toolkit, inputs, ctx) {
  const { emit, signal, deadline, chatImpl, user, fetchImpl } = ctx;
  const tools = toolkit.definitions();
  const messages = [
    { role: 'system', content: SYSTEM_PROMPT },
    { role: 'user', content: inputSummary(inputs) },
  ];
  const usage = { calls: 0, prompt_tokens: 0, completion_tokens: 0 };
  let apiModel = null;
  let nudged = false;
  let repaired = false;
  let totalCalls = 0;
  const seen = new Map();

  const ask = async (opts) => {
    let maxTokens = opts.maxTokens;
    for (;;) {
      const r = await chatImpl(cfg, { messages, tools, maxTokens, effort: opts.effort, signal, deadline, user, fetchImpl });
      usage.calls++;
      if (r.usage) {
        usage.prompt_tokens += r.usage.prompt_tokens || 0;
        usage.completion_tokens += r.usage.completion_tokens || 0;
      }
      apiModel = r.model || apiModel;
      const m = r.message || {};
      const hasContent = typeof m.content === 'string' && m.content.trim().length > 0;
      const hasCalls = Array.isArray(m.tool_calls) && m.tool_calls.length > 0;
      // A reasoning model can spend the whole budget thinking. Retry with more room.
      if (r.finishReason === 'length' && (!hasContent || hasCalls) && maxTokens < MAX_TOKENS_CAP) {
        maxTokens = Math.min(maxTokens * 2, MAX_TOKENS_CAP);
        emit({ type: 'note', text: 'The model ran out of room while thinking; retrying with a larger budget.' });
        continue;
      }
      return r;
    }
  };

  for (let round = 1; round <= MAX_ROUNDS; round++) {
    if (signal && signal.aborted) throw new llm.LlmError('the 90 second run limit was reached', { kind: 'timeout' });
    const finalTurn = round === MAX_ROUNDS || totalCalls >= MAX_CALLS_TOTAL;
    if (finalTurn && !nudged) {
      nudged = true;
      messages.push({ role: 'user', content: 'Stop calling tools. Reply now with only the final JSON report.' });
    }
    const r = await ask(nudged
      ? { maxTokens: FINAL_TOKENS, effort: cfg.effortFinal }
      : { maxTokens: TOOL_ROUND_TOKENS, effort: cfg.effortTools });
    const msg = r.message;
    const calls = Array.isArray(msg.tool_calls) ? msg.tool_calls.filter((c) => c && c.function && c.function.name) : [];

    if (calls.length && !nudged) {
      const text = typeof msg.content === 'string' ? msg.content.trim() : '';
      if (text) emit({ type: 'note', text: sanitize(truncate(text, 300)) });
      messages.push({ role: 'assistant', content: msg.content || '', tool_calls: cleanToolCalls(calls) });
      const results = await Promise.all(calls.map(async (c, i) => {
        if (i >= MAX_CALLS_PER_ROUND || totalCalls + i >= MAX_CALLS_TOTAL) {
          return JSON.stringify({ ok: false, error: 'skipped: too many tool calls in one run' });
        }
        let args = {};
        try { args = c.function.arguments ? JSON.parse(c.function.arguments) : {}; } catch (_) {
          return JSON.stringify({ ok: false, error: 'the arguments were not valid JSON' });
        }
        const key = `${c.function.name}:${JSON.stringify(args)}`;
        if (seen.has(key)) return seen.get(key);
        const out = await toolkit.call(c.function.name, args, { note: 'planned by the model' });
        seen.set(key, out.content);
        return out.content;
      }));
      totalCalls += Math.min(calls.length, MAX_CALLS_PER_ROUND);
      calls.forEach((c, i) => messages.push({ role: 'tool', tool_call_id: c.id, content: results[i] }));
      continue;
    }

    // No tool calls: this should be the report.
    const parsed = extractJson(msg.content);
    if (parsed) return { report: parsed, model: apiModel, usage };
    if (!repaired && round < MAX_ROUNDS) {
      repaired = true;
      messages.push({ role: 'assistant', content: msg.content || '' });
      messages.push({ role: 'user', content: 'That was not a single valid JSON object. Reply with only the JSON report described in the instructions, nothing else.' });
      nudged = true;
      continue;
    }
    throw new llm.LlmError('the model did not return a readable report', { kind: 'bad_report', code: 'unreadable_report' });
  }
  throw new llm.LlmError('the model did not finish within the allowed rounds', { kind: 'bad_report', code: 'no_report' });
}

/**
 * diagnose({ inputs, resolver, ... }) -> case report
 *   inputs: { domain, headers?, bounce?, selector? }
 */
async function diagnose(opts) {
  const { inputs, resolver } = opts;
  const emit = opts.emit || (() => {});
  const cfg = opts.llmConfig || llm.loadConfig();
  const chatImpl = opts.chatImpl || llm.chat;
  const signal = opts.signal || null;
  const deadline = Date.now() + (opts.deadlineMs || 90000);
  const toolkit = createToolkit({ resolver, inputs, emit, signal, fetchImpl: opts.fetchImpl, now: opts.now });

  let modelNote = null;
  let result = null;

  if (!llm.configured(cfg)) {
    modelNote = 'No model API key is configured, so this report comes from the deterministic checks alone.';
  } else if (opts.modelDisabledReason) {
    modelNote = opts.modelDisabledReason;
  } else {
    emit({ type: 'note', text: `Asking ${cfg.model} to plan the investigation.` });
    try {
      // opts.fetchImpl serves the RDAP lookup; the model client has its own (llmFetchImpl).
      result = await runModelLoop(cfg, toolkit, inputs, { emit, signal, deadline, chatImpl, user: opts.user, fetchImpl: opts.llmFetchImpl });
    } catch (err) {
      modelNote = err instanceof llm.LlmError ? `${err.reason}${err.status ? ` (HTTP ${err.status})` : ''}` : `Model unavailable: ${(err && err.message) || 'error'}`;
      emit({ type: 'note', text: `${modelNote}. Falling back to the deterministic checks.` });
    }
  }

  // Fill in whatever has not run yet. After a good model run this is a safety net.
  await completePlan(toolkit, inputs, signal, result ? 'baseline check' : 'rules-only');
  const steps = toolkit.steps.map((s) => ({ id: s.id, name: s.name, args: s.args, summary: s.summary, ms: s.ms, ok: s.ok }));
  const base = rules.buildReport(toolkit.evidence, { steps });
  base.provider = cfg.provider;
  if (signal && signal.aborted) base.model_note = 'The 90 second run limit was reached; this report uses the checks that finished.';

  if (result) {
    const report = reconcile(result.report, base, { model: result.model, steps, usage: result.usage });
    report.provider = cfg.provider;
    if (signal && signal.aborted) report.model_note = base.model_note;
    return report;
  }
  base.model_note = modelNote || base.model_note || null;
  base.model = null;
  return base;
}

// Rerun only the named deterministic checks (the Re-check button).
async function recheck({ domain, checks, selector, ip, resolver, fetchImpl, signal, now }) {
  const inputs = { domain, selector: selector || null };
  const toolkit = createToolkit({ resolver, inputs, signal, fetchImpl, now });
  const map = { spf: 'check_spf', dkim: 'check_dkim', dmarc: 'check_dmarc', mx: 'check_mx', age: 'check_domain_age' };
  const jobs = [];
  const wanted = [...new Set(checks)];
  // SPF is judged against the sending IP too, so keep it in the evidence view.
  toolkit.evidence.ip = ip || null;
  for (const c of wanted) {
    if (map[c]) jobs.push(toolkit.call(map[c], {}));
    if (c === 'blocklists') {
      jobs.push(toolkit.call('check_domain_blocklists', {}));
      if (ip) jobs.push(toolkit.call('check_ip_blocklists', { ip }));
    }
    if (c === 'rdns' && ip) jobs.push(toolkit.call('check_reverse_dns', { ip }));
  }
  await Promise.all(jobs);
  return { results: rules.evaluateChecks(toolkit.evidence, wanted), steps: toolkit.steps };
}

module.exports = { diagnose, recheck, extractJson, reconcile, completePlan, shortenVerdict, SYSTEM_PROMPT, CAUSES };
