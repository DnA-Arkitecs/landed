'use strict';

// The tools the agent can call, in OpenAI function-calling format, plus the code that runs
// them and collects evidence. The same toolkit serves the model loop, the rules-only
// fallback, the CLI and the Re-check endpoint.

const { analyzeSpf } = require('./tools/spf');
const { analyzeDmarc } = require('./tools/dmarc');
const { analyzeDkim } = require('./tools/dkim');
const { analyzeMx } = require('./tools/mx');
const { checkDomainBlocklists, checkIpBlocklists } = require('./tools/blocklists');
const { checkRdns } = require('./tools/rdns');
const { checkDomainAge } = require('./tools/domainAge');
const { parseHeaders } = require('./tools/headers');
const { classifyBounce } = require('./tools/bounce');
const rules = require('./rules');
const { normalizeDomain, isValidDomain, isIPv4, isPrivateIPv4, truncate } = require('./util');

const MAX_IPS = 4;

const DEFINITIONS = [
  {
    name: 'check_spf',
    description: 'Fetch and analyze the SPF record of a domain: finds missing or duplicate records, expands include and redirect chains, counts DNS-lookup mechanisms against the limit of 10, and reads the closing all term. Use it first for the domain the user is sending from.',
    parameters: { type: 'object', properties: { domain: { type: 'string', description: 'Domain to check. Omit to use the domain the user entered.' } }, additionalProperties: false },
  },
  {
    name: 'check_dmarc',
    description: 'Fetch and analyze the DMARC record (_dmarc.<domain>, falling back to the organizational domain): policy, pct, report addresses and alignment mode.',
    parameters: { type: 'object', properties: { domain: { type: 'string', description: 'Domain to check. Omit to use the domain the user entered.' } }, additionalProperties: false },
  },
  {
    name: 'check_dkim',
    description: 'Probe about 30 common DKIM selectors (plus an optional one you pass) for the domain, and report key size, revoked keys and test mode. If the headers name a DKIM selector (s= in a DKIM-Signature), pass it as selector.',
    parameters: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Domain to check. Omit to use the domain the user entered.' },
        selector: { type: 'string', description: 'A specific DKIM selector to probe, for example the s= value from a DKIM-Signature header.' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'check_mx',
    description: 'Look up the MX records of a domain, detect the mail provider or security gateway, and detect a null MX (a domain that accepts no mail).',
    parameters: { type: 'object', properties: { domain: { type: 'string', description: 'Domain to check. Omit to use the domain the user entered.' } }, additionalProperties: false },
  },
  {
    name: 'check_domain_blocklists',
    description: 'Check the domain against the Spamhaus DBL, SURBL and URIBL domain block lists. A list that refuses public resolvers is reported as could_not_read, never as clean.',
    parameters: { type: 'object', properties: { domain: { type: 'string', description: 'Domain to check. Omit to use the domain the user entered.' } }, additionalProperties: false },
  },
  {
    name: 'check_ip_blocklists',
    description: 'Check a sending IPv4 address against Spamhaus ZEN, Barracuda and SpamCop. Use the sending IP found by parse_headers or named in a bounce.',
    parameters: { type: 'object', properties: { ip: { type: 'string', description: 'IPv4 address of the sending server.' } }, required: ['ip'], additionalProperties: false },
  },
  {
    name: 'check_reverse_dns',
    description: 'Look up the PTR record of a sending IPv4 address and confirm that the name resolves back to the same IP (forward-confirmed reverse DNS).',
    parameters: { type: 'object', properties: { ip: { type: 'string', description: 'IPv4 address of the sending server.' } }, required: ['ip'], additionalProperties: false },
  },
  {
    name: 'check_domain_age',
    description: 'Read the domain registration date over RDAP and report its age in days. Domains under 30 or 90 days old hurt inbox placement.',
    parameters: { type: 'object', properties: { domain: { type: 'string', description: 'Domain to check. Omit to use the domain the user entered.' } }, additionalProperties: false },
  },
  {
    name: 'parse_headers',
    description: 'Parse the raw email headers the user pasted: authentication results (SPF, DKIM, DMARC, compauth), Microsoft spam verdict fields (SCL, SFV, CAT, BCL), spam score headers, List-Unsubscribe, From/Return-Path/DKIM alignment, and the sending IP from the Received chain. Takes no arguments; only available when the user pasted headers.',
    parameters: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'classify_bounce',
    description: 'Classify the bounce message the user pasted by SMTP code and wording, and say which side caused it: recipient policy, sender reputation, sender authentication, bad address or temporary. Takes no arguments; only available when the user pasted a bounce.',
    parameters: { type: 'object', properties: {}, additionalProperties: false },
  },
];

function openAiTools(inputs) {
  return DEFINITIONS
    .filter((d) => (d.name !== 'parse_headers' || inputs.headers) && (d.name !== 'classify_bounce' || inputs.bounce))
    .map((d) => ({ type: 'function', function: { name: d.name, description: d.description, parameters: d.parameters } }));
}

const sevCount = (findings, s) => findings.filter((f) => f.severity === s).length;

// One short human line per tool, shown in the live trace.
function summarize(name, data, findings) {
  const bad = sevCount(findings, 'critical') + sevCount(findings, 'warning');
  const tail = bad ? `${bad} problem${bad > 1 ? 's' : ''}` : 'no problems';
  switch (name) {
    case 'check_spf':
      if (data.readable === false) return `could not read SPF (${data.error})`;
      if (!data.found) return data.domainExists === false ? 'domain does not exist in DNS' : 'no SPF record';
      return `${data.lookups} of 10 lookups, ends ${data.all ? data.all.raw : 'without all'}${data.multiple ? ', duplicate records' : ''}: ${tail}`;
    case 'check_dmarc':
      if (data.readable === false) return `could not read DMARC (${data.error})`;
      return data.found ? `p=${data.policy || '?'}, pct=${data.pct}, ${data.hasRua ? 'has reports' : 'no report address'}: ${tail}` : 'no DMARC record';
    case 'check_dkim':
      if (data.allUnreadable) return `could not read DKIM (${data.sampleError})`;
      if (!data.found.length) return `no key in ${data.selectorsChecked} common selectors`;
      return `found ${data.found.slice(0, 3).map((k) => `${k.selector}${k.bits ? ' ' + k.bits + '-bit' : ''}${k.revoked ? ' revoked' : ''}`).join(', ')}${data.found.length > 3 ? ` and ${data.found.length - 3} more` : ''}: ${tail}`;
    case 'check_mx':
      if (data.readable === false) return `could not read MX (${data.error})`;
      return data.nullMx ? 'null MX: accepts no mail' : data.found ? `${data.provider}, ${data.records.length} record${data.records.length > 1 ? 's' : ''}` : 'no MX records';
    case 'check_domain_blocklists':
    case 'check_ip_blocklists':
      return `${data.listed.length} listed, ${data.clean.length} clean, ${data.unread.length} could not be read`;
    case 'check_reverse_dns':
      if (data.supported === false) return data.note;
      if (data.readable === false) return `could not read PTR (${data.error})`;
      return data.hasPtr ? `${data.ptr[0]} (${data.forwardConfirmed ? 'confirmed' : 'does not resolve back'})` : 'no PTR record';
    case 'check_domain_age':
      return data.readable ? `registered ${data.registered}, ${data.ageDays} days old` : `could not read (${data.error})`;
    case 'parse_headers': {
      if (!data.parsed) return 'no headers found in the pasted text';
      const bits = [];
      if (data.forefront && data.forefront.scl !== null) bits.push(`SCL ${data.forefront.scl}`);
      if (data.auth.spf) bits.push(`spf=${data.auth.spf.result}`);
      if (data.auth.dmarc) bits.push(`dmarc=${data.auth.dmarc.result}`);
      if (data.compauth) bits.push(`compauth=${data.compauth.result}`);
      return `${data.headerCount} headers: ${bits.join(', ') || 'no verdict fields'}${data.sendingIp ? ', from ' + data.sendingIp : ''}`;
    }
    case 'classify_bounce':
      return data.found ? `${data.category.replace(/_/g, ' ')}${data.enhancedCodes.length ? ' (' + data.enhancedCodes[0] + ')' : ''}` : 'empty';
    default:
      return 'done';
  }
}

// A trimmed view for the model, so a 64 KB header block or 30 DKIM probes do not eat the context.
function compact(name, data) {
  switch (name) {
    case 'check_spf':
      return { domain: data.domain, found: data.found, readable: data.readable, domainExists: data.domainExists, record: data.record, recordCount: (data.records || []).length, lookups: data.lookups, voidLookups: data.voidLookups, all: data.all && data.all.raw, includes: data.includes, errors: data.errors };
    case 'check_dmarc':
      return { domain: data.domain, found: data.found, source: data.source, host: data.host, record: data.record, policy: data.policy, pct: data.pct, rua: data.rua, adkim: data.adkim, aspf: data.aspf, error: data.error };
    case 'check_dkim':
      return { domain: data.domain, selectorsChecked: data.selectorsChecked, found: data.found.map((k) => ({ selector: k.selector, host: k.host, bits: k.bits, keyType: k.keyType, revoked: k.revoked, testing: k.testing, cname: k.cname })), unreadable: data.unreadable };
    case 'check_mx':
      return { domain: data.domain, records: data.records, provider: data.provider, nullMx: data.nullMx, hasGateway: data.hasGateway, error: data.error };
    case 'check_domain_blocklists':
    case 'check_ip_blocklists':
      return { target: data.target || data.ip, results: data.results.map((r) => ({ list: r.list, status: r.status, code: r.code, meaning: r.meaning, reason: r.reason })) };
    case 'check_reverse_dns':
      return { ip: data.ip, hasPtr: data.hasPtr, ptr: data.ptr, forwardConfirmed: data.forwardConfirmed, error: data.error || data.note };
    case 'check_domain_age':
      return data;
    case 'parse_headers':
      return {
        receiver: data.receiver, sendingIp: data.sendingIp, ips: data.ips,
        authentication: { spf: rules.renderAuth(data.auth.spf), dkim: data.auth.dkim.map(rules.renderAuth), dmarc: rules.renderAuth(data.auth.dmarc), compauth: rules.renderAuth(data.auth.compauth), arc: data.auth.arc },
        microsoft: data.forefront ? { scl: data.forefront.scl, sclMeaning: data.forefront.sclMeaning, sfv: data.forefront.sfv, sfvMeaning: data.forefront.sfvMeaning, cat: data.forefront.cat, catMeaning: data.forefront.catMeaning, srv: data.forefront.srv, ptr: data.forefront.ptr, cip: data.forefront.cip, ipv: data.forefront.ipv, helo: data.forefront.helo } : null,
        bcl: data.bcl, compauth: data.compauth, spamAssassin: data.spamAssassin,
        // The subject, recipient and message body never go to the model.
        listUnsubscribe: data.listUnsubscribe,
        identity: { from: data.identity.from, fromDomain: data.identity.fromDomain, returnPathDomain: data.identity.returnPathDomain, dkimDomains: data.identity.dkimDomains, dkimSignatures: data.identity.dkimSignatures, messageIdDomain: data.identity.messageIdDomain },
        alignment: data.alignment, precedence: data.precedence, xMailer: data.xMailer,
        receivedChain: (data.receivedChain || []).slice(0, 8),
      };
    case 'classify_bounce':
      return data;
    default:
      return data;
  }
}

function brief(f) {
  return { id: f.id, severity: f.severity, title: f.title, evidence: truncate(f.evidence, 400), fix: f.fix ? { kind: f.fix.kind, host: f.fix.host, type: f.fix.type, value: f.fix.value } : null, symptom: f.symptom || undefined };
}

function createToolkit(opts) {
  const { resolver, inputs, emit = () => {}, signal, fetchImpl, now } = opts;
  const domain = normalizeDomain(inputs.domain);
  const evidence = { domain, ip_blocklists: {}, rdns: {} };
  const steps = [];
  let counter = 0;
  const other = []; // results for domains other than the one the user entered

  const ensureDomain = (arg) => {
    const d = normalizeDomain(arg || domain);
    if (!isValidDomain(d)) throw new Error(`"${arg}" is not a valid domain name`);
    return d;
  };
  const ensureIp = (arg) => {
    const ip = String(arg || '').trim();
    if (!isIPv4(ip)) throw new Error(`"${arg}" is not an IPv4 address`);
    if (isPrivateIPv4(ip)) throw new Error(`${ip} is a private or reserved address and cannot be checked`);
    return ip;
  };

  const IMPLS = {
    async check_spf(args) {
      const d = ensureDomain(args.domain);
      const data = await analyzeSpf(resolver, d);
      if (d === domain) evidence.spf = data;
      return { data, d };
    },
    async check_dmarc(args) {
      const d = ensureDomain(args.domain);
      const data = await analyzeDmarc(resolver, d);
      if (d === domain) evidence.dmarc = data;
      return { data, d };
    },
    async check_dkim(args) {
      const d = ensureDomain(args.domain);
      const selector = args.selector ? String(args.selector).trim().toLowerCase() : d === domain ? inputs.selector : null;
      if (selector && !/^[a-z0-9._-]{1,63}$/.test(selector)) throw new Error('selector must be letters, digits, dot, dash or underscore');
      const data = await analyzeDkim(resolver, d, selector);
      if (d === domain) evidence.dkim = data;
      return { data, d };
    },
    async check_mx(args) {
      const d = ensureDomain(args.domain);
      const data = await analyzeMx(resolver, d);
      if (d === domain) evidence.mx = data;
      return { data, d };
    },
    async check_domain_blocklists(args) {
      const d = ensureDomain(args.domain);
      const data = await checkDomainBlocklists(resolver, d);
      if (d === domain) evidence.domain_blocklists = data;
      return { data, d };
    },
    async check_ip_blocklists(args) {
      const ip = ensureIp(args.ip);
      if (Object.keys(evidence.ip_blocklists).length >= MAX_IPS && !evidence.ip_blocklists[ip]) throw new Error(`at most ${MAX_IPS} IPs are checked per run`);
      const data = await checkIpBlocklists(resolver, ip);
      evidence.ip_blocklists[ip] = data;
      return { data };
    },
    async check_reverse_dns(args) {
      const ip = ensureIp(args.ip);
      if (Object.keys(evidence.rdns).length >= MAX_IPS && !evidence.rdns[ip]) throw new Error(`at most ${MAX_IPS} IPs are checked per run`);
      const data = await checkRdns(resolver, ip);
      evidence.rdns[ip] = data;
      return { data };
    },
    async check_domain_age(args) {
      const d = ensureDomain(args.domain);
      const data = await checkDomainAge(d, { fetchImpl, now, signal });
      if (d === domain) evidence.domain_age = data;
      return { data, d };
    },
    async parse_headers() {
      if (!inputs.headers) throw new Error('the user did not paste any headers');
      const data = parseHeaders(inputs.headers);
      evidence.headers = data;
      return { data };
    },
    async classify_bounce() {
      if (!inputs.bounce) throw new Error('the user did not paste a bounce message');
      const data = classifyBounce(inputs.bounce);
      evidence.bounce = data;
      return { data };
    },
  };

  // Which findings did this one tool produce? Compute from a throwaway evidence view.
  function findingsFor(name, data) {
    const view = { ...evidence };
    const map = { check_spf: 'spf', check_dmarc: 'dmarc', check_dkim: 'dkim', check_mx: 'mx', check_domain_blocklists: 'domain_blocklists', check_domain_age: 'domain_age', parse_headers: 'headers', classify_bounce: 'bounce' };
    if (map[name]) {
      const key = map[name];
      view[key] = data;
      const all = rules.analyze(view);
      const mineChecks = { spf: ['spf'], dmarc: ['dmarc'], dkim: ['dkim'], mx: ['mx'], domain_blocklists: ['blocklists'], domain_age: ['age'], headers: ['headers'], bounce: ['bounce'] }[key];
      return all.filter((f) => mineChecks.includes(f.check) && (key !== 'domain_blocklists' || f.id.startsWith('blocklist.domain')));
    }
    if (name === 'check_ip_blocklists') return rules.blocklistFindings(data, 'ip');
    if (name === 'check_reverse_dns') return rules.rdnsFindings(data);
    return [];
  }

  async function call(name, rawArgs, meta = {}) {
    const id = ++counter;
    const args = rawArgs && typeof rawArgs === 'object' ? rawArgs : {};
    const started = Date.now();
    emit({ type: 'step', id, name, args, status: 'running', note: meta.note });
    const step = { id, name, args, summary: '', ms: 0, ok: true };
    let content;
    try {
      if (signal && signal.aborted) throw new Error('the 90 second run limit was reached');
      if (!IMPLS[name]) throw new Error(`unknown tool "${name}"`);
      const { data, d } = await IMPLS[name](args);
      const findings = findingsFor(name, data);
      step.summary = summarize(name, data, findings);
      step.findings = findings.filter((f) => f.severity === 'critical' || f.severity === 'warning').map((f) => ({ id: f.id, severity: f.severity, title: f.title }));
      if (d && d !== domain) {
        other.push({ name, domain: d });
        step.summary += ` [${d}]`;
      }
      content = JSON.stringify({ ok: true, result: compact(name, data), findings: findings.map(brief), note: d && d !== domain ? `This is ${d}, not the domain the user entered, so it is not part of the final report.` : undefined });
    } catch (err) {
      step.ok = false;
      step.summary = `error: ${err.message}`;
      content = JSON.stringify({ ok: false, error: err.message });
    }
    step.ms = Date.now() - started;
    steps.push(step);
    emit({ type: 'step', id, name, args, status: step.ok ? 'done' : 'error', summary: step.summary, ms: step.ms, findings: step.findings });
    return { content: truncate(content, 12000), step };
  }

  return { call, evidence, steps, domain, definitions: () => openAiTools(inputs), hasTool: (n) => !!IMPLS[n] };
}

module.exports = { createToolkit, openAiTools, summarize, compact, DEFINITIONS };
