'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const rules = require('../src/rules');
const { diagnose, recheck } = require('../src/agent');
const { analyzeSpf } = require('../src/tools/spf');
const { analyzeDmarc } = require('../src/tools/dmarc');
const { sampleEnv } = require('../src/fixtures/samples');
const { makeZoneResolver } = require('../src/fixtures/zone-resolver');

const sample = (f) => fs.readFileSync(path.join(__dirname, '..', 'samples', f), 'utf8');
const NO_LLM = { apiKey: '', provider: 'Meta Model API', model: 'x' };

async function runSample(domain, inputs = {}) {
  const env = sampleEnv(domain);
  return diagnose({ inputs: { domain, ...inputs }, resolver: env.resolver, fetchImpl: env.fetchImpl, llmConfig: NO_LLM });
}
const ids = (r) => r.findings.map((f) => f.id);
const find = (r, id) => r.findings.find((f) => f.id === id);

test('Microsoft sample: causes, symptoms, exact fixes and an honest unread list', async () => {
  const r = await runSample('brightloopmail.example', { headers: sample('headers-microsoft-junk.txt') });
  for (const id of ['hdr.scl', 'hdr.compauth', 'hdr.spf', 'hdr.sfv', 'hdr.cat', 'spf.ip_not_authorized', 'rdns.missing', 'age.under30', 'blocklist.ip.bl.spamcop.net', 'dkim.none_found', 'dmarc.p_none', 'hdr.no_unsubscribe']) {
    assert.ok(ids(r).includes(id), `missing ${id}`);
  }
  assert.equal(r.mode, 'rules-only');
  assert.equal(r.confidence, 'high');
  assert.match(r.verdict, /^Microsoft 365 marked this message as spam \(SCL 6\)/);
  // copy-paste fixes
  assert.equal(find(r, 'spf.ip_not_authorized').fix.value, 'v=spf1 include:spf.protection.outlook.com ip4:203.0.113.25 ~all');
  assert.equal(find(r, 'dmarc.p_none').fix.value, 'v=DMARC1; p=quarantine; rua=mailto:dmarc@brightloopmail.example; pct=100');
  assert.equal(find(r, 'dmarc.p_none').fix.host, '_dmarc.brightloopmail.example');
  assert.equal(find(r, 'dmarc.p_none').fix.type, 'TXT');
  // symptoms are shown but never in the fix order
  assert.ok(find(r, 'hdr.scl').symptom);
  assert.ok(!r.fix_order.includes('hdr.scl'));
  assert.ok(r.fix_order.includes('spf.ip_not_authorized'));
  // block lists that refuse public resolvers are unread, never clean
  const unread = r.could_not_read.join('\n');
  assert.match(unread, /Spamhaus DBL.*public resolver/);
  assert.match(unread, /URIBL.*127\.0\.0\.1/);
  assert.match(unread, /Spamhaus ZEN.*public resolver/);
  const clean = find(r, 'blocklist.domain.clean');
  assert.ok(!/Spamhaus|URIBL/.test(clean.title + clean.evidence));
  assert.ok(find(r, 'blocklist.domain.unread'));
  assert.deepEqual(r.recheck.slice().sort(), ['age', 'blocklists', 'dkim', 'dmarc', 'rdns', 'spf']);
  assert.equal(r.context.ip, '203.0.113.25');
  assert.equal(r.context.domain, 'brightloopmail.example');
});

test('Gmail sample: unaligned SPF and DKIM make DMARC fail', async () => {
  const r = await runSample('pinecrestoutreach.example', { headers: sample('headers-gmail-dmarc-fail.txt') });
  assert.match(r.verdict, /^Gmail reported DMARC fail/);
  assert.equal(find(r, 'hdr.alignment').severity, 'critical');
  assert.equal(find(r, 'spf.too_many_lookups').severity, 'critical');
  assert.match(find(r, 'spf.too_many_lookups').title, /12 DNS lookups/);
  assert.equal(find(r, 'dkim.weak_key.google').severity, 'warning');
  assert.ok(ids(r).includes('hdr.no_oneclick'));
  assert.equal(find(r, 'dmarc.p_none').fix.value, 'v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@pinecrestoutreach.example; pct=100');
  assert.equal(find(r, 'rdns.ok').severity, 'pass');
  // the alignment problem comes before the lookup limit
  assert.ok(r.fix_order.indexOf('hdr.alignment') < r.fix_order.indexOf('spf.too_many_lookups'));
});

test('bounce sample: the bounce is the lead, DNS facts back it up', async () => {
  const r = await runSample('lanternpath.example', { bounce: sample('bounce-5.7.1.txt') });
  assert.match(r.verdict, /^Google rejected the message\./);
  assert.ok(ids(r).includes('bounce.our_reputation'));
  assert.equal(find(r, 'dmarc.missing').fix.value, 'v=DMARC1; p=none; rua=mailto:dmarc@lanternpath.example; pct=100');
  assert.ok(ids(r).includes('age.under30'));
  assert.ok(ids(r).includes('rdns.mismatch'));
  assert.equal(find(r, 'spf.ok').severity, 'pass');
  assert.equal(find(r, 'dkim.ok').severity, 'pass');
});

const spfOf = async (zone, domain = 'x.com') => analyzeSpf(makeZoneResolver(zone), domain);

test('SPF rules: missing record uses the mail provider include, +all and ?all get fixes', async () => {
  const mx = { providers: [{ id: 'google' }] };
  const missing = rules.spfFindings(await spfOf({ 'TXT x.com': [] }), { mx });
  assert.equal(missing[0].id, 'spf.missing');
  assert.equal(missing[0].fix.value, 'v=spf1 include:_spf.google.com ~all');
  const plus = rules.spfFindings(await spfOf({ 'TXT x.com': ['v=spf1 include:a.com +all'], 'TXT a.com': ['v=spf1 -all'] }), {});
  assert.equal(plus.find((f) => f.id === 'spf.plus_all').fix.value, 'v=spf1 include:a.com ~all');
  const neutral = rules.spfFindings(await spfOf({ 'TXT x.com': ['v=spf1 ip4:192.0.2.1 ?all'] }), {});
  assert.equal(neutral.find((f) => f.id === 'spf.neutral_all').fix.value, 'v=spf1 ip4:192.0.2.1 ~all');
  const gone = rules.spfFindings(await spfOf({}, 'gone.com'), {});
  assert.equal(gone[0].id, 'dns.nxdomain');
  const ok = rules.spfFindings(await spfOf({ 'TXT x.com': ['v=spf1 ip4:192.0.2.1 -all'] }), {});
  assert.equal(ok[0].id, 'spf.ok');
});

test('SPF rules: two records merge into one, an include that fails is critical', async () => {
  const merged = rules.mergeSpfRecords(['v=spf1 include:a.com ip4:192.0.2.1 -all', 'v=spf1 include:b.com include:a.com ~all']);
  assert.equal(merged, 'v=spf1 include:a.com ip4:192.0.2.1 include:b.com -all');
  const f = rules.spfFindings(await spfOf({ 'TXT x.com': ['v=spf1 include:gone.com -all'] }), {});
  assert.equal(f.find((x) => x.id === 'spf.broken_include').severity, 'critical');
});

test('DMARC rules: staging from none, pct, missing report address, tag preservation', async () => {
  const d = await analyzeDmarc(makeZoneResolver({ 'TXT _dmarc.x.com': ['v=DMARC1; p=none; pct=50; adkim=s; ruf=mailto:f@x.com'] }), 'x.com');
  const f = rules.dmarcFindings(d, {});
  assert.deepEqual(f.map((x) => x.id).sort(), ['dmarc.no_rua', 'dmarc.p_none', 'dmarc.pct', 'dmarc.strict_alignment']);
  assert.equal(rules.buildDmarc('x.com', d, 'quarantine'), 'v=DMARC1; p=quarantine; rua=mailto:dmarc@x.com; ruf=mailto:f@x.com; adkim=s; pct=100');
  const good = await analyzeDmarc(makeZoneResolver({ 'TXT _dmarc.x.com': ['v=DMARC1; p=reject; rua=mailto:r@x.com'] }), 'x.com');
  assert.equal(rules.dmarcFindings(good, {})[0].id, 'dmarc.ok');
});

test('block list rules: refused lists never produce a pass', () => {
  const bl = {
    target: 'x.com',
    results: [
      { list: 'dbl.spamhaus.org', name: 'Spamhaus DBL', target: 'x.com', status: 'could_not_read', reason: 'refused (127.255.255.254)' },
      { list: 'multi.surbl.org', name: 'SURBL', target: 'x.com', status: 'could_not_read', reason: 'timeout' },
      { list: 'multi.uribl.com', name: 'URIBL', target: 'x.com', status: 'could_not_read', reason: 'refused' },
    ],
  };
  const f = rules.blocklistFindings(bl, 'domain');
  assert.equal(f.length, 1);
  assert.equal(f[0].severity, 'info');
  assert.ok(!f.some((x) => x.severity === 'pass'));
  const listed = rules.blocklistFindings({ target: 'x.com', results: [{ list: 'dbl.spamhaus.org', name: 'Spamhaus DBL', status: 'listed', code: '127.0.1.2', meaning: 'Spamhaus DBL: spam domain' }] }, 'domain');
  assert.equal(listed[0].severity, 'critical');
  assert.match(listed[0].evidence, /x\.com\.dbl\.spamhaus\.org -> 127\.0\.1\.2/);
});

test('evaluateChecks reports pass, fail and unread per check', () => {
  const failing = { domain: 'x.com', spf: { domain: 'x.com', found: false, readable: true, domainExists: true, records: [] }, ip_blocklists: {}, rdns: {} };
  const bad = rules.evaluateChecks(failing, ['spf', 'dmarc']);
  assert.equal(bad.spf.status, 'fail');
  assert.deepEqual(bad.spf.failing, ['spf.missing']);
  assert.equal(bad.dmarc.status, 'unread', 'a check with no evidence is not a pass');
  const good = rules.evaluateChecks({ domain: 'x.com', ip_blocklists: {}, rdns: {}, spf: { domain: 'x.com', found: true, readable: true, records: ['v=spf1 -all'], record: 'v=spf1 -all', all: { qualifier: '-', raw: '-all' }, lookups: 0, includes: [], errors: [], ip4: [] } }, ['spf']);
  assert.equal(good.spf.pass, true);
});

test('recheck runs only the named checks and reports what now passes', async () => {
  const zone = {
    'TXT x.example': ['v=spf1 ip4:192.0.2.1 -all'],
    'TXT _dmarc.x.example': ['v=DMARC1; p=quarantine; rua=mailto:r@x.example'],
    'MX x.example': [],
  };
  const resolver = makeZoneResolver(zone);
  const out = await recheck({ domain: 'x.example', checks: ['spf', 'dmarc'], resolver });
  assert.equal(out.results.spf.status, 'pass');
  assert.equal(out.results.dmarc.status, 'pass');
  assert.equal(out.steps.length, 2);
  assert.ok(!resolver.calls.some((c) => c.startsWith('MX')), 'checks that were not named do not run');
});

test('recheck judges SPF against the sending IP', async () => {
  const resolver = makeZoneResolver({ 'TXT x.example': ['v=spf1 ip4:192.0.2.1 -all'] });
  const notListed = await recheck({ domain: 'x.example', checks: ['spf'], ip: '203.0.113.9', resolver });
  assert.equal(notListed.results.spf.status, 'fail');
  assert.deepEqual(notListed.results.spf.failing, ['spf.ip_not_authorized']);
  const listed = await recheck({ domain: 'x.example', checks: ['spf'], ip: '192.0.2.1', resolver });
  assert.equal(listed.results.spf.status, 'pass');
});

test('no text a user will read contains an em dash', async () => {
  const outputs = [];
  for (const [domain, inputs] of [
    ['brightloopmail.example', { headers: sample('headers-microsoft-junk.txt') }],
    ['pinecrestoutreach.example', { headers: sample('headers-gmail-dmarc-fail.txt') }],
    ['lanternpath.example', { bounce: sample('bounce-5.7.1.txt') }],
  ]) outputs.push(JSON.stringify(await runSample(domain, inputs)));
  assert.ok(!/[\u2014\u2013]/.test(outputs.join('')));
});
