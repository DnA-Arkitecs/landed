'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { interpretResponse, checkDomainBlocklists, checkIpBlocklists, DOMAIN_LISTS, IP_LISTS } = require('../src/tools/blocklists');
const { checkRdns } = require('../src/tools/rdns');
const { checkDomainAge } = require('../src/tools/domainAge');
const { createResolver, parseTxtData } = require('../src/tools/dns');
const { makeZoneResolver } = require('../src/fixtures/zone-resolver');

const L = (id) => [...DOMAIN_LISTS, ...IP_LISTS].find((l) => l.id === id);

// ---------- block list return codes ----------

test('NXDOMAIN means clean, a listing code means listed', () => {
  assert.equal(interpretResponse(L('dbl.spamhaus.org'), 3, []).status, 'clean');
  const spam = interpretResponse(L('dbl.spamhaus.org'), 0, ['127.0.1.2']);
  assert.equal(spam.status, 'listed');
  assert.match(spam.meaning, /spam domain/);
  assert.match(interpretResponse(L('dbl.spamhaus.org'), 0, ['127.0.1.4']).meaning, /phishing/);
  assert.equal(interpretResponse(L('bl.spamcop.net'), 0, ['127.0.0.2']).status, 'listed');
  assert.equal(interpretResponse(L('b.barracudacentral.org'), 0, ['127.0.0.2']).status, 'listed');
});

test('Spamhaus refusal codes are could_not_read, never clean', () => {
  for (const code of ['127.255.255.252', '127.255.255.254', '127.255.255.255']) {
    for (const id of ['dbl.spamhaus.org', 'zen.spamhaus.org']) {
      const r = interpretResponse(L(id), 0, [code]);
      assert.equal(r.status, 'could_not_read', `${id} ${code}`);
      assert.ok(r.reason && r.reason.includes(code));
    }
  }
  assert.match(interpretResponse(L('dbl.spamhaus.org'), 0, ['127.255.255.254']).reason, /public resolver/);
});

test('URIBL 127.0.0.1 means refused, 127.0.0.2 means listed, white is clean', () => {
  assert.equal(interpretResponse(L('multi.uribl.com'), 0, ['127.0.0.1']).status, 'could_not_read');
  assert.equal(interpretResponse(L('multi.uribl.com'), 0, ['127.0.0.2']).status, 'listed');
  assert.equal(interpretResponse(L('multi.uribl.com'), 0, ['127.0.0.16']).status, 'clean');
});

test('SURBL bits and ZEN PBL', () => {
  const s = interpretResponse(L('multi.surbl.org'), 0, ['127.0.0.80']);
  assert.equal(s.status, 'listed');
  assert.match(s.meaning, /malware/);
  assert.match(s.meaning, /abuse/);
  const pbl = interpretResponse(L('zen.spamhaus.org'), 0, ['127.0.0.10']);
  assert.equal(pbl.status, 'listed');
  assert.equal(pbl.pblOnly, true);
  assert.equal(interpretResponse(L('zen.spamhaus.org'), 0, ['127.0.0.4']).pblOnly, false);
});

test('SERVFAIL, REFUSED and rewritten answers are could_not_read', () => {
  assert.equal(interpretResponse(L('bl.spamcop.net'), 2, []).status, 'could_not_read');
  assert.equal(interpretResponse(L('bl.spamcop.net'), 5, []).status, 'could_not_read');
  assert.equal(interpretResponse(L('bl.spamcop.net'), 0, ['192.0.2.1']).status, 'could_not_read');
});

test('domain lists query the registrable domain', async () => {
  const resolver = makeZoneResolver({
    'A example.co.uk.dbl.spamhaus.org': ['127.0.1.2'],
    'A example.co.uk.multi.surbl.org': { rcode: 2, error: 'timeout' },
  });
  const r = await checkDomainBlocklists(resolver, 'mail.example.co.uk');
  assert.equal(r.target, 'example.co.uk');
  assert.deepEqual(r.listed, ['dbl.spamhaus.org']);
  assert.deepEqual(r.unread, ['multi.surbl.org']);
  assert.deepEqual(r.clean, ['multi.uribl.com']);
});

test('IP lists reverse the octets', async () => {
  const resolver = makeZoneResolver({
    'A 25.113.0.203.bl.spamcop.net': ['127.0.0.2'],
    'A 25.113.0.203.zen.spamhaus.org': ['127.255.255.254'],
  });
  const r = await checkIpBlocklists(resolver, '203.0.113.25');
  assert.deepEqual(r.listed, ['bl.spamcop.net']);
  assert.deepEqual(r.unread, ['zen.spamhaus.org']);
  assert.deepEqual(r.clean, ['b.barracudacentral.org']);
  assert.ok(resolver.calls.includes('A 25.113.0.203.b.barracudacentral.org'));
  const v6 = await checkIpBlocklists(resolver, '2001:db8::1');
  assert.equal(v6.unread.length, 3);
});

// ---------- reverse DNS ----------

test('reverse DNS: confirmed, mismatch, missing, IPv6', async () => {
  const ok = await checkRdns(makeZoneResolver({ 'PTR 25.113.0.203.in-addr.arpa': ['mail.x.com.'], 'A mail.x.com': ['203.0.113.25'] }), '203.0.113.25');
  assert.equal(ok.forwardConfirmed, true);
  assert.deepEqual(ok.ptr, ['mail.x.com']);
  const bad = await checkRdns(makeZoneResolver({ 'PTR 25.113.0.203.in-addr.arpa': ['mail.x.com.'], 'A mail.x.com': ['203.0.113.99'] }), '203.0.113.25');
  assert.equal(bad.hasPtr, true);
  assert.equal(bad.forwardConfirmed, false);
  const none = await checkRdns(makeZoneResolver({}), '203.0.113.25');
  assert.equal(none.hasPtr, false);
  const v6 = await checkRdns(makeZoneResolver({}), '2001:db8::1');
  assert.equal(v6.supported, false);
});

// ---------- domain age ----------

const rdap = (events, status = 200) => async () => ({ ok: status === 200, status, json: async () => ({ events }) });

test('domain age from RDAP', async () => {
  const now = '2026-11-03T00:00:00Z';
  const young = await checkDomainAge('brand.com', { now, fetchImpl: rdap([{ eventAction: 'registration', eventDate: '2026-10-20T00:00:00Z' }]) });
  assert.equal(young.ageDays, 14);
  assert.equal(young.under30, true);
  const mid = await checkDomainAge('brand.com', { now, fetchImpl: rdap([{ eventAction: 'registration', eventDate: '2026-08-20T00:00:00Z' }]) });
  assert.equal(mid.ageDays, 75);
  assert.equal(mid.under30, false);
  assert.equal(mid.under90, true);
  const old = await checkDomainAge('mail.brand.com', { now, fetchImpl: rdap([{ eventAction: 'registration', eventDate: '2015-01-01T00:00:00Z' }]) });
  assert.equal(old.under90, false);
  assert.equal(old.domain, 'brand.com');
});

test('domain age: 404, network error and a missing date are unreadable', async () => {
  assert.equal((await checkDomainAge('x.com', { fetchImpl: rdap([], 404) })).readable, false);
  assert.equal((await checkDomainAge('x.com', { fetchImpl: async () => { throw new Error('offline'); } })).readable, false);
  assert.equal((await checkDomainAge('x.com', { fetchImpl: rdap([{ eventAction: 'last changed', eventDate: '2026-01-01' }]) })).readable, false);
});

// ---------- DNS over HTTPS client ----------

test('TXT chunks are joined and unescaped', () => {
  assert.equal(parseTxtData('"v=spf1 include:a.com" " -all"'), 'v=spf1 include:a.com -all');
  assert.equal(parseTxtData('plain text'), 'plain text');
  assert.equal(parseTxtData('"say \\"hi\\""'), 'say "hi"');
});

const json = (obj) => ({ ok: true, status: 200, json: async () => obj });

test('DoH client normalizes answers and sends the dns-json accept header', async () => {
  const seen = [];
  const fetchImpl = async (url, init) => {
    seen.push({ url, accept: init.headers.accept });
    return json({ Status: 0, Answer: [{ name: 'x.com.', type: 16, TTL: 60, data: '"v=spf1 -all"' }] });
  };
  const r = createResolver({ fetchImpl });
  const a = await r.query('X.com', 'TXT');
  assert.deepEqual(a.answers[0], { name: 'x.com', type: 'TXT', ttl: 60, data: 'v=spf1 -all' });
  assert.match(seen[0].url, /^https:\/\/cloudflare-dns\.com\/dns-query\?name=x\.com&type=TXT$/);
  assert.equal(seen[0].accept, 'application/dns-json');
  await r.query('x.com', 'TXT');
  assert.equal(seen.length, 1, 'second identical query is served from the cache');
  assert.equal(r.stats.cacheHits, 1);
});

test('DoH client falls back to Google when Cloudflare fails', async () => {
  const urls = [];
  const fetchImpl = async (url) => {
    urls.push(url);
    if (url.startsWith('https://cloudflare')) throw new Error('network down');
    return json({ Status: 0, Answer: [{ name: 'x.com.', type: 1, TTL: 5, data: '192.0.2.1' }] });
  };
  const r = createResolver({ fetchImpl });
  const a = await r.query('x.com', 'A');
  assert.equal(a.answers[0].data, '192.0.2.1');
  assert.equal(a.via, 'google');
  assert.match(urls[1], /^https:\/\/dns\.google\/resolve\?name=x\.com&type=A$/);
});

test('DoH client falls back on SERVFAIL and reports a total failure', async () => {
  const servfail = async () => json({ Status: 2 });
  const r = createResolver({ fetchImpl: servfail });
  const a = await r.query('x.com', 'A');
  assert.equal(a.rcode, 2);
  assert.ok(a.error);
  const nx = createResolver({ fetchImpl: async () => json({ Status: 3 }) });
  assert.equal((await nx.query('gone.com', 'A')).rcode, 3);
});

test('DoH client times out', async () => {
  const hang = (url, init) => new Promise((_, reject) => {
    const keep = setTimeout(() => {}, 5000);
    init.signal.addEventListener('abort', () => { clearTimeout(keep); reject(init.signal.reason); }, { once: true });
  });
  const r = createResolver({ fetchImpl: hang, timeoutMs: 30 });
  const t0 = Date.now();
  const a = await r.query('slow.com', 'A');
  assert.equal(a.rcode, 2);
  assert.match(a.error, /timed out/);
  assert.ok(Date.now() - t0 < 2000);
});
