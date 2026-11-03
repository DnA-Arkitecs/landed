'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { analyzeSpf, parseSpf, authorizesIp, inCidr } = require('../src/tools/spf');
const { makeZoneResolver } = require('../src/fixtures/zone-resolver');

test('parseSpf reads qualifiers, mechanisms and modifiers', () => {
  const terms = parseSpf('v=spf1 +mx a:mail.x.com/24 ip4:192.0.2.0/24 include:_spf.y.com redirect=z.com ~all');
  assert.equal(terms[0].name, 'mx');
  assert.equal(terms[1].value, 'mail.x.com');
  assert.equal(terms[2].value, '192.0.2.0/24');
  assert.equal(terms[3].name, 'include');
  assert.equal(terms[4].kind, 'modifier');
  assert.equal(terms[5].qualifier, '~');
});

test('no SPF record, and a domain that does not exist', async () => {
  const r1 = await analyzeSpf(makeZoneResolver({ 'TXT x.com': ['hello world'] }), 'x.com');
  assert.equal(r1.found, false);
  assert.equal(r1.domainExists, true);
  const r2 = await analyzeSpf(makeZoneResolver({}), 'gone.com');
  assert.equal(r2.found, false);
  assert.equal(r2.domainExists, false);
});

test('a DNS failure is reported as unreadable, not as missing', async () => {
  const r = await analyzeSpf(makeZoneResolver({ 'TXT x.com': { rcode: 2, error: 'timed out' } }), 'x.com');
  assert.equal(r.readable, false);
  assert.match(r.error, /timed out/);
});

test('two SPF records are flagged', async () => {
  const r = await analyzeSpf(makeZoneResolver({ 'TXT x.com': ['v=spf1 -all', 'v=spf1 include:a.com ~all'] }), 'x.com');
  assert.equal(r.multiple, true);
  assert.equal(r.records.length, 2);
});

const NESTED = {
  'TXT x.com': ['v=spf1 include:a.com include:b.com mx -all'],
  'TXT a.com': ['v=spf1 include:c.com ip4:192.0.2.0/24 -all'],
  'TXT b.com': ['v=spf1 a ~all'],
  'TXT c.com': ['v=spf1 ip4:198.51.100.0/24 -all'],
  'MX x.com': ['10 mail.x.com.'],
  'A b.com': ['203.0.113.5'],
};

test('include expansion counts every lookup mechanism in the tree', async () => {
  const r = await analyzeSpf(makeZoneResolver(NESTED), 'x.com');
  assert.equal(r.lookups, 5); // include a, include c, include b, a, mx
  assert.equal(r.voidLookups, 0);
  assert.equal(r.overLimit, false);
  assert.deepEqual(r.includes.map((i) => [i.domain, i.cost]), [['a.com', 2], ['b.com', 2]]);
  assert.equal(r.all.raw, '-all');
});

test('more than 10 lookups is over the limit', async () => {
  const zone = { 'TXT x.com': [`v=spf1 ${Array.from({ length: 11 }, (_, i) => `include:i${i}.com`).join(' ')} -all`] };
  for (let i = 0; i < 11; i++) zone[`TXT i${i}.com`] = ['v=spf1 -all'];
  const r = await analyzeSpf(makeZoneResolver(zone), 'x.com');
  assert.equal(r.lookups, 11);
  assert.equal(r.overLimit, true);
});

test('exactly 10 lookups is allowed', async () => {
  const zone = { 'TXT x.com': [`v=spf1 ${Array.from({ length: 10 }, (_, i) => `include:i${i}.com`).join(' ')} -all`] };
  for (let i = 0; i < 10; i++) zone[`TXT i${i}.com`] = ['v=spf1 -all'];
  const r = await analyzeSpf(makeZoneResolver(zone), 'x.com');
  assert.equal(r.lookups, 10);
  assert.equal(r.overLimit, false);
});

test('void lookups are counted and flagged above 2', async () => {
  const zone = {
    'TXT x.com': ['v=spf1 include:gone.com include:empty.com a:nothing.com -all'],
    'TXT empty.com': ['not spf'],
    'A nothing.com': [],
  };
  const r = await analyzeSpf(makeZoneResolver(zone), 'x.com');
  assert.equal(r.voidLookups, 3);
  assert.equal(r.voidOver, true);
  assert.ok(r.errors.some((e) => /does not exist/.test(e)));
  assert.ok(r.errors.some((e) => /no SPF record/.test(e)));
});

test('all qualifiers are read, including one inherited through redirect', async () => {
  const q = async (rec) => (await analyzeSpf(makeZoneResolver({ 'TXT x.com': [rec] }), 'x.com')).all;
  assert.equal((await q('v=spf1 +all')).qualifier, '+');
  assert.equal((await q('v=spf1 ?all')).qualifier, '?');
  assert.equal((await q('v=spf1 ~all')).qualifier, '~');
  assert.equal((await q('v=spf1 -all')).qualifier, '-');
  const r = await analyzeSpf(makeZoneResolver({ 'TXT x.com': ['v=spf1 redirect=y.com'], 'TXT y.com': ['v=spf1 ip4:192.0.2.1 -all'] }), 'x.com');
  assert.equal(r.redirect, 'y.com');
  assert.equal(r.lookups, 1);
  assert.equal(r.all.qualifier, '-');
});

test('an include loop is reported and does not hang', async () => {
  const r = await analyzeSpf(makeZoneResolver({ 'TXT l.com': ['v=spf1 include:l.com -all'] }), 'l.com');
  assert.ok(r.errors.some((e) => /loop/.test(e)));
  assert.ok(r.lookups <= 2);
});

test('authorizesIp reads ip4 ranges through includes', async () => {
  const r = await analyzeSpf(makeZoneResolver(NESTED), 'x.com');
  assert.equal(inCidr('192.0.2.77', '192.0.2.0/24'), true);
  assert.equal(inCidr('192.0.3.1', '192.0.2.0/24'), false);
  assert.equal(authorizesIp(r, '198.51.100.9'), 'pass');
  // a and mx mechanisms are not resolved, so an IP outside the ip4 ranges is "unknown", not "no"
  assert.equal(authorizesIp(r, '203.0.113.99'), 'unknown');
  const plain = await analyzeSpf(makeZoneResolver({ 'TXT p.com': ['v=spf1 ip4:192.0.2.1 -all'] }), 'p.com');
  assert.equal(authorizesIp(plain, '203.0.113.99'), 'not_listed');
});
