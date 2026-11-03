'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { analyzeDmarc, parseDmarcTags } = require('../src/tools/dmarc');
const { analyzeDkim, keyInfo, COMMON_SELECTORS } = require('../src/tools/dkim');
const { analyzeMx, detectProvider, parseMxData } = require('../src/tools/mx');
const { orgDomain } = require('../src/util');
const { makeZoneResolver } = require('../src/fixtures/zone-resolver');

// ---------- DMARC ----------

test('DMARC tags are parsed', () => {
  const t = parseDmarcTags('v=DMARC1; p=quarantine; sp=none; pct=50; rua=mailto:a@x.com,mailto:b@x.com; adkim=s');
  assert.equal(t.p, 'quarantine');
  assert.equal(t.sp, 'none');
  assert.equal(t.pct, '50');
  assert.equal(t.adkim, 's');
});

test('DMARC record is read with defaults', async () => {
  const r = await analyzeDmarc(makeZoneResolver({ 'TXT _dmarc.x.com': ['v=DMARC1; p=none'] }), 'x.com');
  assert.equal(r.found, true);
  assert.equal(r.policy, 'none');
  assert.equal(r.pct, 100);
  assert.equal(r.hasRua, false);
  assert.equal(r.adkim, 'r');
  assert.equal(r.source, 'domain');
});

test('DMARC full record: pct, rua, ruf', async () => {
  const rec = 'v=DMARC1; p=quarantine; pct=25; rua=mailto:a@x.com,mailto:b@x.com; ruf=mailto:f@x.com; aspf=s';
  const r = await analyzeDmarc(makeZoneResolver({ 'TXT _dmarc.x.com': [rec] }), 'x.com');
  assert.equal(r.pct, 25);
  assert.deepEqual(r.rua, ['mailto:a@x.com', 'mailto:b@x.com']);
  assert.equal(r.ruf.length, 1);
  assert.equal(r.aspf, 's');
  assert.equal(r.validPolicy, true);
});

test('DMARC falls back to the organizational domain', async () => {
  const zone = { 'TXT _dmarc.example.co.uk': ['v=DMARC1; p=reject; rua=mailto:r@example.co.uk'] };
  const r = await analyzeDmarc(makeZoneResolver(zone), 'mail.example.co.uk');
  assert.equal(r.found, true);
  assert.equal(r.source, 'organizational');
  assert.equal(r.host, '_dmarc.example.co.uk');
  assert.equal(r.org, 'example.co.uk');
});

test('DMARC missing and unreadable are different answers', async () => {
  const missing = await analyzeDmarc(makeZoneResolver({ 'TXT _dmarc.x.com': [] }), 'x.com');
  assert.equal(missing.found, false);
  assert.equal(missing.readable, true);
  const broken = await analyzeDmarc(makeZoneResolver({ 'TXT _dmarc.x.com': { rcode: 2, error: 'boom' } }), 'x.com');
  assert.equal(broken.readable, false);
});

test('organizational domain heuristic', () => {
  assert.equal(orgDomain('mail.example.com'), 'example.com');
  assert.equal(orgDomain('a.b.example.co.uk'), 'example.co.uk');
  assert.equal(orgDomain('example.com'), 'example.com');
  assert.equal(orgDomain('x.example.com.au'), 'example.com.au');
});

// ---------- DKIM ----------

const rsaKey = (bits) => crypto.generateKeyPairSync('rsa', { modulusLength: bits }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

test('DKIM key size is read from the DER public key', () => {
  assert.equal(keyInfo(rsaKey(1024)).bits, 1024);
  assert.equal(keyInfo(rsaKey(2048)).bits, 2048);
  assert.equal(keyInfo('').bits, null);
  const garbage = keyInfo(Buffer.alloc(162, 7).toString('base64'));
  assert.equal(garbage.bits, 1024);
  assert.equal(garbage.estimated, true);
});

test('DKIM probes common selectors and a user selector', async () => {
  const k1024 = rsaKey(1024);
  const k2048 = rsaKey(2048);
  const zone = {
    'TXT google._domainkey.x.com': [`v=DKIM1; k=rsa; p=${k1024}`],
    'TXT custom1._domainkey.x.com': [`v=DKIM1; k=rsa; p=${k2048}`],
    'TXT s2._domainkey.x.com': ['v=DKIM1; k=rsa; p='],
  };
  const resolver = makeZoneResolver(zone);
  const r = await analyzeDkim(resolver, 'x.com', 'custom1');
  assert.equal(r.userSelector, 'custom1');
  assert.equal(r.userSelectorMissing, false);
  assert.equal(r.found.length, 3);
  const by = Object.fromEntries(r.found.map((f) => [f.selector, f]));
  assert.equal(by.google.bits, 1024);
  assert.equal(by.custom1.bits, 2048);
  assert.equal(by.s2.revoked, true);
  assert.ok(COMMON_SELECTORS.every((s) => resolver.calls.includes(`TXT ${s}._domainkey.x.com`)));
  assert.ok(COMMON_SELECTORS.length >= 30);
});

test('DKIM: nothing found, a missing user selector, and test mode', async () => {
  const none = await analyzeDkim(makeZoneResolver({}), 'x.com', 'mine');
  assert.equal(none.found.length, 0);
  assert.equal(none.userSelectorMissing, true);
  const t = await analyzeDkim(makeZoneResolver({ 'TXT k1._domainkey.x.com': [`v=DKIM1; t=y; p=${rsaKey(2048)}`] }), 'x.com');
  assert.equal(t.found[0].testing, true);
});

test('DKIM: a wildcard record is reported once', async () => {
  const zone = {};
  for (const s of COMMON_SELECTORS) zone[`TXT ${s}._domainkey.x.com`] = ['v=DKIM1; p='];
  const r = await analyzeDkim(makeZoneResolver(zone), 'x.com');
  assert.equal(r.found.length, 1);
  assert.equal(r.found[0].wildcard, true);
  assert.equal(r.found[0].revoked, true);
});

test('DKIM: every lookup failing is reported as unreadable', async () => {
  const zone = {};
  for (const s of COMMON_SELECTORS) zone[`TXT ${s}._domainkey.x.com`] = { rcode: 2, error: 'down' };
  const r = await analyzeDkim(makeZoneResolver(zone), 'x.com');
  assert.equal(r.allUnreadable, true);
});

// ---------- MX ----------

test('MX provider detection', () => {
  assert.equal(detectProvider('aspmx.l.google.com').id, 'google');
  assert.equal(detectProvider('alt2.aspmx.l.google.com').id, 'google');
  assert.equal(detectProvider('contoso-com.mail.protection.outlook.com').id, 'microsoft365');
  assert.equal(detectProvider('mx1.us-east.pphosted.com').id, 'proofpoint');
  assert.equal(detectProvider('us-smtp-inbound-1.mimecast.com').id, 'mimecast');
  assert.equal(detectProvider('x.ess.barracudanetworks.com').id, 'barracuda');
  assert.equal(detectProvider('mx.zoho.com').id, 'zoho');
  assert.equal(detectProvider('mail.selfhosted.example'), null);
  assert.deepEqual(parseMxData('10 mail.x.com.'), { pref: 10, host: 'mail.x.com' });
});

test('MX: Microsoft 365, gateways, null MX and none', async () => {
  const m365 = await analyzeMx(makeZoneResolver({ 'MX x.com': ['0 x-com.mail.protection.outlook.com.'] }), 'x.com');
  assert.equal(m365.provider, 'Microsoft 365');
  assert.equal(m365.hasGateway, false);
  const pp = await analyzeMx(makeZoneResolver({ 'MX x.com': ['10 mx1.pphosted.com.', '20 mx2.pphosted.com.'] }), 'x.com');
  assert.equal(pp.provider, 'Proofpoint');
  assert.equal(pp.hasGateway, true);
  assert.equal(pp.records.length, 2);
  const nul = await analyzeMx(makeZoneResolver({ 'MX x.com': ['0 .'] }), 'x.com');
  assert.equal(nul.nullMx, true);
  assert.equal(nul.found, false);
  const none = await analyzeMx(makeZoneResolver({ 'MX x.com': [] }), 'x.com');
  assert.equal(none.found, false);
  assert.equal(none.nullMx, false);
  const self = await analyzeMx(makeZoneResolver({ 'MX x.com': ['10 mail.x.com.'] }), 'x.com');
  assert.equal(self.provider, 'Other / self-hosted');
});
