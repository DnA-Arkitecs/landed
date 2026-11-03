'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { parseHeaders, parseHeaderBlock, parseAuthResults, explainScl, explainBcl, explainCompauth } = require('../src/tools/headers');
const { classifyBounce } = require('../src/tools/bounce');

const sample = (f) => fs.readFileSync(path.join(__dirname, '..', 'samples', f), 'utf8');

// ---------- headers ----------

test('header parser unfolds continuation lines and stops at the blank line', () => {
  const h = parseHeaderBlock('Subject: one\r\n two\r\nX-A: b\r\n\r\nBody: not a header\r\n');
  assert.deepEqual(h.map((x) => x.name), ['Subject', 'X-A']);
  assert.equal(h[0].value, 'one two');
});

test('Authentication-Results with comments, with and without an authserv-id', () => {
  const ms = parseAuthResults('spf=softfail (sender IP is 203.0.113.25) smtp.mailfrom=x.com; dkim=none (message not signed) header.d=none;compauth=fail reason=601');
  assert.equal(ms.authserv, null);
  assert.equal(ms.results.length, 3);
  assert.equal(ms.results[0].props['smtp.mailfrom'], 'x.com');
  assert.equal(ms.results[2].props.reason, '601');
  const g = parseAuthResults('mx.google.com; dkim=pass header.i=@x.com header.s=s1; dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=x.com');
  assert.equal(g.authserv, 'mx.google.com');
  assert.equal(g.results[1].comment, 'p=NONE sp=NONE dis=NONE');
});

test('Microsoft 365 sample: SCL 6, SFV SPM, CAT SPM, compauth fail 601, SPF softfail', () => {
  const h = parseHeaders(sample('headers-microsoft-junk.txt'));
  assert.equal(h.receiver, 'Microsoft 365 / Outlook');
  assert.equal(h.forefront.scl, 6);
  assert.match(h.forefront.sclMeaning, /spam/);
  assert.equal(h.forefront.sfv, 'SPM');
  assert.equal(h.forefront.cat, 'SPM');
  assert.equal(h.forefront.cip, '203.0.113.25');
  assert.equal(h.forefront.ptr, '');
  assert.equal(h.forefront.ipv, 'NLI');
  assert.equal(h.compauth.result, 'fail');
  assert.equal(h.compauth.reason, '601');
  assert.equal(h.auth.spf.result, 'softfail');
  assert.equal(h.auth.dkim[0].result, 'none');
  assert.equal(h.auth.dmarc.result, 'none');
  assert.equal(h.exchangeScl.value, 6);
  assert.equal(h.bcl.value, 0);
  assert.equal(h.listUnsubscribe.present, false);
  assert.equal(h.identity.fromDomain, 'brightloopmail.example');
  assert.equal(h.identity.returnPathDomain, 'brightloopmail.example');
  assert.equal(h.sendingIp, '203.0.113.25');
  assert.equal(h.ips.origin, '203.0.113.25');
  assert.equal(h.alignment.spfAligned, true);
  assert.equal(h.alignment.dmarcWouldPass, false);
});

test('Gmail sample: DMARC fail with aligned-looking SPF pass for another domain', () => {
  const h = parseHeaders(sample('headers-gmail-dmarc-fail.txt'));
  assert.equal(h.receiver, 'Gmail / Google Workspace');
  assert.equal(h.auth.spf.result, 'pass');
  assert.equal(h.auth.dkim[0].result, 'pass');
  assert.equal(h.auth.dmarc.result, 'fail');
  assert.equal(h.identity.fromDomain, 'pinecrestoutreach.example');
  assert.equal(h.identity.returnPathDomain, 'bounces.mailhost-a.example');
  assert.deepEqual(h.identity.dkimDomains, ['mailhost-a.example']);
  assert.equal(h.alignment.spfAligned, false);
  assert.equal(h.alignment.dkimAlignedPass, false);
  assert.equal(h.alignment.dmarcWouldPass, false);
  assert.equal(h.alignment.messageIdMismatch, true);
  assert.equal(h.listUnsubscribe.present, true);
  assert.equal(h.listUnsubscribe.oneClick, false);
  assert.equal(h.precedence, 'bulk');
  assert.equal(h.sendingIp, '198.51.100.44');
  assert.ok(h.auth.arc.length >= 1);
});

test('one-click unsubscribe needs an https address and the post header', () => {
  const ok = parseHeaders('List-Unsubscribe: <https://x.com/u?id=1>, <mailto:u@x.com>\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\nFrom: a@x.com\n');
  assert.equal(ok.listUnsubscribe.oneClick, true);
  const mailtoOnly = parseHeaders('List-Unsubscribe: <mailto:u@x.com>\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\nFrom: a@x.com\n');
  assert.equal(mailtoOnly.listUnsubscribe.oneClick, false);
});

test('SpamAssassin style headers', () => {
  const h = parseHeaders('X-Spam-Status: Yes, score=7.2 required=5.0 tests=HTML_MESSAGE,MISSING_MID,URIBL_BLACK autolearn=no\nFrom: a@x.com\n');
  assert.equal(h.spamAssassin.spam, true);
  assert.equal(h.spamAssassin.score, 7.2);
  assert.equal(h.spamAssassin.required, 5);
  assert.deepEqual(h.spamAssassin.tests, ['HTML_MESSAGE', 'MISSING_MID', 'URIBL_BLACK']);
});

test('meaning tables', () => {
  assert.match(explainScl(9), /high confidence/);
  assert.match(explainScl(1), /not spam/);
  assert.match(explainBcl(8), /high number of complaints/);
  assert.match(explainCompauth('601'), /implicit/);
  assert.match(explainCompauth('000'), /explicit/);
});

test('text that is not headers yields no headers', () => {
  assert.equal(parseHeaders('hello there, this is not a header block').parsed, false);
  assert.equal(parseHeaders('').parsed, false);
});

// ---------- bounce ----------

test('sample bounce: Gmail 5.7.1 unsolicited is our reputation', () => {
  const b = classifyBounce(sample('bounce-5.7.1.txt'));
  assert.equal(b.found, true);
  assert.equal(b.category, 'our_reputation');
  assert.equal(b.side, 'sender');
  assert.equal(b.provider, 'Google');
  assert.equal(b.ruleId, 'g-unsolicited');
  assert.ok(b.enhancedCodes.includes('5.7.1'));
  assert.ok(b.smtpCodes.includes('550'));
  assert.equal(b.permanent, true);
  assert.deepEqual(b.sendingIps, ['198.51.100.77']);
});

test('bounce classes', () => {
  const c = (t) => classifyBounce(t);
  assert.equal(c('550 5.7.708 Service unavailable. Access denied, traffic not accepted from this IP [198.51.100.4]').category, 'our_reputation');
  assert.equal(c('550 5.7.750 Service unavailable. Client blocked from sending from unregistered domains').category, 'our_reputation');
  assert.equal(c('550 5.7.129 Your message was rejected by the recipient\'s mail flow policy').category, 'recipient_policy');
  assert.equal(c('550 5.1.1 The email account that you tried to reach does not exist').category, 'bad_address');
  assert.equal(c('550 5.7.26 This mail is unauthenticated, which isn\'t accepted according to the sender\'s DMARC policy').category, 'our_authentication');
  assert.equal(c('550 5.7.25 The IP address sending this message does not have a PTR record').category, 'our_authentication');
  assert.equal(c('421 4.7.28 Gmail has detected an unusual rate of unsolicited mail originating from your SPF domain').category, 'temporary');
  assert.equal(c('451 4.7.1 Greylisted, please try again later').category, 'temporary');
  assert.equal(c('554 5.7.1 Service unavailable; Client host [198.51.100.9] blocked using zen.spamhaus.org').category, 'our_reputation');
  assert.equal(c('554 5.7.1 Relay access denied').category, 'recipient_policy');
});

test('bounce names the block list and the sending IP', () => {
  const b = classifyBounce('554 5.7.1 Service unavailable; Client host [198.51.100.9] blocked using zen.spamhaus.org');
  assert.deepEqual(b.blocklistsNamed, ['zen.spamhaus.org']);
  assert.deepEqual(b.sendingIps, ['198.51.100.9']);
});

test('empty or unrecognised bounce text', () => {
  assert.equal(classifyBounce('').found, false);
  const u = classifyBounce('Something odd happened.');
  assert.equal(u.category, 'unknown');
  assert.match(u.advice, /Paste the full bounce/);
});
