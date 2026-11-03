'use strict';

const crypto = require('node:crypto');
const { txt } = require('./dns');
const { normalizeDomain, mapLimit, uniq } = require('../util');

const COMMON_SELECTORS = [
  'google', 'selector1', 'selector2', 'k1', 'k2', 'k3', 's1', 's2', 'default', 'dkim', 'mail', 'smtp',
  'mandrill', 'mxvault', 'zoho', 'sig1', 'everlytickey1', 'everlytickey2', 'pm', 'hs1', 'hs2',
  'fm1', 'fm2', 'fm3', 'smtpapi', 'sendgrid', 'mailjet', 'amazonses', 'protonmail', 'protonmail2', 'protonmail3',
];

function parseTags(record) {
  const tags = {};
  for (const part of String(record).split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const k = part.slice(0, i).trim().toLowerCase();
    if (k && !(k in tags)) tags[k] = part.slice(i + 1).replace(/\s+/g, '').trim();
  }
  return tags;
}

// Read the RSA modulus size out of the base64 DER public key in p=.
function keyInfo(p, keyType = 'rsa') {
  const clean = String(p || '').replace(/\s+/g, '');
  if (!clean) return { bits: null, estimated: false };
  if (keyType === 'ed25519') return { bits: 256, estimated: false, type: 'ed25519' };
  try {
    const der = Buffer.from(clean, 'base64');
    const key = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
    const bits = key.asymmetricKeyDetails && key.asymmetricKeyDetails.modulusLength;
    if (bits) return { bits, estimated: false, type: 'rsa' };
  } catch (_) {
    // fall through to the length estimate
  }
  try {
    const bytes = Buffer.from(clean, 'base64').length;
    if (bytes === 0) return { bits: null, estimated: false };
    const bits = bytes <= 170 ? 1024 : bytes <= 300 ? 2048 : bytes <= 560 ? 4096 : 8192;
    return { bits, estimated: true, type: 'rsa' };
  } catch (_) {
    return { bits: null, estimated: false };
  }
}

function describeRecord(selector, host, rec, cname) {
  const tags = parseTags(rec);
  const revoked = 'p' in tags && tags.p === '';
  const type = (tags.k || 'rsa').toLowerCase();
  const info = revoked ? { bits: null, estimated: false } : keyInfo(tags.p, type);
  return {
    selector,
    host,
    record: rec.length > 400 ? rec.slice(0, 400) + '...' : rec,
    keyType: type,
    bits: info.bits,
    bitsEstimated: !!info.estimated,
    revoked,
    testing: /(^|:)y(:|$)/.test(tags.t || '') ,
    cname: cname || null,
  };
}

async function probeSelector(resolver, domain, selector) {
  const host = `${selector}._domainkey.${domain}`;
  const r = await txt(resolver, host);
  if (!r.ok) return { selector, host, error: r.error || `rcode ${r.rcode}` };
  const rec = r.records.find((x) => /(^|;)\s*(v=DKIM1|p=)/i.test(x));
  if (!rec) return { selector, host, none: true };
  return describeRecord(selector, host, rec, r.cname);
}

async function analyzeDkim(resolver, domainInput, extraSelector) {
  const domain = normalizeDomain(domainInput);
  const extra = extraSelector ? String(extraSelector).trim().toLowerCase() : null;
  const selectors = uniq([...(extra ? [extra] : []), ...COMMON_SELECTORS]);
  const probes = await mapLimit(selectors, 8, (s) => probeSelector(resolver, domain, s));
  let found = probes.filter((p) => p.record);
  const failed = probes.filter((p) => p.error);
  const userSelectorMissing = extra ? !found.some((f) => f.selector === extra) : false;

  // A wildcard (*._domainkey) answers every selector with the same record. Report it once.
  const groups = new Map();
  for (const f of found) groups.set(f.record, (groups.get(f.record) || []).concat(f));
  const wild = [...groups.values()].find((g) => g.length >= 4);
  let wildcard = null;
  if (wild) {
    wildcard = { ...wild[0], selector: '*', host: `*._domainkey.${domain}`, wildcard: true, matchedSelectors: wild.length };
    found = [wildcard, ...found.filter((f) => !wild.includes(f))];
  }
  return {
    domain,
    selectorsChecked: selectors.length,
    userSelector: extra,
    userSelectorMissing: userSelectorMissing && !wildcard,
    wildcard: !!wildcard,
    found,
    unreadable: failed.length,
    allUnreadable: failed.length === probes.length,
    sampleError: failed.length ? failed[0].error : null,
  };
}

module.exports = { analyzeDkim, keyInfo, parseTags, COMMON_SELECTORS };
