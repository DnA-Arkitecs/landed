'use strict';

const { txt } = require('./dns');
const { normalizeDomain, orgDomain } = require('../util');

function parseDmarcTags(record) {
  const tags = {};
  for (const part of String(record).split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const k = part.slice(0, i).trim().toLowerCase();
    const v = part.slice(i + 1).trim();
    if (k && !(k in tags)) tags[k] = v;
  }
  return tags;
}

const isDmarc = (s) => /^v=DMARC1\s*(;|$)/i.test(String(s).trim());

async function lookup(resolver, host) {
  const r = await txt(resolver, host);
  return { ...r, found: r.records.filter(isDmarc) };
}

async function analyzeDmarc(resolver, domainInput) {
  const domain = normalizeDomain(domainInput);
  const org = orgDomain(domain);
  let host = `_dmarc.${domain}`;
  let source = 'domain';
  let res = await lookup(resolver, host);
  let readable = res.ok;
  let error = res.error;

  if (res.ok && res.found.length === 0 && org !== domain) {
    const orgHost = `_dmarc.${org}`;
    const orgRes = await lookup(resolver, orgHost);
    if (orgRes.ok && orgRes.found.length > 0) {
      res = orgRes;
      host = orgHost;
      source = 'organizational';
    } else if (!orgRes.ok) {
      readable = false;
      error = orgRes.error;
    }
  }

  if (!readable) {
    return { domain, org, found: false, readable: false, error, host, source: null };
  }
  if (res.found.length === 0) {
    return { domain, org, found: false, readable: true, host: `_dmarc.${domain}`, source: null, multiple: false };
  }

  const record = res.found[0];
  const tags = parseDmarcTags(record);
  const pct = tags.pct === undefined ? 100 : Number.parseInt(tags.pct, 10);
  const rua = tags.rua ? tags.rua.split(',').map((s) => s.trim()).filter(Boolean) : [];
  const ruf = tags.ruf ? tags.ruf.split(',').map((s) => s.trim()).filter(Boolean) : [];
  const policy = (tags.p || '').toLowerCase();
  return {
    domain,
    org,
    found: true,
    readable: true,
    host,
    source,
    record,
    multiple: res.found.length > 1,
    tags,
    policy,
    subdomainPolicy: (tags.sp || '').toLowerCase() || null,
    pct: Number.isFinite(pct) ? pct : 100,
    rua,
    ruf,
    hasRua: rua.length > 0,
    adkim: (tags.adkim || 'r').toLowerCase(),
    aspf: (tags.aspf || 'r').toLowerCase(),
    validPolicy: ['none', 'quarantine', 'reject'].includes(policy),
  };
}

module.exports = { analyzeDmarc, parseDmarcTags, isDmarc };
