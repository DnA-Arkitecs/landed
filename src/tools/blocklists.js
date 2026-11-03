'use strict';

const { normalizeDomain, isIPv4, reverseIPv4, orgDomain, mapLimit } = require('../util');

// Status per list: listed | clean | could_not_read.
// A list that refuses a public resolver must never be reported as clean.

const DOMAIN_LISTS = [
  { id: 'dbl.spamhaus.org', name: 'Spamhaus DBL', zone: 'dbl.spamhaus.org', kind: 'domain' },
  { id: 'multi.surbl.org', name: 'SURBL', zone: 'multi.surbl.org', kind: 'domain' },
  { id: 'multi.uribl.com', name: 'URIBL', zone: 'multi.uribl.com', kind: 'domain' },
];

const IP_LISTS = [
  { id: 'zen.spamhaus.org', name: 'Spamhaus ZEN', zone: 'zen.spamhaus.org', kind: 'ip' },
  { id: 'b.barracudacentral.org', name: 'Barracuda BRBL', zone: 'b.barracudacentral.org', kind: 'ip' },
  { id: 'bl.spamcop.net', name: 'SpamCop', zone: 'bl.spamcop.net', kind: 'ip' },
];

const SPAMHAUS_REFUSED = {
  '127.255.255.252': 'Spamhaus reported a typo in the query name',
  '127.255.255.254': 'Spamhaus refused the query because it came from a public resolver',
  '127.255.255.255': 'Spamhaus refused the query because of too many queries from this resolver',
};

const DBL_CODES = {
  '127.0.1.2': 'spam domain',
  '127.0.1.4': 'phishing domain',
  '127.0.1.5': 'malware domain',
  '127.0.1.6': 'botnet command and control domain',
  '127.0.1.102': 'abused legitimate site (spam)',
  '127.0.1.103': 'abused spammed redirector domain',
  '127.0.1.104': 'abused legitimate site (phishing)',
  '127.0.1.105': 'abused legitimate site (malware)',
  '127.0.1.106': 'abused legitimate site (botnet command and control)',
};

const ZEN_CODES = {
  '127.0.0.2': { list: 'SBL', meaning: 'Spamhaus SBL: IP address controlled by a spammer or spam operation' },
  '127.0.0.3': { list: 'SBL CSS', meaning: 'Spamhaus SBL CSS: snowshoe or low-reputation sending range' },
  '127.0.0.4': { list: 'XBL', meaning: 'Spamhaus XBL: exploited or compromised host' },
  '127.0.0.5': { list: 'XBL', meaning: 'Spamhaus XBL: exploited or compromised host' },
  '127.0.0.6': { list: 'XBL', meaning: 'Spamhaus XBL: exploited or compromised host' },
  '127.0.0.7': { list: 'XBL', meaning: 'Spamhaus XBL: exploited or compromised host' },
  '127.0.0.9': { list: 'SBL DROP', meaning: 'Spamhaus DROP: hijacked or criminal netblock' },
  '127.0.0.10': { list: 'PBL', meaning: 'Spamhaus PBL: end-user IP range that should not send mail directly (set by the ISP)' },
  '127.0.0.11': { list: 'PBL', meaning: 'Spamhaus PBL: end-user IP range that should not send mail directly (set by the ISP)' },
};

function surblBits(code) {
  const last = Number(code.split('.')[3]);
  const names = [];
  if (last & 8) names.push('phishing');
  if (last & 16) names.push('malware');
  if (last & 32) names.push('cracked or hacked site');
  if (last & 64) names.push('abuse or spam');
  if (last & 2 || last & 4) names.push('older spam list (SC/WS)');
  return names;
}

function uriblBits(code) {
  const last = Number(code.split('.')[3]);
  const names = [];
  if (last & 2) names.push('black (spam)');
  if (last & 4) names.push('grey (suspicious)');
  if (last & 8) names.push('red (spam sending)');
  return { names, white: !!(last & 16) && !(last & 14) };
}

const READ_FAIL = (reason) => ({ status: 'could_not_read', code: null, meaning: null, reason });

// Pure: turn one DNS answer into a status. `list` is one of the lists above.
function interpretResponse(list, rcode, ips) {
  if (rcode === 3) return { status: 'clean', code: null, meaning: 'not listed', reason: null };
  if (rcode !== 0) return READ_FAIL(`the lookup failed (DNS rcode ${rcode}), so this list was not read`);
  const codes = (ips || []).filter(Boolean);
  if (codes.length === 0) return { status: 'clean', code: null, meaning: 'not listed', reason: null };

  const refused = codes.find((c) => SPAMHAUS_REFUSED[c]);
  if (refused) return READ_FAIL(SPAMHAUS_REFUSED[refused] + ` (${refused}), so this list could not be read`);

  const bad = codes.find((c) => !c.startsWith('127.'));
  if (bad) return READ_FAIL(`the answer ${bad} is not a valid list response (some resolvers rewrite empty answers)`);

  if (list.id === 'dbl.spamhaus.org') {
    if (codes.includes('127.0.1.255')) return READ_FAIL('the DBL does not answer IP queries (127.0.1.255)');
    const hit = codes.find((c) => DBL_CODES[c]);
    if (hit) return { status: 'listed', code: hit, meaning: `Spamhaus DBL: ${DBL_CODES[hit]}`, reason: null };
    return READ_FAIL(`unrecognised Spamhaus DBL answer ${codes.join(', ')}`);
  }
  if (list.id === 'zen.spamhaus.org') {
    const hits = codes.filter((c) => ZEN_CODES[c]);
    if (hits.length) {
      const pbl = hits.every((c) => ZEN_CODES[c].list === 'PBL');
      return { status: 'listed', code: hits.join(','), meaning: hits.map((c) => ZEN_CODES[c].meaning).filter((v, i, a) => a.indexOf(v) === i).join('; '), reason: null, pblOnly: pbl };
    }
    return READ_FAIL(`unrecognised Spamhaus ZEN answer ${codes.join(', ')}`);
  }
  if (list.id === 'multi.surbl.org') {
    if (codes.includes('127.0.0.1')) return READ_FAIL('SURBL returned 127.0.0.1, which means the query was refused or rate limited');
    const names = surblBits(codes[0]);
    if (!names.length) return READ_FAIL(`unrecognised SURBL answer ${codes.join(', ')}`);
    return { status: 'listed', code: codes[0], meaning: `SURBL: ${names.join(', ')}`, reason: null };
  }
  if (list.id === 'multi.uribl.com') {
    if (codes.includes('127.0.0.1')) return READ_FAIL('URIBL returned 127.0.0.1, which means the query was refused (public resolvers are blocked)');
    const { names, white } = uriblBits(codes[0]);
    if (white) return { status: 'clean', code: codes[0], meaning: 'allow-listed by URIBL', reason: null };
    if (!names.length) return READ_FAIL(`unrecognised URIBL answer ${codes.join(', ')}`);
    return { status: 'listed', code: codes[0], meaning: `URIBL: ${names.join(', ')}`, reason: null };
  }
  if (list.id === 'b.barracudacentral.org') {
    return { status: 'listed', code: codes[0], meaning: 'Barracuda Reputation Block List: IP has a poor sending reputation', reason: null };
  }
  if (list.id === 'bl.spamcop.net') {
    return { status: 'listed', code: codes[0], meaning: 'SpamCop: IP was reported as a spam source recently', reason: null };
  }
  return { status: 'listed', code: codes[0], meaning: 'listed', reason: null };
}

async function queryList(resolver, list, target, queryName) {
  const name = `${queryName}.${list.zone}`;
  const r = await resolver.query(name, 'A');
  if (r.error && r.rcode !== 0 && r.rcode !== 3) {
    return { list: list.id, name: list.name, target, ...READ_FAIL(`DNS lookup failed: ${r.error}`) };
  }
  const ips = r.answers.filter((a) => a.type === 'A').map((a) => a.data);
  return { list: list.id, name: list.name, target, ...interpretResponse(list, r.rcode, ips) };
}

// DNSBLs list registrable domains, not subdomains.
async function checkDomainBlocklists(resolver, domainInput) {
  const domain = normalizeDomain(domainInput);
  const target = orgDomain(domain);
  const results = await mapLimit(DOMAIN_LISTS, 3, (l) => queryList(resolver, l, target, target));
  return { domain, target, results, ...tally(results) };
}

async function checkIpBlocklists(resolver, ip) {
  const clean = String(ip || '').trim();
  if (!isIPv4(clean)) {
    const results = IP_LISTS.map((l) => ({ list: l.id, name: l.name, target: clean, ...READ_FAIL('only IPv4 addresses are checked') }));
    return { ip: clean, results, ...tally(results) };
  }
  const rev = reverseIPv4(clean);
  const results = await mapLimit(IP_LISTS, 3, (l) => queryList(resolver, l, clean, rev));
  return { ip: clean, results, ...tally(results) };
}

function tally(results) {
  return {
    listed: results.filter((r) => r.status === 'listed').map((r) => r.list),
    unread: results.filter((r) => r.status === 'could_not_read').map((r) => r.list),
    clean: results.filter((r) => r.status === 'clean').map((r) => r.list),
  };
}

module.exports = { checkDomainBlocklists, checkIpBlocklists, interpretResponse, DOMAIN_LISTS, IP_LISTS };
