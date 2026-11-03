'use strict';

const { isIPv4, isPrivateIPv4, orgDomain, normalizeDomain, uniq } = require('../util');

// ---------- meaning tables ----------

const SCL_MEANINGS = {
  '-1': 'spam filtering was skipped (trusted sender or a mail flow rule)',
  '0': 'not spam',
  '1': 'not spam',
  '5': 'spam (goes to Junk by default)',
  '6': 'spam (goes to Junk by default)',
  '7': 'high confidence spam',
  '8': 'high confidence spam',
  '9': 'high confidence spam',
};

const SFV_MEANINGS = {
  NSPM: 'spam filtering found nothing wrong',
  SPM: 'the spam filter marked it as spam',
  BLK: 'blocked because the sender is on the recipient\'s blocked sender list',
  SKA: 'spam filtering skipped, the sender is on an allow list',
  SKB: 'spam filtering skipped, the sender or domain is on a block list',
  SKI: 'spam filtering skipped because the IP is on an allow list',
  SKN: 'spam filtering skipped, an earlier rule marked it not spam',
  SKQ: 'released from quarantine',
  SKS: 'a mail flow rule marked it as spam before filtering',
};

const CAT_MEANINGS = {
  SPM: 'spam',
  HSPM: 'high confidence spam',
  BULK: 'bulk mail',
  PHSH: 'phishing',
  HPHSH: 'high confidence phishing',
  HPHISH: 'high confidence phishing',
  MALW: 'malware',
  SPOOF: 'spoofing',
  DIMP: 'domain impersonation',
  UIMP: 'user impersonation',
  GIMP: 'mailbox intelligence impersonation',
  BIMP: 'brand impersonation',
  OSPM: 'outbound spam',
  NONE: 'no detection',
};

const SRV_MEANINGS = {
  BULK: 'identified by the bulk mail filter',
};

const IPV_MEANINGS = {
  CAL: 'the connecting IP is on the recipient\'s allow list',
  NLI: 'the connecting IP is not on any IP reputation list Microsoft uses',
};

function explainBcl(n) {
  if (n === 0) return 'not from a bulk sender';
  if (n >= 1 && n <= 3) return 'bulk sender that generates few complaints';
  if (n >= 4 && n <= 7) return 'bulk sender that generates a mixed number of complaints';
  if (n >= 8) return 'bulk sender that generates a high number of complaints';
  return null;
}

const COMPAUTH_REASONS = {
  '000': 'explicit failure: the message failed DMARC and the policy says quarantine or reject',
  '001': 'implicit failure: the sender domain publishes no authentication that passes, or only weak policies (SPF soft fail, DMARC none)',
  '002': 'the recipient\'s organization blocks this sender and recipient pair',
  '010': 'failed DMARC with quarantine or reject, and the sender domain is one of the recipient\'s own domains',
  '100': 'passed',
  '101': 'passed by a best guess at DMARC',
};

function explainCompauth(reason) {
  if (!reason) return null;
  if (COMPAUTH_REASONS[reason]) return COMPAUTH_REASONS[reason];
  if (/^6\d\d$/.test(reason)) return 'implicit failure by Microsoft\'s own checks: the From domain did not pass SPF or DKIM in a way that lines up with it, and no DMARC policy rescued it (the exact sub-code is Microsoft\'s internal reason)';
  if (/^1\d\d$/.test(reason)) return 'passed';
  return 'Microsoft reason code ' + reason;
}

function explainScl(n) {
  if (!Number.isFinite(n)) return null;
  return SCL_MEANINGS[String(n)] || (n >= 5 ? 'spam' : 'not spam');
}

// ---------- parsing ----------

// Split a raw header block into [{name, value}] in order, unfolding continuation lines.
function parseHeaderBlock(raw) {
  const lines = String(raw || '').replace(/\r\n?/g, '\n').replace(/^﻿/, '').split('\n');
  const headers = [];
  let current = null;
  for (const line of lines) {
    if (line.trim() === '') {
      if (headers.length > 0) break; // end of headers
      continue;
    }
    if (/^[ \t]/.test(line) && current) {
      current.value += ' ' + line.trim();
      continue;
    }
    const m = /^([!-9;-~]+):[ \t]*(.*)$/.exec(line);
    if (m) {
      current = { name: m[1], value: m[2].trim() };
      headers.push(current);
    } else {
      current = null; // junk line such as "Original Message" headings: skip
    }
  }
  return headers;
}

function splitTopLevel(s, sep) {
  const out = [];
  let depth = 0;
  let quote = false;
  let cur = '';
  for (const ch of s) {
    if (ch === '"') quote = !quote;
    if (!quote) {
      if (ch === '(') depth++;
      else if (ch === ')') depth = Math.max(0, depth - 1);
    }
    if (ch === sep && depth === 0 && !quote) {
      out.push(cur);
      cur = '';
    } else cur += ch;
  }
  out.push(cur);
  return out;
}

function parseAuthResults(value) {
  const parts = splitTopLevel(String(value), ';').map((p) => p.trim()).filter(Boolean);
  const first = parts[0] || '';
  const hasFirstResult = /^[a-z0-9_-]+\s*=\s*[a-z0-9_-]+/i.test(first.replace(/\([^)]*\)/g, ' ').trim());
  const authserv = hasFirstResult ? null : (parts.shift() || '').split(/\s+/)[0];
  const results = [];
  for (const part of parts) {
    const comments = [...part.matchAll(/\(([^)]*)\)/g)].map((m) => m[1].trim());
    const stripped = part.replace(/\([^)]*\)/g, ' ').replace(/\s+/g, ' ').trim();
    const m = /^([a-z0-9_-]+)\s*=\s*([a-z0-9_-]+)\s*(.*)$/i.exec(stripped);
    if (!m) continue;
    const props = {};
    for (const p of m[3].matchAll(/([a-z0-9_.-]+)\s*=\s*("[^"]*"|\S+)/gi)) {
      props[p[1].toLowerCase()] = p[2].replace(/^"|"$/g, '');
    }
    results.push({ method: m[1].toLowerCase(), result: m[2].toLowerCase(), comment: comments.join(' ') || null, props });
  }
  return { authserv, results };
}

function parseSemiColonKv(value) {
  const out = {};
  for (const part of String(value).split(';')) {
    const i = part.indexOf(':');
    if (i < 0) continue;
    const k = part.slice(0, i).trim().toUpperCase();
    if (k && !(k in out)) out[k] = part.slice(i + 1).trim();
  }
  return out;
}

function parseReceived(value) {
  const text = String(value);
  const fromClause = text.split(/\sby\s/i)[0] || '';
  const ips = uniq([...fromClause.matchAll(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/g)].map((m) => m[1]).filter(isIPv4));
  const ipv6 = uniq([...fromClause.matchAll(/\[(?:IPv6:)?([0-9a-f:]{3,})\]/gi)].map((m) => m[1]).filter((s) => s.includes(':')));
  const from = (/^from\s+(\S+)/i.exec(text.trim()) || [])[1] || null;
  const by = (/\sby\s+(\S+)/i.exec(text) || [])[1] || null;
  const date = text.includes(';') ? text.slice(text.lastIndexOf(';') + 1).trim() : null;
  return { from, by, ips, ipv6, date };
}

function addrOf(value) {
  const m = /<([^>]+)>/.exec(value || '') || /([^\s<>"]+@[^\s<>"]+)/.exec(value || '');
  return m ? m[1].trim() : null;
}

function domainOfAddr(addr) {
  if (!addr || !addr.includes('@')) return null;
  return normalizeDomain(addr.split('@').pop().replace(/[>\s]/g, ''));
}

function parseDkimSignature(value) {
  const tags = {};
  for (const part of String(value).split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).replace(/\s+/g, '').trim();
  }
  return { d: tags.d ? normalizeDomain(tags.d) : null, s: tags.s || null, a: tags.a || null };
}

function parseListUnsubscribe(h) {
  const lu = h.get('List-Unsubscribe');
  const post = h.get('List-Unsubscribe-Post');
  const urls = lu ? [...lu.matchAll(/<([^>]+)>/g)].map((m) => m[1]) : [];
  const https = urls.filter((u) => /^https:/i.test(u));
  return {
    present: !!lu,
    mailto: urls.some((u) => /^mailto:/i.test(u)),
    https: https.length > 0,
    httpOnly: urls.some((u) => /^http:/i.test(u)),
    postHeader: post || null,
    oneClick: !!(post && /List-Unsubscribe\s*=\s*One-Click/i.test(post) && https.length > 0),
    raw: lu || null,
  };
}

function parseSpamAssassin(h) {
  const status = h.get('X-Spam-Status');
  const flag = h.get('X-Spam-Flag');
  const score = h.get('X-Spam-Score');
  if (!status && !flag && !score) return null;
  const yes = (status && /^\s*yes/i.test(status)) || (flag && /^\s*yes/i.test(flag)) || false;
  const sm = status && /score=(-?[\d.]+)/i.exec(status);
  const rm = status && /required=(-?[\d.]+)/i.exec(status);
  const tm = status && /tests=([^\s]+(?:\s*,\s*[^\s=]+)*)/i.exec(status);
  return {
    spam: !!yes,
    score: sm ? Number(sm[1]) : score ? Number(score) : null,
    required: rm ? Number(rm[1]) : null,
    tests: tm ? tm[1].split(/[,\s]+/).filter(Boolean) : [],
    raw: status || flag || score,
  };
}

function headerLookup(headers) {
  const map = new Map();
  for (const h of headers) {
    const k = h.name.toLowerCase();
    if (!map.has(k)) map.set(k, []);
    map.get(k).push(h.value);
  }
  return {
    get: (name) => (map.get(name.toLowerCase()) || [])[0] || null,
    all: (name) => map.get(name.toLowerCase()) || [],
  };
}

function firstMethod(authList, method) {
  for (const a of authList) {
    const r = a.results.find((x) => x.method === method);
    if (r) return r;
  }
  return null;
}

function parseHeaders(raw) {
  const headers = parseHeaderBlock(raw);
  const h = headerLookup(headers);
  const out = { headerCount: headers.length, parsed: headers.length > 0 };
  if (!headers.length) return out;

  // Authentication results
  const arList = h.all('Authentication-Results').map(parseAuthResults);
  const arcList = h.all('ARC-Authentication-Results').map(parseAuthResults);
  const spf = firstMethod(arList, 'spf') || firstMethod(arcList, 'spf');
  const dkims = [];
  for (const a of arList) for (const r of a.results) if (r.method === 'dkim') dkims.push(r);
  const dmarc = firstMethod(arList, 'dmarc') || firstMethod(arcList, 'dmarc');
  const compauth = firstMethod(arList, 'compauth');
  out.auth = {
    servers: uniq(arList.map((a) => a.authserv).filter(Boolean)),
    spf, dkim: dkims, dmarc, compauth,
    arc: arcList.map((a) => ({ servers: a.authserv, results: a.results.map((r) => `${r.method}=${r.result}`) })),
    raw: h.all('Authentication-Results'),
  };
  const rspf = h.get('Received-SPF');
  if (rspf) {
    const m = /^\s*(pass|fail|softfail|neutral|none|temperror|permerror)/i.exec(rspf);
    out.auth.receivedSpf = { result: m ? m[1].toLowerCase() : null, clientIp: ((/client-ip=([0-9a-f.:]+)/i.exec(rspf)) || [])[1] || null, raw: rspf };
    if (!out.auth.spf && m) out.auth.spf = { method: 'spf', result: m[1].toLowerCase(), comment: null, props: {} };
  }

  // Receiver
  const forefrontRaw = h.get('X-Forefront-Antispam-Report');
  const forefront = forefrontRaw ? parseSemiColonKv(forefrontRaw) : null;
  const servers = out.auth.servers.join(' ').toLowerCase();
  out.receiver = forefront || h.get('X-MS-Exchange-Organization-SCL') !== null || /outlook\.com|protection\.outlook/.test(servers)
    ? 'Microsoft 365 / Outlook'
    : /google\.com|gmail/.test(servers) ? 'Gmail / Google Workspace'
      : /yahoo|aol/.test(servers) ? 'Yahoo / AOL'
        : /proofpoint|pphosted/.test(servers) ? 'Proofpoint' : /mimecast/.test(servers) ? 'Mimecast' : 'unknown';

  // Microsoft verdicts
  if (forefront) {
    const scl = forefront.SCL !== undefined && forefront.SCL !== '' ? Number(forefront.SCL) : null;
    out.forefront = {
      raw: forefrontRaw,
      scl,
      sclMeaning: explainScl(scl),
      sfv: forefront.SFV || null,
      sfvMeaning: forefront.SFV ? SFV_MEANINGS[forefront.SFV] || null : null,
      cat: forefront.CAT || null,
      catMeaning: forefront.CAT ? forefront.CAT.split(',').map((c) => CAT_MEANINGS[c] || c).join(', ') : null,
      srv: forefront.SRV || null,
      srvMeaning: forefront.SRV ? SRV_MEANINGS[forefront.SRV] || null : null,
      ptr: forefront.PTR !== undefined ? forefront.PTR : null,
      cip: forefront.CIP || null,
      ipv: forefront.IPV || null,
      ipvMeaning: forefront.IPV ? IPV_MEANINGS[forefront.IPV] || null : null,
      helo: forefront.H || null,
      country: forefront.CTRY || null,
      lang: forefront.LANG || null,
      dir: forefront.DIR || null,
    };
  }
  const sclHeader = h.get('X-MS-Exchange-Organization-SCL');
  if (sclHeader !== null && sclHeader !== '' && !Number.isNaN(Number(sclHeader))) {
    out.exchangeScl = { value: Number(sclHeader), meaning: explainScl(Number(sclHeader)) };
  }
  const antispam = h.get('X-Microsoft-Antispam');
  if (antispam) {
    const bcl = /BCL:\s*(\d+)/i.exec(antispam);
    if (bcl) out.bcl = { value: Number(bcl[1]), meaning: explainBcl(Number(bcl[1])) };
  }
  if (compauth) out.compauth = { result: compauth.result, reason: compauth.props.reason || null, meaning: explainCompauth(compauth.props.reason) };

  out.spamAssassin = parseSpamAssassin(h);

  // Addresses and alignment
  const fromAddr = addrOf(h.get('From'));
  const fromDomain = domainOfAddr(fromAddr);
  const rp = addrOf(h.get('Return-Path'));
  let returnPathDomain = domainOfAddr(rp);
  if (!returnPathDomain && spf && spf.props['smtp.mailfrom']) returnPathDomain = domainOfAddr(spf.props['smtp.mailfrom']) || normalizeDomain(spf.props['smtp.mailfrom']);
  const sigs = h.all('DKIM-Signature').map(parseDkimSignature).filter((s) => s.d);
  const midDomain = domainOfAddr(addrOf(h.get('Message-ID')));
  const fromOrg = fromDomain ? orgDomain(fromDomain) : null;
  const dkimDomains = uniq([...sigs.map((s) => s.d), ...dkims.map((d) => d.props['header.d']).filter((x) => x && x !== 'none').map(normalizeDomain)]);
  const dkimPassDomains = dkims.filter((d) => d.result === 'pass').map((d) => d.props['header.d'] || (d.props['header.i'] || '').replace(/^@/, '')).filter(Boolean).map(normalizeDomain);
  const spfPass = spf ? spf.result === 'pass' : null;
  const spfAligned = fromOrg && returnPathDomain ? orgDomain(returnPathDomain) === fromOrg : null;
  const dkimAligned = fromOrg && dkimDomains.length ? dkimDomains.some((d) => orgDomain(d) === fromOrg) : dkimDomains.length === 0 && (dkims.length > 0 || out.auth.raw.length > 0) ? false : null;
  const dkimAlignedPass = fromOrg ? dkimPassDomains.some((d) => orgDomain(d) === fromOrg) : null;
  out.identity = {
    from: h.get('From'), fromDomain, returnPath: rp, returnPathDomain,
    dkimDomains, dkimSignatures: sigs, messageIdDomain: midDomain,
    replyTo: h.get('Reply-To'), subject: h.get('Subject'), date: h.get('Date'),
  };
  out.alignment = {
    spfAligned, dkimAligned, dkimAlignedPass,
    dmarcWouldPass: spfPass !== null || dkimAlignedPass !== null ? !!((spfPass && spfAligned) || dkimAlignedPass) : null,
    messageIdMismatch: !!(fromOrg && midDomain && orgDomain(midDomain) !== fromOrg),
  };

  out.listUnsubscribe = parseListUnsubscribe(h);
  out.precedence = h.get('Precedence');
  out.xMailer = h.get('X-Mailer') || h.get('User-Agent') || h.get('X-Mailgun-Variables') && 'Mailgun' || null;
  out.feedbackId = h.get('Feedback-ID');

  // Received chain, newest first as written in the file
  const chain = h.all('Received').map(parseReceived);
  out.receivedChain = chain.map((c) => ({ from: c.from, by: c.by, ips: c.ips.concat(c.ipv6), date: c.date }));
  let origin = null;
  for (let i = chain.length - 1; i >= 0 && !origin; i--) origin = chain[i].ips.find((ip) => !isPrivateIPv4(ip)) || null;
  let connecting = null;
  for (let i = 0; i < chain.length && !connecting; i++) connecting = chain[i].ips.find((ip) => !isPrivateIPv4(ip)) || null;
  const spfIp = ((/(?:sender IP is|designates|does not designate|client-ip=)\s*([0-9.]+)/i.exec((spf && spf.comment) || '') || [])[1]) || (out.auth.receivedSpf && out.auth.receivedSpf.clientIp) || null;
  const cip = out.forefront && out.forefront.cip && isIPv4(out.forefront.cip) ? out.forefront.cip : null;
  out.ips = { origin, connecting, cip, spfIp };
  out.sendingIp = origin || cip || connecting || (spfIp && isIPv4(spfIp) ? spfIp : null);
  return out;
}

module.exports = {
  parseHeaders, parseHeaderBlock, parseAuthResults, parseReceived, parseSemiColonKv,
  explainScl, explainBcl, explainCompauth, SFV_MEANINGS, CAT_MEANINGS, SCL_MEANINGS,
};
