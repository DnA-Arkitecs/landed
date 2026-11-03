'use strict';

const { txt } = require('./dns');
const { normalizeDomain } = require('../util');

const LOOKUP_LIMIT = 10;
const VOID_LIMIT = 2;
const MAX_LOOKUPS_WALKED = 40; // stop walking a runaway record tree

const LOOKUP_MECHANISMS = new Set(['include', 'a', 'mx', 'ptr', 'exists']);
const KNOWN_MECHANISMS = new Set(['all', 'include', 'a', 'mx', 'ptr', 'ip4', 'ip6', 'exists']);

function isSpfRecord(s) {
  return /^v=spf1(\s|$)/i.test(String(s).trim());
}

function parseTerm(raw) {
  let s = raw;
  let qualifier = '+';
  if (/^[+\-~?]/.test(s)) {
    qualifier = s[0];
    s = s.slice(1);
  }
  const mod = /^(redirect|exp)=(.*)$/i.exec(s);
  if (mod) return { kind: 'modifier', name: mod[1].toLowerCase(), value: mod[2], raw };
  let name;
  let value = null;
  const colon = s.indexOf(':');
  if (colon >= 0) {
    name = s.slice(0, colon).toLowerCase();
    value = s.slice(colon + 1);
  } else {
    const slash = s.indexOf('/');
    name = (slash >= 0 ? s.slice(0, slash) : s).toLowerCase();
  }
  // a:host/24 and mx:host/24 carry a CIDR suffix that is not part of the host
  if (value && (name === 'a' || name === 'mx')) value = value.replace(/\/\d+(\/\d+)?$/, '');
  return { kind: 'mechanism', name, value, qualifier, raw };
}

function parseSpf(record) {
  const terms = String(record).trim().split(/\s+/).slice(1).filter(Boolean).map(parseTerm);
  return terms;
}

// Walk the record tree and count the DNS-lookup mechanisms the way a receiver does.
async function analyzeSpf(resolver, domainInput) {
  const domain = normalizeDomain(domainInput);
  const state = { lookups: 0, voids: 0, errors: [], unreadable: false, truncated: false, usesPtr: false, unknown: [], ip4: [], hostMechanisms: false };

  const root = await txt(resolver, domain);
  if (!root.ok) {
    return {
      domain, found: false, readable: false, records: [], multiple: false, record: null,
      error: root.error || `DNS rcode ${root.rcode}`, lookups: 0, voidLookups: 0, overLimit: false,
      includes: [], errors: [], all: null, domainExists: null,
    };
  }
  const records = root.records.filter(isSpfRecord);
  if (records.length === 0) {
    return {
      domain, found: false, readable: true, records: [], multiple: false, record: null,
      domainExists: !root.nxdomain, lookups: 0, voidLookups: 0, overLimit: false, includes: [], errors: [], all: null,
    };
  }
  const record = records[0];
  const terms = parseSpf(record);
  const topIncludes = [];
  let allTerm = null;
  let redirect = null;

  async function walk(rec, dom, isRoot, path) {
    const ts = isRoot ? terms : parseSpf(rec);
    let nestedAll = null;
    for (const t of ts) {
      if (t.kind === 'modifier') {
        if (t.name === 'redirect') {
          state.lookups++;
          if (isRoot) redirect = t.value;
          const res = await follow(t.value, path, 'redirect');
          if (res && res.all) nestedAll = res.all;
        }
        continue;
      }
      if (t.name === 'all') {
        nestedAll = { qualifier: t.qualifier, raw: t.raw };
        continue;
      }
      if (!KNOWN_MECHANISMS.has(t.name)) {
        state.unknown.push(t.raw);
        continue;
      }
      if (t.name === 'ip4' && t.value) state.ip4.push({ cidr: t.value, qualifier: t.qualifier, via: dom });
      if (!LOOKUP_MECHANISMS.has(t.name)) continue;
      if (t.name !== 'include') state.hostMechanisms = true;
      state.lookups++;
      if (t.name === 'ptr') state.usesPtr = true;
      if (t.name === 'include') {
        const before = state.lookups - 1;
        await follow(t.value, path, 'include');
        if (isRoot) topIncludes.push({ domain: t.value, mechanism: t.raw, cost: state.lookups - before });
      } else if (t.name === 'a' || t.name === 'mx') {
        // A void lookup is a name that returns nothing (NXDOMAIN or an empty answer).
        if (state.lookups <= MAX_LOOKUPS_WALKED) {
          const target = t.value || dom;
          const type = t.name === 'a' ? 'A' : 'MX';
          const r = await resolver.query(target, type);
          const readable = r.rcode === 0 || r.rcode === 3;
          if (readable && r.answers.filter((x) => x.type === type).length === 0) state.voids++;
        }
      }
      // exists: uses macros, so it is not evaluated here; it still counts as a lookup.
    }
    return { all: nestedAll };
  }

  async function follow(target, path, kind) {
    if (!target) {
      state.errors.push(`${kind} with no domain`);
      return null;
    }
    const tgt = normalizeDomain(target);
    if (/%\{/.test(tgt)) return null; // macro, cannot be walked
    if (path.includes(tgt)) {
      state.errors.push(`${kind} loop: ${tgt} points back to itself`);
      return null;
    }
    if (state.lookups > MAX_LOOKUPS_WALKED) {
      state.truncated = true;
      return null;
    }
    const r = await txt(resolver, tgt);
    if (!r.ok) {
      state.unreadable = true;
      state.errors.push(`could not read ${tgt}: ${r.error || 'DNS error ' + r.rcode}`);
      return null;
    }
    if (r.nxdomain) {
      state.voids++;
      state.errors.push(`${kind} target ${tgt} does not exist`);
      return null;
    }
    const spf = r.records.filter(isSpfRecord);
    if (spf.length === 0) {
      state.voids++;
      state.errors.push(`${kind} target ${tgt} has no SPF record`);
      return null;
    }
    if (spf.length > 1) state.errors.push(`${tgt} publishes more than one SPF record`);
    return walk(spf[0], tgt, false, path.concat(tgt));
  }

  const rootResult = await walk(record, domain, true, [domain]);
  allTerm = rootResult.all;

  return {
    domain,
    found: true,
    readable: true,
    records,
    multiple: records.length > 1,
    record,
    terms: terms.map((t) => t.raw),
    all: allTerm,
    redirect,
    lookups: state.lookups,
    voidLookups: state.voids,
    overLimit: state.lookups > LOOKUP_LIMIT,
    voidOver: state.voids > VOID_LIMIT,
    truncated: state.truncated,
    usesPtr: state.usesPtr,
    unknownMechanisms: state.unknown,
    includes: topIncludes,
    errors: state.errors,
    unreadable: state.unreadable,
    ip4: state.ip4,
    hostMechanisms: state.hostMechanisms,
    limits: { lookups: LOOKUP_LIMIT, voids: VOID_LIMIT },
  };
}

function ipToInt(ip) {
  return ip.split('.').reduce((acc, o) => acc * 256 + Number(o), 0);
}

function inCidr(ip, cidr) {
  const [base, bitsRaw] = String(cidr).split('/');
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(base)) return false;
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  if (bits === 0) return true;
  const shift = 2 ** (32 - bits);
  return Math.floor(ipToInt(ip) / shift) === Math.floor(ipToInt(base) / shift);
}

// Does the walked SPF record authorize this IPv4 address?
// 'pass' | 'not_listed' | 'unknown' (a, mx, exists or ptr mechanisms were not resolved).
function authorizesIp(spf, ip) {
  if (!spf || !spf.found || !/^\d+\.\d+\.\d+\.\d+$/.test(String(ip))) return 'unknown';
  const hit = (spf.ip4 || []).find((m) => inCidr(ip, m.cidr));
  if (hit) return hit.qualifier === '+' ? 'pass' : 'not_listed';
  return spf.hostMechanisms || spf.unreadable || spf.truncated ? 'unknown' : 'not_listed';
}

module.exports = { analyzeSpf, parseSpf, parseTerm, isSpfRecord, authorizesIp, inCidr, LOOKUP_LIMIT, VOID_LIMIT };
