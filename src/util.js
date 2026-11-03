'use strict';

// Small shared helpers. Everything here is pure.

const TWO_LEVEL_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.nz', 'org.nz', 'net.nz',
  'co.jp', 'or.jp', 'ne.jp',
  'co.in', 'net.in', 'org.in',
  'com.br', 'net.br', 'org.br',
  'com.mx', 'org.mx',
  'co.za', 'org.za',
  'com.sg', 'com.hk', 'com.tr', 'co.il', 'com.ar', 'com.cn', 'com.tw',
  'co.kr', 'com.my', 'com.ph', 'com.pk', 'com.ng', 'co.ke', 'com.ua',
  'com.co', 'com.pe', 'com.vn', 'co.id', 'co.th',
]);

function normalizeDomain(d) {
  return String(d || '').trim().toLowerCase().replace(/\.$/, '');
}

// Last-two-labels heuristic, plus a list of common two-level public suffixes.
function orgDomain(domain) {
  const labels = normalizeDomain(domain).split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  const lastTwo = labels.slice(-2).join('.');
  if (TWO_LEVEL_SUFFIXES.has(lastTwo)) return labels.slice(-3).join('.');
  return lastTwo;
}

function isIPv4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s || '').trim());
  if (!m) return false;
  return m.slice(1).every((o) => Number(o) <= 255);
}

// Private, loopback, link-local, CGNAT and multicast space. The documentation
// ranges (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24) are treated as public
// here on purpose, so invented sample data behaves like real data.
function isPrivateIPv4(ip) {
  if (!isIPv4(ip)) return false;
  const [a, b] = ip.split('.').map(Number);
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function reverseIPv4(ip) {
  return ip.split('.').reverse().join('.');
}

function truncate(s, n) {
  s = String(s == null ? '' : s);
  return s.length > n ? s.slice(0, n - 1) + '...' : s;
}

function uniq(arr) {
  return [...new Set(arr)];
}

// Run async tasks with a concurrency cap, keeping result order.
async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i], i);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}

const DOMAIN_RE = /^(?=.{1,253}$)(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

function isValidDomain(d) {
  return DOMAIN_RE.test(String(d || ''));
}

// Accepts what people actually paste: a URL, an address, a domain with a dot on the end.
function cleanDomainInput(raw) {
  let d = String(raw || '').trim().toLowerCase();
  d = d.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
  if (d.includes('@')) d = d.split('@').pop();
  d = d.split(/[\/?#:\s]/)[0];
  d = d.replace(/\.$/, '');
  return d;
}

module.exports = {
  normalizeDomain, orgDomain, isIPv4, isPrivateIPv4, reverseIPv4,
  truncate, uniq, mapLimit, isValidDomain, cleanDomainInput, TWO_LEVEL_SUFFIXES,
};
