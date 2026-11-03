'use strict';

const { isIPv4, reverseIPv4, normalizeDomain } = require('../util');

// PTR for an IP, then confirm the PTR name resolves back to the same IP
// (forward-confirmed reverse DNS).
async function checkRdns(resolver, ipInput) {
  const ip = String(ipInput || '').trim();
  if (!isIPv4(ip)) return { ip, supported: false, ptr: [], forwardConfirmed: false, note: 'only IPv4 addresses are checked' };
  const r = await resolver.query(`${reverseIPv4(ip)}.in-addr.arpa`, 'PTR');
  if (r.rcode !== 0 && r.rcode !== 3) {
    return { ip, supported: true, readable: false, error: r.error || `rcode ${r.rcode}`, ptr: [], forwardConfirmed: false };
  }
  const ptr = r.answers.filter((a) => a.type === 'PTR').map((a) => normalizeDomain(a.data));
  if (ptr.length === 0) return { ip, supported: true, readable: true, ptr: [], forwardConfirmed: false, hasPtr: false };

  const checks = [];
  for (const name of ptr.slice(0, 3)) {
    const f = await resolver.query(name, 'A');
    const ips = f.answers.filter((a) => a.type === 'A').map((a) => a.data);
    checks.push({ name, ips, matches: ips.includes(ip) });
  }
  return {
    ip,
    supported: true,
    readable: true,
    hasPtr: true,
    ptr,
    forward: checks,
    forwardConfirmed: checks.some((c) => c.matches),
  };
}

module.exports = { checkRdns };
