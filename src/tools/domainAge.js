'use strict';

const { normalizeDomain, orgDomain } = require('../util');

const DAY = 86400000;

// Registration date from RDAP (rdap.org redirects to the right registry).
async function checkDomainAge(domainInput, opts = {}) {
  const fetchImpl = opts.fetchImpl || fetch;
  const timeoutMs = opts.timeoutMs == null ? 5000 : opts.timeoutMs;
  const now = opts.now ? new Date(opts.now) : new Date();
  const domain = orgDomain(normalizeDomain(domainInput));

  const signals = [AbortSignal.timeout(timeoutMs)];
  if (opts.signal) signals.push(opts.signal);
  let json;
  try {
    const res = await fetchImpl(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      // rdap.org answers 403 to requests with no User-Agent.
      headers: { accept: 'application/rdap+json, application/json', 'user-agent': 'landed/1.0 (email deliverability diagnosis)' },
      redirect: 'follow',
      signal: AbortSignal.any(signals),
    });
    if (res.status === 404) return { domain, readable: false, error: 'the registry has no RDAP record for this domain (or it is not registered)' };
    if (!res.ok) return { domain, readable: false, error: `RDAP returned HTTP ${res.status}` };
    json = await res.json();
  } catch (err) {
    const reason = err && err.name === 'TimeoutError' ? 'timed out' : (err && err.message) || 'failed';
    return { domain, readable: false, error: `RDAP lookup ${reason}` };
  }

  const events = Array.isArray(json.events) ? json.events : [];
  const reg = events.find((e) => /registration/i.test(e.eventAction || ''));
  if (!reg || !reg.eventDate) return { domain, readable: false, error: 'the RDAP record has no registration date' };
  const registered = new Date(reg.eventDate);
  if (Number.isNaN(registered.getTime())) return { domain, readable: false, error: 'the registration date could not be parsed' };

  const ageDays = Math.floor((now.getTime() - registered.getTime()) / DAY);
  let registrar = null;
  const ent = (json.entities || []).find((e) => (e.roles || []).includes('registrar'));
  if (ent && Array.isArray(ent.vcardArray) && Array.isArray(ent.vcardArray[1])) {
    const fn = ent.vcardArray[1].find((x) => x[0] === 'fn');
    if (fn) registrar = fn[3];
  }
  return {
    domain,
    readable: true,
    registered: registered.toISOString().slice(0, 10),
    ageDays,
    under30: ageDays < 30,
    under90: ageDays < 90,
    registrar,
  };
}

module.exports = { checkDomainAge };
