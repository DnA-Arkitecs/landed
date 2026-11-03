'use strict';

// DNS over HTTPS client. Every tool takes a "resolver" with one method,
// query(name, type), so tests can swap in a fake zone.
//
// query() returns { rcode, answers: [{name, type, ttl, data}], error?, via? }
//   rcode 0 = NOERROR, 3 = NXDOMAIN, 2 = SERVFAIL, 5 = REFUSED.
//   A network failure or timeout returns rcode 2 with an `error` string.

const TYPE_NAMES = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 99: 'SPF' };

const DEFAULT_ENDPOINTS = [
  { name: 'cloudflare', url: 'https://cloudflare-dns.com/dns-query' },
  { name: 'google', url: 'https://dns.google/resolve' },
];

// TXT data comes back as one quoted string per chunk, e.g. "abc" "def".
// Join the chunks the way a resolver would. Unquoted data is passed through.
function parseTxtData(data) {
  const s = String(data == null ? '' : data);
  if (!s.startsWith('"')) return s;
  const parts = [];
  const re = /"((?:[^"\\]|\\.)*)"/g;
  let m;
  let consumed = 0;
  while ((m = re.exec(s)) !== null) {
    parts.push(m[1]);
    consumed = re.lastIndex;
  }
  if (!parts.length || s.slice(consumed).trim() !== '') return s;
  return parts
    .map((p) => p.replace(/\\(\d{3})/g, (_, d) => String.fromCharCode(Number(d))).replace(/\\(.)/g, '$1'))
    .join('');
}

function normalizeAnswers(json) {
  return (json.Answer || []).map((a) => {
    const type = TYPE_NAMES[a.type] || String(a.type);
    const data = type === 'TXT' || type === 'SPF' ? parseTxtData(a.data) : String(a.data == null ? '' : a.data);
    return { name: String(a.name || '').replace(/\.$/, '').toLowerCase(), type, ttl: a.TTL, data };
  });
}

function createResolver(opts = {}) {
  const fetchImpl = opts.fetchImpl || fetch;
  const timeoutMs = opts.timeoutMs == null ? 5000 : opts.timeoutMs;
  const endpoints = opts.endpoints || DEFAULT_ENDPOINTS;
  const outerSignal = opts.signal || null;
  const cache = new Map();
  const stats = { queries: 0, cacheHits: 0, fallbacks: 0, failures: 0 };

  async function askEndpoint(endpoint, name, type) {
    const url = `${endpoint.url}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
    const signals = [AbortSignal.timeout(timeoutMs)];
    if (outerSignal) signals.push(outerSignal);
    const res = await fetchImpl(url, {
      headers: { accept: 'application/dns-json' },
      signal: AbortSignal.any(signals),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} from ${endpoint.name}`);
    const json = await res.json();
    return { rcode: json.Status, answers: normalizeAnswers(json), via: endpoint.name };
  }

  async function run(name, type) {
    stats.queries++;
    let last = null;
    for (let i = 0; i < endpoints.length; i++) {
      try {
        const r = await askEndpoint(endpoints[i], name, type);
        if (r.rcode === 0 || r.rcode === 3) return r;
        last = { ...r, error: `rcode ${r.rcode} from ${endpoints[i].name}` };
      } catch (err) {
        const reason = err && err.name === 'TimeoutError' ? 'timed out' : (err && err.message) || 'failed';
        last = { rcode: 2, answers: [], error: `${endpoints[i].name}: ${reason}`, via: endpoints[i].name };
      }
      if (i < endpoints.length - 1) stats.fallbacks++;
    }
    stats.failures++;
    return last || { rcode: 2, answers: [], error: 'no resolver available' };
  }

  function query(name, type) {
    const key = `${type} ${String(name).toLowerCase()}`;
    if (cache.has(key)) {
      stats.cacheHits++;
      return cache.get(key);
    }
    const p = run(String(name).toLowerCase(), type);
    cache.set(key, p);
    return p;
  }

  return { query, stats };
}

const isOk = (r) => r && (r.rcode === 0 || r.rcode === 3);

// TXT helper: only TXT answers (a CNAME chain also comes back in answers).
async function txt(resolver, name) {
  const r = await resolver.query(name, 'TXT');
  return {
    ok: isOk(r),
    nxdomain: r.rcode === 3,
    rcode: r.rcode,
    error: r.error || null,
    records: r.answers.filter((a) => a.type === 'TXT').map((a) => a.data),
    cname: (r.answers.find((a) => a.type === 'CNAME') || {}).data || null,
  };
}

async function addresses(resolver, name, type = 'A') {
  const r = await resolver.query(name, type);
  return {
    ok: isOk(r),
    nxdomain: r.rcode === 3,
    rcode: r.rcode,
    error: r.error || null,
    ips: r.answers.filter((a) => a.type === type).map((a) => a.data),
  };
}

module.exports = { createResolver, parseTxtData, normalizeAnswers, txt, addresses, isOk, DEFAULT_ENDPOINTS };
