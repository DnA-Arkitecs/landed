'use strict';

const { isOk } = require('./dns');
const { normalizeDomain } = require('../util');

// Host suffix -> provider. `gateway` marks a security gateway in front of mail,
// which tends to be stricter with first-contact mail than the big mailbox providers.
const PROVIDERS = [
  { id: 'google', name: 'Google Workspace', re: /(^|\.)(aspmx\.l\.google\.com|googlemail\.com|smtp\.google\.com)$|\.aspmx\.l\.google\.com$/ },
  { id: 'microsoft365', name: 'Microsoft 365', re: /\.mail\.protection\.outlook\.com$|\.protection\.outlook\.com$/ },
  { id: 'proofpoint', name: 'Proofpoint', re: /(pphosted\.com|ppe-hosted\.com|proofpoint\.com)$/, gateway: true },
  { id: 'mimecast', name: 'Mimecast', re: /mimecast(\.[a-z.]+)?$/, gateway: true },
  { id: 'barracuda', name: 'Barracuda', re: /(barracudanetworks\.com|barracuda\.com)$/, gateway: true },
  { id: 'cisco', name: 'Cisco Secure Email', re: /iphmx\.com$/, gateway: true },
  { id: 'trellix', name: 'Trellix / FireEye', re: /(fireeyecloud\.com|trellix\.com)$/, gateway: true },
  { id: 'forcepoint', name: 'Forcepoint', re: /mailcontrol\.com$/, gateway: true },
  { id: 'sophos', name: 'Sophos', re: /(reflexion\.net|sophos\.com)$/, gateway: true },
  { id: 'trendmicro', name: 'Trend Micro', re: /(trendmicro\.com|tmes\.trendmicro)/, gateway: true },
  { id: 'zoho', name: 'Zoho Mail', re: /(zoho\.(com|eu|in|com\.au)|zohomail\.[a-z.]+)$/ },
  { id: 'proton', name: 'Proton Mail', re: /protonmail\.ch$/ },
  { id: 'fastmail', name: 'Fastmail', re: /messagingengine\.com$/ },
  { id: 'yahoo', name: 'Yahoo Mail', re: /yahoodns\.net$/ },
  { id: 'icloud', name: 'iCloud Mail', re: /mail\.icloud\.com$/ },
  { id: 'godaddy', name: 'GoDaddy Mail', re: /secureserver\.net$/ },
  { id: 'rackspace', name: 'Rackspace Email', re: /emailsrvr\.com$/ },
  { id: 'ionos', name: 'IONOS', re: /(ionos\.[a-z.]+|1and1\.[a-z.]+|kundenserver\.de)$/ },
  { id: 'cloudflare', name: 'Cloudflare Email Routing', re: /mx\.cloudflare\.net$/ },
  { id: 'improvmx', name: 'ImprovMX (forwarding)', re: /improvmx\.com$/ },
  { id: 'mailgun', name: 'Mailgun inbound', re: /mailgun\.org$/ },
  { id: 'ses', name: 'Amazon SES inbound', re: /(amazonaws\.com|amazonses\.com)$/ },
];

function detectProvider(host) {
  const h = normalizeDomain(host);
  return PROVIDERS.find((p) => p.re.test(h)) || null;
}

function parseMxData(data) {
  const m = /^(\d+)\s+(.*)$/.exec(String(data).trim());
  if (!m) return { pref: null, host: normalizeDomain(data) };
  const host = m[2].trim().replace(/\.$/, '').toLowerCase();
  return { pref: Number(m[1]), host };
}

async function analyzeMx(resolver, domainInput) {
  const domain = normalizeDomain(domainInput);
  const r = await resolver.query(domain, 'MX');
  if (!isOk(r)) {
    return { domain, readable: false, found: false, records: [], error: r.error || `rcode ${r.rcode}`, nullMx: false, provider: null, providers: [] };
  }
  const records = r.answers
    .filter((a) => a.type === 'MX')
    .map((a) => parseMxData(a.data))
    .sort((a, b) => (a.pref ?? 0) - (b.pref ?? 0));
  const nullMx = records.length === 1 && (records[0].host === '' || records[0].host === '.') && records[0].pref === 0;
  const real = records.filter((x) => x.host && x.host !== '.');
  const providers = [];
  for (const rec of real) {
    const p = detectProvider(rec.host);
    if (p && !providers.some((x) => x.id === p.id)) providers.push({ id: p.id, name: p.name, gateway: !!p.gateway });
  }
  return {
    domain,
    readable: true,
    found: real.length > 0,
    nxdomain: r.rcode === 3,
    records: nullMx ? [{ pref: 0, host: '.' }] : real,
    nullMx,
    provider: providers.length ? providers[0].name : real.length ? 'Other / self-hosted' : null,
    providers,
    hasGateway: providers.some((p) => p.gateway),
  };
}

module.exports = { analyzeMx, detectProvider, parseMxData };
