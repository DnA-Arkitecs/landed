'use strict';

// Canned DNS for the three invented sample domains, so the "Try a sample" buttons work
// offline and always tell the same story. None of these domains or IPs is real:
// the IPs are from the documentation ranges 203.0.113.0/24 and 198.51.100.0/24.

const { makeZoneResolver } = require('./zone-resolver');

const KEY_1024 = 'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC5q/kgCJOj73gEuFZZ4qeDC+9SLtnMXRdJoFecCNV/RYlZsJk00Yk+MuG4zoF4dZxBksedJjGd8f1xtopKE2UMHPqjg62SWAU+k2+yf1mheL3+WRJz3sBpycTmegAeTE758rbRRuQOMbufGnDjZEWFJbvKUZW96nkuRGXujM5uSwIDAQAB';
const KEY_2048 = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAn3G0dJ2CWTZcT83iJKQSmdsV85MkGv8t05yZLiB+iRD9+aNKicz6ULGJ9iC7zXvJOVi8rq4cQ3xElA8whOA5DGzg0+PK7ZlWdISOF1O45PvMlbJsrT5p8MQOlv8GkkyJM//bDvBANJ/65Uneat0APEiO4c5dNqVTjehLXI+qq29OMS2qYIJYFg7UrHnozBX0peC4lgOh4zwvx3mOBAmJTrfdxMnOJPIrUxKvipXiEtaSLgK1ixBfi6HefgyqSN2VlxWutEdXSkvnUAV0i/CbXkiTaX2V0sD3FARk8MOazznMQbwXE7IX3Zs1Mi+xzoipgeI3sUT5P9NDtPCz1cxpEQIDAQAB';

const GOOGLE_MX = ['1 aspmx.l.google.com.', '5 alt1.aspmx.l.google.com.', '5 alt2.aspmx.l.google.com.', '10 alt3.aspmx.l.google.com.'];

// brightloopmail.example: a new domain on Microsoft 365, SPF does not list the sending IP, no DKIM,
// DMARC is p=none, the sending IP has no reverse DNS and is on SpamCop.
const BRIGHTLOOP = {
  'TXT brightloopmail.example': ['v=spf1 include:spf.protection.outlook.com ~all', 'MS=ms41820377'],
  'MX brightloopmail.example': ['0 brightloopmail-example.mail.protection.outlook.com.'],
  'A brightloopmail.example': ['203.0.113.10'],
  'TXT spf.protection.outlook.com': ['v=spf1 ip4:40.92.0.0/15 ip4:40.107.0.0/16 ip4:52.100.0.0/14 ip4:104.47.0.0/17 ip6:2a01:111:f400::/48 -all'],
  'TXT _dmarc.brightloopmail.example': ['v=DMARC1; p=none;'],
  'A brightloopmail.example.dbl.spamhaus.org': ['127.255.255.254'],
  'A brightloopmail.example.multi.uribl.com': ['127.0.0.1'],
  'A 25.113.0.203.bl.spamcop.net': ['127.0.0.2'],
  'A 25.113.0.203.zen.spamhaus.org': ['127.255.255.254'],
};

// pinecrestoutreach.example: a long SPF chain (12 lookups), DMARC p=none, a 1024-bit DKIM key, and a
// sending tool that signs and bounces with its own domain, so DMARC alignment fails.
const PINECREST = {
  'TXT pinecrestoutreach.example': ['v=spf1 include:_spf.google.com include:spf.mailhost-a.example include:spf.mailhost-b.example include:spf.mailhost-c.example mx a ~all'],
  'MX pinecrestoutreach.example': GOOGLE_MX,
  'A pinecrestoutreach.example': ['203.0.113.40'],
  'TXT _spf.google.com': ['v=spf1 include:_netblocks.google.com include:_netblocks2.google.com include:_netblocks3.google.com ~all'],
  'TXT _netblocks.google.com': ['v=spf1 ip4:35.190.247.0/24 ip4:64.233.160.0/19 ~all'],
  'TXT _netblocks2.google.com': ['v=spf1 ip4:66.102.0.0/20 ip4:74.125.0.0/16 ~all'],
  'TXT _netblocks3.google.com': ['v=spf1 ip4:172.217.0.0/19 ip4:209.85.128.0/17 ~all'],
  'TXT spf.mailhost-a.example': ['v=spf1 include:a1.mailhost-a.example include:a2.mailhost-a.example ip4:198.51.100.0/24 -all'],
  'TXT a1.mailhost-a.example': ['v=spf1 ip4:192.0.2.0/25 -all'],
  'TXT a2.mailhost-a.example': ['v=spf1 ip4:192.0.2.128/25 -all'],
  'TXT spf.mailhost-b.example': ['v=spf1 include:b1.mailhost-b.example -all'],
  'TXT b1.mailhost-b.example': ['v=spf1 ip4:203.0.113.128/26 -all'],
  'TXT spf.mailhost-c.example': ['v=spf1 ip4:203.0.113.192/26 -all'],
  'TXT _dmarc.pinecrestoutreach.example': ['v=DMARC1; p=none; rua=mailto:dmarc-reports@pinecrestoutreach.example'],
  'TXT google._domainkey.pinecrestoutreach.example': [`v=DKIM1; k=rsa; p=${KEY_1024}`],
  'PTR 44.100.51.198.in-addr.arpa': ['out44.mailhost-a.example.'],
  'A out44.mailhost-a.example': ['198.51.100.44'],
  'A pinecrestoutreach.example.dbl.spamhaus.org': ['127.255.255.254'],
  'A 44.100.51.198.zen.spamhaus.org': ['127.255.255.254'],
};

// lanternpath.example: 25 days old, SPF and a 2048-bit DKIM key are fine, no DMARC, and the sending
// IP has a PTR that does not resolve back to it.
const LANTERNPATH = {
  'TXT lanternpath.example': ['v=spf1 include:_spf.mailhost-a.example -all'],
  'TXT _spf.mailhost-a.example': ['v=spf1 ip4:198.51.100.64/26 -all'],
  'MX lanternpath.example': GOOGLE_MX,
  'A lanternpath.example': ['203.0.113.77'],
  'TXT k1._domainkey.lanternpath.example': [`v=DKIM1; k=rsa; p=${KEY_2048}`],
  'PTR 77.100.51.198.in-addr.arpa': ['mail77.lanternpath.example.'],
  'A mail77.lanternpath.example': ['198.51.100.78'],
  'A lanternpath.example.dbl.spamhaus.org': ['127.255.255.254'],
  'A 77.100.51.198.zen.spamhaus.org': ['127.255.255.254'],
};

const SAMPLES = {
  'brightloopmail.example': { zone: BRIGHTLOOP, ageDays: 12 },
  'pinecrestoutreach.example': { zone: PINECREST, ageDays: 410 },
  'lanternpath.example': { zone: LANTERNPATH, ageDays: 25 },
};

function rdapFetch(ageDays, now) {
  const reg = new Date((now ? new Date(now).getTime() : Date.now()) - ageDays * 86400000).toISOString();
  return async function fetchImpl() {
    return {
      ok: true,
      status: 200,
      async json() {
        return { objectClassName: 'domain', events: [{ eventAction: 'registration', eventDate: reg }, { eventAction: 'last changed', eventDate: reg }] };
      },
    };
  };
}

// Returns { resolver, fetchImpl } for an invented sample domain, or null for any other domain.
function sampleEnv(domain, now) {
  const s = SAMPLES[String(domain || '').toLowerCase()];
  if (!s) return null;
  return { resolver: makeZoneResolver(s.zone), fetchImpl: rdapFetch(s.ageDays, now) };
}

module.exports = { sampleEnv, SAMPLES, KEY_1024, KEY_2048 };
