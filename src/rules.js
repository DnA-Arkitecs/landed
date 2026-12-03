'use strict';

// Turns raw tool output into findings, and findings into a case report.
// This is the ground truth: the model reasons over these findings, and when the
// model is missing or fails, the report is built from them alone ("rules-only").
//
// finding = { id, severity, title, check, category, priority, evidence, why, fix, symptom, source }
// fix     = { kind: 'dns' | 'setting' | 'sending', host, type, value, note }

const { authorizesIp } = require('./tools/spf');
const { orgDomain, normalizeDomain } = require('./util');

const SEVERITY_RANK = { critical: 0, warning: 1, info: 2, pass: 3 };
const RECHECKABLE = ['spf', 'dkim', 'dmarc', 'mx', 'blocklists', 'rdns', 'age'];

function F(id, severity, title, o) {
  return {
    id, severity, title,
    check: o.check || null,
    category: o.category || 'config',
    priority: o.priority == null ? 50 : o.priority,
    evidence: o.evidence || '',
    why: o.why || '',
    fix: o.fix || null,
    symptom: !!o.symptom,
    source: 'rules',
  };
}

const dnsFix = (host, type, value, note) => ({ kind: 'dns', host, type, value, note: note || '' });
const settingFix = (note, value) => ({ kind: 'setting', host: null, type: null, value: value || null, note });
const sendingFix = (note, value) => ({ kind: 'sending', host: null, type: null, value: value || null, note });

function renderAuth(r) {
  if (!r) return '';
  const props = Object.entries(r.props || {}).map(([k, v]) => `${k}=${v}`).join(' ');
  return `${r.method}=${r.result}${r.comment ? ` (${r.comment})` : ''}${props ? ' ' + props : ''}`;
}

// ---------- SPF ----------

const SPF_INCLUDE_BY_PROVIDER = {
  google: 'include:_spf.google.com',
  microsoft365: 'include:spf.protection.outlook.com',
  zoho: 'include:zoho.com',
  proton: 'include:_spf.protonmail.ch',
  fastmail: 'include:spf.messagingengine.com',
};

function providerInclude(mx) {
  if (!mx || !mx.providers) return null;
  for (const p of mx.providers) if (SPF_INCLUDE_BY_PROVIDER[p.id]) return SPF_INCLUDE_BY_PROVIDER[p.id];
  return null;
}

function mergeSpfRecords(records) {
  const seen = new Set();
  const terms = [];
  let all = null;
  for (const rec of records) {
    for (const t of rec.trim().split(/\s+/).slice(1)) {
      if (/^[+\-~?]?all$/i.test(t)) {
        if (!all) all = t.toLowerCase();
        continue;
      }
      if (!seen.has(t.toLowerCase())) {
        seen.add(t.toLowerCase());
        terms.push(t);
      }
    }
  }
  return ['v=spf1', ...terms, all && all !== '+all' && all !== '?all' ? all : '~all'].join(' ');
}

function spfFindings(spf, ev) {
  const out = [];
  const d = spf.domain;
  if (spf.readable === false) {
    out.push(F('spf.unread', 'info', 'SPF could not be read', { check: 'spf', category: 'config', priority: 90, evidence: `DNS error: ${spf.error}`, why: 'The DNS lookup failed, so SPF was not judged either way.' }));
    return out;
  }
  if (!spf.found) {
    if (spf.domainExists === false) {
      out.push(F('dns.nxdomain', 'critical', 'This domain does not exist in DNS', {
        check: 'spf', category: 'config', priority: 1,
        evidence: `A TXT lookup for ${d} returned NXDOMAIN (no such domain).`,
        why: 'A domain that does not resolve cannot pass SPF, DKIM or DMARC, and replies cannot reach it. Check the spelling, or that the domain is registered and its name servers are set.',
        fix: settingFix('Confirm the exact sending domain and that it is registered with working name servers.'),
      }));
      return out;
    }
    const inc = providerInclude(ev.mx);
    const value = `v=spf1 ${inc ? inc + ' ' : 'include:<your sending tool\'s SPF domain> '}~all`;
    out.push(F('spf.missing', 'critical', 'No SPF record', {
      check: 'spf', category: 'authentication', priority: 20,
      evidence: `No TXT record starting with v=spf1 was found at ${d}.`,
      why: 'SPF tells receivers which servers may send as your domain. Without it, mail from your domain fails the first authentication check and is far more likely to be filtered.',
      fix: dnsFix(d, 'TXT', value, `${inc ? 'This include matches the mail provider found in your MX records. ' : ''}Add one include for every service that sends as ${d} (your sending tool shows its include value in its domain setup). Keep the total at 10 DNS lookups or fewer.`),
    }));
    return out;
  }

  const rec = spf.record;
  let problem = false;
  if (spf.multiple) {
    problem = true;
    out.push(F('spf.multiple', 'critical', 'More than one SPF record', {
      check: 'spf', category: 'authentication', priority: 18,
      evidence: spf.records.map((r) => `TXT ${d}: ${r}`).join('\n'),
      why: 'A domain must publish exactly one SPF record. With two, receivers return a permanent error and SPF fails for everyone.',
      fix: dnsFix(d, 'TXT', mergeSpfRecords(spf.records), 'Delete both existing SPF records and publish this single merged record instead.'),
    }));
  }
  if (spf.overLimit) {
    problem = true;
    const costs = spf.includes.slice().sort((a, b) => b.cost - a.cost).map((i) => `${i.mechanism} (${i.cost})`).join(', ');
    out.push(F('spf.too_many_lookups', 'critical', `SPF needs ${spf.lookups} DNS lookups, the limit is 10`, {
      check: 'spf', category: 'authentication', priority: 16,
      evidence: `TXT ${d}: ${rec}\nCounted ${spf.lookups} lookup mechanisms (include, a, mx, ptr, exists, redirect), including those inside included records. Cost per include: ${costs || 'none'}.`,
      why: 'Receivers stop at 10 lookups and return a permanent error, so SPF fails even when your sending service is listed.',
      fix: dnsFix(d, 'TXT', `v=spf1 include:<service-that-sends-as-${d}> ~all`, `Remove includes for services that do not send as ${d}, starting with the most expensive ones above, until the total is 10 or fewer. Or send that mail stream from a dedicated subdomain with its own short SPF record.`),
    }));
  }
  if (spf.voidOver) {
    problem = true;
    out.push(F('spf.void_lookups', 'warning', `SPF has ${spf.voidLookups} lookups that return nothing`, {
      check: 'spf', category: 'authentication', priority: 35,
      evidence: spf.errors.join('; ') || `${spf.voidLookups} void lookups`,
      why: 'More than 2 lookups that return no data cause a permanent SPF error at strict receivers.',
      fix: dnsFix(d, 'TXT', null, 'Remove the include, a or mx entries that point at names that no longer exist.'),
    }));
  }
  const brokenInclude = spf.errors.filter((e) => /no SPF record|does not exist|loop/.test(e));
  if (brokenInclude.length) {
    problem = true;
    out.push(F('spf.broken_include', 'critical', 'SPF points at a record that does not work', {
      check: 'spf', category: 'authentication', priority: 17,
      evidence: brokenInclude.join('\n'),
      why: 'An include or redirect that cannot be followed makes SPF return a permanent error for the whole record.',
      fix: dnsFix(d, 'TXT', null, 'Remove or correct the broken include shown above, then re-check.'),
    }));
  }
  if (spf.all && spf.all.qualifier === '+') {
    problem = true;
    out.push(F('spf.plus_all', 'critical', 'SPF allows anyone to send as your domain (+all)', {
      check: 'spf', category: 'authentication', priority: 12,
      evidence: `TXT ${d}: ${rec}`,
      why: '+all authorizes every server on the internet, so SPF protects nothing and receivers treat the record as a red flag.',
      fix: dnsFix(d, 'TXT', rec.replace(/(^|\s)\+?all(?=\s|$)/i, '$1~all'), 'Replace +all with ~all (or -all once you are sure every sender is listed).'),
    }));
  } else if (spf.all && spf.all.qualifier === '?') {
    problem = true;
    out.push(F('spf.neutral_all', 'warning', 'SPF ends in ?all (neutral)', {
      check: 'spf', category: 'authentication', priority: 38,
      evidence: `TXT ${d}: ${rec}`,
      why: '?all says "no opinion", so SPF gives receivers nothing to act on.',
      fix: dnsFix(d, 'TXT', rec.replace(/(^|\s)\?all(?=\s|$)/i, '$1~all'), 'Change ?all to ~all (or -all).'),
    }));
  } else if (!spf.all && !spf.redirect) {
    problem = true;
    out.push(F('spf.no_all', 'warning', 'SPF has no closing "all" term', {
      check: 'spf', category: 'authentication', priority: 38,
      evidence: `TXT ${d}: ${rec}`,
      why: 'Without a closing all, receivers do not know what to do with servers that are not listed.',
      fix: dnsFix(d, 'TXT', `${rec} ~all`, 'Add ~all at the end of the record.'),
    }));
  }
  if (spf.usesPtr) {
    out.push(F('spf.ptr', 'warning', 'SPF uses the ptr mechanism', {
      check: 'spf', category: 'authentication', priority: 60,
      evidence: `TXT ${d}: ${rec}`,
      why: 'ptr is deprecated, slow and costs a lookup. Some receivers ignore it.',
      fix: dnsFix(d, 'TXT', null, 'Replace ptr with explicit ip4 or include entries.'),
    }));
  }
  if (spf.unknownMechanisms && spf.unknownMechanisms.length) {
    problem = true;
    out.push(F('spf.syntax', 'warning', 'SPF contains terms receivers will not understand', {
      check: 'spf', category: 'authentication', priority: 36,
      evidence: `Unrecognised: ${spf.unknownMechanisms.join(' ')}`,
      why: 'An unknown term causes a permanent error at receivers that follow the standard.',
      fix: dnsFix(d, 'TXT', null, 'Remove or fix the unrecognised terms.'),
    }));
  }
  if (!problem) {
    out.push(F('spf.ok', 'pass', 'SPF is valid', {
      check: 'spf', category: 'authentication', priority: 99,
      evidence: `TXT ${d}: ${rec}\n${spf.lookups} of 10 DNS lookups used, ends in ${spf.all ? spf.all.raw : 'redirect'}.`,
      why: 'One record, under the lookup limit, and it ends with a policy.',
    }));
  }
  return out;
}

// ---------- DMARC ----------

const DMARC_ORDER = ['v', 'p', 'sp', 'rua', 'ruf', 'adkim', 'aspf', 'fo', 'ri', 'pct'];

function buildDmarc(domain, dmarc, policy) {
  const tags = { v: 'DMARC1', ...(dmarc && dmarc.tags ? dmarc.tags : {}) };
  tags.v = 'DMARC1';
  tags.p = policy;
  tags.pct = '100';
  if (!tags.rua) tags.rua = `mailto:dmarc@${domain}`;
  const keys = DMARC_ORDER.filter((k) => tags[k] !== undefined).concat(Object.keys(tags).filter((k) => !DMARC_ORDER.includes(k)));
  return keys.map((k) => `${k}=${tags[k]}`).join('; ');
}

function dmarcFindings(dmarc, ev) {
  const out = [];
  const d = dmarc.domain;
  if (dmarc.readable === false) {
    out.push(F('dmarc.unread', 'info', 'DMARC could not be read', { check: 'dmarc', priority: 90, evidence: `DNS error: ${dmarc.error}`, why: 'The DNS lookup failed, so DMARC was not judged either way.' }));
    return out;
  }
  if (!dmarc.found) {
    out.push(F('dmarc.missing', 'critical', 'No DMARC record', {
      check: 'dmarc', category: 'authentication', priority: 25,
      evidence: `No v=DMARC1 TXT record at _dmarc.${d}${dmarc.org !== d ? ` or _dmarc.${dmarc.org}` : ''}.`,
      why: 'Major mailbox providers now expect a DMARC record from anyone sending business email. Without one, a message that fails SPF or DKIM has no policy to fall back on and is judged on reputation alone.',
      fix: dnsFix(`_dmarc.${d}`, 'TXT', `v=DMARC1; p=none; rua=mailto:dmarc@${d}; pct=100`, `Stage 1: publish this monitoring record today. Create the dmarc@${d} mailbox (or use the address from a DMARC report service). After about two weeks of clean reports, change p=none to p=quarantine.`),
    }));
    return out;
  }
  let problem = false;
  const host = dmarc.host;
  if (dmarc.multiple) {
    problem = true;
    out.push(F('dmarc.multiple', 'critical', 'More than one DMARC record', {
      check: 'dmarc', category: 'authentication', priority: 24,
      evidence: `Several v=DMARC1 records at ${host}.`,
      why: 'With more than one DMARC record, receivers ignore all of them.',
      fix: dnsFix(host, 'TXT', buildDmarc(d, dmarc, dmarc.policy === 'reject' ? 'reject' : 'quarantine'), 'Delete the extra records and keep only this one.'),
    }));
  }
  if (!dmarc.validPolicy) {
    problem = true;
    out.push(F('dmarc.invalid', 'critical', 'DMARC record has no valid policy', {
      check: 'dmarc', category: 'authentication', priority: 24,
      evidence: `TXT ${host}: ${dmarc.record}`,
      why: 'The p= tag is missing or not one of none, quarantine, reject, so receivers discard the record.',
      fix: dnsFix(host, 'TXT', buildDmarc(d, dmarc, 'quarantine'), 'Publish this corrected record.'),
    }));
  } else if (dmarc.policy === 'none') {
    problem = true;
    out.push(F('dmarc.p_none', 'warning', 'DMARC policy is none (monitoring only)', {
      check: 'dmarc', category: 'authentication', priority: 40,
      evidence: `TXT ${host}: ${dmarc.record}`,
      why: 'p=none tells receivers to take no action on mail that fails authentication. It is fine as a first step, but it earns no trust and the weak policy is one reason mail from new senders gets judged harshly.',
      fix: dnsFix(host, 'TXT', buildDmarc(d, dmarc, 'quarantine'), 'Staged from p=none: first make sure every real sender passes SPF or DKIM aligned with your domain. If you are unsure, set pct=25 for a week, then raise it to 100.'),
    }));
  }
  if (dmarc.pct < 100) {
    problem = true;
    out.push(F('dmarc.pct', 'warning', `DMARC applies to only ${dmarc.pct}% of mail`, {
      check: 'dmarc', category: 'authentication', priority: 45,
      evidence: `TXT ${host}: ${dmarc.record}`,
      why: 'pct below 100 means the policy is applied to a sample of failing mail only.',
      fix: dnsFix(host, 'TXT', buildDmarc(d, dmarc, dmarc.policy || 'quarantine'), 'Raise pct to 100 once reports show your real senders pass.'),
    }));
  }
  if (!dmarc.hasRua) {
    problem = true;
    out.push(F('dmarc.no_rua', 'warning', 'DMARC has no report address', {
      check: 'dmarc', category: 'authentication', priority: 50,
      evidence: `TXT ${host}: ${dmarc.record}`,
      why: 'Without rua= you never see which senders fail DMARC for your domain, so you cannot tighten the policy safely.',
      fix: dnsFix(host, 'TXT', buildDmarc(d, dmarc, dmarc.policy || 'none'), `Adds rua=mailto:dmarc@${d}. Create that mailbox or use a DMARC report service address.`),
    }));
  }
  if (dmarc.adkim === 's' || dmarc.aspf === 's') {
    out.push(F('dmarc.strict_alignment', 'info', 'DMARC uses strict alignment', {
      check: 'dmarc', category: 'authentication', priority: 70,
      evidence: `TXT ${host}: ${dmarc.record}`,
      why: 'Strict alignment means the signing or bounce domain must match your From domain exactly. Mail sent through a tool that uses a subdomain will fail.',
    }));
  }
  if (dmarc.source === 'organizational') {
    out.push(F('dmarc.inherited', 'info', `DMARC is inherited from ${dmarc.org}`, {
      check: 'dmarc', category: 'authentication', priority: 80,
      evidence: `No record at _dmarc.${d}; using TXT ${host}: ${dmarc.record}`,
      why: 'The subdomain follows the organizational domain\'s policy unless it publishes its own.',
    }));
  }
  if (!problem) {
    out.push(F('dmarc.ok', 'pass', `DMARC is enforcing (${dmarc.policy})`, {
      check: 'dmarc', category: 'authentication', priority: 99,
      evidence: `TXT ${host}: ${dmarc.record}`,
      why: 'A valid policy of quarantine or reject at 100% with a report address.',
    }));
  }
  return out;
}

// ---------- DKIM ----------

function dkimFindings(dkim, ev) {
  const out = [];
  const d = dkim.domain;
  if (dkim.allUnreadable) {
    out.push(F('dkim.unread', 'info', 'DKIM could not be read', { check: 'dkim', priority: 90, evidence: `DNS error: ${dkim.sampleError}`, why: 'Every selector lookup failed, so DKIM was not judged either way.' }));
    return out;
  }
  const keys = dkim.found;
  if (keys.length === 0) {
    const mxId = ev.mx && ev.mx.providers && ev.mx.providers[0] ? ev.mx.providers[0].id : null;
    const how = mxId === 'google'
      ? 'In Google Admin: Apps, Google Workspace, Gmail, Authenticate email, generate a 2048-bit key, publish the TXT record it shows at google._domainkey, then click Start authentication.'
      : mxId === 'microsoft365'
        ? 'In Microsoft Defender: Email and collaboration, Policies, Email authentication settings, DKIM, select the domain and enable signing. Publish the two selector1 and selector2 CNAME records it shows.'
        : 'In your mail provider or sending tool, open the domain or authentication settings, turn on DKIM signing for this domain, and publish the TXT or CNAME records it shows.';
    out.push(F('dkim.none_found', 'warning', 'No DKIM key found', {
      check: 'dkim', category: 'authentication', priority: 30,
      evidence: `Probed ${dkim.selectorsChecked} common selectors at <selector>._domainkey.${d}${dkim.userSelector ? ` (including your selector "${dkim.userSelector}")` : ''} and none returned a key.`,
      why: 'DKIM is the signature that proves a message was not changed and came from your domain. Without it, DMARC can only pass through SPF, which breaks as soon as a sending tool uses its own bounce domain. A key under a selector we did not probe would not show here: give the selector from a real message header to be sure.',
      fix: settingFix(how),
    }));
  } else if (dkim.userSelectorMissing) {
    out.push(F('dkim.selector_missing', 'warning', `No key at your selector "${dkim.userSelector}"`, {
      check: 'dkim', category: 'authentication', priority: 28,
      evidence: `${dkim.userSelector}._domainkey.${d} returned no DKIM key.`,
      why: 'If your messages are signed with this selector, receivers cannot verify the signature.',
      fix: settingFix(`Publish the key your sending tool shows for selector ${dkim.userSelector}, or correct the selector name.`),
    }));
  }
  for (const k of keys) {
    if (k.revoked) {
      out.push(F(`dkim.revoked.${k.wildcard ? 'wildcard' : k.selector}`, keys.every((x) => x.revoked) ? 'warning' : 'info',
        k.wildcard ? 'Every DKIM selector returns a revoked key (wildcard)' : `DKIM key "${k.selector}" is revoked`, {
        check: 'dkim', category: 'authentication', priority: 31,
        evidence: `${k.host}: ${k.record}`,
        why: k.wildcard
          ? 'A wildcard record with an empty p= tag says that no DKIM key is valid for this domain. That is correct for a domain that sends no mail, and a problem for one that does.'
          : 'An empty p= tag means the key was revoked, so mail signed with it fails verification.',
        fix: settingFix(k.wildcard ? `If ${d} sends mail, remove the wildcard record at ${k.host} and publish a real key at your sending selector.` : 'Publish a new key and sign with it, or delete the old record if it is not used.'),
      }));
    } else if (k.bits && k.bits < 2048 && k.keyType === 'rsa') {
      out.push(F(`dkim.weak_key.${k.selector}`, k.bits < 1024 ? 'critical' : 'warning', `DKIM key "${k.selector}" is ${k.bits}-bit`, {
        check: 'dkim', category: 'authentication', priority: 42,
        evidence: `${k.host}: ${k.record.slice(0, 120)}${k.record.length > 120 ? '...' : ''}\nRSA modulus ${k.bits} bits${k.bitsEstimated ? ' (estimated from key length)' : ''}.`,
        why: k.bits < 1024 ? 'Keys under 1024 bits are rejected by major receivers.' : '1024-bit keys are the minimum receivers accept and are treated as weak. 2048-bit is the standard.',
        fix: settingFix(`Generate a 2048-bit key in your mail provider, publish it as a new selector at <new-selector>._domainkey.${d}, switch signing to it, and delete ${k.selector} after a week. A 2048-bit key is longer than 255 characters, so the TXT value must be split into two quoted strings (most DNS hosts do this for you).`),
      }));
    }
    if (k.testing) {
      out.push(F(`dkim.testing.${k.selector}`, 'info', `DKIM key "${k.selector}" is in test mode`, {
        check: 'dkim', category: 'authentication', priority: 75,
        evidence: `${k.host}: ${k.record}`,
        why: 't=y marks the key as a test, and some receivers ignore signatures from test keys.',
        fix: dnsFix(k.host, 'TXT', k.record.replace(/;\s*t=y/i, ''), 'Remove t=y once signing works.'),
      }));
    }
  }
  const good = keys.filter((k) => !k.revoked && (k.bits === null || k.bits >= 2048 || k.keyType !== 'rsa'));
  if (good.length && !out.some((f) => f.severity === 'critical' || f.severity === 'warning')) {
    out.push(F('dkim.ok', 'pass', 'DKIM key found', {
      check: 'dkim', category: 'authentication', priority: 99,
      evidence: good.map((k) => `${k.host} (${k.bits ? k.bits + '-bit ' : ''}${k.keyType})`).join('\n'),
      why: 'A valid public key is published. Whether your messages are actually signed with it shows in the headers of a real message.',
    }));
  }
  return out;
}

// ---------- MX ----------

function mxFindings(mx) {
  const out = [];
  const d = mx.domain;
  if (mx.readable === false) {
    out.push(F('mx.unread', 'info', 'MX could not be read', { check: 'mx', priority: 90, evidence: `DNS error: ${mx.error}`, why: 'The DNS lookup failed.' }));
    return out;
  }
  if (mx.nullMx) {
    out.push(F('mx.null', 'warning', 'The domain accepts no mail (null MX)', {
      check: 'mx', category: 'config', priority: 44,
      evidence: `MX ${d}: 0 .`,
      why: 'A null MX declares that the domain never receives mail. Replies to your emails would bounce, and filters treat a sender that cannot receive replies as less trustworthy.',
      fix: dnsFix(d, 'MX', '10 <your-mail-host>.', 'Point the domain at a real mailbox host, or send from a domain that has one.'),
    }));
  } else if (!mx.found) {
    out.push(F('mx.missing', 'warning', 'No MX records', {
      check: 'mx', category: 'config', priority: 44,
      evidence: `No MX records at ${d}${mx.nxdomain ? ' (the domain does not exist)' : ''}.`,
      why: 'Without MX records the domain cannot receive replies, which hurts trust and loses real answers.',
      fix: dnsFix(d, 'MX', '10 <your-mail-host>.', 'Add the MX records your mail provider gives you.'),
    }));
  } else {
    out.push(F('mx.provider', 'info', `Mail is hosted at ${mx.provider}`, {
      check: 'mx', category: 'config', priority: 95,
      evidence: mx.records.map((r) => `MX ${d}: ${r.pref} ${r.host}`).join('\n'),
      why: mx.hasGateway ? 'A security gateway sits in front of this mail. Gateways tend to be stricter with first-contact mail than the large mailbox providers.' : 'Replies can reach this domain.',
    }));
  }
  return out;
}

// ---------- Blocklists ----------

const DELIST = {
  'dbl.spamhaus.org': 'https://check.spamhaus.org/',
  'zen.spamhaus.org': 'https://check.spamhaus.org/',
  'multi.surbl.org': 'https://www.surbl.org/surbl-analysis',
  'multi.uribl.com': 'https://admin.uribl.com/',
  'b.barracudacentral.org': 'https://www.barracudacentral.org/lookups/lookup-reputation',
  'bl.spamcop.net': 'https://www.spamcop.net/bl.shtml',
};

function blocklistFindings(bl, kind) {
  const out = [];
  const subject = kind === 'ip' ? bl.ip : bl.target;
  for (const r of bl.results) {
    if (r.status !== 'listed') continue;
    const pbl = kind === 'ip' && r.pblOnly;
    out.push(F(`blocklist.${kind}.${r.list}`, pbl ? 'warning' : 'critical', `${subject} is listed on ${r.name}`, {
      check: 'blocklists', category: 'reputation', priority: pbl ? 22 : 10,
      evidence: `${kind === 'ip' ? subject.split('.').reverse().join('.') : subject}.${r.list} -> ${r.code} (${r.meaning})`,
      why: pbl ? 'This IP range is meant for end users, not mail servers. Receivers that use this list refuse mail from it.' : 'Receivers that check this list reject or junk mail from a listed domain or IP, so this alone can explain missing mail.',
      fix: sendingFix(`Stop sending from ${kind === 'ip' ? 'this IP' : 'this domain'} until the cause is fixed (bad list, spam complaints, a compromised account). Then look it up and follow the removal steps at ${DELIST[r.list] || 'the list operator\'s site'}. Removal is refused if the cause is still there.`),
    }));
  }
  const unread = bl.results.filter((r) => r.status === 'could_not_read');
  if (unread.length) {
    out.push(F(`blocklist.${kind}.unread`, 'info', `${unread.length} block list${unread.length > 1 ? 's' : ''} could not be read`, {
      check: 'blocklists', category: 'reputation', priority: 85,
      evidence: unread.map((r) => `${r.name}: ${r.reason}`).join('\n'),
      why: 'Several block lists refuse queries that arrive through public DNS resolvers. A refused query says nothing about whether you are listed, so these lists are reported as unread and never as clean.',
    }));
  }
  const clean = bl.results.filter((r) => r.status === 'clean');
  if (clean.length && !out.some((f) => f.severity === 'critical' || f.severity === 'warning')) {
    out.push(F(`blocklist.${kind}.clean`, 'pass', `${subject} is not on ${clean.map((r) => r.name).join(', ')}`, {
      check: 'blocklists', category: 'reputation', priority: 99,
      evidence: clean.map((r) => `${r.name}: not listed`).join('\n'),
      why: unread.length ? `Only the lists that answered are counted. ${unread.length} could not be read.` : 'No listing found.',
    }));
  }
  return out;
}

// ---------- rDNS and age ----------

function rdnsFindings(rd) {
  const out = [];
  if (rd.supported === false) return out;
  if (rd.readable === false) {
    out.push(F('rdns.unread', 'info', 'Reverse DNS could not be read', { check: 'rdns', priority: 90, evidence: `DNS error: ${rd.error}`, why: 'The PTR lookup failed.' }));
    return out;
  }
  if (!rd.hasPtr) {
    out.push(F('rdns.missing', 'critical', `${rd.ip} has no reverse DNS`, {
      check: 'rdns', category: 'infrastructure', priority: 26,
      evidence: `PTR ${rd.ip.split('.').reverse().join('.')}.in-addr.arpa returned no name.`,
      why: 'Receivers expect a sending IP to have a PTR record that resolves back to it. Without one, Gmail rejects the mail outright (error 5.7.25) and others score it as spam.',
      fix: sendingFix(`Reverse DNS is set by whoever owns the IP, not in your domain's DNS. Ask your sending provider or host to set the PTR of ${rd.ip} to a hostname that resolves back to ${rd.ip}.`),
    }));
  } else if (!rd.forwardConfirmed) {
    out.push(F('rdns.mismatch', 'warning', `Reverse DNS for ${rd.ip} does not resolve back to it`, {
      check: 'rdns', category: 'infrastructure', priority: 33,
      evidence: `PTR ${rd.ip} -> ${rd.ptr.join(', ')}; forward lookup returned ${rd.forward.map((f) => f.ips.join('/') || 'nothing').join(', ')}.`,
      why: 'Forward-confirmed reverse DNS is a common spam check. A PTR whose name does not point back at the IP fails it.',
      fix: sendingFix(`Create an A record for ${rd.ptr[0]} that points to ${rd.ip}, or ask the IP owner to change the PTR to a name that already does.`),
    }));
  } else {
    out.push(F('rdns.ok', 'pass', `Reverse DNS for ${rd.ip} is confirmed`, {
      check: 'rdns', category: 'infrastructure', priority: 99,
      evidence: `PTR ${rd.ip} -> ${rd.ptr[0]} -> ${rd.ip}`,
      why: 'The PTR name resolves back to the same IP.',
    }));
  }
  return out;
}

function ageFindings(age) {
  const out = [];
  if (!age.readable) {
    out.push(F('age.unread', 'info', 'Domain age could not be read', { check: 'age', priority: 90, evidence: age.error || 'no registration date', why: 'The registry lookup (RDAP) did not return a registration date, so age was not judged.' }));
    return out;
  }
  const ev = `${age.domain} was registered ${age.registered}, ${age.ageDays} days ago.`;
  if (age.under30) {
    out.push(F('age.under30', 'critical', `Domain is only ${age.ageDays} days old`, {
      check: 'age', category: 'new_domain', priority: 27, evidence: ev,
      why: 'Mailbox providers give new domains almost no trust. In the first month, mail from a new domain is filtered far more often than the same mail from an older one.',
      fix: sendingFix('Warm the domain: start at 10 to 20 emails per mailbox per day to people likely to reply, add about 5 per mailbox per week, and keep volume low until the domain is 90 days old. Do not send a big list from a new domain.'),
    }));
  } else if (age.under90) {
    out.push(F('age.under90', 'warning', `Domain is only ${age.ageDays} days old`, {
      check: 'age', category: 'new_domain', priority: 46, evidence: ev,
      why: 'Domains under 90 days old still carry little reputation, so volume spikes and weak authentication are punished harder.',
      fix: sendingFix('Keep daily volume per mailbox low and steady, and grow it slowly while engagement stays healthy.'),
    }));
  } else {
    out.push(F('age.ok', 'pass', `Domain is ${age.ageDays} days old`, { check: 'age', category: 'new_domain', priority: 99, evidence: ev, why: 'Old enough that age is not a factor.' }));
  }
  return out;
}

// ---------- Headers ----------

function headerFindings(h, ev) {
  const out = [];
  if (!h || !h.parsed) return out;
  const dom = ev.domain;
  const fromDomain = h.identity.fromDomain;
  const al = h.alignment;

  if (h.forefront) {
    const ff = h.forefront;
    const line = ['SCL', 'SFV', 'CAT', 'SRV', 'IPV', 'PTR'].filter((k) => ff[k.toLowerCase()] !== null && ff[k.toLowerCase()] !== undefined).map((k) => `${k}:${ff[k.toLowerCase()]}`).join(';');
    if (ff.scl !== null && ff.scl >= 5) {
      out.push(F('hdr.scl', 'critical', `Microsoft scored the message SCL ${ff.scl} (spam)`, {
        check: 'headers', category: 'reputation', priority: 5, symptom: true,
        evidence: `X-Forefront-Antispam-Report: ${line}`,
        why: `SCL ${ff.scl} means ${ff.sclMeaning}. SCL is the result, not the cause: the problems listed above explain what pushed it up.`,
        fix: sendingFix('Fix the numbered problems above, then send a fresh test to a Microsoft 365 inbox and compare the new SCL.'),
      }));
    }
    if (ff.sfv && /^(SPM|BLK|SKB|SKS)$/.test(ff.sfv)) {
      const blocked = ff.sfv === 'BLK' || ff.sfv === 'SKB';
      out.push(F('hdr.sfv', blocked ? 'critical' : 'warning', `Spam filter verdict: ${ff.sfv}`, {
        check: 'headers', category: 'reputation', priority: 6, symptom: true,
        evidence: `X-Forefront-Antispam-Report: SFV:${ff.sfv}`,
        why: `SFV:${ff.sfv} means ${ff.sfvMeaning}.`,
        fix: blocked ? sendingFix('Ask the recipient to remove you from their blocked senders, or reach them another way.') : null,
      }));
    }
    if (ff.cat && /(SPM|BULK|PHSH|SPOOF|MALW|HSPM|IMP)/.test(ff.cat)) {
      const hard = /(HSPM|PHSH|SPOOF|MALW|HPHSH|HPHISH)/.test(ff.cat);
      out.push(F('hdr.cat', hard ? 'critical' : 'warning', `Microsoft categorised the message as ${ff.catMeaning}`, {
        check: 'headers', category: 'content_signals', priority: 7, symptom: true,
        evidence: `X-Forefront-Antispam-Report: CAT:${ff.cat}`,
        why: `CAT:${ff.cat} is the category the filter assigned: ${ff.catMeaning}.`,
      }));
    }
    if (ff.ptr === '' || (ff.ptr !== null && ff.ptr !== undefined && ff.ptr.trim() === '')) {
      out.push(F('hdr.ptr_missing', 'warning', 'Microsoft saw no reverse DNS for the sending IP', {
        check: 'headers', category: 'infrastructure', priority: 29, symptom: true,
        evidence: `X-Forefront-Antispam-Report: ${ff.cip ? 'CIP:' + ff.cip + ';' : ''}PTR:${ff.ptr}`,
        why: 'An empty PTR in the filter report means the connecting IP has no reverse DNS name.',
        fix: sendingFix('Ask your sending provider or host to set a PTR record for the sending IP (the reverse DNS check below confirms it).'),
      }));
    }
  } else if (h.exchangeScl && h.exchangeScl.value >= 5) {
    out.push(F('hdr.scl', 'critical', `Microsoft scored the message SCL ${h.exchangeScl.value} (spam)`, {
      check: 'headers', category: 'reputation', priority: 5, symptom: true,
      evidence: `X-MS-Exchange-Organization-SCL: ${h.exchangeScl.value}`, why: h.exchangeScl.meaning,
    }));
  }
  if (h.bcl && h.bcl.value >= 6) {
    out.push(F('hdr.bcl', 'warning', `Bulk complaint level ${h.bcl.value}`, {
      check: 'headers', category: 'reputation', priority: 14,
      evidence: `X-Microsoft-Antispam: BCL:${h.bcl.value}`,
      why: `BCL ${h.bcl.value} means ${h.bcl.meaning}. Microsoft puts a message with a BCL of 7 or more in the spam folder by default.`,
      fix: sendingFix('Cut volume, remove people who never open or reply, and make unsubscribing easy so fewer people hit the spam button.'),
    }));
  }
  if (h.spamAssassin && h.spamAssassin.spam) {
    out.push(F('hdr.spamassassin', 'critical', 'A SpamAssassin-style filter flagged the message', {
      check: 'headers', category: 'content_signals', priority: 8,
      evidence: `X-Spam-Status: ${h.spamAssassin.raw}`,
      why: `Score ${h.spamAssassin.score}${h.spamAssassin.required ? ` against a threshold of ${h.spamAssassin.required}` : ''}. Rules that fired: ${h.spamAssassin.tests.join(', ') || 'not listed'}.`,
      fix: sendingFix('Read the rule names that fired and remove what triggered them (link shorteners, image-only mail, missing authentication).'),
    }));
  }

  // Authentication results
  const spf = h.auth.spf;
  const dmarc = h.auth.dmarc;
  const dkims = h.auth.dkim;
  const bestDkim = dkims.find((x) => x.result === 'pass') || dkims[0] || null;
  const dmarcWouldFail = al.dmarcWouldPass === false;
  const weakSev = dmarcWouldFail ? 'critical' : 'warning';

  if (spf && spf.result !== 'pass') {
    out.push(F('hdr.spf', /^(fail|permerror|softfail|none)$/.test(spf.result) ? weakSev : 'warning', `SPF ${spf.result} at the receiver`, {
      check: 'headers', category: 'authentication', priority: 9, symptom: true,
      evidence: renderAuth(spf),
      why: spf.result === 'softfail' || spf.result === 'fail'
        ? 'The sending IP is not authorized by the SPF record of the envelope domain, so SPF could not vouch for the message.'
        : spf.result === 'none' ? 'The envelope domain has no SPF record.' : 'The receiver could not complete SPF evaluation.',
    }));
  } else if (!spf) {
    out.push(F('hdr.spf_missing', 'info', 'No SPF result in the headers', { check: 'headers', category: 'authentication', priority: 92, evidence: 'No spf= result found in Authentication-Results or Received-SPF.', why: 'The receiver may not write one, so this says nothing either way.' }));
  }
  if (dkims.length === 0) {
    if (h.auth.raw.length) {
      out.push(F('hdr.dkim', weakSev, 'No DKIM result at the receiver', {
        check: 'headers', category: 'authentication', priority: 9, symptom: true,
        evidence: `Authentication-Results: ${h.auth.raw[0].slice(0, 200)}`,
        why: 'The receiver found no DKIM signature to verify.',
      }));
    }
  } else if (bestDkim.result !== 'pass') {
    out.push(F('hdr.dkim', weakSev, `DKIM ${bestDkim.result} at the receiver`, {
      check: 'headers', category: 'authentication', priority: 9, symptom: true,
      evidence: renderAuth(bestDkim),
      why: bestDkim.result === 'none' ? 'The message carried no DKIM signature.' : 'A DKIM signature was present but did not verify.',
    }));
  }
  if (dmarc && dmarc.result !== 'pass') {
    out.push(F('hdr.dmarc', dmarc.result === 'fail' || dmarc.result === 'permerror' ? 'critical' : 'warning', `DMARC ${dmarc.result} at the receiver`, {
      check: 'headers', category: 'authentication', priority: 4, symptom: true,
      evidence: renderAuth(dmarc),
      why: dmarc.result === 'fail'
        ? 'Neither SPF nor DKIM passed in a way that lines up with the From domain, so DMARC failed. Fixing SPF alignment or DKIM signing fixes this.'
        : dmarc.result === 'none' ? 'The receiver found no DMARC policy for the From domain.' : 'The receiver could not evaluate DMARC.',
    }));
  }
  if (h.compauth && h.compauth.result !== 'pass') {
    out.push(F('hdr.compauth', 'critical', `Microsoft composite authentication failed (reason ${h.compauth.reason || 'unknown'})`, {
      check: 'headers', category: 'authentication', priority: 3, symptom: true,
      evidence: renderAuth(h.auth.compauth),
      why: `compauth is Microsoft's own verdict that combines SPF, DKIM and DMARC. Reason ${h.compauth.reason}: ${h.compauth.meaning}.`,
    }));
  }
  if (spf && spf.result === 'pass' && al.spfAligned === false && al.dkimAlignedPass !== true) {
    out.push(F('hdr.alignment', dmarc && dmarc.result === 'fail' ? 'critical' : 'warning', 'SPF passed, but for a different domain than your From address', {
      check: 'headers', category: 'authentication', priority: 13,
      evidence: `From: ${h.identity.from}\nReturn-Path domain: ${h.identity.returnPathDomain}\nDKIM signed by: ${h.identity.dkimDomains.join(', ') || 'nobody'}`,
      why: 'DMARC needs SPF or DKIM to pass for the same domain as the From address. Here SPF passed for the sending tool\'s domain and DKIM is not signed with yours, so DMARC cannot pass.',
      fix: settingFix(`In your sending tool, set up your own domain for DKIM signing and a custom return-path (bounce) domain on ${fromDomain || 'your domain'}, then publish the records it shows.`),
    }));
  }

  // Unsubscribe
  const lu = h.listUnsubscribe;
  if (!lu.present) {
    out.push(F('hdr.no_unsubscribe', 'warning', 'No List-Unsubscribe header', {
      check: 'headers', category: 'content_signals', priority: 47,
      evidence: 'The headers contain no List-Unsubscribe line.',
      why: 'Without it the mailbox provider cannot show its own unsubscribe button, so unhappy recipients press Report spam instead, and spam complaints are the most damaging signal there is.',
      fix: sendingFix('Add both headers in your sending tool. Replace the URL with your own.', 'List-Unsubscribe: <https://' + (dom || 'yourdomain.com') + '/unsubscribe?id=...>, <mailto:unsubscribe@' + (dom || 'yourdomain.com') + '>\nList-Unsubscribe-Post: List-Unsubscribe=One-Click'),
    }));
  } else if (!lu.oneClick) {
    out.push(F('hdr.no_oneclick', 'warning', 'List-Unsubscribe is not one-click', {
      check: 'headers', category: 'content_signals', priority: 48,
      evidence: `List-Unsubscribe: ${lu.raw}\nList-Unsubscribe-Post: ${lu.postHeader || '(missing)'}`,
      why: 'Gmail and Yahoo require one-click unsubscribe (RFC 8058) from bulk senders. The header needs an https address and a List-Unsubscribe-Post line.',
      fix: sendingFix('Add the post header and make sure the header has an https address.', 'List-Unsubscribe-Post: List-Unsubscribe=One-Click'),
    }));
  }
  if (al.messageIdMismatch) {
    out.push(F('hdr.message_id', 'info', 'Message-ID domain differs from the From domain', {
      check: 'headers', category: 'content_signals', priority: 88,
      evidence: `Message-ID domain: ${h.identity.messageIdDomain}; From domain: ${fromDomain}`,
      why: 'Common when a sending tool generates the ID. It is a small signal on its own.',
    }));
  }
  if (fromDomain && dom && orgDomain(fromDomain) !== orgDomain(dom)) {
    out.push(F('hdr.domain_mismatch', 'warning', 'The headers are from a different domain than the one you entered', {
      check: 'headers', category: 'config', priority: 12,
      evidence: `You entered ${dom}; the From address is ${fromDomain}.`,
      why: 'The DNS checks ran on the domain you entered, but the message was sent as the From domain. Run the checks on the From domain too.',
      fix: settingFix(`Run Landed again with ${fromDomain} as the domain.`),
    }));
  }
  if (h.sendingIp) {
    out.push(F('hdr.sending_ip', 'info', `Mail was sent from ${h.sendingIp}`, {
      check: 'headers', category: 'infrastructure', priority: 96,
      evidence: `Received chain: first external hop ${h.ips.origin || 'n/a'}; connecting IP ${h.ips.connecting || h.ips.cip || 'n/a'}.`,
      why: 'This is the IP block lists and reverse DNS are checked against.',
    }));
  }
  return out;
}

// ---------- Bounce ----------

function bounceFindings(b) {
  if (!b || !b.found) return [];
  const sev = b.category === 'our_reputation' || b.category === 'our_authentication' ? 'critical'
    : b.category === 'bad_address' ? 'warning' : 'info';
  const titles = {
    our_reputation: 'The bounce points at your sending reputation',
    our_authentication: 'The bounce points at your email authentication',
    recipient_policy: 'The bounce is the recipient\'s own policy',
    bad_address: 'The bounce says the address does not work',
    temporary: 'The bounce is a temporary deferral',
    unknown: 'The bounce was not recognised',
  };
  return [F(`bounce.${b.category}`, sev, titles[b.category], {
    check: 'bounce',
    category: b.category === 'our_reputation' ? 'reputation' : b.category === 'our_authentication' ? 'authentication' : b.category,
    priority: b.category === 'our_authentication' ? 11 : b.category === 'our_reputation' ? 11 : 55,
    evidence: `${b.excerpt || '(no code lines)'}${b.enhancedCodes.length ? `\nEnhanced code(s): ${b.enhancedCodes.join(', ')}` : ''}`,
    why: b.meaning + (b.provider ? ` (${b.provider})` : ''),
    fix: sendingFix(b.advice || 'Read the bounce for the reason.'),
    symptom: b.category === 'temporary' || b.category === 'recipient_policy',
  })];
}

// ---------- Cross-evidence ----------

function crossFindings(ev) {
  const out = [];
  const h = ev.headers && ev.headers.parsed ? ev.headers : null;
  const ip = (h && h.sendingIp) || ev.ip || null;

  // The receiver says SPF failed and the SPF record does not list the sending IP.
  if (ev.spf && ev.spf.found && ip && /^\d+\.\d+\.\d+\.\d+$/.test(ip)) {
    const verdict = authorizesIp(ev.spf, ip);
    const spfRes = h && h.auth.spf ? h.auth.spf.result : null;
    const rpDomain = h && h.identity.returnPathDomain ? orgDomain(h.identity.returnPathDomain) : null;
    const sameDomain = !rpDomain || rpDomain === orgDomain(ev.spf.domain);
    const headerSaysFail = spfRes && /^(softfail|fail|none|neutral)$/.test(spfRes);
    if (sameDomain && ((headerSaysFail && verdict !== 'pass') || verdict === 'not_listed' && !h)) {
      const rec = ev.spf.record;
      const value = /(^|\s)[~\-?+]?all(?=\s|$)/i.test(rec) ? rec.replace(/(\s)([~\-?+]?all)(?=\s|$)/i, `$1ip4:${ip} $2`) : `${rec} ip4:${ip}`;
      out.push(F('spf.ip_not_authorized', 'critical', `${ip} is not in your SPF record`, {
        check: 'spf', category: 'authentication', priority: 15,
        evidence: `${h && h.auth.spf ? renderAuth(h.auth.spf) + '\n' : ''}TXT ${ev.spf.domain}: ${rec}`,
        why: 'The server that actually sent the message is not authorized by your SPF record, so SPF soft fails or fails and DMARC loses its SPF leg.',
        fix: dnsFix(ev.spf.domain, 'TXT', value, `If ${ip} belongs to a sending tool or mail provider, add that service's include value instead of the bare IP (shown in its domain setup). Only authorize IPs you control.`),
      }));
    }
  }
  // Keys exist in DNS, yet the message was not signed.
  if (h && ev.dkim && ev.dkim.found.length && h.auth.dkim.length && !h.auth.dkim.some((x) => x.result === 'pass')) {
    const sel = ev.dkim.found.filter((k) => !k.revoked)[0];
    if (sel) {
      out.push(F('dkim.not_signing', 'warning', 'A DKIM key exists, but the message was not signed with it', {
        check: 'dkim', category: 'authentication', priority: 29,
        evidence: `DNS has a key at ${sel.host}; the receiver reported ${renderAuth(h.auth.dkim[0])}.`,
        why: 'Publishing a key does nothing until the sending service signs mail with it.',
        fix: settingFix(`In your sending tool, turn on DKIM signing for ${ev.domain} using the selector ${sel.selector}, then send a new test.`),
      }));
    }
  }
  return out;
}

// ---------- Assemble ----------

function analyze(ev) {
  const out = [];
  if (ev.spf) out.push(...spfFindings(ev.spf, ev));
  if (ev.dmarc) out.push(...dmarcFindings(ev.dmarc, ev));
  if (ev.dkim) out.push(...dkimFindings(ev.dkim, ev));
  if (ev.mx) out.push(...mxFindings(ev.mx));
  if (ev.domain_blocklists) out.push(...blocklistFindings(ev.domain_blocklists, 'domain'));
  for (const bl of Object.values(ev.ip_blocklists || {})) out.push(...blocklistFindings(bl, 'ip'));
  for (const rd of Object.values(ev.rdns || {})) out.push(...rdnsFindings(rd));
  if (ev.domain_age) out.push(...ageFindings(ev.domain_age));
  if (ev.headers) out.push(...headerFindings(ev.headers, ev));
  if (ev.bounce) out.push(...bounceFindings(ev.bounce));
  out.push(...crossFindings(ev));
  return sortFindings(dedupe(out));
}

function dedupe(findings) {
  const seen = new Set();
  return findings.filter((f) => (seen.has(f.id) ? false : (seen.add(f.id), true)));
}

function sortFindings(list) {
  // Within a severity, causes come before symptoms.
  return list.slice().sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || Number(a.symptom) - Number(b.symptom) || a.priority - b.priority);
}

function couldNotRead(ev) {
  const out = [];
  const add = (s) => out.push(s);
  for (const bl of [ev.domain_blocklists, ...Object.values(ev.ip_blocklists || {})].filter(Boolean)) {
    for (const r of bl.results) if (r.status === 'could_not_read') add(`${r.name} (${r.target}): ${r.reason}`);
  }
  if (ev.spf && ev.spf.readable === false) add(`SPF: ${ev.spf.error}`);
  if (ev.spf && ev.spf.unreadable) add('SPF: one or more included records could not be read');
  if (ev.dmarc && ev.dmarc.readable === false) add(`DMARC: ${ev.dmarc.error}`);
  if (ev.dkim && ev.dkim.allUnreadable) add(`DKIM: ${ev.dkim.sampleError}`);
  if (ev.mx && ev.mx.readable === false) add(`MX: ${ev.mx.error}`);
  if (ev.domain_age && !ev.domain_age.readable) add(`Domain age: ${ev.domain_age.error}`);
  for (const rd of Object.values(ev.rdns || {})) if (rd.readable === false) add(`Reverse DNS for ${rd.ip}: ${rd.error}`);
  if (ev.dkim && !ev.dkim.allUnreadable && ev.dkim.found.length === 0) add('DKIM: only common selector names can be probed. A key under a custom selector would not show; paste a header or give the selector.');
  return out;
}

const CATEGORY_LABELS = {
  authentication: 'authentication',
  reputation: 'reputation',
  new_domain: 'new_domain',
  content_signals: 'content_signals',
  infrastructure: 'infrastructure',
  recipient_policy: 'recipient_policy',
  bad_address: 'bad_address',
  temporary: 'temporary',
  config: 'config',
};

function shortReceiver(h) {
  if (/^Microsoft/.test(h.receiver)) return 'Microsoft 365';
  if (/^Gmail/.test(h.receiver)) return 'Gmail';
  if (/^Yahoo/.test(h.receiver)) return 'Yahoo';
  return 'The receiving server';
}

function receiverLead(ev) {
  const h = ev.headers && ev.headers.parsed ? ev.headers : null;
  if (h && h.forefront && h.forefront.scl !== null && h.forefront.scl >= 5) return `Microsoft 365 marked this message as spam (SCL ${h.forefront.scl}).`;
  if (h && h.auth.dmarc && h.auth.dmarc.result === 'fail') return `${shortReceiver(h)} reported DMARC fail for this message, so it was treated as unauthenticated.`;
  if (h && h.spamAssassin && h.spamAssassin.spam) return 'The receiving filter flagged this message as spam.';
  if (ev.bounce && ev.bounce.found) {
    const b = ev.bounce;
    const who = b.provider ? `${b.provider} rejected the message.` : 'The receiver rejected the message.';
    return `${who} ${b.meaning}`;
  }
  return null;
}

function joinCauses(titles) {
  return titles.map((s) => s.replace(/\.$/, '')).join('; ');
}

// Two different problems, not the same problem on two selectors.
function distinctTop(list, n) {
  const seen = new Set();
  const out = [];
  for (const f of list) {
    const key = f.id.split('.').slice(0, 2).join('.');
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
    if (out.length === n) break;
  }
  return out;
}

function buildVerdict(ev, findings) {
  let real = findings.filter((f) => !f.symptom && (f.severity === 'critical' || f.severity === 'warning'));
  const lead = receiverLead(ev);
  // The bounce finding is already the lead sentence; list the causes behind it.
  if (ev.bounce && ev.bounce.found && real.some((f) => !f.id.startsWith('bounce.'))) real = real.filter((f) => !f.id.startsWith('bounce.'));
  const crit = real.filter((f) => f.severity === 'critical');
  const top = distinctTop(crit.length ? crit : real, 2);
  const joined = joinCauses(top.map((f) => f.title));
  if (!top.length) {
    const symptoms = findings.filter((f) => f.symptom && (f.severity === 'critical' || f.severity === 'warning'));
    if (symptoms.length) return `${lead || 'The receiver flagged this message.'} The checks we could read do not show a clear cause; see what could not be read below.`;
    return `Nothing we could read explains the problem for ${ev.domain}. Authentication, DNS and block lists look fine, so look next at list quality, volume and the message itself.`;
  }
  if (lead) return `${lead} Behind it: ${joined}.`;
  return `${ev.domain} has ${real.length} delivery problem${real.length > 1 ? 's' : ''}; the biggest ${top.length > 1 ? 'are' : 'is'}: ${joined}.`;
}

function pickCategory(findings) {
  const real = findings.filter((f) => !f.symptom && (f.severity === 'critical' || f.severity === 'warning'));
  const pool = real.filter((f) => f.severity === 'critical');
  const pick = (pool.length ? pool : real)[0] || findings.find((f) => f.symptom && f.severity !== 'info' && f.severity !== 'pass');
  return pick ? CATEGORY_LABELS[pick.category] || 'config' : 'no_problem_found';
}

function pickConfidence(ev, findings) {
  const crit = findings.filter((f) => f.severity === 'critical' && !f.symptom);
  const direct = findings.some((f) => f.severity === 'critical' && (f.check === 'headers' || f.check === 'bounce'));
  const dns = crit.some((f) => !['headers', 'bounce'].includes(f.check));
  const listed = findings.some((f) => f.id.startsWith('blocklist.') && f.severity === 'critical');
  if ((direct && dns) || listed) return 'high';
  if (direct || dns) return 'medium';
  return 'low';
}

function fixOrder(findings) {
  return findings
    .filter((f) => !f.symptom && f.fix && (f.severity === 'critical' || f.severity === 'warning'))
    .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.priority - b.priority)
    .map((f) => f.id);
}

function recheckList(findings) {
  const names = [];
  for (const f of findings) {
    if ((f.severity === 'critical' || f.severity === 'warning') && RECHECKABLE.includes(f.check) && !names.includes(f.check)) names.push(f.check);
  }
  return names;
}

// Deterministic report from evidence. Also the base the model's report is checked against.
function buildReport(ev, extra = {}) {
  const findings = analyze(ev);
  return {
    domain: ev.domain,
    verdict: buildVerdict(ev, findings),
    confidence: pickConfidence(ev, findings),
    cause_category: pickCategory(findings),
    findings,
    fix_order: fixOrder(findings),
    recheck: recheckList(findings),
    could_not_read: couldNotRead(ev),
    mode: 'rules-only',
    model: null,
    provider: 'Meta Model API',
    steps: extra.steps || [],
    context: {
      domain: ev.domain,
      selector: (ev.dkim && ev.dkim.userSelector) || null,
      ip: (ev.headers && ev.headers.sendingIp) || ev.ip || null,
      receiver: ev.headers && ev.headers.parsed ? ev.headers.receiver : null,
    },
  };
}

// Re-evaluate only some checks (used by the Re-check button).
function evaluateChecks(ev, names) {
  const all = analyze(ev);
  const out = {};
  for (const name of names) {
    const mine = all.filter((f) => f.check === name);
    const bad = mine.filter((f) => f.severity === 'critical' || f.severity === 'warning');
    // Block lists that refuse public resolvers are always partly unread; that alone is not a failure.
    const unread = name === 'blocklists' ? [] : mine.filter((f) => /\.unread$/.test(f.id));
    const partial = name === 'blocklists' && mine.some((f) => /\.unread$/.test(f.id));
    out[name] = {
      pass: bad.length === 0 && unread.length === 0 && mine.length > 0,
      status: bad.length ? 'fail' : unread.length || mine.length === 0 ? 'unread' : 'pass',
      partial,
      findings: mine,
      failing: bad.map((f) => f.id),
    };
  }
  return out;
}

module.exports = {
  analyze, buildReport, evaluateChecks, couldNotRead, fixOrder, recheckList, sortFindings, mergeSpfRecords,
  buildDmarc, spfFindings, dmarcFindings, dkimFindings, mxFindings, blocklistFindings, rdnsFindings, ageFindings,
  headerFindings, bounceFindings, crossFindings, renderAuth, SEVERITY_RANK, RECHECKABLE,
};
