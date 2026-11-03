'use strict';

const { isIPv4, isPrivateIPv4, uniq } = require('../util');

// Which side caused a bounce? The enhanced SMTP code and the wording both matter.
// Categories:
//   recipient_policy    the receiving organization's own rules, not your reputation
//   our_reputation      your IP or domain has a poor reputation or is listed
//   our_authentication  SPF, DKIM, DMARC or reverse DNS is missing or failing
//   bad_address         the mailbox does not exist or the domain cannot receive mail
//   temporary           a deferral, rate limit or greylist: it may clear by itself
//   unknown

// Each rule: id, test(text, codes), category, provider, meaning, advice. First match with the
// highest specificity wins; every match is reported.
const RULES = [
  { id: 'ms-5.7.708', re: /\b5\.7\.708\b/, category: 'our_reputation', provider: 'Microsoft', meaning: 'Microsoft rejected traffic from your sending IP (it is on their block list or has a low reputation).', advice: 'Check the IP against block lists, pause sending from it, and request delisting through Microsoft\'s sender support form once the cause is fixed.' },
  { id: 'ms-5.7.750', re: /\b5\.7\.750\b/, category: 'our_reputation', provider: 'Microsoft', meaning: 'Microsoft blocked the client because it sends from a domain with no established reputation.', advice: 'Warm the domain slowly, send low volume to engaged recipients, and finish authentication before sending more.' },
  { id: 'ms-5.7.511', re: /\b5\.7\.511\b/, category: 'our_reputation', provider: 'Microsoft', meaning: 'Microsoft lists your sending IP as a banned sender.', advice: 'Fix the cause, then forward the bounce to the delisting address named in the message.' },
  { id: 'ms-5.7.50x', re: /\b5\.7\.(?:501|502|503|504|505|506|507|508)\b/, category: 'our_reputation', provider: 'Microsoft', meaning: 'Microsoft rejected the message because of the sending IP\'s reputation.', advice: 'Check the IP against block lists and review recent sending volume and complaints.' },
  { id: 'ms-5.7.129', re: /\b5\.7\.129\b/, category: 'recipient_policy', provider: 'Microsoft', meaning: 'The recipient organization\'s mail rules do not accept mail from this sender. This is their policy, not a fault in your DNS.', advice: 'Do not change DNS for this one. Remove the address from the list or reach the person another way.' },
  { id: 'ms-5.7.509', re: /\b5\.7\.509\b/, category: 'our_authentication', provider: 'Microsoft', meaning: 'Microsoft rejected the message because the sending domain fails DMARC and its policy says reject.', advice: 'Fix SPF and DKIM alignment so DMARC passes for this domain.' },
  { id: 'ms-5.7.515', re: /\b5\.7\.515\b/, category: 'our_authentication', provider: 'Microsoft', meaning: 'Microsoft requires SPF, DKIM and DMARC for high-volume senders and this domain does not meet it.', advice: 'Publish passing SPF and DKIM and a DMARC record before sending more.' },
  { id: 'ms-5.7.512', re: /\b5\.7\.512\b/, category: 'our_reputation', provider: 'Microsoft', meaning: 'Microsoft rejected the message content as unwanted.', advice: 'Simplify the message: fewer links, no tracking redirects, plain text, and a real unsubscribe path.' },
  { id: 'ms-5.4.1', re: /\b5\.4\.1\b/, category: 'bad_address', provider: 'Microsoft', meaning: 'The address does not exist in that Microsoft 365 organization.', advice: 'Remove the address from the list.' },
  { id: 'ms-5.1.10', re: /\b5\.1\.10\b|RecipientNotFound/i, category: 'bad_address', provider: 'Microsoft', meaning: 'The recipient address was not found.', advice: 'Remove the address from the list.' },
  { id: 'g-5.7.26', re: /\b5\.7\.26\b/, category: 'our_authentication', provider: 'Google', meaning: 'Gmail says the message is unauthenticated: SPF or DKIM is missing or fails alignment, or DMARC fails.', advice: 'Make SPF and DKIM pass and line up with the From domain, then publish DMARC.' },
  { id: 'g-5.7.25', re: /\b5\.7\.25\b/, category: 'our_authentication', provider: 'Google', meaning: 'The sending IP has no reverse DNS (PTR) record.', advice: 'Ask your sending provider or host to set a PTR record that matches the sending hostname.' },
  { id: 'g-4.7.28', re: /\b4\.7\.28\b/, category: 'temporary', provider: 'Google', meaning: 'Gmail is rate limiting because it sees an unusual rate of unsolicited mail from your SPF domain.', advice: 'Slow down, spread sends across more days, and trim lists to people who want the mail.' },
  { id: 'g-4.7.0', re: /\b4\.7\.0\b.*(try again later|rate)/i, category: 'temporary', provider: 'Google', meaning: 'Gmail deferred the message and asked the sender to try again later.', advice: 'Retry later with a lower sending rate.' },
  { id: 'g-unsolicited', re: /\b5\.7\.1\b.*(unsolicited|likely suspicious|low reputation|spam)/is, category: 'our_reputation', provider: 'Google', meaning: 'Gmail judged the message to be unsolicited or from a low-reputation sender and blocked it.', advice: 'Lower volume, send only to people likely to reply, fix authentication, and check block lists.' },
  { id: 'rbl-listed', re: /(spamhaus|barracuda|spamcop|surbl|uribl|sorbs|blocklist|blacklist|block list|\bRBL\b|dnsbl|listed at|blocked using)/i, category: 'our_reputation', provider: null, meaning: 'The receiver blocked the connection because your IP or domain is on a block list.', advice: 'Run the block list check, find the list named in the bounce, and follow that list\'s removal steps after the cause is fixed.' },
  { id: 'auth-words', re: /(\bdmarc\b|\bspf\b|\bdkim\b|unauthenticated|not authenticated|authentication (?:required|failed))/i, category: 'our_authentication', provider: null, meaning: 'The receiver rejected the message because authentication failed or is missing.', advice: 'Check SPF, DKIM and DMARC for the sending domain.' },
  { id: 'ptr-words', re: /(reverse dns|\bptr\b|rdns)/i, category: 'our_authentication', provider: null, meaning: 'The receiver wants working reverse DNS for the sending IP.', advice: 'Set a PTR record for the sending IP that resolves back to it.' },
  { id: 'no-user', re: /\b5\.1\.1\b|\b5\.1\.0\b|(no such user|user unknown|unknown user|mailbox (?:not found|unavailable|does not exist)|recipient (?:address )?rejected|address rejected|does not exist|invalid recipient)/i, category: 'bad_address', provider: null, meaning: 'The mailbox does not exist.', advice: 'Remove the address from the list and verify addresses before sending.' },
  { id: 'no-domain', re: /\b5\.4\.4\b|\b5\.4\.310\b|(domain (?:not found|does not exist)|host or domain name not found|unable to route)/i, category: 'bad_address', provider: null, meaning: 'The recipient domain cannot receive mail or does not exist.', advice: 'Remove the address from the list.' },
  { id: 'mailbox-full', re: /\b5\.2\.2\b|\b4\.2\.2\b|(mailbox (?:is )?full|over quota)/i, category: 'temporary', provider: null, meaning: 'The recipient mailbox is full.', advice: 'This is on the recipient\'s side. Try again later or skip the address.' },
  { id: 'policy-words', re: /(policy|not accepted|not allowed|access denied|restricted|not authorized|rejected by the recipient)/i, category: 'recipient_policy', provider: null, meaning: 'The recipient\'s own policy rejected the message.', advice: 'This is a recipient-side rule. Changing your DNS will not fix it.' },
  { id: 'greylist', re: /(greylist|graylist)/i, category: 'temporary', provider: null, meaning: 'The receiver is greylisting: it asks senders to retry once.', advice: 'A normal mail server retries on its own. No change needed.' },
  { id: 'rate', re: /(too many|rate limit|throttl|exceeded|try again later|temporarily deferred|deferred)/i, category: 'temporary', provider: null, meaning: 'The receiver is limiting the rate of mail from you.', advice: 'Send slower and retry later.' },
];

const GENERIC_BY_CODE = [
  { re: /\b5\.7\.1\b/, category: 'recipient_policy', meaning: 'A generic policy rejection (5.7.1). The wording around it says which side is at fault.' },
  { re: /\b5\.7\.\d+\b/, category: 'recipient_policy', meaning: 'A permanent policy or security rejection (5.7.x).' },
  { re: /\b4\.\d+\.\d+\b/, category: 'temporary', meaning: 'A temporary failure (4.x.x). The sending server will normally retry.' },
];

const PRIORITY = ['ms-5.7.708', 'ms-5.7.750', 'ms-5.7.511', 'ms-5.7.50x', 'ms-5.7.509', 'ms-5.7.515', 'ms-5.7.129', 'ms-5.7.512', 'g-5.7.26', 'g-5.7.25', 'g-4.7.28', 'g-unsolicited'];

function extractCodes(text) {
  const enhanced = uniq([...text.matchAll(/\b([245])\.(\d{1,3})\.(\d{1,3})\b/g)]
    .filter((m) => Number(m[2]) <= 9 && Number(m[3]) <= 999)
    .map((m) => m[0]));
  // A basic code counts when it sits right before an enhanced code (550-5.7.1) or starts a line (550 Rejected).
  const smtp = uniq([
    ...[...text.matchAll(/(?:^|[^\d.])([245]\d\d)[ -]([245]\.\d{1,3}\.\d{1,3})\b/g)].map((m) => m[1]),
    ...[...text.matchAll(/^\s*([245]\d\d)[ -]\S/gm)].map((m) => m[1]),
  ]);
  return { enhanced, smtp };
}

function classifyBounce(rawText) {
  const text = String(rawText || '').replace(/\r\n?/g, '\n');
  if (!text.trim()) return { found: false, category: 'unknown', note: 'empty bounce text' };
  const { enhanced, smtp } = extractCodes(text);
  const matches = RULES.filter((r) => r.re.test(text));

  let primary = null;
  for (const id of PRIORITY) {
    primary = matches.find((m) => m.id === id);
    if (primary) break;
  }
  if (!primary) primary = matches[0] || null;

  let category = primary ? primary.category : 'unknown';
  let meaning = primary ? primary.meaning : null;
  let advice = primary ? primary.advice : null;
  if (!primary) {
    const generic = GENERIC_BY_CODE.find((g) => g.re.test(text));
    if (generic) {
      category = generic.category;
      meaning = generic.meaning;
      advice = 'Read the wording of the bounce for the reason; the code alone is generic.';
    }
  }
  if (!meaning) {
    meaning = 'The bounce does not contain a code or wording this tool recognises.';
    advice = 'Paste the full bounce, including the line that starts with a code like 550 5.7.1.';
  }

  const permanent = smtp.some((c) => c.startsWith('5')) || enhanced.some((c) => c.startsWith('5'));
  const temporaryOnly = !permanent && (smtp.some((c) => c.startsWith('4')) || enhanced.some((c) => c.startsWith('4')));
  const ips = uniq([...text.matchAll(/\[?\b(\d{1,3}(?:\.\d{1,3}){3})\b\]?/g)].map((m) => m[1]).filter((ip) => isIPv4(ip) && !isPrivateIPv4(ip) && !enhanced.includes(ip)));
  const lists = uniq([...text.matchAll(/\b((?:[a-z0-9-]+\.)*(?:spamhaus\.org|barracudacentral\.org|spamcop\.net|surbl\.org|uribl\.com|sorbs\.net))\b/gi)].map((m) => m[1].toLowerCase()));
  const side = category === 'our_reputation' || category === 'our_authentication' ? 'sender'
    : category === 'recipient_policy' ? 'recipient'
      : category === 'bad_address' ? 'address'
        : category === 'temporary' ? 'temporary' : 'unknown';

  return {
    found: true,
    category,
    side,
    enhancedCodes: enhanced,
    smtpCodes: smtp,
    permanent,
    temporary: temporaryOnly || category === 'temporary',
    provider: primary && primary.provider ? primary.provider : /gmail|google/i.test(text) ? 'Google' : /outlook|microsoft|office365|protection\.outlook/i.test(text) ? 'Microsoft' : null,
    ruleId: primary ? primary.id : null,
    matchedRules: matches.map((m) => m.id),
    meaning,
    advice,
    sendingIps: ips,
    blocklistsNamed: lists,
    excerpt: text.split('\n').filter((l) => /\b[245]\.\d{1,3}\.\d{1,3}\b|\b[245]\d\d\b/.test(l)).slice(0, 3).join(' | ').slice(0, 400),
  };
}

module.exports = { classifyBounce, extractCodes, RULES };
