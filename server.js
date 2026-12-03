'use strict';

// Landed: DNS, SPF/DKIM/DMARC and header authentication diagnostics for mail infrastructure.
//   GET  /api/health
//   POST /api/diagnose   {domain, headers?, bounce?, selector?}   SSE stream, or ?format=json
//   POST /api/recheck    {domain, checks:[...], selector?, ip?}
// Everything else is the static page in public/ and the sample inputs in samples/.

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const { createResolver } = require('./src/tools/dns');
const { diagnose, recheck } = require('./src/agent');
const llm = require('./src/llm');
const { sampleEnv } = require('./src/fixtures/samples');
const { TokenBucket, HourlyCap } = require('./src/ratelimit');
const { cleanDomainInput, isValidDomain, isIPv4, isPrivateIPv4 } = require('./src/util');
const { RECHECKABLE } = require('./src/rules');

const LIMITS = {
  body: 128 * 1024,
  headers: 64 * 1024,
  bounce: 16 * 1024,
  runMs: 90000,
  dohTimeoutMs: 5000,
};

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.png': 'image/png',
};

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0;
    let tooBig = false;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (tooBig) {
        // Keep draining briefly so the client can read the 413, then cut the connection.
        if (size > limit * 8) req.destroy();
        return;
      }
      if (size > limit) {
        tooBig = true;
        chunks.length = 0;
        reject(new HttpError(413, `request body is larger than ${Math.round(limit / 1024)} KB`));
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

async function readJson(req) {
  const text = await readBody(req, LIMITS.body);
  if (!text.trim()) throw new HttpError(400, 'send a JSON body');
  try {
    const v = JSON.parse(text);
    if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('not an object');
    return v;
  } catch (_) {
    throw new HttpError(400, 'the body is not valid JSON');
  }
}

function validateDiagnose(body) {
  const domain = cleanDomainInput(body.domain);
  if (!isValidDomain(domain)) throw new HttpError(400, 'enter a domain name such as example.com');
  const out = { domain };
  for (const [key, max] of [['headers', LIMITS.headers], ['bounce', LIMITS.bounce]]) {
    const v = body[key];
    if (v === undefined || v === null || v === '') continue;
    if (typeof v !== 'string') throw new HttpError(400, `${key} must be text`);
    if (Buffer.byteLength(v, 'utf8') > max) throw new HttpError(413, `${key} is larger than ${Math.round(max / 1024)} KB`);
    if (v.trim()) out[key] = v;
  }
  if (body.selector !== undefined && body.selector !== null && body.selector !== '') {
    const s = String(body.selector).trim().toLowerCase();
    if (!/^[a-z0-9._-]{1,63}$/.test(s)) throw new HttpError(400, 'the DKIM selector may only contain letters, digits, dots, dashes and underscores');
    out.selector = s;
  }
  return out;
}

function validateRecheck(body) {
  const domain = cleanDomainInput(body.domain);
  if (!isValidDomain(domain)) throw new HttpError(400, 'enter a domain name such as example.com');
  if (!Array.isArray(body.checks) || body.checks.length === 0 || body.checks.length > RECHECKABLE.length) {
    throw new HttpError(400, `checks must be a list of: ${RECHECKABLE.join(', ')}`);
  }
  const checks = [];
  for (const c of body.checks) {
    if (!RECHECKABLE.includes(c)) throw new HttpError(400, `unknown check "${c}". Use: ${RECHECKABLE.join(', ')}`);
    if (!checks.includes(c)) checks.push(c);
  }
  const out = { domain, checks };
  if (body.selector) {
    const s = String(body.selector).trim().toLowerCase();
    if (!/^[a-z0-9._-]{1,63}$/.test(s)) throw new HttpError(400, 'invalid DKIM selector');
    out.selector = s;
  }
  if (body.ip) {
    const ip = String(body.ip).trim();
    if (!isIPv4(ip) || isPrivateIPv4(ip)) throw new HttpError(400, 'ip must be a public IPv4 address');
    out.ip = ip;
  }
  return out;
}

function securityHeaders(res) {
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('referrer-policy', 'no-referrer');
  res.setHeader('x-frame-options', 'DENY');
  res.setHeader('content-security-policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
}

function sendJson(res, status, obj, extra = {}) {
  if (res.headersSent) return;
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'content-length': Buffer.byteLength(body), ...extra });
  res.end(body);
}

function createApp(opts = {}) {
  const env = opts.env || process.env;
  const root = opts.root || __dirname;
  const publicDir = path.join(root, 'public');
  const samplesDir = path.join(root, 'samples');
  const cfg = opts.llmConfig || llm.loadConfig(env);
  const chatImpl = opts.chatImpl || llm.chat;
  const makeResolver = opts.resolverFactory || ((signal) => createResolver({ signal, timeoutMs: LIMITS.dohTimeoutMs }));
  const trustProxy = env.TRUST_PROXY === '1' || !!env.RENDER;
  const salt = crypto.randomBytes(8).toString('hex');
  const bucket = opts.bucket || new TokenBucket({ capacity: Number(env.RATE_BURST) || 6, refillPerSec: 1 / (Number(env.RATE_REFILL_SECONDS) || 10) });
  const modelCap = opts.modelCap || new HourlyCap(Number(env.LLM_RUNS_PER_HOUR) || 300);
  const maxRuns = Number(env.MAX_CONCURRENT_RUNS) || 12;
  let active = 0;

  const pruneTimer = setInterval(() => bucket.prune(), 60000);
  pruneTimer.unref();

  function clientIp(req) {
    if (trustProxy) {
      const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
      if (xff) return xff;
    }
    return req.socket.remoteAddress || 'unknown';
  }

  function limited(req, res, cost) {
    const r = bucket.take(clientIp(req), cost);
    if (r.ok) return false;
    sendJson(res, 429, { error: `Slow down a little. Try again in ${r.retryAfterSec} seconds.` }, { 'retry-after': String(r.retryAfterSec) });
    return true;
  }

  async function handleDiagnose(req, res, url) {
    if (limited(req, res, 1)) return;
    const input = validateDiagnose(await readJson(req));
    if (active >= maxRuns) throw new HttpError(503, 'Busy right now. Try again in a few seconds.');
    const wantJson = url.searchParams.get('format') === 'json';
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), LIMITS.runMs);
    active++;
    const sample = sampleEnv(input.domain);
    const resolver = sample ? sample.resolver : makeResolver(ctl.signal);
    const wantsModel = llm.configured(cfg);
    const allowed = !wantsModel || modelCap.take();
    const user = crypto.createHash('sha256').update(salt + clientIp(req)).digest('hex').slice(0, 32);

    let ping = null;
    let send = () => {};
    if (!wantJson) {
      res.writeHead(200, {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache, no-transform',
        connection: 'keep-alive',
        'x-accel-buffering': 'no',
      });
      send = (event, data) => { if (!res.writableEnded) res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`); };
      res.write(': landed\n\n');
      ping = setInterval(() => { if (!res.writableEnded) res.write(': ping\n\n'); }, 15000);
      res.on('close', () => { if (!res.writableEnded) ctl.abort(); });
    }

    try {
      const report = await diagnose({
        inputs: input,
        resolver,
        fetchImpl: sample ? sample.fetchImpl : opts.fetchImpl,
        llmConfig: cfg,
        chatImpl,
        llmFetchImpl: opts.llmFetchImpl,
        signal: ctl.signal,
        deadlineMs: LIMITS.runMs,
        user,
        modelDisabledReason: allowed ? null : 'The hourly model budget for this demo is used up, so this report comes from the deterministic checks alone.',
        emit: (e) => send(e.type, e),
      });
      if (sample) report.simulated = true;
      if (wantJson) sendJson(res, 200, report);
      else {
        send('report', report);
        send('done', { ok: true });
        res.end();
      }
    } catch (err) {
      const message = 'The investigation failed unexpectedly. Please try again.';
      console.error('diagnose failed:', err && err.stack ? err.stack.split('\n').slice(0, 3).join(' | ') : err);
      if (wantJson) sendJson(res, 500, { error: message });
      else {
        send('error', { message });
        res.end();
      }
    } finally {
      clearTimeout(timer);
      if (ping) clearInterval(ping);
      active--;
    }
  }

  async function handleRecheck(req, res) {
    if (limited(req, res, 0.5)) return;
    const input = validateRecheck(await readJson(req));
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 30000);
    try {
      const sample = sampleEnv(input.domain);
      const out = await recheck({
        ...input,
        resolver: sample ? sample.resolver : makeResolver(ctl.signal),
        fetchImpl: sample ? sample.fetchImpl : opts.fetchImpl,
        signal: ctl.signal,
      });
      sendJson(res, 200, { domain: input.domain, checkedAt: new Date().toISOString(), simulated: !!sample, results: out.results });
    } finally {
      clearTimeout(timer);
    }
  }

  function serveStatic(req, res, url) {
    let rel = decodeURIComponent(url.pathname);
    let base = publicDir;
    if (rel === '/') rel = '/index.html';
    if (rel.startsWith('/samples/')) {
      base = samplesDir;
      rel = rel.slice('/samples'.length);
    }
    const file = path.normalize(path.join(base, rel));
    if (!file.startsWith(base + path.sep) || /(^|[\\/])\./.test(path.relative(base, file))) throw new HttpError(404, 'not found');
    let stat;
    try { stat = fs.statSync(file); } catch (_) { throw new HttpError(404, 'not found'); }
    if (!stat.isFile()) throw new HttpError(404, 'not found');
    const ext = path.extname(file).toLowerCase();
    if (!MIME[ext]) throw new HttpError(404, 'not found');
    const headers = { 'content-type': MIME[ext], 'content-length': stat.size, 'cache-control': ext === '.html' ? 'no-cache' : 'public, max-age=300' };
    res.writeHead(200, headers);
    if (req.method === 'HEAD') return res.end();
    fs.createReadStream(file).pipe(res);
  }

  const server = http.createServer(async (req, res) => {
    securityHeaders(res);
    try {
      const url = new URL(req.url, 'http://localhost');
      const p = url.pathname;
      if (p === '/api/health') {
        if (req.method !== 'GET' && req.method !== 'HEAD') throw new HttpError(405, 'use GET');
        return sendJson(res, 200, { ok: true, provider: cfg.provider, model: cfg.model, llm_configured: llm.configured(cfg) });
      }
      if (p === '/api/diagnose') {
        if (req.method !== 'POST') throw new HttpError(405, 'use POST');
        return await handleDiagnose(req, res, url);
      }
      if (p === '/api/recheck') {
        if (req.method !== 'POST') throw new HttpError(405, 'use POST');
        return await handleRecheck(req, res);
      }
      if (p.startsWith('/api/')) throw new HttpError(404, 'not found');
      if (req.method !== 'GET' && req.method !== 'HEAD') throw new HttpError(405, 'use GET');
      return serveStatic(req, res, url);
    } catch (err) {
      if (err instanceof HttpError) return sendJson(res, err.status, { error: err.message });
      console.error('request failed:', err && err.message);
      return sendJson(res, 500, { error: 'Something went wrong on our side.' });
    }
  });
  server.headersTimeout = 20000;
  server.requestTimeout = 120000;
  server.on('close', () => clearInterval(pruneTimer));
  return server;
}

function start() {
  const port = Number(process.env.PORT) || 3000;
  const server = createApp();
  server.listen(port, '0.0.0.0', () => {
    const cfg = llm.loadConfig();
    console.log(`Landed listening on port ${port}`);
    console.log(`provider: ${cfg.provider}, model: ${cfg.model}, key length=${cfg.apiKey.length}${cfg.apiKey ? '' : ' (rules-only mode)'}`);
  });
  const stop = () => {
    console.log('shutting down');
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 10000).unref();
  };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

if (require.main === module) start();

module.exports = { createApp, validateDiagnose, validateRecheck, LIMITS };
