'use strict';

// OpenAI-compatible Chat Completions client. Defaults point at the Meta Model API and
// Muse Spark; everything is read from the environment so nothing is hard-coded to a key.
//
//   MODEL_API_KEY (or LLM_API_KEY)   bearer token
//   LLM_BASE_URL                     default https://api.meta.ai/v1
//   LLM_MODEL                        default muse-spark-1.3
//   LLM_REASONING_EFFORT             minimal | low | medium | high | xhigh (both phases)
//   LLM_REASONING_EFFORT_TOOLS / _FINAL   per phase; default low for tool rounds, medium for the report
//   LLM_TIMEOUT_MS                   per request, default 45000

const DEFAULT_BASE_URL = 'https://api.meta.ai/v1';
const DEFAULT_MODEL = 'muse-spark-1.3';
const EFFORTS = new Set(['minimal', 'low', 'medium', 'high', 'xhigh']);

class LlmError extends Error {
  constructor(message, info = {}) {
    super(message);
    this.name = 'LlmError';
    this.status = info.status || null;
    this.code = info.code || null;
    this.type = info.type || null;
    this.kind = info.kind || 'unknown';
    this.retryAfterMs = info.retryAfterMs || null;
  }

  // A short, honest reason for the report: "Model unavailable: billing_not_configured".
  get reason() {
    const why = this.code || this.kind;
    return `Model unavailable: ${why}`;
  }
}

function loadConfig(env = process.env) {
  const baseUrl = String(env.LLM_BASE_URL || DEFAULT_BASE_URL).replace(/\/+$/, '');
  let host = '';
  try { host = new URL(baseUrl).host; } catch (_) { host = baseUrl; }
  const isMeta = /(^|\.)meta\.ai$/.test(host);
  const pick = (v) => (v && EFFORTS.has(String(v).toLowerCase()) ? String(v).toLowerCase() : null);
  const both = pick(env.LLM_REASONING_EFFORT);
  return {
    apiKey: String(env.MODEL_API_KEY || env.LLM_API_KEY || '').trim(),
    baseUrl,
    host,
    model: env.LLM_MODEL || DEFAULT_MODEL,
    provider: isMeta ? 'Meta Model API' : `OpenAI-compatible API (${host})`,
    isMeta,
    // Muse Spark always reasons; Meta accepts reasoning_effort. Other endpoints only get it when asked for.
    effortTools: pick(env.LLM_REASONING_EFFORT_TOOLS) || both || (isMeta ? 'low' : null),
    effortFinal: pick(env.LLM_REASONING_EFFORT_FINAL) || both || (isMeta ? 'medium' : null),
    timeoutMs: Number(env.LLM_TIMEOUT_MS) > 0 ? Number(env.LLM_TIMEOUT_MS) : 45000,
    retries: env.LLM_RETRIES !== undefined ? Math.max(0, Number(env.LLM_RETRIES)) : 2,
    backoffMs: Number(env.LLM_BACKOFF_MS) > 0 ? Number(env.LLM_BACKOFF_MS) : 500,
  };
}

const configured = (cfg) => cfg.apiKey.length > 0;

function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(resolve, ms);
    if (signal) {
      signal.addEventListener('abort', () => {
        clearTimeout(t);
        reject(new LlmError('the run was cancelled', { kind: 'timeout' }));
      }, { once: true });
    }
  });
}

function kindFromStatus(status, code) {
  if (status === 402 || /billing/i.test(code || '')) return 'billing';
  if (status === 401 || status === 403) return 'auth';
  if (status === 429) return 'rate_limit';
  if (status === 404) return 'not_found';
  if (status >= 500) return 'server';
  if (status === 400 || status === 422) return 'bad_request';
  return 'http_error';
}

async function readError(res) {
  let text = '';
  try { text = await res.text(); } catch (_) { /* ignore */ }
  let body = null;
  try { body = JSON.parse(text); } catch (_) { /* not JSON */ }
  const e = (body && body.error) || {};
  const retryAfter = Number(res.headers.get('retry-after'));
  return {
    message: e.message || (text ? text.slice(0, 200) : `HTTP ${res.status}`),
    code: e.code || null,
    type: e.type || null,
    retryAfterMs: Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter * 1000 : null,
  };
}

const RETRYABLE = new Set([429, 500, 502, 503, 504]);

// One chat completion, with retries. Returns { message, model, finishReason, usage }.
async function chat(cfg, req) {
  const { messages, tools, maxTokens = 4096, effort = null, signal, deadline, user } = req;
  const fetchImpl = req.fetchImpl || fetch;
  if (!configured(cfg)) throw new LlmError('no model API key is configured', { kind: 'not_configured', code: 'not_configured' });

  const body = { model: cfg.model, messages, max_tokens: maxTokens };
  if (tools && tools.length) body.tools = tools;
  if (effort) body.reasoning_effort = effort;
  if (cfg.isMeta && user) body.safety_identifier = String(user).slice(0, 64);

  let attempt = 0;
  let lastErr = null;
  while (attempt <= cfg.retries) {
    const remaining = deadline ? deadline - Date.now() : Infinity;
    if (remaining < 1500) throw lastErr || new LlmError('no time left for another model call', { kind: 'timeout' });
    const signals = [AbortSignal.timeout(Math.min(cfg.timeoutMs, remaining))];
    if (signal) signals.push(signal);
    try {
      const res = await fetchImpl(`${cfg.baseUrl}/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${cfg.apiKey}` },
        body: JSON.stringify(body),
        signal: AbortSignal.any(signals),
      });
      if (!res.ok) {
        const e = await readError(res);
        const err = new LlmError(e.message, { status: res.status, code: e.code, type: e.type, kind: kindFromStatus(res.status, e.code), retryAfterMs: e.retryAfterMs });
        if (!RETRYABLE.has(res.status)) throw err;
        lastErr = err;
      } else {
        const json = await res.json();
        const choice = json && json.choices && json.choices[0];
        if (!choice || !choice.message) throw new LlmError('the model API returned no message', { kind: 'bad_response' });
        return {
          message: choice.message,
          model: json.model || cfg.model,
          finishReason: choice.finish_reason || null,
          usage: json.usage || null,
        };
      }
    } catch (err) {
      if (err instanceof LlmError && !RETRYABLE.has(err.status)) throw err;
      if (err instanceof LlmError) {
        lastErr = err;
      } else if (signal && signal.aborted) {
        throw new LlmError('the run was cancelled', { kind: 'timeout' });
      } else {
        const timedOut = err && (err.name === 'TimeoutError' || err.name === 'AbortError');
        lastErr = new LlmError(timedOut ? 'the model call timed out' : `network error: ${(err && err.message) || 'failed'}`, { kind: timedOut ? 'timeout' : 'network' });
      }
    }
    attempt++;
    if (attempt > cfg.retries) break;
    const base = cfg.backoffMs || 500;
    const backoff = Math.min(base * 2 ** (attempt - 1), 4000) + Math.floor(Math.random() * (base / 2));
    const wait = Math.max(backoff, lastErr.retryAfterMs || 0);
    if (deadline && wait > deadline - Date.now() - 1500) throw lastErr;
    await sleep(wait, signal);
  }
  throw lastErr || new LlmError('model call failed', { kind: 'unknown' });
}

module.exports = { chat, loadConfig, configured, LlmError, DEFAULT_BASE_URL, DEFAULT_MODEL };
