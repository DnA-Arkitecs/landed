# Landed

Landed runs deterministic DNS, SPF/DKIM/DMARC, MX/rDNS and Microsoft/Google header authentication diagnostics for transactional and enterprise mail infrastructure. It finds out why mail fails authentication or misses the inbox and hands back the exact fix.

**Live demo:** LIVE_URL_HERE

**Demo video (under 2 minutes):** [docs/landed-demo.mp4](docs/landed-demo.mp4)

Paste the domain you send from. If you have them, paste the headers of a message that landed in spam, or the text of a bounce. Landed runs real DNS and block list lookups, works out the cause, and gives you the records and settings to change, in the order that matters, each with a copy button. After you make a change, a Re-check button reads live DNS again and tells you what now passes.

It uses **Muse Spark on the Meta Model API** as the investigator. The model decides which checks to run and follows the leads they turn up. The facts come from the checks, not from the model.

## The problem

A password reset, an invoice or a customer notice goes out and never arrives. The application log says "sent", but the mail never reached the inbox. The reasons are scattered across DNS records, mail headers, bounce codes, block lists and receiver-specific scores, and each one needs a different tool and some expertise to read. Landed does that reading for you and says what to change.

## How it works

```
 operator input                        Landed server (node, no dependencies)
 -------------                         --------------------------------------
 domain                                POST /api/diagnose  (server-sent events)
 headers (optional)  ------------->            |
 bounce text (optional)                        v
                                       agent loop (src/agent.js)
                                       +--------------------------------------+
                                       |  Muse Spark (Meta Model API)         |
                                       |  chat/completions with tools         |
                                       |      | picks checks, runs them in    |
                                       |      | parallel, follows leads       |
                                       |      v                               |
                                       |  10 tools (src/tools/*)              |
                                       |  DNS over HTTPS, RDAP, block lists   |
                                       |      |                               |
                                       |      v  evidence + findings          |
                                       |  model writes verdict + fix order    |
                                       +--------------------------------------+
                                                |
                                                v
                                       reconcile (src/agent.js, src/rules.js)
                                       the rules own the evidence and the fix values;
                                       the model supplies the verdict and the ordering
                                                |
                                                v
                                       report card  ->  copy buttons  ->  Re-check
```

If the model is unavailable for any reason (no key, a billing error, a rate limit, a timeout, an answer that is not valid JSON), Landed returns the report from the deterministic checks alone and says so: `mode: "rules-only"` and a short note such as `Model unavailable: billing_not_configured`. It never fails because the model did.

## How Muse Spark is used

Landed sends Muse Spark a standard OpenAI-style `chat/completions` request with ten tool definitions and lets it run the investigation.

1. **Plan.** The model reads a short summary of the input (domain, whether headers or a bounce were pasted) and calls tools. It usually asks for the domain checks together in one turn, as parallel tool calls.
2. **Follow the leads.** The tool results are compact JSON with finding ids and evidence. When the header parser returns a sending IP, the model calls the reverse DNS and IP block list tools on that IP. When the headers show a DKIM selector, it checks that selector. When the From domain differs from the domain you typed, it checks that one too. When a bounce names a block list or an authentication failure, it follows that.
3. **Connect the dots.** The model is told that a symptom (a Microsoft SCL score, a failed DMARC verdict) is not a cause, and that a block list marked "could not read" is not clean. Its job is to name the root cause behind the symptom, for example an SPF record that never lists the IP the mail went out from.
4. **Answer.** It stops calling tools and returns one JSON object: a one-sentence verdict, a confidence level, a cause category, an ordered fix list, optional plain-English `why` rewrites for individual findings, and up to six extra findings that come from connecting several results (each must quote its evidence).

**Why tool calling matters here.** A model cannot know what is in a stranger's DNS, whether an IP is listed today, or how old a domain is. If it answered from memory it would guess, and a wrong guess about a DNS record sends an operator to change the wrong thing. With tool calling, every claim in the report traces to a live lookup, and the model's reasoning is spent on the part it is good at: deciding what to look at next and explaining what the combination means. Landed then checks the model's output against the tool results. Evidence and fix values are taken from the tools. Unknown finding ids are dropped. Confidence can sit at most one step above what the evidence supports. An extra finding without quoted evidence is discarded.

Muse Spark is a reasoning model, so reasoning tokens count against `max_tokens`. Landed asks for at least 4096 tokens in tool rounds and 8192 for the final report, sends `reasoning_effort` (`low` for tool rounds, `medium` for the report, both configurable), and retries with a larger budget when a reply stops with `finish_reason: "length"` and no content.

## What it checks

| Tool | What it reads |
|---|---|
| `check_spf` | The SPF record, every include and redirect, the 10 lookup limit, the void lookup limit, the final `all` qualifier, duplicate records |
| `check_dmarc` | Policy, `pct`, report addresses, alignment mode, the organizational domain fallback |
| `check_dkim` | Probes 31 common selectors plus one you give it, key type and RSA size, revoked or missing keys |
| `check_mx` | Mail servers and which provider hosts them (Google, Microsoft 365, a gateway, none) |
| `check_domain_blocklists` | Spamhaus DBL, SURBL, URIBL for the domain |
| `check_ip_blocklists` | Spamhaus ZEN, Barracuda BRBL and SpamCop for the sending IP |
| `check_reverse_dns` | The PTR record for the sending IP and whether it resolves back to the same IP |
| `check_domain_age` | Registration date from RDAP; very new domains are a spam signal |
| `parse_headers` | Authentication-Results, Microsoft X-Forefront scores (SCL, SFV, CAT) and BCL, compauth reasons, DMARC alignment, List-Unsubscribe and one-click, the sending IP from the Received chain |
| `classify_bounce` | SMTP and enhanced status codes and the wording, split by whose side the problem is on (your sender, the recipient's policy, a bad address, a temporary delay) |

All DNS goes over DNS-over-HTTPS (Cloudflare, with Google as a fallback), so Landed needs no DNS libraries and no system resolver.

## Run it locally

You need Node 20 or newer. There is nothing to install.

```bash
git clone <this repo> && cd landed
npm start                       # http://localhost:3000, rules-only until a key is set

# with the model on (PowerShell: $env:MODEL_API_KEY="...")
MODEL_API_KEY=your-key npm start
```

The page has three "Try a sample" buttons that use invented `.example` domains with canned DNS, so the demo works offline and always tells the same story.

| Variable | Default | Meaning |
|---|---|---|
| `MODEL_API_KEY` (or `LLM_API_KEY`) | none | Bearer token. With no key Landed runs rules-only. |
| `LLM_BASE_URL` | `https://api.meta.ai/v1` | Any OpenAI-compatible `/chat/completions` endpoint |
| `LLM_MODEL` | `muse-spark-1.3` | Model name |
| `LLM_REASONING_EFFORT` | unset | `minimal`, `low`, `medium`, `high` or `xhigh`, for both phases |
| `LLM_REASONING_EFFORT_TOOLS` / `LLM_REASONING_EFFORT_FINAL` | `low` / `medium` on Meta | Per phase |
| `LLM_TIMEOUT_MS` | `45000` | Per model request |
| `LLM_RETRIES` | `2` | Retries on 429, 5xx and network errors |
| `LLM_RUNS_PER_HOUR` | `300` | Cap on model-backed runs per hour for a public demo |
| `PORT` | `3000` | HTTP port |
| `RATE_BURST` / `RATE_REFILL_SECONDS` | `6` / `10` | Per-IP token bucket |
| `MAX_CONCURRENT_RUNS` | `12` | Simultaneous investigations |
| `TRUST_PROXY` | off | Set to `1` to read `x-forwarded-for` (on automatically on Render) |

The key is read from the environment only. It is never written to a file, a log or an API response; the health endpoint reports whether a key is set, not what it is.

## Use it from code

Server-sent events, one `step` event per check as it runs and a final `report`:

```bash
curl -N -X POST http://localhost:3000/api/diagnose \
  -H 'content-type: application/json' \
  -d '{"domain":"yourdomain.com"}'
```

One JSON document instead:

```bash
curl -X POST 'http://localhost:3000/api/diagnose?format=json' \
  -H 'content-type: application/json' \
  -d '{"domain":"yourdomain.com","headers":"<full raw headers>","selector":"s1"}'
```

Body fields: `domain` (required), `headers` (up to 64 KB), `bounce` (up to 16 KB), `selector` (DKIM selector, optional). Events are `step` (`status` is `running`, `done` or `error`), `note`, `report`, `done` and `error`.

Re-check after you change DNS. `checks` is any of `spf`, `dkim`, `dmarc`, `mx`, `blocklists`, `rdns`, `age`; add `ip` to judge SPF against the sending IP:

```bash
curl -X POST http://localhost:3000/api/recheck \
  -H 'content-type: application/json' \
  -d '{"domain":"yourdomain.com","checks":["spf","dmarc"],"ip":"203.0.113.25"}'
```

Health:

```bash
curl http://localhost:3000/api/health
# {"ok":true,"provider":"Meta Model API","model":"muse-spark-1.3","llm_configured":true}
```

The command line tool runs the same investigation. It exits 1 if it finds a critical cause, so you can run it in CI or before a mail infrastructure change:

```bash
node cli.js yourdomain.com
node cli.js yourdomain.com --headers message-headers.txt --json
node cli.js brightloopmail.example --headers samples/headers-microsoft-junk.txt --rules-only
node cli.js lanternpath.example --bounce samples/bounce-5.7.1.txt
```

## Tests

```bash
npm test          # node --test, no network needed, DNS and the model are mocked
npm run smoke -- github.com     # live DNS-over-HTTPS; calls the model too if a key is set
```

The tests cover each check against mocked DNS, the SPF lookup counter, header and bounce parsing, the rules and the exact fix text they produce, the agent loop with a fake model (parallel tool calls, malformed JSON, bad tool arguments, a billing error, running out of tokens), the model client's retry and error handling, the rate limiter, and the HTTP server (validation, rate limits, server-sent events, path traversal).

## Honest limits

- **Some block lists cannot be read from a public resolver.** Spamhaus and URIBL refuse queries that arrive through big public DNS services such as Cloudflare and Google, and answer with a special code. Landed treats that as "could not read" and lists it under what it could not check. It never reports those lists as clean.
- **It reads DNS and headers, not the message body.** Spammy wording, link tracking domains and image-heavy layouts are not analyzed.
- **It cannot test inbox placement.** It does not send mail or use seed inboxes. It tells you what is wrong with the setup, not where one particular message landed.
- **DKIM selectors are probed.** DNS cannot list selectors, so Landed tries 31 common ones. A custom selector is found only if it is in the pasted headers or you type it in.
- **Sending IPs are IPv4 only.** The IP comes from the Received chain in the headers you paste.
- **Domain age depends on RDAP.** Some registries do not publish it, in which case Landed says it could not read it.
- **DNS changes take time.** Re-check reads live DNS, but a resolver cache can show the old record for a while.
- **The model can be wrong about weighting.** It can only reorder and explain what the tools found, and its confidence is capped, but the ranking of causes is a judgement call.
- **The sample domains are invented.** They use the reserved `.example` suffix and documentation IP ranges, and reports for them are marked as simulated.
- **A public demo is rate limited,** per visitor and per hour of model use.

## Layout

```
server.js            HTTP server, SSE, validation, rate limits
cli.js               command line tool
src/agent.js         tool loop, JSON handling, reconcile, fallback, recheck
src/llm.js           OpenAI-compatible client (retries, error reasons, reasoning effort)
src/rules.js         findings, fix text, verdict, confidence, fix order
src/toolkit.js       tool definitions and the dispatcher that runs them
src/tools/           dns, spf, dmarc, dkim, mx, blocklists, rdns, domainAge, headers, bounce
src/fixtures/        canned DNS for the sample domains
public/              the one-page UI
samples/             invented headers and bounce text
test/                node:test suites
scripts/smoke.js     live check against a real domain
render.yaml          Render blueprint
```

## License

MIT. See [LICENSE](LICENSE).

## Verified on the real Meta Model API (Nov 3, 2026)

- `github.com`, live DNS: agent mode on `muse-spark-1.3`, 6 checks, 2 model calls, 6,360 tokens in and 1,580 out, 16 seconds. At the reported list price ($1.25 per million tokens in, $4.25 out) that is about 1.5 cents a run.
- The "Microsoft 365 inbox junked it" sample: the model read the headers, found the sending IP, and on its own followed it to reverse DNS and the IP block lists before writing the verdict.

## About the builder

Built by Richman Chea, founder of DnA Arkitecs. He designs and runs production mail infrastructure: in October 2026 he stood up a fleet of 40 mailboxes on 20 domains, all passing SPF, DKIM and DMARC. Landed was built by directing AI coding agents.
