# AGENTS.md — landed

## Commands
- Offline test suite (112 tests, <1s): `npm test`
- Live DNS smoke check: `npm run smoke -- github.com`
- CLI run: `node cli.js brightloopmail.example --rules-only`
- MCP stdio server: `node cli.js --mcp`
- Web server (`http://localhost:3000`): `npm start`

## Invariants
- Zero third-party runtime dependencies (`package.json` `dependencies` stays empty; Node 20+ built-ins only).
- `src/rules.js` owns all DNS facts and fix record values; LLM reasoning may only explain and prioritize verified tool outputs.
- Unreadable blocklists (public resolver policy blocks) must report `could_not_read`, never `clean`.
