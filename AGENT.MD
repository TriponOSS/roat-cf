# AGENT.MD — roat-cf

Mailbox relay Worker for roat. TypeScript, Cloudflare Workers via the `cf`
CLI + `@cloudflare/vite-plugin` (no Wrangler). One Durable Object (SQLite)
per mailbox token.

## Commands

- Dev (local workerd): `npm run dev` (`cf dev`)
- Tests: `npm test` (Node built-in runner, no test framework dep)
- Types: `npm run typecheck`
- Build check (no upload): `npm run deploy:dry-run`
- Deploy: `npm run deploy` — portable `cf deploy` (after one `cf auth login`)

## Conventions

- Parity first: relay behavior mirrors `~/Projects/roat/crates/roat-core/src/relay.rs`
  and `proto.rs`. Change a behavior there, change it here, keep the error
  strings identical. Two known Rust quirks are preserved on purpose
  (full-before-dedup, `deleted = ids.len()`) — see `src/relay.ts`.
- Keep `src/` erasable-syntax-only TS (no enums, no parameter properties):
  Node's type stripping runs the test suite directly against `src/*.ts`.
- CF-free modules (`protocol.ts`, `relay.ts`, `store.ts`, `routing.ts`) must
  not import `cloudflare:workers`; only `do.ts`/`index.ts` touch the runtime.
- Secrets never in code or config. This Worker needs none (auth is client
  Ed25519 signatures). If one is ever added, declare it in
  `cloudflare.config.ts` as `bindings.secret()` first — `cf deploy` deletes
  undeclared secrets.
- Deploy with the portable `cf deploy` script (`npm run deploy`); do not
  hardcode machine-local absolute paths into scripts or docs. Local
  `--dry-run` / `cf dev` are fine.
