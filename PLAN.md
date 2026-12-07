# roat-cf — PLAN

## Goal

A Cloudflare Worker port of the roat mailbox relay (`roat --node`), living in
this sibling repo (`~/Projects/roat-cf`). The stock Rust binary cannot run on
Workers (long-lived Tokio `TcpListener`, raw TCP frames, `std::fs` mailbox
files), so the relay logic is reimplemented in TypeScript with the identical
JSON wire shapes and semantics.

## Approach

- HTTP transport mirroring `proto.rs::send_req` (already one-shot
  request/response): `POST /` (or `/relay`) with a `ClientReq` JSON body
  returns the `RelayResp` JSON. `GET /health` for probes.
- Branch-for-branch port of `relay.rs::handle_req` (register / deposit / poll
  / delete), including error strings and two quirks: mailbox-full checked
  before dedup, and `deleted = ids.len()` regardless of hits.
- Ed25519 mailbox auth via WebCrypto (`crypto.subtle`), strict canonical
  base64url (matching `xsro_rs::b64u_decode_strict`), length-prefixed signed
  bytes (domain, token, each delete id, timestamp — u32 BE length || part)
  and the 10-minute timestamp freshness window. Register also binds
  `userid` + ML-DSA-87 pubkey to the mailbox token. Auth failures collapse
  to `"unauthorized"`; polls paginate at a 1,400,000-byte serialized budget
  with `has_more`; envelopes cap at 1536 KiB JSON (proto.rs parity).
- Storage: one Durable Object per mailbox token, SQLite tables for the
  registry and messages (`registry.json` / `mailboxes/*.jsonl` equivalents),
  plus replay (`seen_sigs`), deposit-rate (`deposits`) and TTL expiry.
- Toolchain: `cf` CLI + `@cloudflare/vite-plugin`, `cloudflare.config.ts`,
  portable `cf deploy` via `npm run deploy`. No Wrangler config anywhere.

## Files touched

- `src/protocol.ts` — wire types, caps, signing messages, strict b64u.
- `src/relay.ts` — validation + the ported `handle_req`.
- `src/store.ts` — `MailboxStore` seam + in-memory implementation for tests.
- `src/do.ts` — `RelayMailbox` Durable Object (SQLite store adapter).
- `src/routing.ts` — token extraction for DO sharding (pure, node-testable).
- `src/index.ts` — Worker entrypoint: `/health`, capped body read, DO routing.
- `test/relay.test.ts` — Node tests (parity, caps, auth, malformed frames).
- `cloudflare.config.ts`, `vite.config.ts`, `tsconfig.json`, `package.json`.

No changes to `~/Projects/roat` from this repo work. The HTTPS branch in
`proto.rs::send_req` is done (the client speaks HTTPS to a roat-cf node
directly); `local-bridge.py` is an optional workaround for older app builds.

## Verification

- `npm test` — 12 Node tests pass (parity, binding, replay, pagination,
  routing, caps, malformed frames).
- `npm run typecheck` — clean for both `src/` and `test/`
  (`tsconfig.test.json`).
- `python3 -m py_compile local-bridge.py` — clean.
- `npm run deploy:dry-run` — builds via vite (`Delegating to vite build`),
  DO binding recognized, no upload.
- Local `cf dev` (workerd) smoke of the current protocol shapes: signed
  register -> replay rejected -> deposit -> poll -> replay rejected ->
  delete passed, plus HTTP 415 on wrong content-type. (This caught that
  workerd's SQLite authorizer denies `PRAGMA user_version`; migrations now
  fall back to idempotent DDL when PRAGMA is unavailable.)

## Status

A previous revision was deployed 2026-12-06 at
https://roat-cf.vedantpakwane90.workers.dev (version
`e7de4112-42fa-46ac-a7d5-1dca74dfbfe9` at the time). That deployed version
predates the current protocol revision and must be re-verified after a
fresh `npm run deploy` (`/health` + signed register -> deposit -> poll ->
delete smoke); no new deployed version is claimed here. The `../roat`
client speaks HTTPS to it directly — add the workers.dev URL as a node.

This directory is now a git repository (`git init` run by the fix pass;
nothing committed yet). Deploys use portable `cf deploy`
(`npm run deploy`, after one `cf auth login`).
