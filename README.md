# roat-cf

Cloudflare Worker port of the roat mailbox relay node (`roat --node` in
[../roat](../roat)). Workers cannot run the Rust binary — no listening TCP
socket, no filesystem, no long-lived process — so this is a TypeScript
reimplementation of the relay core with byte-identical JSON wire shapes,
signing messages, caps, and error strings.

## How it differs from the TCP node

- **Transport:** `POST /` (or `/relay`) with a `ClientReq` JSON body returns
  the `RelayResp` JSON — the same one-shot shapes `proto.rs::send_req`
  already uses over its TCP connection. This is plain HTTP one-shot
  request/response polling; there is no WebSocket. `GET /health` returns
  `{ok:true,...}`.
- **Storage:** one Durable Object per mailbox token with SQLite tables
  replacing `registry.json` and `mailboxes/*.jsonl`. Sharding by token keeps
  every operation single-mailbox, so no cross-shard transactions are needed.
- **Hardening additions:** 2 MiB body cap enforced while streaming
  (`MAX_FRAME` parity, HTTP 413), `content-type: application/json` required
  (else HTTP 415), mailbox token must match exactly 64 lowercase hex chars,
  delete `ids` capped at 10,000 x 512 chars, strict envelope validation
  (version 3, the exact v3 suite string, strict-base64url field caps),
  per-mailbox 8 MiB stored-bytes cap and ~120 deposits/min rate, signature
  replay rejection, and 30-day TTL expiry swept opportunistically on
  poll/register. Responses carry `Cache-Control: no-store`. Envelopes are
  normalized to the `EnvelopeV3` field set/order — unknown fields dropped,
  exactly like serde.
- **Preserved quirks (parity with `relay.rs`):** mailbox-full is checked
  before dedup; `deleted` reports `ids.len()` whether or not the ids existed.

Ops: `register` / `deposit` / `poll` / `delete`
(`{"kind":...}` in, `{"kind":"ok_register"|"ok_deposit"|"ok_poll"|"ok_delete"|"err",...}` out).
Mailbox auth is the client's Ed25519 signature over the length-prefixed
signing bytes (each part as u32-BE-length || bytes): domain
(`roat/v1/register` / `roat/v1/poll` / `roat/v1/delete`), token, each delete
id as its own part, then the decimal timestamp — verified with WebCrypto.
`register` additionally binds the mailbox: `userid` must derive from the
Ed25519 + ML-DSA-87 pubkeys and the token must be
`hex(sha256("roat-mailbox-v1" || userid))`. Auth failures (bad signature,
binding mismatch, stale, replay, unregistered, signer mismatch) all collapse
to the single error string `"unauthorized"`. Polls return at most a
1,400,000-byte serialized prefix of the mailbox with `has_more` set when more
remain. Envelope JSON is capped at 1536 KiB (`MAX_ENVELOPE_JSON_BYTES =
1536 * 1024`, parity with `proto.rs`). The relay still cannot read or forge
sealed envelopes; it holds opaque mailboxes only.

## Run

```sh
npm install
npm run dev        # cf dev -> local workerd on http://127.0.0.1:8787
npm test           # 12 Node tests: parity, caps, auth/binding, replay, pagination, routing
npm run typecheck  # tsc for src/ and for test/ (tsconfig.test.json)
python3 -m py_compile local-bridge.py
```

Verified (this revision): Node tests + both `tsc` configs clean, the
bridge compiles, `cf deploy --dry-run` builds with the DO binding
recognized, and a local `cf dev` smoke (signed register -> replay rejected
-> deposit -> poll -> replay rejected -> delete, plus HTTP 415 on a wrong
content-type) passed against the SQLite DO. The deployed Worker still must
be re-verified after a fresh deploy; see Deploy below.

Note: npm may warn that workerd's install script was blocked
(`npm install-scripts`). `cf dev` still worked in the dev environment; if
workerd itself fails to start, run `npm install-scripts approve workerd`.

## Deploy

```sh
npm run deploy     # cf deploy (portable; requires `cf auth login` once)
```

Status: a previous revision was deployed 2026-12-06 on the owner's
Cloudflare account at https://roat-cf.vedantpakwane90.workers.dev (version
`e7de4112-42fa-46ac-a7d5-1dca74dfbfe9` at the time, with the `RelayMailbox`
Durable Object created). **That deployed version predates the current
protocol revision and must be re-verified after a fresh deploy** — do not
assume the live Worker matches this code until `/health` and a signed
register -> deposit -> poll -> delete smoke pass against it. With no custom
domain configured, the workers.dev URL is authoritative (`workersDev: true`
in `cloudflare.config.ts`).

This directory is now a git repository (`git init` run; nothing committed
yet by the fix pass — commit when ready).

## Using it from the roat app

Done. `proto.rs::send_req` in `../roat` accepts `http(s)://` node addresses
and POSTs the same `ClientReq` JSON to `/relay` (reqwest + rustls), parsing
the `RelayResp` JSON back — verified by a loopback HTTP test and a live
ignored test against this deployment. So in the app's Settings > Network,
add the node as `https://roat-cf.vedantpakwane90.workers.dev` directly; no
bridge needed. (`local-bridge.py` in this repo is kept only as a workaround
for older app builds: it listens on loopback, port 4001 by default —
overridable via `ROAT_CF_PORT`/argv, worker URL via `ROAT_CF_WORKER`/argv —
and translates the stock app's raw-TCP frames to HTTPS.)

One upside vs the TCP node: Cloudflare terminates TLS, so a roat-cf relay is
not plaintext on the wire (the TCP relay is plaintext by default today).

## Rack → server rename (app v0.6.10): no relay change needed

The app renamed its internal "racks" to Discord-style "servers" in code
only — sealed wire kinds (`rack_invite` / `rack_update` / `rack_leave` /
`rack_accepted`, descriptor key `rack_id`) are unchanged for compatibility
with released clients. This Worker never parses inner sealed payloads:
envelopes are opaque, and only mailbox tokens and the envelope shape are
validated, so deposits from pre- and post-rename clients are identical in
shape. No protocol change, no redeploy required for the rename.
