// Relay core: a branch-for-branch port of handle_req in
// crates/roat-core/src/relay.rs (lines 89-167), plus input validation the
// Rust version gets for free from serde.
import {
	b64uDecodeStrict,
	deleteSigMsg,
	deriveUserid,
	ENVELOPE_SUITE_V3,
	ENVELOPE_VERSION_V3,
	err,
	mailboxToken,
	pollSigMsg,
	registerSigMsg,
	sha256Hex,
	SIGNER_ED_BYTES,
	SIGNER_PQ_BYTES,
	TOKEN_RE,
	tsFresh,
	UNAUTHORIZED,
	type ClientReq,
	type EnvelopeV3,
	type RelayResp,
	type StoredMsg,
	DEPOSIT_RATE_WINDOW_MS,
	MAX_DEPOSITS_PER_MIN,
	MAX_ENVELOPE_JSON_BYTES,
	MAX_MAILBOX_BYTES,
	MAX_MAILBOX_MSGS,
	POLL_BUDGET_BYTES,
} from "./protocol.ts";
import type { MailboxStore } from "./store.ts";

// Bounds serde does not impose but an internet-facing Worker needs. The Rust
// relay is bounded instead by MAX_FRAME (2 MiB) at the socket; here the HTTP
// layer enforces the same frame cap before JSON parsing (src/index.ts).
const MAX_SIGNER_LEN = 64; // 32-byte Ed25519 pubkey, b64u
const MAX_SIG_LEN = 128; // 64-byte Ed25519 sig, b64u (86 chars) with headroom
const MAX_USERID_LEN = 128;
const MAX_PQ_B64_LEN = 8192; // binding check enforces the exact decoded length
const MAX_IDS = 10_000;
const MAX_ID_LEN = 512;
// Envelope field caps (chars).
const MAX_KEYID_LEN = 128;
const MAX_MSGID_LEN = 128;
// Real XSRO sizes: ML-KEM1024 encapsulation ≈2092 b64u chars;
// ML-DSA-87 signature ≈3227+ chars. Caps must stay above both.
const MAX_ENCAP_LEN = 4096;
const MAX_CIPHERTEXT_LEN = 1_500_000;
const MAX_ENV_SIG_LEN = 8192;

type Obj = Record<string, unknown>;

function asObj(v: unknown): Obj | null {
	return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Obj) : null;
}

function reqString(o: Obj, key: string, maxLen?: number): string | null {
	const v = o[key];
	if (typeof v !== "string") return null;
	if (maxLen !== undefined && v.length > maxLen) return null;
	return v;
}

function isB64uish(s: string, maxLen: number, allowEmpty = false): boolean {
	if (s.length > maxLen) return false;
	if (s.length === 0) return allowEmpty;
	if (s.length % 4 === 1) return false;
	return /^[A-Za-z0-9_-]+$/.test(s);
}

function reqTs(o: Obj): number | null {
	const v = o.ts;
	return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null;
}

function parseEnvelope(v: unknown): EnvelopeV3 | null {
	const o = asObj(v);
	if (!o) return null;
	const version = o.version;
	if (version !== ENVELOPE_VERSION_V3) return null;
	const suite = reqString(o, "suite");
	const recipientKeyId = reqString(o, "recipientKeyId");
	const senderKeyId = reqString(o, "senderKeyId");
	const messageId = reqString(o, "messageId");
	const encapsulation = reqString(o, "encapsulation");
	const ciphertext = reqString(o, "ciphertext");
	const signature = reqString(o, "signature");
	const signaturePq = reqString(o, "signaturePq");
	if (
		suite === null || recipientKeyId === null || senderKeyId === null ||
		messageId === null || encapsulation === null || ciphertext === null ||
		signature === null || signaturePq === null
	) return null;
	if (suite !== ENVELOPE_SUITE_V3) return null;
	if (!isB64uish(recipientKeyId, MAX_KEYID_LEN)) return null;
	if (!isB64uish(senderKeyId, MAX_KEYID_LEN)) return null;
	if (messageId.length === 0 || messageId.length > MAX_MSGID_LEN) return null;
	if (b64uDecodeStrict(messageId) === null) return null;
	if (!isB64uish(encapsulation, MAX_ENCAP_LEN)) return null;
	if (!isB64uish(ciphertext, MAX_CIPHERTEXT_LEN, true)) return null;
	if (!isB64uish(signature, MAX_ENV_SIG_LEN)) return null;
	if (!isB64uish(signaturePq, MAX_ENV_SIG_LEN)) return null;
	// Struct field order (xsro-rs EnvelopeV3): matches serde_json output order.
	return { version, suite, recipientKeyId, senderKeyId, messageId, encapsulation, ciphertext, signature, signaturePq };
}

/** Parse an unknown JSON value into a ClientReq, or return the error string. */
export function parseClientReq(raw: unknown): ClientReq | string {
	const o = asObj(raw);
	if (!o) return "frame is not an object";
	const token = reqString(o, "token", 64);
	if (token === null || !TOKEN_RE.test(token)) return "bad token";
	switch (o.kind) {
		case "register": {
			const signer = reqString(o, "signer_ed_b64", MAX_SIGNER_LEN);
			const userid = reqString(o, "userid", MAX_USERID_LEN);
			const signerPq = reqString(o, "signer_pq_b64", MAX_PQ_B64_LEN);
			const ts = reqTs(o);
			const sig = reqString(o, "sig_b64", MAX_SIG_LEN);
			if (signer === null || userid === null || signerPq === null || ts === null || sig === null) return "bad register fields";
			return { kind: "register", token, signer_ed_b64: signer, userid, signer_pq_b64: signerPq, ts, sig_b64: sig };
		}
		case "deposit": {
			const recipient = reqString(o, "recipient_signer_ed_b64", MAX_SIGNER_LEN);
			const envelope = parseEnvelope(o.envelope);
			if (recipient === null || envelope === null) return "bad deposit fields";
			return { kind: "deposit", token, recipient_signer_ed_b64: recipient, envelope };
		}
		case "poll": {
			const ts = reqTs(o);
			const sig = reqString(o, "sig_b64", MAX_SIG_LEN);
			if (ts === null || sig === null) return "bad poll fields";
			return { kind: "poll", token, ts, sig_b64: sig };
		}
		case "delete": {
			const ts = reqTs(o);
			const sig = reqString(o, "sig_b64", MAX_SIG_LEN);
			const idsRaw = o.ids;
			if (ts === null || sig === null || !Array.isArray(idsRaw) || idsRaw.length > MAX_IDS) {
				return "bad delete fields";
			}
			const ids: string[] = [];
			for (const id of idsRaw) {
				if (typeof id !== "string" || id.length > MAX_ID_LEN) return "bad delete ids";
				ids.push(id);
			}
			return { kind: "delete", token, ids, ts, sig_b64: sig };
		}
		default:
			return "unknown kind";
	}
}

/**
 * ed_verify from identity.rs, via WebCrypto Ed25519.
 * Returns null on success; any failure is collapsed to the same error by
 * handleReq ("unauthorized" for auth-bearing ops).
 */
const edKeyCache = new Map<string, Promise<CryptoKey>>();
const ED_KEY_CACHE_MAX = 256;

function importEdKey(pubkeyB64u: string, pub: Uint8Array): Promise<CryptoKey> {
	let cached = edKeyCache.get(pubkeyB64u);
	if (!cached) {
		// Evict oldest-first (Map insertion order) instead of clearing all.
		while (edKeyCache.size >= ED_KEY_CACHE_MAX) {
			const oldest = edKeyCache.keys().next().value;
			if (oldest === undefined) break;
			edKeyCache.delete(oldest);
		}
		cached = crypto.subtle.importKey("raw", pub as BufferSource, { name: "Ed25519" }, false, ["verify"]);
		edKeyCache.set(pubkeyB64u, cached);
	}
	return cached;
}

export async function edVerify(pubkeyB64u: string, msg: Uint8Array, sigB64u: string): Promise<string | null> {
	const pub = b64uDecodeStrict(pubkeyB64u);
	if (!pub) return "envelope authentication failed";
	if (pub.length !== SIGNER_ED_BYTES) return "bad ed pubkey";
	const sig = b64uDecodeStrict(sigB64u);
	if (!sig) return "envelope authentication failed";
	if (sig.length !== 64) return "bad ed sig";
	try {
		const key = await importEdKey(pubkeyB64u, pub);
		const ok = await crypto.subtle.verify({ name: "Ed25519" }, key, sig as BufferSource, msg as BufferSource);
		return ok ? null : "signature verification failed";
	} catch {
		return "signature verification failed";
	}
}

const encoder = new TextEncoder();

async function claimReplay(store: MailboxStore, token: string, sigB64: string, ts: number, nowMs: number): Promise<boolean> {
	const hash = await sha256Hex(`${token}|${sigB64}|${ts}`);
	return store.claimSig(hash, ts, nowMs);
}

/**
 * Prefix of messages whose serialized ok_poll response fits budgetBytes
 * (measured on the actual JSON bytes). has_more is true when messages remain
 * beyond the prefix.
 */
export function paginatePoll(messages: StoredMsg[], budgetBytes: number): { messages: StoredMsg[]; has_more: boolean } {
	const overheadFor = (hasMore: boolean): number =>
		encoder.encode(`{"kind":"ok_poll","messages":[],"has_more":${hasMore}}`).length;
	const prefix: StoredMsg[] = [];
	let bytes = 0;
	for (let i = 0; i < messages.length; i++) {
		const msgBytes = encoder.encode(JSON.stringify(messages[i])).length;
		const tentativeCount = prefix.length + 1;
		const hasMore = tentativeCount < messages.length;
		const total =
			overheadFor(hasMore) +
			bytes +
			msgBytes +
			(tentativeCount > 1 ? tentativeCount - 1 : 0);
		if (total > budgetBytes) break;
		prefix.push(messages[i]);
		bytes += msgBytes;
	}
	return { messages: prefix, has_more: prefix.length < messages.length };
}

export interface HandleReqOpts {
	pollBudgetBytes?: number;
}

/** Port of relay.rs handle_req. `nowMs` injectable for tests. */
export async function handleReq(raw: unknown, store: MailboxStore, nowMs: number = Date.now(), opts?: HandleReqOpts): Promise<RelayResp> {
	const parsed = parseClientReq(raw);
	if (typeof parsed === "string") return err(`bad frame: ${parsed}`);
	const req = parsed;

	switch (req.kind) {
		case "register": {
			if (!tsFresh(req.ts, nowMs)) return err(UNAUTHORIZED);
			store.sweepExpired(nowMs);
			const verifyErr = await edVerify(
				req.signer_ed_b64,
				registerSigMsg(req.token, req.ts),
				req.sig_b64,
			);
			if (verifyErr) return err(UNAUTHORIZED);
			// Register binding: PQ pubkey must strict-decode to the Rust
			// ML-DSA-87 pubkey length, userid must derive from
			// (ed pubkey, pq pubkey), and token must be the mailbox token
			// of that userid. Any mismatch collapses to "unauthorized".
			const edPub = b64uDecodeStrict(req.signer_ed_b64);
			const pqPub = b64uDecodeStrict(req.signer_pq_b64);
			if (!edPub || edPub.length !== SIGNER_ED_BYTES || !pqPub || pqPub.length !== SIGNER_PQ_BYTES) {
				return err(UNAUTHORIZED);
			}
			if ((await deriveUserid(edPub, pqPub)) !== req.userid) return err(UNAUTHORIZED);
			if ((await mailboxToken(req.userid)) !== req.token) return err(UNAUTHORIZED);
			if (!(await claimReplay(store, req.token, req.sig_b64, req.ts, nowMs))) return err(UNAUTHORIZED);
			const existing = store.putSignerIfAbsent(req.token, req.signer_ed_b64, nowMs);
			if (existing !== null && existing !== req.signer_ed_b64) return err(UNAUTHORIZED);
			return { kind: "ok_register" };
		}
		case "deposit": {
			const signer = store.getSigner(req.token);
			if (signer === null) return err(UNAUTHORIZED);
			if (signer !== req.recipient_signer_ed_b64) return err(UNAUTHORIZED);
			// Real serialized bytes of the normalized envelope.
			const envSize = encoder.encode(JSON.stringify(req.envelope)).length;
			if (envSize > MAX_ENVELOPE_JSON_BYTES) return err("envelope too large");
			// Parity with relay.rs: the cap is checked BEFORE dedup, so a full
			// mailbox rejects even a duplicate deposit.
			if (store.countMessages(req.token) >= MAX_MAILBOX_MSGS) return err("mailbox full");
			if (store.totalBytes(req.token) + envSize > MAX_MAILBOX_BYTES) return err("mailbox full");
			if (store.countDepositsSince(req.token, nowMs - DEPOSIT_RATE_WINDOW_MS) >= MAX_DEPOSITS_PER_MIN) {
				return err("mailbox full");
			}
			const id = req.envelope.messageId;
			const inserted = store.appendMessage(req.token, { id, envelope: req.envelope }, nowMs);
			if (inserted) store.recordDeposit(req.token, nowMs);
			return { kind: "ok_deposit", id };
		}
		case "poll": {
			if (!tsFresh(req.ts, nowMs)) return err(UNAUTHORIZED);
			store.sweepExpired(nowMs);
			const signer = store.getSigner(req.token);
			if (signer === null) return err(UNAUTHORIZED);
			const verifyErr = await edVerify(
				signer,
				pollSigMsg(req.token, req.ts),
				req.sig_b64,
			);
			if (verifyErr) return err(UNAUTHORIZED);
			if (!(await claimReplay(store, req.token, req.sig_b64, req.ts, nowMs))) return err(UNAUTHORIZED);
			const budget = opts?.pollBudgetBytes ?? POLL_BUDGET_BYTES;
			const page = paginatePoll(store.listMessages(req.token), budget);
			return { kind: "ok_poll", messages: page.messages, has_more: page.has_more };
		}
		case "delete": {
			if (!tsFresh(req.ts, nowMs)) return err(UNAUTHORIZED);
			const signer = store.getSigner(req.token);
			if (signer === null) return err(UNAUTHORIZED);
			const verifyErr = await edVerify(
				signer,
				deleteSigMsg(req.token, req.ids, req.ts),
				req.sig_b64,
			);
			if (verifyErr) return err(UNAUTHORIZED);
			if (!(await claimReplay(store, req.token, req.sig_b64, req.ts, nowMs))) return err(UNAUTHORIZED);
			store.deleteMessages(req.token, req.ids);
			// Parity with relay.rs: `deleted` is ids.len(), hit or miss.
			return { kind: "ok_delete", deleted: req.ids.length };
		}
	}
}
