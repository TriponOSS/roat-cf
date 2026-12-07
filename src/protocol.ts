// Wire types and helpers mirroring crates/roat-core/src/proto.rs exactly.
// Erasable-syntax-only TS (no enums) so Node's built-in type stripping can run tests.

export const MAX_FRAME_BYTES = 2 * 1024 * 1024; // proto.rs MAX_FRAME
export const MAX_ENVELOPE_JSON_BYTES = 1536 * 1024; // proto.rs MAX_ENVELOPE_JSON
export const MAX_MAILBOX_MSGS = 1000; // relay.rs deposit cap
export const MAX_MAILBOX_BYTES = 8 * 1024 * 1024; // per-mailbox stored-bytes cap
export const MAX_DEPOSITS_PER_MIN = 120; // per-token deposit rate
export const DEPOSIT_RATE_WINDOW_MS = 60_000;
export const POLL_BUDGET_BYTES = 1_400_000; // serialized ok_poll budget
export const TS_FRESH_MS = 10 * 60 * 1000; // relay.rs ts_fresh window
export const TTL_MS = 30 * 24 * 60 * 60 * 1000; // registry/message expiry
export const TOKEN_RE = /^[0-9a-f]{64}$/;
export const SIGNER_ED_BYTES = 32; // Ed25519 pubkey (xsro-rs SignerPublic.ed25519)
export const SIGNER_PQ_BYTES = 2592; // ML-DSA-87 pubkey (xsro-rs MLDSA_PUB_BYTES)
export const ENVELOPE_VERSION_V3 = 3;
export const ENVELOPE_SUITE_V3 = "HPKE-X25519MLKEM1024-SHA384-AES256GCM+Ed25519+MLDSA87";

// EnvelopeV3 (crates/xsro-rs/src/lib.rs). Field order is the serde struct order;
// normalized envelopes are rebuilt in this order so the size check matches
// serde_json::to_vec(&envelope).len() in relay.rs.
export interface EnvelopeV3 {
	version: number;
	suite: string;
	recipientKeyId: string;
	senderKeyId: string;
	messageId: string;
	encapsulation: string;
	ciphertext: string;
	signature: string;
	signaturePq: string;
}

export interface StoredMsg {
	id: string;
	envelope: EnvelopeV3;
}

export type ClientReq =
	| { kind: "register"; token: string; signer_ed_b64: string; userid: string; signer_pq_b64: string; ts: number; sig_b64: string }
	| { kind: "deposit"; token: string; recipient_signer_ed_b64: string; envelope: EnvelopeV3 }
	| { kind: "poll"; token: string; ts: number; sig_b64: string }
	| { kind: "delete"; token: string; ids: string[]; ts: number; sig_b64: string };

export type RelayResp =
	| { kind: "ok_register" }
	| { kind: "ok_deposit"; id: string }
	| { kind: "ok_poll"; messages: StoredMsg[]; has_more: boolean }
	| { kind: "ok_delete"; deleted: number }
	| { kind: "err"; error: string };

export const err = (error: string): RelayResp => ({ kind: "err", error });
export const UNAUTHORIZED = "unauthorized";

// Length-prefixed signing: concat over parts of (u32 BE length || part bytes).
// Mirrors xsro-rs `lp` / the Rust relay's lp-encoded signing messages.
export function lpEncode(parts: (string | Uint8Array)[]): Uint8Array {
	const encoder = new TextEncoder();
	let total = 0;
	const encoded: Uint8Array[] = [];
	for (const part of parts) {
		const bytes = typeof part === "string" ? encoder.encode(part) : part;
		encoded.push(bytes);
		total += 4 + bytes.length;
	}
	const out = new Uint8Array(total);
	let off = 0;
	for (const bytes of encoded) {
		new DataView(out.buffer, out.byteOffset, out.byteLength).setUint32(off, bytes.length, false);
		off += 4;
		out.set(bytes, off);
		off += bytes.length;
	}
	return out;
}

// Signed messages, byte-identical to the Rust lp-encoded forms: domain, token,
// then (for delete) each id as its own part, then the decimal timestamp.
export const registerSigMsg = (token: string, ts: number): Uint8Array =>
	lpEncode(["roat/v1/register", token, String(ts)]);
export const pollSigMsg = (token: string, ts: number): Uint8Array =>
	lpEncode(["roat/v1/poll", token, String(ts)]);
export const deleteSigMsg = (token: string, ids: string[], ts: number): Uint8Array =>
	lpEncode(["roat/v1/delete", token, ...ids, String(ts)]);

// relay.rs: now.abs_diff(ts) < 10*60*1000 (exactly at the boundary is stale).
export function tsFresh(ts: number, nowMs: number): boolean {
	return Math.abs(nowMs - ts) < TS_FRESH_MS;
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
	let total = 0;
	for (const p of parts) total += p.length;
	const out = new Uint8Array(total);
	let off = 0;
	for (const p of parts) {
		out.set(p, off);
		off += p.length;
	}
	return out;
}

async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
	const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
	return new Uint8Array(digest);
}

export function hexLower(bytes: Uint8Array): string {
	let out = "";
	for (const b of bytes) out += b.toString(16).padStart(2, "0");
	return out;
}

export async function sha256Hex(data: string | Uint8Array): Promise<string> {
	const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
	return hexLower(await sha256(bytes));
}

// identity.rs base32_lower (RFC4648 lower nopad).
export function base32Lower(data: Uint8Array): string {
	const ALPHA = "abcdefghijklmnopqrstuvwxyz234567";
	let out = "";
	let buf = 0;
	let bits = 0;
	for (const b of data) {
		buf = (buf << 8) | b;
		bits += 8;
		while (bits >= 5) {
			bits -= 5;
			out += ALPHA[(buf >> bits) & 31];
		}
	}
	if (bits > 0) out += ALPHA[(buf << (5 - bits)) & 31];
	return out;
}

// Register-bound userid derivation (identity.rs derive_userid adapted to the
// fields a register request carries: the signer Ed25519 + ML-DSA-87 pubkeys).
// Rust's derive_userid also mixes the recipient X25519/ML-KEM keys, which a
// register request does not carry; the register binding therefore derives from
// (ed25519 pubkey bytes, pq pubkey bytes) with the same domain prefixes,
// checksum and base32 encoding as identity.rs:66-81.
export async function deriveUserid(edPub: Uint8Array, pqPub: Uint8Array): Promise<string> {
	const encoder = new TextEncoder();
	const digest = await sha256(
		concatBytes([encoder.encode("roat-userid-v1"), edPub, pqPub]),
	);
	const sum = await sha256(concatBytes([encoder.encode("roat-userid-checksum-v1"), digest]));
	const payload = concatBytes([digest, sum.subarray(0, 2)]);
	return `roat1${base32Lower(payload)}`;
}

// identity.rs:83-88 mailbox_token.
export async function mailboxToken(userid: string): Promise<string> {
	const encoder = new TextEncoder();
	const digest = await sha256(
		concatBytes([encoder.encode("roat-mailbox-v1"), encoder.encode(userid)]),
	);
	return hexLower(digest);
}

// xsro_rs::b64u_decode_strict: URL-safe alphabet, no padding, len%4 != 1,
// and re-encoding must reproduce the input (canonical, rejects non-zero
// trailing bits). Returns null instead of Err(InvalidEnvelope).
const B64U_RE = /^[A-Za-z0-9_-]*$/;

export function b64uDecodeStrict(s: string): Uint8Array | null {
	if (s.length % 4 === 1 || !B64U_RE.test(s)) return null;
	let bytes: Uint8Array;
	try {
		bytes = Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
	} catch {
		return null;
	}
	if (b64uEncode(bytes) !== s) return null;
	return bytes;
}

export function b64uEncode(bytes: Uint8Array): string {
	let bin = "";
	for (const b of bytes) bin += String.fromCharCode(b);
	return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
