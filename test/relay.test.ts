import assert from "node:assert/strict";
import { test } from "node:test";
import {
	b64uDecodeStrict,
	deleteSigMsg,
	deriveUserid,
	ENVELOPE_SUITE_V3,
	lpEncode,
	mailboxToken,
	pollSigMsg,
	registerSigMsg,
	type EnvelopeV3,
} from "../src/protocol.ts";
import { handleReq, parseClientReq } from "../src/relay.ts";
import { tokenFromBodyText, tokenFromParsed } from "../src/routing.ts";
import { InMemoryMailboxStore } from "../src/store.ts";

const NOW = 1_700_000_000_000;
const VALID_TOKEN = "a".repeat(64);

interface Identity {
	pubB64: string;
	pqB64: string;
	userid: string;
	token: string;
	sign(msg: string | Uint8Array): Promise<string>;
}

async function makeIdentity(): Promise<Identity> {
	const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
	const pub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
	const pq = new Uint8Array(2592); // ML-DSA-87 pubkey length (xsro-rs MLDSA_PUB_BYTES)
	crypto.getRandomValues(pq);
	const userid = await deriveUserid(pub, pq);
	return {
		pubB64: Buffer.from(pub).toString("base64url"),
		pqB64: Buffer.from(pq).toString("base64url"),
		userid,
		token: await mailboxToken(userid),
		async sign(msg: string | Uint8Array): Promise<string> {
			const bytes = typeof msg === "string" ? new TextEncoder().encode(msg) : msg;
			const sig = await crypto.subtle.sign({ name: "Ed25519" }, kp.privateKey, bytes as BufferSource);
			return Buffer.from(sig).toString("base64url");
		},
	};
}

// Envelope messageIds must be strict (canonical) base64url.
const mid = (label: string): string => Buffer.from(label).toString("base64url");

function envelope(label: string, ciphertext = "Y2lwaGVy"): EnvelopeV3 {
	return {
		version: 3,
		suite: ENVELOPE_SUITE_V3,
		recipientKeyId: "A".repeat(43),
		senderKeyId: "B".repeat(43),
		messageId: mid(label),
		encapsulation: "ZW5jYXA",
		ciphertext,
		signature: "A".repeat(86),
		signaturePq: "A".repeat(128),
	};
}

function registerReq(id: Identity, ts = NOW): Record<string, unknown> {
	return {
		kind: "register",
		token: id.token,
		signer_ed_b64: id.pubB64,
		userid: id.userid,
		signer_pq_b64: id.pqB64,
		ts,
	};
}

async function signedRegister(id: Identity, ts = NOW): Promise<Record<string, unknown>> {
	return { ...registerReq(id, ts), sig_b64: await id.sign(registerSigMsg(id.token, ts)) };
}

async function registeredStore(id?: Identity): Promise<{ store: InMemoryMailboxStore; id: Identity }> {
	const identity = id ?? (await makeIdentity());
	const store = new InMemoryMailboxStore();
	const resp = await handleReq(await signedRegister(identity), store, NOW);
	assert.deepEqual(resp, { kind: "ok_register" });
	return { store, id: identity };
}

test("b64u strict: canonical only, no padding, len%4!=1", () => {
	assert.deepEqual(b64uDecodeStrict("AA"), new Uint8Array([0]));
	assert.equal(b64uDecodeStrict("AB"), null); // non-canonical trailing bits
	assert.equal(b64uDecodeStrict("AA=="), null); // padding rejected
	assert.equal(b64uDecodeStrict("A"), null); // len%4==1
	assert.equal(b64uDecodeStrict("a+b"), null); // non-url alphabet
});

test("lpEncode: u32 BE length prefix per part; delete ids are separate parts", () => {
	assert.deepEqual(
		lpEncode(["ab", new Uint8Array([1, 2])]),
		new Uint8Array([0, 0, 0, 2, 97, 98, 0, 0, 0, 2, 1, 2]),
	);
	assert.deepEqual(
		registerSigMsg(VALID_TOKEN, NOW),
		lpEncode(["roat/v1/register", VALID_TOKEN, String(NOW)]),
	);
	assert.deepEqual(
		pollSigMsg(VALID_TOKEN, NOW),
		lpEncode(["roat/v1/poll", VALID_TOKEN, String(NOW)]),
	);
	assert.deepEqual(
		deleteSigMsg(VALID_TOKEN, ["x", "y"], NOW),
		lpEncode(["roat/v1/delete", VALID_TOKEN, "x", "y", String(NOW)]),
	);
	// ["a","b"] must not collide with the single id "a,b" (the old join bug).
	assert.notDeepEqual(
		deleteSigMsg(VALID_TOKEN, ["a", "b"], NOW),
		deleteSigMsg(VALID_TOKEN, ["a,b"], NOW),
	);
});

test("register: ok, same-key re-register (fresh ts) ok, replay/conflict/bad sig/stale/bad encodings/binding all unauthorized", async () => {
	const id = await makeIdentity();
	const other = await makeIdentity();
	const store = new InMemoryMailboxStore();

	assert.deepEqual(await handleReq(await signedRegister(id), store, NOW), { kind: "ok_register" });
	// Same-key re-register with a fresh timestamp/signature is fine.
	assert.deepEqual(await handleReq(await signedRegister(id, NOW + 1), store, NOW), { kind: "ok_register" });
	// Byte-identical replay of the first register is rejected.
	assert.deepEqual(await handleReq(await signedRegister(id), store, NOW), {
		kind: "err",
		error: "unauthorized",
	});

	// Conflict: store already bound id.token to a different signer.
	const conflictStore = new InMemoryMailboxStore();
	conflictStore.putSignerIfAbsent(id.token, other.pubB64, NOW);
	assert.deepEqual(await handleReq(await signedRegister(id), conflictStore, NOW), {
		kind: "err",
		error: "unauthorized",
	});

	// Bad signature (signed by other key over id's message).
	assert.deepEqual(
		await handleReq(
			{ ...registerReq(id, NOW + 2), sig_b64: await other.sign(registerSigMsg(id.token, NOW + 2)) },
			store,
			NOW,
		),
		{ kind: "err", error: "unauthorized" },
	);
	// Exactly at the 10-minute boundary is stale (relay.rs uses <, not <=).
	const edge = NOW - 600_000;
	assert.deepEqual(await handleReq(await signedRegister(id, edge), store, NOW), {
		kind: "err",
		error: "unauthorized",
	});
	// Padded / short pubkey encodings.
	assert.deepEqual(
		await handleReq(
			{ ...registerReq(id, NOW + 3), signer_ed_b64: `${id.pubB64}=`, sig_b64: await id.sign(registerSigMsg(id.token, NOW + 3)) },
			store,
			NOW,
		),
		{ kind: "err", error: "unauthorized" },
	);
	const shortPub = Buffer.from(new Uint8Array(31)).toString("base64url");
	assert.deepEqual(
		await handleReq(
			{ ...registerReq(id, NOW + 4), signer_ed_b64: shortPub, sig_b64: await id.sign(registerSigMsg(id.token, NOW + 4)) },
			store,
			NOW,
		),
		{ kind: "err", error: "unauthorized" },
	);
	// Binding mismatches: wrong userid, wrong PQ length, wrong token.
	assert.deepEqual(
		await handleReq(
			{ ...registerReq(id, NOW + 5), userid: `roat1${"a".repeat(55)}`, sig_b64: await id.sign(registerSigMsg(id.token, NOW + 5)) },
			store,
			NOW,
		),
		{ kind: "err", error: "unauthorized" },
	);
	assert.deepEqual(
		await handleReq(
			{ ...registerReq(id, NOW + 6), signer_pq_b64: "AAAA", sig_b64: await id.sign(registerSigMsg(id.token, NOW + 6)) },
			store,
			NOW,
		),
		{ kind: "err", error: "unauthorized" },
	);
	assert.deepEqual(
		await handleReq(
			{
				...registerReq(id, NOW + 7),
				token: other.token,
				sig_b64: await id.sign(registerSigMsg(other.token, NOW + 7)),
			},
			store,
			NOW,
		),
		{ kind: "err", error: "unauthorized" },
	);
});

test("register TTL: expired registration is swept on poll", async () => {
	const id = await makeIdentity();
	const { store } = await registeredStore(id);
	const future = NOW + 31 * 24 * 60 * 60 * 1000;
	assert.deepEqual(
		await handleReq(
			{ kind: "poll", token: id.token, ts: future, sig_b64: await id.sign(pollSigMsg(id.token, future)) },
			store,
			future,
		),
		{ kind: "err", error: "unauthorized" },
	);
	assert.equal(store.getSigner(id.token), null);
});

test("deposit: unregistered/mismatch unauthorized, ok, dedup, strict version/suite, 1.4MiB ok, oversize rejected, normalized", async () => {
	const id = await makeIdentity();
	const bareStore = new InMemoryMailboxStore();
	assert.deepEqual(
		await handleReq(
			{ kind: "deposit", token: id.token, recipient_signer_ed_b64: id.pubB64, envelope: envelope("m1") },
			bareStore,
			NOW,
		),
		{ kind: "err", error: "unauthorized" },
	);

	const { store } = await registeredStore(id);
	assert.deepEqual(
		await handleReq(
			{ kind: "deposit", token: id.token, recipient_signer_ed_b64: "AAAA", envelope: envelope("m1") },
			store,
			NOW,
		),
		{ kind: "err", error: "unauthorized" },
	);
	// Extra/shuffled envelope fields are normalized to the serde struct shape.
	const messy = {
		ciphertext: "Y2lwaGVy", extra: "drop-me", messageId: mid("m1"), version: 3,
		suite: ENVELOPE_SUITE_V3, recipientKeyId: "A".repeat(43), senderKeyId: "B".repeat(43),
		encapsulation: "ZW5jYXA", signature: "A".repeat(86), signaturePq: "A".repeat(128),
	};
	assert.deepEqual(
		await handleReq({ kind: "deposit", token: id.token, recipient_signer_ed_b64: id.pubB64, envelope: messy }, store, NOW),
		{ kind: "ok_deposit", id: mid("m1") },
	);
	const msgs = store.listMessages(id.token);
	assert.equal(msgs.length, 1);
	assert.deepEqual(Object.keys(msgs[0].envelope), [
		"version", "suite", "recipientKeyId", "senderKeyId", "messageId", "encapsulation", "ciphertext", "signature", "signaturePq",
	]);
	assert.deepEqual(
		await handleReq(
			{ kind: "deposit", token: id.token, recipient_signer_ed_b64: id.pubB64, envelope: envelope("m1") },
			store,
			NOW,
		),
		{ kind: "ok_deposit", id: mid("m1") },
	);
	assert.equal(store.countMessages(id.token), 1, "duplicate deposit must not append");
	assert.equal(
		store.appendMessage(id.token, { id: mid("m1"), envelope: envelope("m1") }, NOW),
		false,
		"appendMessage reports dedup as false (INSERT OR IGNORE)",
	);

	// Strict envelope validation: wrong version / wrong suite are bad frames.
	for (const badEnv of [
		{ ...envelope("v2"), version: 2 },
		{ ...envelope("s1"), suite: "xsro-v3" },
		{ ...envelope("s2"), messageId: "" },
	]) {
		const resp = await handleReq(
			{ kind: "deposit", token: id.token, recipient_signer_ed_b64: id.pubB64, envelope: badEnv },
			store,
			NOW,
		);
		assert.equal(resp.kind, "err", JSON.stringify(badEnv.version));
		if (resp.kind === "err") assert.match(resp.error, /^bad frame: /);
	}

	// 1.4 MiB ciphertext fits the 1536 KiB envelope cap.
	const bigOk = envelope("big", "A".repeat(1400 * 1024));
	assert.deepEqual(
		await handleReq(
			{ kind: "deposit", token: id.token, recipient_signer_ed_b64: id.pubB64, envelope: bigOk },
			store,
			NOW,
		),
		{ kind: "ok_deposit", id: mid("big") },
	);
	// Beyond the ciphertext field cap is a bad frame.
	const tooBigField = envelope("huge", "A".repeat(1_500_001));
	const hugeResp = await handleReq(
		{ kind: "deposit", token: id.token, recipient_signer_ed_b64: id.pubB64, envelope: tooBigField },
		store,
		NOW,
	);
	assert.equal(hugeResp.kind, "err");
	if (hugeResp.kind === "err") assert.match(hugeResp.error, /^bad frame: /);
});

test("deposit parity: mailbox-full is checked before dedup (relay.rs order)", async () => {
	const id = await makeIdentity();
	const { store } = await registeredStore(id);
	for (let i = 0; i < 1000; i++) {
		const env = envelope(`m${i}`);
		assert.equal(store.appendMessage(id.token, { id: env.messageId, envelope: env }, NOW), true);
	}
	for (const label of ["m0", "brand-new"]) {
		assert.deepEqual(
			await handleReq(
				{ kind: "deposit", token: id.token, recipient_signer_ed_b64: id.pubB64, envelope: envelope(label) },
				store,
				NOW,
			),
			{ kind: "err", error: "mailbox full" },
		);
	}
});

test("deposit caps: 8MiB total bytes and ~120/min rate both report mailbox full", async () => {
	const id = await makeIdentity();
	const { store } = await registeredStore(id);
	for (let i = 0; i < 6; i++) {
		const env = envelope(`bulk${i}`, "A".repeat(1_450_000));
		store.appendMessage(id.token, { id: env.messageId, envelope: env }, NOW);
	}
	assert.deepEqual(
		await handleReq(
			{ kind: "deposit", token: id.token, recipient_signer_ed_b64: id.pubB64, envelope: envelope("small") },
			store,
			NOW,
		),
		{ kind: "err", error: "mailbox full" },
	);

	const id2 = await makeIdentity();
	const { store: store2 } = await registeredStore(id2);
	for (let i = 0; i < 120; i++) {
		const resp = await handleReq(
			{ kind: "deposit", token: id2.token, recipient_signer_ed_b64: id2.pubB64, envelope: envelope(`r${i}`) },
			store2,
			NOW,
		);
		assert.equal(resp.kind, "ok_deposit", `deposit ${i}: ${JSON.stringify(resp)}`);
	}
	assert.deepEqual(
		await handleReq(
			{ kind: "deposit", token: id2.token, recipient_signer_ed_b64: id2.pubB64, envelope: envelope("r120") },
			store2,
			NOW,
		),
		{ kind: "err", error: "mailbox full" },
	);
});

test("poll: signed order preserved, has_more false, wrong key/stale/unregistered/replay unauthorized", async () => {
	const id = await makeIdentity();
	const other = await makeIdentity();
	const { store } = await registeredStore(id);
	await handleReq(
		{ kind: "deposit", token: id.token, recipient_signer_ed_b64: id.pubB64, envelope: envelope("m1") },
		store,
		NOW,
	);
	await handleReq(
		{ kind: "deposit", token: id.token, recipient_signer_ed_b64: id.pubB64, envelope: envelope("m2") },
		store,
		NOW,
	);

	const okReq = { kind: "poll", token: id.token, ts: NOW, sig_b64: await id.sign(pollSigMsg(id.token, NOW)) };
	const okResp = await handleReq(okReq, store, NOW);
	assert.equal(okResp.kind, "ok_poll");
	if (okResp.kind === "ok_poll") {
		assert.deepEqual(okResp.messages.map((m) => m.id), [mid("m1"), mid("m2")]);
		assert.equal(okResp.has_more, false);
	}
	// Byte-identical replay of the successful poll is rejected.
	assert.deepEqual(await handleReq(okReq, store, NOW), { kind: "err", error: "unauthorized" });

	assert.deepEqual(
		await handleReq(
			{ kind: "poll", token: id.token, ts: NOW + 1, sig_b64: await other.sign(pollSigMsg(id.token, NOW + 1)) },
			store,
			NOW,
		),
		{ kind: "err", error: "unauthorized" },
	);
	const stale = NOW + 600_001;
	assert.deepEqual(
		await handleReq(
			{ kind: "poll", token: id.token, ts: stale, sig_b64: await id.sign(pollSigMsg(id.token, stale)) },
			store,
			NOW,
		),
		{ kind: "err", error: "unauthorized" },
	);
	const fresh = new InMemoryMailboxStore();
	assert.deepEqual(
		await handleReq(
			{ kind: "poll", token: id.token, ts: NOW + 2, sig_b64: await id.sign(pollSigMsg(id.token, NOW + 2)) },
			fresh,
			NOW,
		),
		{ kind: "err", error: "unauthorized" },
	);
});

test("poll pagination: small budget returns a prefix with has_more=true", async () => {
	const id = await makeIdentity();
	const { store } = await registeredStore(id);
	for (const label of ["p1", "p2", "p3"]) {
		await handleReq(
			{ kind: "deposit", token: id.token, recipient_signer_ed_b64: id.pubB64, envelope: envelope(label) },
			store,
			NOW,
		);
	}
	const msgs = store.listMessages(id.token);
	const enc = new TextEncoder();
	const oneSize = enc.encode(
		JSON.stringify({ kind: "ok_poll", messages: [msgs[0]], has_more: true }),
	).length;

	const paged = await handleReq(
		{ kind: "poll", token: id.token, ts: NOW, sig_b64: await id.sign(pollSigMsg(id.token, NOW)) },
		store,
		NOW,
		{ pollBudgetBytes: oneSize },
	);
	assert.equal(paged.kind, "ok_poll");
	if (paged.kind === "ok_poll") {
		assert.deepEqual(paged.messages.map((m) => m.id), [mid("p1")]);
		assert.equal(paged.has_more, true);
	}

	const full = await handleReq(
		{ kind: "poll", token: id.token, ts: NOW + 1, sig_b64: await id.sign(pollSigMsg(id.token, NOW + 1)) },
		store,
		NOW,
	);
	assert.equal(full.kind, "ok_poll");
	if (full.kind === "ok_poll") {
		assert.deepEqual(full.messages.map((m) => m.id), [mid("p1"), mid("p2"), mid("p3")]);
		assert.equal(full.has_more, false);
	}
});

test("delete: signed, removes hits, deleted reports ids.len() even on misses, bad sig and replay unauthorized", async () => {
	const id = await makeIdentity();
	const { store } = await registeredStore(id);
	for (const label of ["m1", "m2", "m3"]) {
		await handleReq(
			{ kind: "deposit", token: id.token, recipient_signer_ed_b64: id.pubB64, envelope: envelope(label) },
			store,
			NOW,
		);
	}
	const ids = [mid("m1"), mid("missing")];
	const delReq = {
		kind: "delete", token: id.token, ids, ts: NOW,
		sig_b64: await id.sign(deleteSigMsg(id.token, ids, NOW)),
	};
	assert.deepEqual(await handleReq(delReq, store, NOW), { kind: "ok_delete", deleted: 2 });
	assert.deepEqual(store.listMessages(id.token).map((m) => m.id), [mid("m2"), mid("m3")]);

	// Replay of the successful delete is rejected (no state change needed).
	assert.deepEqual(await handleReq(delReq, store, NOW), { kind: "err", error: "unauthorized" });

	assert.deepEqual(
		await handleReq(
			{ kind: "delete", token: id.token, ids: [mid("m2")], ts: NOW + 1, sig_b64: "AAAA" },
			store,
			NOW,
		),
		{ kind: "err", error: "unauthorized" },
	);
	assert.deepEqual(
		store.listMessages(id.token).map((m) => m.id),
		[mid("m2"), mid("m3")],
		"bad sig must not delete",
	);
});

test("malformed frames are bad-frame errors, never throws", async () => {
	const store = new InMemoryMailboxStore();
	for (const raw of [
		null,
		[1, 2],
		"register",
		{ kind: "nope", token: VALID_TOKEN },
		{ kind: "poll", token: VALID_TOKEN, ts: "soon", sig_b64: "x" },
		{ kind: "poll", token: VALID_TOKEN, ts: 1.5, sig_b64: "x" },
		{ kind: "poll", token: "xyz", ts: NOW, sig_b64: "x" },
		{ kind: "poll", token: "A".repeat(64), ts: NOW, sig_b64: "x" }, // uppercase hex rejected
		{ kind: "poll", token: "a".repeat(63), ts: NOW, sig_b64: "x" },
		{ kind: "delete", token: VALID_TOKEN, ids: [1], ts: NOW, sig_b64: "x" },
		{ kind: "deposit", token: VALID_TOKEN, recipient_signer_ed_b64: "x", envelope: { version: 3 } },
		{ kind: "deposit", token: VALID_TOKEN, recipient_signer_ed_b64: "x", envelope: { ...envelope("v2"), version: 2 } },
		{ kind: "register", token: 7, signer_ed_b64: "x", ts: NOW, sig_b64: "y" },
		{ kind: "register", token: VALID_TOKEN, signer_ed_b64: "x", ts: NOW, sig_b64: "y" }, // missing userid/pq
	]) {
		const resp = await handleReq(raw, store, NOW);
		assert.equal(resp.kind, "err", JSON.stringify(raw));
		if (resp.kind === "err") assert.match(resp.error, /^bad frame: /);
	}
	assert.equal(typeof parseClientReq({ kind: "poll", token: VALID_TOKEN, ts: NOW, sig_b64: "x" }), "object");
});

test("routing: top-level token extracted for sharding, nested token cannot shadow, junk rejected", () => {
	assert.equal(tokenFromBodyText(JSON.stringify({ kind: "poll", token: VALID_TOKEN })), VALID_TOKEN);
	// A nested "token" (e.g. inside an envelope) must not shadow the top level.
	assert.equal(
		tokenFromBodyText(
			JSON.stringify({ kind: "deposit", token: VALID_TOKEN, envelope: { token: "b".repeat(64) } }),
		),
		VALID_TOKEN,
	);
	assert.equal(
		tokenFromParsed({ kind: "deposit", token: VALID_TOKEN, envelope: { token: "b".repeat(64) } }),
		VALID_TOKEN,
	);
	// Only a nested token: no routing token.
	assert.equal(
		tokenFromBodyText(JSON.stringify({ kind: "deposit", envelope: { token: VALID_TOKEN } })),
		null,
	);
	assert.equal(tokenFromBodyText("not json"), null);
	assert.equal(tokenFromBodyText(JSON.stringify({ kind: "poll" })), null);
	assert.equal(tokenFromBodyText(JSON.stringify({ token: "x".repeat(513) })), null);
	assert.equal(tokenFromBodyText(JSON.stringify({ token: "A".repeat(64) })), null);
	assert.equal(tokenFromBodyText(JSON.stringify([VALID_TOKEN])), null);
});
