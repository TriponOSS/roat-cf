// Storage seam between the relay core (src/relay.ts) and transports.
// The Durable Object adapter (src/do.ts) is the production implementation;
// InMemoryMailboxStore backs the Node tests.
import { DEPOSIT_RATE_WINDOW_MS, TS_FRESH_MS, TTL_MS, type StoredMsg } from "./protocol.ts";

export interface MailboxStore {
	/** signer pubkey (b64u) registered for token, or null. */
	getSigner(token: string): string | null;
	/**
	 * Insert only if absent. Returns the existing signer when one was already
	 * present (refreshing its expiry when it is the same signer), else null
	 * after inserting with an expiry of nowMs + TTL.
	 */
	putSignerIfAbsent(token: string, signer: string, nowMs?: number): string | null;
	countMessages(token: string): number;
	hasMessage(token: string, id: string): boolean;
	/**
	 * Append msg unless (token, id) already exists (INSERT OR IGNORE
	 * semantics). Returns true when a new row was inserted, false on dedup.
	 * Stored with stored_at = nowMs and expires_at = nowMs + TTL.
	 */
	appendMessage(token: string, msg: StoredMsg, nowMs?: number): boolean;
	listMessages(token: string): StoredMsg[];
	deleteMessages(token: string, ids: string[]): void;
	/** Sum of stored envelope JSON byte lengths for the token. */
	totalBytes(token: string): number;
	/** Deposits recorded for token with ts >= sinceMs. */
	countDepositsSince(token: string, sinceMs: number): number;
	/** Record one successful deposit at tsMs (for the deposit rate window). */
	recordDeposit(token: string, tsMs: number): void;
	/**
	 * Replay guard: prune signatures older than the freshness window, then
	 * claim hash. Returns true if newly claimed, false if already seen
	 * within the window.
	 */
	claimSig(hash: string, tsMs: number, nowMs: number): boolean;
	/** Delete registry entries and messages expired at nowMs. */
	sweepExpired(nowMs: number): void;
}

const encoder = new TextEncoder();

interface MemMsg {
	msg: StoredMsg;
	expiresAt: number;
}

export class InMemoryMailboxStore implements MailboxStore {
	private registry = new Map<string, { signer: string; expiresAt: number }>();
	private mailboxes = new Map<string, MemMsg[]>();
	private deposits = new Map<string, number[]>();
	private seenSigs = new Map<string, number>();

	getSigner(token: string): string | null {
		return this.registry.get(token)?.signer ?? null;
	}

	putSignerIfAbsent(token: string, signer: string, nowMs: number = Date.now()): string | null {
		const existing = this.registry.get(token);
		if (existing !== undefined) {
			if (existing.signer === signer) existing.expiresAt = nowMs + TTL_MS;
			return existing.signer;
		}
		this.registry.set(token, { signer, expiresAt: nowMs + TTL_MS });
		return null;
	}

	countMessages(token: string): number {
		return this.mailboxes.get(token)?.length ?? 0;
	}

	hasMessage(token: string, id: string): boolean {
		return (this.mailboxes.get(token) ?? []).some((m) => m.msg.id === id);
	}

	appendMessage(token: string, msg: StoredMsg, nowMs: number = Date.now()): boolean {
		const list = this.mailboxes.get(token) ?? [];
		if (list.some((m) => m.msg.id === msg.id)) {
			this.mailboxes.set(token, list);
			return false;
		}
		list.push({ msg, expiresAt: nowMs + TTL_MS });
		this.mailboxes.set(token, list);
		return true;
	}

	listMessages(token: string): StoredMsg[] {
		return (this.mailboxes.get(token) ?? []).map((m) => m.msg);
	}

	deleteMessages(token: string, ids: string[]): void {
		const drop = new Set(ids);
		this.mailboxes.set(
			token,
			(this.mailboxes.get(token) ?? []).filter((m) => !drop.has(m.msg.id)),
		);
	}

	totalBytes(token: string): number {
		let total = 0;
		for (const m of this.mailboxes.get(token) ?? []) {
			total += encoder.encode(JSON.stringify(m.msg.envelope)).length;
		}
		return total;
	}

	countDepositsSince(token: string, sinceMs: number): number {
		return (this.deposits.get(token) ?? []).filter((ts) => ts >= sinceMs).length;
	}

	recordDeposit(token: string, tsMs: number): void {
		const list = (this.deposits.get(token) ?? []).filter(
			(ts) => ts >= tsMs - DEPOSIT_RATE_WINDOW_MS,
		);
		list.push(tsMs);
		this.deposits.set(token, list);
	}

	claimSig(hash: string, tsMs: number, nowMs: number): boolean {
		const cutoff = nowMs - TS_FRESH_MS;
		for (const [h, ts] of this.seenSigs) {
			if (ts < cutoff) this.seenSigs.delete(h);
		}
		if (this.seenSigs.has(hash)) return false;
		this.seenSigs.set(hash, tsMs);
		return true;
	}

	sweepExpired(nowMs: number): void {
		for (const [token, reg] of this.registry) {
			if (reg.expiresAt <= nowMs) {
				this.registry.delete(token);
				this.mailboxes.delete(token);
				this.deposits.delete(token);
			}
		}
		for (const [token, list] of this.mailboxes) {
			const kept = list.filter((m) => m.expiresAt > nowMs);
			if (kept.length === 0) this.mailboxes.delete(token);
			else this.mailboxes.set(token, kept);
		}
		const cutoff = nowMs - TS_FRESH_MS;
		for (const [h, ts] of this.seenSigs) {
			if (ts < cutoff) this.seenSigs.delete(h);
		}
	}
}
