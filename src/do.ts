// One Durable Object per mailbox token (routed in src/index.ts), SQLite-backed.
// Replaces relay.rs's on-disk files: registry.json -> registry table,
// mailboxes/<token>.jsonl -> messages table keyed by token, insertion order by seq.
import { DurableObject } from "cloudflare:workers";
import {
	DEPOSIT_RATE_WINDOW_MS,
	err,
	TS_FRESH_MS,
	TTL_MS,
	type RelayResp,
	type StoredMsg,
} from "./protocol.ts";
import { handleReq } from "./relay.ts";
import type { MailboxStore } from "./store.ts";

interface Env {}

const DELETE_CHUNK = 500; // stay well under SQLite's bound-variable limit

type Sql = SqlStorage;

// Some runtimes restrict PRAGMA via the SQLite authorizer (SQLITE_AUTH), so
// every PRAGMA is guarded: on failure we fall back to idempotent DDL
// (IF NOT EXISTS, and ALTER with duplicate-column errors swallowed), which
// keeps the migrations safe to re-run on every instantiation.
function readUserVersion(sql: Sql): number {
	try {
		const row = sql.exec("PRAGMA user_version").toArray()[0] as
			| { user_version?: unknown }
			| undefined;
		return typeof row?.user_version === "number" ? row.user_version : 0;
	} catch (e) {
		console.warn("PRAGMA user_version read unavailable, assuming v0", e);
		return 0;
	}
}

function setUserVersion(sql: Sql, version: number): void {
	try {
		sql.exec(`PRAGMA user_version = ${version}`);
	} catch (e) {
		console.warn(`PRAGMA user_version = ${version} unavailable`, e);
	}
}

function addColumnIfMissing(sql: Sql, table: string, column: string): void {
	try {
		const cols = sql.exec(`PRAGMA table_info(${table})`).toArray() as { name?: unknown }[];
		if (cols.some((c) => c.name === column)) return;
	} catch (e) {
		console.warn(`PRAGMA table_info(${table}) unavailable, trying ALTER`, e);
	}
	try {
		sql.exec(`ALTER TABLE ${table} ADD COLUMN ${column} INTEGER`);
	} catch (e) {
		// Duplicate column (already migrated) is fine; anything else is fatal.
		if (!String(e).includes("duplicate column")) throw e;
	}
}

function migrate(sql: Sql): void {
	const version = readUserVersion(sql);
	if (version < 1) {
		sql.exec(
			"CREATE TABLE IF NOT EXISTS registry (token TEXT PRIMARY KEY, signer TEXT NOT NULL)",
		);
		sql.exec(
			"CREATE TABLE IF NOT EXISTS messages (" +
				"seq INTEGER PRIMARY KEY AUTOINCREMENT, " +
				"token TEXT NOT NULL, id TEXT NOT NULL, envelope_json TEXT NOT NULL, " +
				"UNIQUE (token, id))",
		);
		sql.exec(
			"CREATE INDEX IF NOT EXISTS idx_messages_token_seq ON messages (token, seq)",
		);
		setUserVersion(sql, 1);
	}
	if (version < 2) {
		// v2: stored_at/expires_at on messages, expires_at on registry,
		// seen_sigs (replay) and deposits (rate log). Legacy rows keep NULL
		// stored_at/expires_at and are treated as non-expiring by sweeps.
		addColumnIfMissing(sql, "registry", "expires_at");
		addColumnIfMissing(sql, "messages", "stored_at");
		addColumnIfMissing(sql, "messages", "expires_at");
		sql.exec(
			"CREATE TABLE IF NOT EXISTS seen_sigs (hash TEXT PRIMARY KEY, ts INTEGER NOT NULL)",
		);
		sql.exec(
			"CREATE TABLE IF NOT EXISTS deposits (token TEXT NOT NULL, ts INTEGER NOT NULL)",
		);
		sql.exec("CREATE INDEX IF NOT EXISTS idx_deposits_token_ts ON deposits (token, ts)");
		sql.exec("CREATE INDEX IF NOT EXISTS idx_seen_sigs_ts ON seen_sigs (ts)");
		setUserVersion(sql, 2);
	}
}

class SqlMailboxStore implements MailboxStore {
	private sql: Sql;

	constructor(sql: Sql) {
		this.sql = sql;
	}

	getSigner(token: string): string | null {
		const rows = this.sql.exec("SELECT signer FROM registry WHERE token = ?", token).toArray() as {
			signer?: unknown;
		}[];
		const row = rows[0];
		if (!row) return null;
		if (typeof row.signer !== "string") {
			console.warn(`corrupt registry row token=${token}`);
			return null;
		}
		return row.signer;
	}

	putSignerIfAbsent(token: string, signer: string, nowMs: number = Date.now()): string | null {
		const existing = this.getSigner(token);
		if (existing !== null) {
			if (existing === signer) {
				this.sql.exec(
					"UPDATE registry SET expires_at = ? WHERE token = ?",
					nowMs + TTL_MS,
					token,
				);
			}
			return existing;
		}
		this.sql.exec(
			"INSERT INTO registry (token, signer, expires_at) VALUES (?, ?, ?)",
			token,
			signer,
			nowMs + TTL_MS,
		);
		return null;
	}

	countMessages(token: string): number {
		const rows = this.sql.exec("SELECT COUNT(*) AS n FROM messages WHERE token = ?", token).toArray() as {
			n?: unknown;
		}[];
		const n = rows[0]?.n;
		return typeof n === "number" ? n : 0;
	}

	hasMessage(token: string, id: string): boolean {
		const rows = this.sql
			.exec("SELECT 1 AS one FROM messages WHERE token = ? AND id = ? LIMIT 1", token, id)
			.toArray();
		return rows.length > 0;
	}

	appendMessage(token: string, msg: StoredMsg, nowMs: number = Date.now()): boolean {
		if (this.hasMessage(token, msg.id)) return false;
		const cursor = this.sql.exec(
			"INSERT OR IGNORE INTO messages (token, id, envelope_json, stored_at, expires_at) VALUES (?, ?, ?, ?, ?)",
			token,
			msg.id,
			JSON.stringify(msg.envelope),
			nowMs,
			nowMs + TTL_MS,
		);
		return cursor.rowsWritten > 0;
	}

	listMessages(token: string): StoredMsg[] {
		const rows = this.sql
			.exec("SELECT seq, id, envelope_json FROM messages WHERE token = ? ORDER BY seq ASC", token)
			.toArray() as { seq?: unknown; id?: unknown; envelope_json?: unknown }[];
		const out: StoredMsg[] = [];
		for (const row of rows) {
			if (typeof row.id !== "string" || typeof row.envelope_json !== "string") {
				console.warn(`corrupt message row token=${token} seq=${String(row.seq)}`);
				continue;
			}
			try {
				const envelope = JSON.parse(row.envelope_json) as unknown;
				if (typeof envelope !== "object" || envelope === null || Array.isArray(envelope)) {
					console.warn(`corrupt message row token=${token} seq=${String(row.seq)}`);
					continue;
				}
				out.push({ id: row.id, envelope: envelope as StoredMsg["envelope"] });
			} catch {
				console.warn(`corrupt message row token=${token} seq=${String(row.seq)}`);
			}
		}
		return out;
	}

	deleteMessages(token: string, ids: string[]): void {
		for (let i = 0; i < ids.length; i += DELETE_CHUNK) {
			const chunk = ids.slice(i, i + DELETE_CHUNK);
			const placeholders = chunk.map(() => "?").join(", ");
			this.sql.exec(`DELETE FROM messages WHERE token = ? AND id IN (${placeholders})`, token, ...chunk);
		}
	}

	totalBytes(token: string): number {
		const rows = this.sql
			.exec("SELECT COALESCE(SUM(LENGTH(envelope_json)), 0) AS n FROM messages WHERE token = ?", token)
			.toArray() as { n?: unknown }[];
		const n = rows[0]?.n;
		return typeof n === "number" ? n : 0;
	}

	countDepositsSince(token: string, sinceMs: number): number {
		const rows = this.sql
			.exec("SELECT COUNT(*) AS n FROM deposits WHERE token = ? AND ts >= ?", token, sinceMs)
			.toArray() as { n?: unknown }[];
		const n = rows[0]?.n;
		return typeof n === "number" ? n : 0;
	}

	recordDeposit(token: string, tsMs: number): void {
		this.sql.exec("INSERT INTO deposits (token, ts) VALUES (?, ?)", token, tsMs);
		this.sql.exec(
			"DELETE FROM deposits WHERE token = ? AND ts < ?",
			token,
			tsMs - DEPOSIT_RATE_WINDOW_MS,
		);
	}

	claimSig(hash: string, tsMs: number, nowMs: number): boolean {
		this.sql.exec("DELETE FROM seen_sigs WHERE ts < ?", nowMs - TS_FRESH_MS);
		const rows = this.sql
			.exec("SELECT 1 AS one FROM seen_sigs WHERE hash = ? LIMIT 1", hash)
			.toArray();
		if (rows.length > 0) return false;
		const cursor = this.sql.exec(
			"INSERT OR IGNORE INTO seen_sigs (hash, ts) VALUES (?, ?)",
			hash,
			tsMs,
		);
		return cursor.rowsWritten > 0;
	}

	sweepExpired(nowMs: number): void {
		this.sql.exec(
			"DELETE FROM messages WHERE token IN (SELECT token FROM registry WHERE expires_at IS NOT NULL AND expires_at <= ?)",
			nowMs,
		);
		this.sql.exec(
			"DELETE FROM messages WHERE expires_at IS NOT NULL AND expires_at <= ?",
			nowMs,
		);
		this.sql.exec(
			"DELETE FROM registry WHERE expires_at IS NOT NULL AND expires_at <= ?",
			nowMs,
		);
		this.sql.exec("DELETE FROM seen_sigs WHERE ts < ?", nowMs - TS_FRESH_MS);
	}
}

export class RelayMailbox extends DurableObject<Env> {
	private store: SqlMailboxStore;

	constructor(ctx: DurableObjectState, env: Env) {
		super(ctx, env);
		migrate(ctx.storage.sql);
		this.store = new SqlMailboxStore(ctx.storage.sql);
	}

	async fetch(request: Request): Promise<Response> {
		if (request.method !== "POST") {
			return jsonResponse(err("bad frame: method not allowed"), 405);
		}
		let raw: unknown;
		try {
			raw = JSON.parse(await request.text());
		} catch {
			return jsonResponse(err("bad frame: invalid JSON"));
		}
		try {
			const resp: RelayResp = await handleReq(raw, this.store);
			return jsonResponse(resp);
		} catch (e) {
			console.error("relay handleReq failed", e);
			return jsonResponse(err("storage error"), 500);
		}
	}
}

function jsonResponse(body: RelayResp, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "content-type": "application/json", "cache-control": "no-store" },
	});
}
