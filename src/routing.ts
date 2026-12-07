// Pure routing helper for src/index.ts: which mailbox shard a request belongs to.
// The Durable Object re-parses and fully validates the body; this only needs the
// token (present on every ClientReq variant) to pick the shard. No CF imports,
// so Node tests can import it directly.
import { TOKEN_RE } from "./protocol.ts";

/** Extract the top-level `token` from an already-parsed JSON body, strictly. */
export function tokenFromParsed(raw: unknown): string | null {
	if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return null;
	const token = (raw as Record<string, unknown>).token;
	return typeof token === "string" && TOKEN_RE.test(token) ? token : null;
}

/**
 * Extract the top-level `token` from a JSON body text via a real top-level
 * parse (never a regex scan, so a nested `"token"` inside an envelope cannot
 * shadow the routing token). Enforces the exact token format.
 */
export function tokenFromBodyText(text: string): string | null {
	let raw: unknown;
	try {
		raw = JSON.parse(text);
	} catch {
		return null;
	}
	return tokenFromParsed(raw);
}

export function mailboxShardName(token: string): string {
	return `mb:${token}`;
}
