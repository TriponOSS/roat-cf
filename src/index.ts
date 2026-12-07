// roat-cf Worker entrypoint: HTTP transport for the roat mailbox relay.
//
// The stock Rust client speaks raw TCP (proto.rs send_req: one connection,
// one length-prefixed JSON frame, one response frame). Cloudflare Workers
// cannot accept raw TCP, so this Worker exposes the identical JSON shapes
// over HTTPS: POST / with a ClientReq JSON body returns the RelayResp JSON.
// A client transport swap (see README) is the only change needed on that side.
//
// Every op is routed to one Durable Object per mailbox token; the DO holds
// registry + mailbox rows in SQLite (src/do.ts) and runs the ported relay
// core (src/relay.ts).
import { MAX_FRAME_BYTES, err } from "./protocol.ts";
import { mailboxShardName, tokenFromParsed } from "./routing.ts";

export { RelayMailbox } from "./do.ts";

interface Env {
	RELAY: DurableObjectNamespace;
}

function json(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "content-type": "application/json", "cache-control": "no-store" },
	});
}

/** Read the request body as text, aborting past the Rust frame cap (MAX_FRAME). */
async function readBodyCapped(request: Request): Promise<string | null> {
	const declared = Number(request.headers.get("content-length") ?? NaN);
	if (Number.isFinite(declared) && declared > MAX_FRAME_BYTES) return null;
	if (!request.body) return "";
	const reader = request.body.getReader();
	const decoder = new TextDecoder();
	const chunks: string[] = [];
	let bytes = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		bytes += value.byteLength;
		if (bytes > MAX_FRAME_BYTES) {
			await reader.cancel();
			return null;
		}
		chunks.push(decoder.decode(value, { stream: true }));
	}
	chunks.push(decoder.decode());
	return chunks.join("");
}

export default {
	async fetch(request: Request, env: Env): Promise<Response> {
		const url = new URL(request.url);

		if (request.method === "GET" && url.pathname === "/health") {
			return json({ ok: true, service: "roat-cf", protocol: "roat-relay-http/1" });
		}

		if (request.method !== "POST" || (url.pathname !== "/" && url.pathname !== "/relay")) {
			return json(err("not found"), 404);
		}

		const contentType = (request.headers.get("content-type") ?? "")
			.split(";")[0]
			.trim()
			.toLowerCase();
		if (contentType !== "application/json") {
			return json(err("bad frame: content-type must be application/json"), 415);
		}

		const text = await readBodyCapped(request);
		if (text === null) return json(err("frame too large"), 413);

		// Parse JSON once here and take the token from the top level only;
		// a nested "token" key (e.g. inside an envelope) can never shadow it.
		let raw: unknown;
		try {
			raw = JSON.parse(text);
		} catch {
			return json(err("bad frame: invalid JSON"));
		}
		const token = tokenFromParsed(raw);
		if (token === null) return json(err("bad frame: bad token"));

		const stub = env.RELAY.get(env.RELAY.idFromName(mailboxShardName(token)));
		try {
			return await stub.fetch("https://relay.internal/relay", {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: text,
			});
		} catch (e) {
			console.error("relay stub fetch failed", e);
			return json(err("storage error"), 500);
		}
	},
} satisfies ExportedHandler<Env>;
