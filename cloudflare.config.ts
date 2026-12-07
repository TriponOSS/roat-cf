// roat-cf Worker configuration (cf). Mailbox relay port of crates/roat-core/src/relay.rs.
// No secrets live on this Worker: mailbox auth is the client's Ed25519 signature over
// roat/v1/{register,poll,delete}/... messages, verified in src/relay.ts.
import { bindings, defineConfig, exports } from "cf/config";

export default defineConfig({
	worker: {
		name: "roat-cf",
		compatibilityDate: "2026-09-21",
		entrypoint: "src/index.ts",
		// No custom domain yet: workers.dev IS the authoritative URL.
		workersDev: true,
		previewUrls: false,
		observability: { enabled: true },
		env: {
			RELAY: bindings.durableObject({ worker: "roat-cf", exportName: "RelayMailbox" }),
		},
		exports: {
			RelayMailbox: exports.durableObject({ storage: "sqlite" }),
		},
	},
});
