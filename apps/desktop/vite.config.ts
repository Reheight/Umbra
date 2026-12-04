import tailwindcss from '@tailwindcss/vite';
import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

const devRelay = () =>
	(globalThis as { process?: { env: Record<string, string | undefined> } }).process?.env.UMBRA_DEV_RELAY ?? 'http://127.0.0.1:7700';

// `vite build --mode web` makes the web edition: the real engine as
// WebAssembly in a worker, written to build-web/. Every other mode (the
// desktop app's build, `vite dev`) never loads the engine module.
export default defineConfig(({ mode }) => ({
	resolve: {
		alias: {
			// Root-relative: Vite resolves these from the app folder.
			'umbra-web-wasm': mode === 'web' ? '/src/lib/wasm/umbra_web.js' : '/src/lib/web/wasm-stub.ts'
		}
	},
	worker: { format: 'es' },
	// The web edition talks to its relay on its own origin (in production,
	// Caddy proxies /v1 to it). In development, Vite does the same for a
	// relay on this machine: UMBRA_DEV_RELAY, or 127.0.0.1:7700.
	...(mode === 'web' && {
		server: { proxy: { '/v1': { target: devRelay(), ws: true } } },
		preview: { proxy: { '/v1': { target: devRelay(), ws: true } } }
	}),
	plugins: [
		tailwindcss(),
		sveltekit({
			compilerOptions: {
				// Force runes mode for the project, except for libraries. Can be removed in svelte 6.
				runes: ({ filename }) =>
					filename.split(/[/\\]/).includes('node_modules') ? undefined : true
			},
			// The web edition registers its service worker itself
			// (src/lib/web/backend.ts); the desktop app must never get one.
			serviceWorker: { register: false },
			adapter: adapter(mode === 'web' ? { pages: 'build-web', assets: 'build-web', fallback: 'index.html' } : { fallback: 'index.html' }),
			// The web edition's Content Security Policy (the desktop app's is in
			// tauri.conf.json). SvelteKit hashes its own inline bootstrap script
			// into a <meta> tag. Relays may be on any https origin; the engine is
			// WebAssembly; attachments and calls use blob: and mediastream: URLs.
			// frame-ancestors cannot go in a <meta>: Caddy sends it as a header.
			...(mode === 'web' && {
				csp: {
					mode: 'hash' as const,
					directives: {
						'default-src': ['self'],
						'script-src': ['self', 'wasm-unsafe-eval'],
						'style-src': ['self', 'unsafe-inline'],
						'img-src': ['self', 'data:', 'blob:'],
						'media-src': ['self', 'blob:', 'mediastream:'],
						'font-src': ['self', 'data:'],
						'worker-src': ['self', 'blob:'],
						'connect-src': ['self', 'https:', 'wss:'],
						'manifest-src': ['self'],
						'base-uri': ['none'],
						'form-action': ['none'],
						'object-src': ['none']
					}
				}
			})
		})
	]
}));
