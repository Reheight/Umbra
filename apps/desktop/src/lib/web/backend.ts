// The web edition's backend: the same commands as the desktop app's IPC,
// answered by umbra-core running as WebAssembly in a worker. Commands that
// are about the page itself (clipboard, notifications, badge, links) are
// handled here with browser APIs.

import type { Backend, Caps } from '../backend';
import type { CoreEvent, Message } from '../types';
import type { Reply, Request, RequestBody } from './protocol';
import { acquire } from './tabs.svelte';

export const WEB_CAPS: Caps = {
	hops: false,
	p2p: false,
	socks5: false,
	hostRelay: false,
	webRoute: true,
	hello: false,
	hardwareKey: false,
	updater: false,
	tray: false
};

/** How long the recovery phrase may stay on the clipboard. */
const CLIPBOARD_SECS = 60;

type Pending = { resolve: (v: unknown) => void; reject: (e: unknown) => void; onDigits?: (d: string) => void };

export async function webBackend(): Promise<Backend> {
	let worker: Worker | null = null;
	let handedOver = false;
	let starting: Promise<void> | null = null;
	await acquire(async () => {
		// Another tab is taking over: close the profile so its files are free.
		if (worker) await send({ op: 'call', cmd: 'lock' }).catch(() => {});
		handedOver = true;
		stop();
	});

	let next = 1;
	const pending = new Map<number, Pending>();
	let onEvents: ((evs: CoreEvent[]) => void) | null = null;
	let onLocked: ((reason: string) => void) | null = null;
	let fatal: string | null = null;

	/**
	 * Start a fresh engine. Each unlocked session gets its own worker, and
	 * locking ends it: the browser then discards the worker's whole memory
	 * (the WebAssembly heap with everything that was decrypted in it), which
	 * no amount of freeing inside the engine could guarantee.
	 */
	function start(): Promise<void> {
		starting ??= (async () => {
			const w = new Worker(new URL('./engine.worker.ts', import.meta.url), { type: 'module' });
			w.onmessage = (ev: MessageEvent<Reply>) => onMessage(w, ev.data);
			worker = w;
			fatal = null;
			// Open the browser storage before anything else.
			await send({ op: 'init' });
		})().finally(() => (starting = null));
		return starting;
	}

	/** End the engine: its memory goes with it. Calls still waiting fail. */
	function stop() {
		worker?.terminate();
		worker = null;
		for (const p of pending.values()) p.reject('the profile is locked');
		pending.clear();
	}

	function onMessage(from: Worker, m: Reply) {
		if (from !== worker) return; // a worker already stopped
		switch (m.type) {
			case 'result': {
				const p = pending.get(m.id);
				if (!p) return;
				pending.delete(m.id);
				if (m.ok) p.resolve(m.value);
				else p.reject(m.error);
				return;
			}
			case 'events':
				onEvents?.(m.batch);
				return;
			case 'locked':
				// The engine locked itself (idle, or the computer slept).
				stop();
				onLocked?.(m.reason);
				return;
			case 'digits':
				pending.get(m.id)?.onDigits?.(m.digits);
				return;
			case 'fatal':
				fatal = m.error;
				for (const p of pending.values()) p.reject(m.error);
				pending.clear();
				return;
		}
	}

	function send<T>(req: RequestBody, transfer: Transferable[] = [], onDigits?: (d: string) => void): Promise<T> {
		if (fatal) return Promise.reject(fatal);
		const w = worker;
		if (!w) return Promise.reject('the engine is not running');
		const id = next++;
		return new Promise<T>((resolve, reject) => {
			pending.set(id, { resolve: resolve as (v: unknown) => void, reject, onDigits });
			w.postMessage({ ...req, id } as Request, transfer);
		});
	}

	async function rpc<T>(req: RequestBody, transfer: Transferable[] = [], onDigits?: (d: string) => void): Promise<T> {
		if (handedOver) throw 'Umbra is open in another tab';
		if (!worker || starting) await start();
		return send<T>(req, transfer, onDigits);
	}

	async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
		const out = await rpc<T>({ op: 'call', cmd, args });
		if (cmd === 'lock') stop();
		return out;
	}

	await start();
	// Ask the browser not to evict this site's data under storage pressure.
	// (Installed web apps are usually granted this without asking.)
	navigator.storage?.persist?.().catch(() => {});
	// Keep the app itself on the device, so it opens offline and at once
	// (src/service-worker.ts; it never sees relay traffic).
	navigator.serviceWorker
		?.register('/service-worker.js', { type: import.meta.env.DEV ? 'module' : 'classic' })
		.catch(() => {});

	async function local<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T | undefined> {
		switch (cmd) {
			case 'copy_secret': {
				const text = String(args.text ?? '');
				await navigator.clipboard.writeText(text);
				setTimeout(async () => {
					// Clear it only if it still holds the secret.
					try {
						if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText('');
					} catch {
						/* the page lost focus or permission: nothing to clear from here */
					}
				}, CLIPBOARD_SECS * 1000);
				return CLIPBOARD_SECS as T;
			}
			case 'notify': {
				// What the notification may say is decided by the engine (Private mode).
				const shown = await call<{ title: string; body: string } | null>('notify', args);
				if (!shown || typeof Notification === 'undefined') return undefined as T;
				if (Notification.permission === 'default') await Notification.requestPermission();
				if (Notification.permission === 'granted' && document.visibilityState !== 'visible') {
					new Notification(shown.title, { body: shown.body, icon: '/icons/icon-192.png', tag: 'umbra' });
				}
				return undefined as T;
			}
			case 'set_badge': {
				const n = Number(args.count ?? 0);
				document.title = n ? `(${n}) Umbra` : 'Umbra';
				const nav = navigator as Navigator & { setAppBadge?: (n?: number) => Promise<void>; clearAppBadge?: () => Promise<void> };
				await (n ? nav.setAppBadge?.(n) : nav.clearAppBadge?.())?.catch(() => {});
				return undefined as T;
			}
			case 'web_gateway': {
				// Whether this site's server forwards to relays for the page
				// (umbra-relay --gateway), https relays included.
				try {
					const r = await fetch('/v1/gateway', { cache: 'no-store' });
					const j = r.ok ? await r.json() : null;
					return { available: !!j?.tls } as T;
				} catch {
					return { available: false } as T;
				}
			}
			case 'open_url': {
				const url = String(args.url ?? '');
				if (!/^https?:\/\//i.test(url)) throw 'Only http and https links can be opened';
				window.open(url, '_blank', 'noopener,noreferrer');
				return undefined as T;
			}
		}
		return undefined;
	}
	const LOCAL = new Set(['copy_secret', 'notify', 'set_badge', 'open_url', 'web_gateway']);

	return {
		demo: false,
		caps: WEB_CAPS,
		async call<T>(cmd: string, args?: Record<string, unknown>) {
			if (LOCAL.has(cmd)) return (await local<T>(cmd, args)) as T;
			return call<T>(cmd, args);
		},
		async subscribe(cb) {
			onEvents = cb;
			await rpc({ op: 'subscribe' });
		},
		sendFile: (meta, bytes) => rpc<Message>({ op: 'sendFile', meta, bytes }),
		attachment: async (conv, message, index) => {
			const b = await rpc<Uint8Array>({ op: 'attachment', conv, message, index });
			return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
		},
		exportBackup: async (current, passphrase, history) => {
			const b = await rpc<Uint8Array>({ op: 'exportBackup', current, passphrase, history });
			return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
		},
		importBackup: (bytes, backupPassphrase, passphrase) => rpc({ op: 'importBackup', bytes, backupPassphrase, passphrase }),
		linkDevice: (args, onDigits) => rpc({ op: 'linkDevice', args }, [], onDigits),
		async onLocked(cb) {
			onLocked = cb;
		}
	};
}
