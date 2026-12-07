// Bridge to the Rust core. Inside Tauri we use IPC. The web edition (built
// with `vite build --mode web`) runs the same core as WebAssembly in a
// worker. A plain `vite dev` in a browser falls back to an in-memory demo.

import type { CoreEvent, Message, NetRoute } from './types';

export const isTauri = typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;

/** The web edition: built with `--mode web`, running in a browser. */
export const isWeb = !isTauri && import.meta.env.MODE === 'web';

/** What this edition of the app can do. The web edition lacks what a
 * browser page cannot do: raw sockets, OS key stores, the tray. */
export interface Caps {
	/** Routing through other members' devices (the hop network). */
	hops: boolean;
	/** Direct peer-to-peer gossip. */
	p2p: boolean;
	/** Routing relay traffic through a SOCKS5 proxy such as Tor. */
	socks5: boolean;
	/** Hosting a relay from this computer. */
	hostRelay: boolean;
	/** The browser's own routes to relays: directly, through the site's
	 * gateway, or (in Tor Browser) through Tor. */
	webRoute: boolean;
	/** Windows Hello and "stay signed in on this device". */
	hello: boolean;
	/** FIDO2 hardware keys. */
	hardwareKey: boolean;
	/** The built-in updater. */
	updater: boolean;
	/** Running in the background from the tray. */
	tray: boolean;
}

export const DESKTOP_CAPS: Caps = { hops: true, p2p: true, socks5: true, hostRelay: true, webRoute: false, hello: true, hardwareKey: true, updater: true, tray: true };

export interface FileMeta {
	conv: string;
	channel: string;
	name: string;
	mime: string;
	caption: string;
}

export interface Backend {
	call<T>(cmd: string, args?: Record<string, unknown>): Promise<T>;
	subscribe(cb: (evs: CoreEvent[]) => void): Promise<void>;
	sendFile(meta: FileMeta, bytes: Uint8Array): Promise<Message>;
	attachment(conv: string, message: string, index: number): Promise<ArrayBuffer>;
	/** The profile, sealed under `passphrase`, as the bytes of a backup file.
	 * `current` is this profile's passphrase: an unlocked session alone cannot export. */
	exportBackup(current: string, passphrase: string, history: boolean): Promise<ArrayBuffer>;
	/** Create the profile from a backup file and unlock it. */
	importBackup(bytes: Uint8Array, backupPassphrase: string, passphrase: string): Promise<void>;
	/** Set this device up from an existing one. `onDigits` gets the check digits to show while waiting for approval. */
	linkDevice(args: { passphrase: string; code: string; name: string; socks5: string | null; route?: NetRoute; prefs?: object }, onDigits: (digits: string) => void): Promise<void>;
	/** Called when the shell locks the profile on its own (idle, or the OS session locked). */
	onLocked(cb: (reason: string) => void): Promise<void>;
	readonly demo: boolean;
	readonly caps: Caps;
}

function b64url(s: string): string {
	const bytes = new TextEncoder().encode(s);
	let bin = '';
	for (const b of bytes) bin += String.fromCharCode(b);
	return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function tauriBackend(): Promise<Backend> {
	const { invoke, Channel } = await import('@tauri-apps/api/core');
	return {
		demo: false,
		caps: DESKTOP_CAPS,
		call: (cmd, args) => invoke(cmd, args),
		async subscribe(cb) {
			const ch = new Channel<CoreEvent[]>();
			ch.onmessage = cb;
			await invoke('subscribe', { onEvent: ch });
		},
		sendFile: (meta, bytes) => invoke('send_file', bytes, { headers: { 'x-meta': b64url(JSON.stringify(meta)) } }),
		attachment: (conv, message, index) => invoke('attachment', { conv, message, index }),
		exportBackup: (current, passphrase, history) => invoke('export_backup', { current, passphrase, history }),
		importBackup: (bytes, backupPassphrase, passphrase) =>
			invoke('import_backup', bytes, { headers: { 'x-meta': b64url(JSON.stringify({ backupPassphrase, passphrase })) } }),
		async linkDevice(args, onDigits) {
			const ch = new Channel<string>();
			ch.onmessage = onDigits;
			await invoke('link_device', { ...args, onDigits: ch });
		},
		async onLocked(cb) {
			const { listen } = await import('@tauri-apps/api/event');
			await listen<string>('umbra-locked', (e) => cb(e.payload));
		}
	};
}

let instance: Promise<Backend> | null = null;

export function backend(): Promise<Backend> {
	if (!instance) {
		instance = isTauri
			? tauriBackend()
			: // Spelled out (not `isWeb`) so other builds drop the web engine entirely.
				import.meta.env.MODE === 'web'
				? import('./web/backend').then((m) => m.webBackend())
				: import('./mock').then((m) => m.mockBackend());
	}
	return instance;
}

/** Normalize thrown IPC errors (strings) into messages. */
export function errText(e: unknown): string {
	if (typeof e === 'string') return e;
	if (e instanceof Error) return e.message;
	return JSON.stringify(e);
}
