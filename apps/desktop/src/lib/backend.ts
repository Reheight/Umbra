// Bridge to the Rust core. Inside Tauri we use IPC. In a plain browser (for
// UI development and the future web build) we fall back to an in-memory demo.

import type { CoreEvent, Message } from './types';

export const isTauri = typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;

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
	linkDevice(args: { passphrase: string; code: string; name: string; socks5: string | null; prefs?: object }, onDigits: (digits: string) => void): Promise<void>;
	/** Called when the shell locks the profile on its own (idle, or the OS session locked). */
	onLocked(cb: (reason: string) => void): Promise<void>;
	readonly demo: boolean;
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
		instance = isTauri ? tauriBackend() : import('./mock').then((m) => m.mockBackend());
	}
	return instance;
}

/** Normalize thrown IPC errors (strings) into messages. */
export function errText(e: unknown): string {
	if (typeof e === 'string') return e;
	if (e instanceof Error) return e.message;
	return JSON.stringify(e);
}
