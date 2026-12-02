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
		attachment: (conv, message, index) => invoke('attachment', { conv, message, index })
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
