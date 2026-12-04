// The web edition's engine: umbra-core compiled to WebAssembly, in a
// dedicated worker. It has to be a dedicated worker: the OPFS storage it
// uses needs synchronous file handles, which only dedicated workers get, and
// keeping crypto and SQLite off the page's thread keeps the UI responsive.

/// <reference lib="webworker" />

// `umbra-web-wasm` is the wasm-bindgen output of crates/umbra-web (see
// scripts/build-wasm.mjs); outside the web build it points at a stub.
import init, { WebEngine } from 'umbra-web-wasm';
import type { Reply, Request } from './protocol';

const post = (m: Reply, transfer: Transferable[] = []) => (self as unknown as DedicatedWorkerGlobalScope).postMessage(m, transfer);

const err = (e: unknown) => (typeof e === 'string' ? e : e instanceof Error ? e.message : String(e));

/**
 * OPFS lets one worker at a time hold a file. Right after another tab hands
 * the profile over, its worker may still be letting go of the storage files.
 * Wait for them (a few seconds at most) before the engine opens storage: an
 * engine that found them busy would fall back to an empty IndexedDB store,
 * which looks like having no profile. Each probe is closed at once.
 */
async function storageFree(): Promise<void> {
	let dir: FileSystemDirectoryHandle;
	try {
		// The SAH-pool VFS's default directory (crates/umbra-store/src/web.rs).
		dir = await (await navigator.storage.getDirectory()).getDirectoryHandle('.opfs-sahpool');
		dir = await dir.getDirectoryHandle('.opaque');
	} catch {
		return; // no storage yet: nothing to wait for
	}
	const deadline = Date.now() + 5000;
	for await (const [, h] of (dir as unknown as { entries(): AsyncIterable<[string, FileSystemHandle]> }).entries()) {
		if (h.kind !== 'file') continue;
		for (;;) {
			try {
				(await (h as FileSystemFileHandle).createSyncAccessHandle()).close();
				break;
			} catch (e) {
				if ((e as DOMException)?.name !== 'NoModificationAllowedError' || Date.now() > deadline) break;
				await new Promise((r) => setTimeout(r, 150));
			}
		}
	}
}

let engine: WebEngine | null = null;
const ready = storageFree()
	.then(() => init())
	.then(() => {
		engine = new WebEngine();
		engine.onLocked((reason: string) => post({ type: 'locked', reason }));
	})
	.catch((e) => post({ type: 'fatal', error: `the engine failed to load: ${err(e)}` }));

async function run(m: Request): Promise<[unknown, Transferable[]]> {
	await ready;
	const e = engine;
	if (!e) throw new Error('the engine is not loaded');
	switch (m.op) {
		case 'init':
			return [await e.init(), []];
		case 'call':
			return [await e.call(m.cmd, m.args ?? {}), []];
		case 'subscribe':
			return [await e.subscribe((batch: unknown) => post({ type: 'events', batch: batch as never })), []];
		case 'sendFile':
			return [await e.sendFile(m.meta, m.bytes), []];
		case 'attachment': {
			const b: Uint8Array = await e.attachment(m.conv, m.message, m.index);
			return [b, [b.buffer]];
		}
		case 'exportBackup': {
			const b: Uint8Array = await e.exportBackup(m.current, m.passphrase, m.history);
			return [b, [b.buffer]];
		}
		case 'importBackup':
			return [await e.importBackup(m.bytes, m.backupPassphrase, m.passphrase), []];
		case 'linkDevice':
			return [await e.linkDevice(m.args, (digits: string) => post({ type: 'digits', id: m.id, digits })), []];
	}
}

self.onmessage = async (ev: MessageEvent<Request>) => {
	const m = ev.data;
	try {
		const [value, transfer] = await run(m);
		post({ type: 'result', id: m.id, ok: true, value }, transfer);
	} catch (e) {
		post({ type: 'result', id: m.id, ok: false, error: err(e) });
	}
};
