// Types for the wasm-bindgen output of crates/umbra-web, imported as
// `umbra-web-wasm` (an alias set in vite.config.ts).
declare module 'umbra-web-wasm' {
	export default function init(input?: unknown): Promise<unknown>;
	export class WebEngine {
		constructor();
		free(): void;
		/** Open browser storage: resolves to "opfs" or "indexed_db". */
		init(): Promise<string>;
		onLocked(cb: (reason: string) => void): void;
		subscribe(cb: (batch: unknown) => void): Promise<void>;
		sendFile(meta: unknown, bytes: Uint8Array): Promise<unknown>;
		attachment(conv: string, message: string, index: number): Promise<Uint8Array>;
		exportBackup(current: string, passphrase: string, history: boolean): Promise<Uint8Array>;
		importBackup(bytes: Uint8Array, backupPassphrase: string, passphrase: string): Promise<void>;
		linkDevice(args: unknown, onDigits: (digits: string) => void): Promise<void>;
		call(cmd: string, args: unknown): Promise<unknown>;
	}
}
