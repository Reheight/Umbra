// Messages between the page and the engine worker (engine.worker.ts).

import type { CoreEvent } from '../types';

/** Page → worker. `id` matches the answer. */
export type Request =
	| { id: number; op: 'init' }
	| { id: number; op: 'call'; cmd: string; args?: Record<string, unknown> }
	| { id: number; op: 'subscribe' }
	| { id: number; op: 'sendFile'; meta: unknown; bytes: Uint8Array }
	| { id: number; op: 'attachment'; conv: string; message: string; index: number }
	| { id: number; op: 'exportBackup'; current: string; passphrase: string; history: boolean }
	| { id: number; op: 'importBackup'; bytes: Uint8Array; backupPassphrase: string; passphrase: string }
	| { id: number; op: 'linkDevice'; args: unknown };

/** A request before it is given an id. */
export type RequestBody = Request extends infer R ? (R extends unknown ? Omit<R, 'id'> : never) : never;

/** Worker → page. */
export type Reply =
	| { type: 'result'; id: number; ok: true; value: unknown }
	| { type: 'result'; id: number; ok: false; error: string }
	| { type: 'events'; batch: CoreEvent[] }
	| { type: 'locked'; reason: string }
	| { type: 'digits'; id: number; digits: string }
	| { type: 'fatal'; error: string };
