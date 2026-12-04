// Keep the web edition's commands in step with the desktop app's.
//
// Every command the Tauri shell registers (apps/desktop/src-tauri/src/lib.rs,
// `generate_handler!`) must be answered by the web engine
// (crates/umbra-web/src/lib.rs), handled in the page by the web backend
// (apps/desktop/src/lib/web/backend.ts), or refused there as desktop-only.
// A new desktop command that the web edition forgets fails this check.
//
//   node scripts/check-commands.mjs

import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => readFileSync(join(root, p), 'utf8');

const shell = read('apps/desktop/src-tauri/src/lib.rs');
const handler = /generate_handler!\[([\s\S]*?)\]/.exec(shell)?.[1];
if (!handler) throw new Error('generate_handler! not found in the Tauri shell');
const desktop = handler
	.split(',')
	.map((s) => s.trim().split('::').pop())
	.filter(Boolean);

const web = read('crates/umbra-web/src/lib.rs');
// Commands with their own method on WebEngine.
const methods = { subscribe: 'subscribe', send_file: 'sendFile', attachment: 'attachment', export_backup: 'exportBackup', import_backup: 'importBackup', link_device: 'linkDevice' };
const arms = new Set([...web.matchAll(/^\s*"([a-z_]+)" =>/gm)].map((m) => m[1]));
const prefixes = [...web.matchAll(/c if c\.starts_with\("([a-z_]+)"\)/g)].map((m) => m[1]);

const page = read('apps/desktop/src/lib/web/backend.ts');
const local = new Set(JSON.parse((/const LOCAL = new Set\((\[[^\]]*\])\)/.exec(page)?.[1] ?? '[]').replace(/'/g, '"')));

const missing = [];
for (const cmd of desktop) {
	if (arms.has(cmd) || local.has(cmd)) continue;
	if (methods[cmd] && (web.includes(`js_name = ${methods[cmd]}`) || web.includes(`pub fn ${cmd}(`))) continue;
	if (prefixes.some((p) => cmd.startsWith(p))) continue;
	missing.push(cmd);
}
const stale = [...arms].filter((c) => !desktop.includes(c) && c !== 'notify');

if (missing.length) {
	console.error(`The web edition does not handle these desktop commands:\n  ${missing.join('\n  ')}`);
	console.error('Answer them in crates/umbra-web/src/lib.rs, or in the page (LOCAL in apps/desktop/src/lib/web/backend.ts).');
}
if (stale.length) console.error(`The web engine answers commands the desktop app no longer has:\n  ${stale.join('\n  ')}`);
if (missing.length || stale.length) process.exit(1);
console.log(`commands: all ${desktop.length} desktop commands are covered by the web edition`);
