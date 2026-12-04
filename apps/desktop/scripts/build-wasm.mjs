// Build the web edition's engine: crates/umbra-web compiled to
// WebAssembly, then wrapped by wasm-bindgen into src/lib/wasm/ (where the
// `umbra-web-wasm` alias in vite.config.ts points in web mode).
//
// Needs: the wasm32-unknown-unknown Rust target, clang (SQLite is C), and
// wasm-bindgen-cli at the same version as the wasm-bindgen crate in
// Cargo.lock. wasm-opt (binaryen) is used when present.
//
//   node scripts/build-wasm.mjs           release build
//   node scripts/build-wasm.mjs --dev     debug build (faster, much larger)

import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdirSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const app = resolve(here, '..');
const root = resolve(app, '../..');
const out = join(app, 'src/lib/wasm');
const dev = process.argv.includes('--dev');
const profile = dev ? 'debug' : 'release';
const targetDir = process.env.CARGO_TARGET_DIR ? resolve(process.env.CARGO_TARGET_DIR) : join(root, 'target');

function run(cmd, args, opts = {}) {
	console.log(`> ${cmd} ${args.join(' ')}`);
	const r = spawnSync(cmd, args, { stdio: 'inherit', cwd: root, shell: process.platform === 'win32', ...opts });
	if (r.status !== 0) process.exit(r.status ?? 1);
}

function has(cmd) {
	return spawnSync(cmd, ['--version'], { stdio: 'ignore', shell: process.platform === 'win32' }).status === 0;
}

// wasm-bindgen's CLI must match the crate exactly, or the glue it writes
// won't fit the module.
const lock = readFileSync(join(root, 'Cargo.lock'), 'utf8');
const want = /name = "wasm-bindgen"\nversion = "([^"]+)"/.exec(lock)?.[1];
let have = null;
try {
	have = execFileSync('wasm-bindgen', ['--version'], { encoding: 'utf8', shell: process.platform === 'win32' }).trim().split(/\s+/)[1];
} catch {
	/* not installed */
}
if (have !== want) {
	console.error(
		have
			? `wasm-bindgen ${have} is installed, but Cargo.lock has ${want}.`
			: `wasm-bindgen-cli is not installed.`
	);
	console.error(`Install the matching version:\n  cargo install wasm-bindgen-cli --version ${want} --locked`);
	process.exit(1);
}

run('cargo', ['build', '-p', 'umbra-web', '--target', 'wasm32-unknown-unknown', ...(dev ? [] : ['--release'])]);

const wasm = join(targetDir, 'wasm32-unknown-unknown', profile, 'umbra_web.wasm');
mkdirSync(out, { recursive: true });
run('wasm-bindgen', ['--target', 'web', '--out-dir', out, '--out-name', 'umbra_web', ...(dev ? ['--debug'] : []), wasm]);

// Generated glue: not ours to type-check (svelte-check checks JS too).
const glue = join(out, 'umbra_web.js');
const src = readFileSync(glue, 'utf8');
if (!src.startsWith('// @ts-nocheck')) writeFileSync(glue, `// @ts-nocheck
${src}`);

const bg = join(out, 'umbra_web_bg.wasm');
if (!dev && has('wasm-opt')) {
	// The browsers this targets all have these (and rustc emits them).
	run('wasm-opt', ['-Oz', '--enable-bulk-memory', '--enable-nontrapping-float-to-int', '--enable-sign-ext', '--enable-mutable-globals', '--enable-reference-types', '--enable-multivalue', bg, '-o', bg]);
} else if (!dev) {
	console.log('(wasm-opt not found: skipping size optimisation)');
}
console.log(`engine: ${(statSync(bg).size / 1024 / 1024).toFixed(1)} MiB at ${bg}`);
