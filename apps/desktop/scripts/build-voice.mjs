// Build voice isolation for calls: apps/desktop/voice compiled to two
// WebAssembly modules, plus the DeepFilterNet model, into static/voice/:
//
//   light.wasm                    RNNoise only (small)
//   strong.wasm                   RNNoise and DeepFilterNet 3
//   deepfilternet3.bin            the strong engine's model: DeepFilterNet's
//                                 DeepFilterNet3_onnx.tar.gz, renamed so no
//                                 server sends it as gzip-encoded content
//                                 (fetch would then hand over the bare tar)
//
// Skipped when they are newer than the crate's sources. Needs the
// wasm32-unknown-unknown Rust target.
//
//   node scripts/build-voice.mjs           build when out of date
//   node scripts/build-voice.mjs --force   always build

import { spawnSync, execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const app = resolve(here, '..');
const crate = join(app, 'voice');
const out = join(app, 'static/voice');
const target = join(crate, 'target');
const MODEL = 'DeepFilterNet3_onnx.tar.gz';
const MODEL_OUT = 'deepfilternet3.bin';
const outputs = ['light.wasm', 'strong.wasm', MODEL_OUT].map((f) => join(out, f));

function newest(dir) {
	let t = 0;
	for (const e of readdirSync(dir, { withFileTypes: true })) {
		const p = join(dir, e.name);
		t = Math.max(t, e.isDirectory() ? newest(p) : statSync(p).mtimeMs);
	}
	return t;
}

const src = Math.max(newest(join(crate, 'src')), statSync(join(crate, 'Cargo.toml')).mtimeMs, statSync(join(crate, 'Cargo.lock')).mtimeMs, statSync(fileURLToPath(import.meta.url)).mtimeMs);
if (!process.argv.includes('--force') && outputs.every((f) => existsSync(f) && statSync(f).mtimeMs >= src)) {
	console.log('voice: up to date');
	process.exit(0);
}

function cargo(args, flags = '') {
	console.log(`> cargo ${args.join(' ')}`);
	const r = spawnSync('cargo', args, {
		stdio: 'inherit',
		cwd: crate,
		shell: process.platform === 'win32',
		// Every WebView Umbra runs in has WebAssembly SIMD.
		env: { ...process.env, CARGO_TARGET_DIR: target, RUSTFLAGS: `-C target-feature=+simd128 ${flags}`.trim() }
	});
	if (r.status !== 0) process.exit(r.status ?? 1);
}

mkdirSync(out, { recursive: true });
const wasm = join(target, 'wasm32-unknown-unknown/release/umbra_voice.wasm');
cargo(['build', '--release', '--lib', '--target', 'wasm32-unknown-unknown', '--no-default-features']);
copyFileSync(wasm, join(out, 'light.wasm'));
cargo(['build', '--release', '--lib', '--target', 'wasm32-unknown-unknown']);
copyFileSync(wasm, join(out, 'strong.wasm'));

// The model ships in DeepFilterNet's repository, next to the crate cargo fetched.
const meta = JSON.parse(execFileSync('cargo', ['metadata', '--format-version', '1', '--locked'], { cwd: crate, encoding: 'utf8', maxBuffer: 64 << 20, shell: process.platform === 'win32' }));
const df = meta.packages.find((p) => p.name === 'deep_filter');
if (!df) throw new Error('deep_filter is not in the voice crate’s dependencies');
copyFileSync(join(dirname(df.manifest_path), '..', 'models', MODEL), join(out, MODEL_OUT));

for (const f of outputs) console.log(`voice: ${(statSync(f).size / 1024 / 1024).toFixed(2)} MiB  ${f}`);
