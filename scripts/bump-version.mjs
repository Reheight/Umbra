// Set Umbra's version everywhere it is written, then commit and tag it.
//
//   node scripts/bump-version.mjs patch     0.3.0 -> 0.3.1
//   node scripts/bump-version.mjs minor     0.3.0 -> 0.4.0
//   node scripts/bump-version.mjs major     0.3.0 -> 1.0.0
//   node scripts/bump-version.mjs 0.5.2     an exact version
//
// Add --no-git to change the files only. Otherwise the change is committed as
// "Release vX.Y.Z" and tagged vX.Y.Z; pushing the tag
// (git push origin main vX.Y.Z) makes the GitHub release.
//
// The version lives in: Cargo.toml (workspace), Cargo.lock (workspace
// members), apps/desktop/package.json and package-lock.json, tauri.conf.json,
// and the voice crate (its Cargo.toml and Cargo.lock).

import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const git = !args.includes('--no-git');
const which = args.find((a) => !a.startsWith('--'));
if (!which) {
	console.error('usage: node scripts/bump-version.mjs <patch|minor|major|X.Y.Z> [--no-git]');
	process.exit(2);
}

const read = (p) => readFileSync(join(root, p), 'utf8');
const write = (p, s) => writeFileSync(join(root, p), s);

const current = JSON.parse(read('apps/desktop/package.json')).version;
const semver = /^(\d+)\.(\d+)\.(\d+)$/;
const m = current.match(semver);
if (!m) throw new Error(`package.json has version ${current}, not X.Y.Z`);
let [maj, min, pat] = m.slice(1).map(Number);
let next;
if (which === 'major') next = `${maj + 1}.0.0`;
else if (which === 'minor') next = `${maj}.${min + 1}.0`;
else if (which === 'patch') next = `${maj}.${min}.${pat + 1}`;
else if (semver.test(which)) next = which;
else throw new Error(`not patch, minor, major or X.Y.Z: ${which}`);
if (next === current) throw new Error(`already at ${current}`);

if (git) {
	const dirty = execFileSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' }).trim();
	if (dirty) throw new Error('the working tree has uncommitted changes: commit or stash them first, or pass --no-git');
}

// Replace exactly one match, so a changed file layout fails loudly here.
function replaceOne(path, re, to) {
	const s = read(path);
	const hits = s.match(new RegExp(re.source, re.flags.includes('g') ? re.flags : re.flags + 'g'));
	if (!hits || hits.length !== 1) throw new Error(`${path}: expected one match of ${re}, found ${hits?.length ?? 0}`);
	write(path, s.replace(re, to));
}

// Cargo.toml: [workspace.package] version.
replaceOne('Cargo.toml', /(\[workspace\.package\]\r?\nversion = ")[^"]+(")/, `$1${next}$2`);

// Cargo.lock: each workspace member, so --locked builds keep working.
const members = JSON.parse(
	execFileSync('cargo', ['metadata', '--no-deps', '--format-version', '1'], { cwd: root, encoding: 'utf8', maxBuffer: 64 << 20 })
).packages.map((p) => p.name);
let lock = read('Cargo.lock');
for (const name of members) {
	const re = new RegExp(`(\\[\\[package\\]\\]\\r?\\nname = "${name}"\\r?\\nversion = ")${current.replaceAll('.', '\\.')}(")`);
	if (!re.test(lock)) throw new Error(`Cargo.lock: no ${name} ${current}`);
	lock = lock.replace(re, `$1${next}$2`);
}
write('Cargo.lock', lock);

// Voice crate (its own workspace).
replaceOne('apps/desktop/voice/Cargo.toml', /(\[package\]\r?\nname = "umbra-voice"\r?\nversion = ")[^"]+(")/, `$1${next}$2`);
replaceOne('apps/desktop/voice/Cargo.lock', /(name = "umbra-voice"\r?\nversion = ")[^"]+(")/, `$1${next}$2`);

// npm and Tauri: JSON, edited as text to keep their formatting.
replaceOne('apps/desktop/package.json', /("name": "desktop",\r?\n\s*"version": ")[^"]+(")/, `$1${next}$2`);
replaceOne('apps/desktop/package-lock.json', /^(\{\r?\n\s*"name": "desktop",\r?\n\s*"version": ")[^"]+(")/, `$1${next}$2`);
replaceOne('apps/desktop/package-lock.json', /(""\s*:\s*\{\r?\n\s*"name": "desktop",\r?\n\s*"version": ")[^"]+(")/, `$1${next}$2`);
replaceOne('apps/desktop/src-tauri/tauri.conf.json', /("productName": "Umbra",\r?\n\s*"version": ")[^"]+(")/, `$1${next}$2`);

console.log(`version: ${current} -> ${next}`);

if (git) {
	const files = [
		'Cargo.toml',
		'Cargo.lock',
		'apps/desktop/voice/Cargo.toml',
		'apps/desktop/voice/Cargo.lock',
		'apps/desktop/package.json',
		'apps/desktop/package-lock.json',
		'apps/desktop/src-tauri/tauri.conf.json'
	];
	execFileSync('git', ['add', ...files], { cwd: root, stdio: 'inherit' });
	execFileSync('git', ['commit', '-m', `Release v${next}`], { cwd: root, stdio: 'inherit' });
	execFileSync('git', ['tag', '-a', `v${next}`, '-m', `Umbra ${next}`], { cwd: root, stdio: 'inherit' });
	console.log(`\nTagged v${next}. Publish it with:\n\n  git push origin main v${next}\n`);
}
