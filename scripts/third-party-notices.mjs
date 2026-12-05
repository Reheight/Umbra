#!/usr/bin/env node
// Writes THIRD_PARTY_NOTICES.md: every third-party component Umbra ships,
// with its license, where to get its source, and the full license texts
// (and any Apache NOTICE files) that those licenses require us to pass on.
//
//   node scripts/third-party-notices.mjs           regenerate the file
//   node scripts/third-party-notices.mjs --check   fail if it is out of date
//
// Needs cargo-about (`cargo install --locked cargo-about --features cli`) and
// `npm ci` in apps/desktop. Covers:
//   - the Rust workspace (relay, engine, desktop app, web engine), and
//     voice isolation (apps/desktop/voice, its own workspace), on every
//     target in about.toml;
//   - the npm packages whose code ends up in the built app;
//   - the DeepFilterNet model, and the base images under the server images.

import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const OUT = join(root, 'THIRD_PARTY_NOTICES.md');
const desktop = join(root, 'apps/desktop');

// npm packages whose code is compiled into the app: the runtime dependency,
// the Svelte and SvelteKit runtimes, and Tailwind's CSS. Their own
// dependencies are followed through package-lock.json.
const NPM_ROOTS = ['@tauri-apps/api', 'svelte', '@sveltejs/kit', 'tailwindcss'];

const norm = (t) =>
	t.replace(/\r\n?/g, '\n').split('\n').map((l) => l.trimEnd()).join('\n').replace(/^\n+|\n+$/g, '');

function cargoAbout(args) {
	const out = execFileSync('cargo', ['about', 'generate', '--format', 'json', '-c', join(root, 'about.toml'), ...args], {
		cwd: root,
		encoding: 'utf8',
		maxBuffer: 1 << 28,
		stdio: ['ignore', 'pipe', 'inherit']
	});
	return JSON.parse(out);
}

// component key -> { name, version, license, source, kind }
const components = new Map();
// normalized text -> { id, name, users: Set }
const texts = new Map();
// normalized NOTICE text -> Set of users
const notices = new Map();

function addText(id, name, text, user) {
	const t = norm(text);
	if (!t) return;
	if (!texts.has(t)) texts.set(t, { id, name, users: new Set() });
	texts.get(t).users.add(user);
}

function crateSource(pkg) {
	const s = pkg.source || '';
	if (s.startsWith('registry+')) return `https://crates.io/crates/${pkg.name}/${pkg.version}`;
	const git = s.match(/^git\+([^?#]+)(?:\?[^#]*)?#([0-9a-f]+)/);
	if (git) return `${git[1].replace(/\.git$/, '')}/tree/${git[2]}`;
	return pkg.repository || '';
}

for (const args of [['--workspace'], ['-m', join(desktop, 'voice/Cargo.toml'), '--all-features']]) {
	const j = cargoAbout(args);
	for (const c of j.crates) {
		const p = c.package;
		if (!p.source) continue; // Umbra's own crates
		const key = `${p.name}@${p.version}`;
		components.set(key, { name: p.name, version: p.version, license: c.license, source: crateSource(p), kind: 'Rust crate' });
		// Apache-2.0 section 4(d): pass on NOTICE files.
		const dir = dirname(p.manifest_path);
		for (const f of readdirSync(dir)) {
			if (/^NOTICE(\.(txt|md))?$/i.test(f)) {
				const t = norm(readFileSync(join(dir, f), 'utf8'));
				if (!notices.has(t)) notices.set(t, new Set());
				notices.get(t).add(key);
			}
		}
	}
	for (const l of j.licenses) {
		for (const u of l.used_by) {
			if (!u.crate.source) continue;
			addText(l.id, l.name, l.text, `${u.crate.name}@${u.crate.version}`);
		}
	}
}

// cargo-about leaves out crates fetched from git (deep_filter is pinned to a
// DeepFilterNet commit), so add those from cargo metadata. Their license
// files sit next to the crate or at the root of its repository.
for (const manifest of [join(root, 'Cargo.toml'), join(desktop, 'voice/Cargo.toml')]) {
	const m = JSON.parse(
		execFileSync('cargo', ['metadata', '--format-version', '1', '--locked', '--all-features', '--manifest-path', manifest], {
			cwd: root,
			encoding: 'utf8',
			maxBuffer: 1 << 28,
			stdio: ['ignore', 'pipe', 'inherit']
		})
	);
	const used = new Set(m.resolve.nodes.map((n) => n.id));
	for (const p of m.packages) {
		if (!used.has(p.id) || !(p.source || '').startsWith('git+')) continue;
		const key = `${p.name}@${p.version}`;
		components.set(key, { name: p.name, version: p.version, license: p.license, source: crateSource(p), kind: 'Rust crate' });
		const dir = dirname(p.manifest_path);
		for (const d of [dir, dirname(dir)]) {
			for (const f of readdirSync(d).sort()) {
				if (/^(LICEN[CS]E|COPYING)([-.].*)?$/i.test(f)) addText(p.license, p.license, readFileSync(join(d, f), 'utf8'), key);
			}
		}
	}
}

// npm: walk package-lock.json from NPM_ROOTS with Node's lookup rules.
const lock = JSON.parse(readFileSync(join(desktop, 'package-lock.json'), 'utf8')).packages;
function locate(from, name) {
	let base = from;
	for (;;) {
		const k = (base ? base + '/' : '') + 'node_modules/' + name;
		if (lock[k]) return k;
		if (!base) return null;
		const i = base.lastIndexOf('/node_modules/');
		base = i < 0 ? '' : base.slice(0, i);
	}
}
const seen = new Set();
const stack = NPM_ROOTS.map((n) => locate('', n)).filter(Boolean);
while (stack.length) {
	const k = stack.pop();
	if (seen.has(k)) continue;
	seen.add(k);
	for (const d of Object.keys(lock[k].dependencies || {})) {
		const t = locate(k, d);
		if (t) stack.push(t);
	}
}
for (const k of seen) {
	const e = lock[k];
	const name = k.replace(/^.*node_modules\//, '');
	const license = typeof e.license === 'string' ? e.license : JSON.stringify(e.license ?? 'UNKNOWN');
	const key = `${name}@${e.version}`;
	components.set(key, {
		name,
		version: e.version,
		license,
		source: `https://www.npmjs.com/package/${name}/v/${e.version}`,
		kind: 'npm package'
	});
	const dir = join(desktop, k);
	if (!existsSync(dir)) throw new Error(`${k} is not installed: run npm ci in apps/desktop`);
	let found = false;
	for (const f of readdirSync(dir).sort()) {
		if (/^(LICEN[CS]E|COPYING)(\.(txt|md))?$/i.test(f) || /^LICEN[CS]E-/i.test(f)) {
			addText(license, license, readFileSync(join(dir, f), 'utf8'), key);
			found = true;
		}
	}
	if (!found) addText(license, license, `(${key} ships no license file; it declares ${license}.)`, key);
}

// The DeepFilterNet model is copied out of the deep_filter crate's repository
// by apps/desktop/scripts/build-voice.mjs.
const df = [...components.values()].find((c) => c.name === 'deep_filter');

const byName = (a, b) => (a.name === b.name ? a.version.localeCompare(b.version) : a.name.localeCompare(b.name));
const list = [...components.values()].sort(byName);
const mpl = list.filter((c) => /MPL/.test(c.license));
const esc = (s) => String(s).replace(/\|/g, '\\|');

let md = `# Third-Party Notices

<!-- Generated by scripts/third-party-notices.mjs. Do not edit by hand. -->

Umbra includes the third-party components listed below. They are **not** licensed under the Umbra Terms in [LICENSE.md](LICENSE.md). Each one is licensed under its own terms, set out below, and nothing in the Umbra Terms limits any right those terms give you (see "Third-Party Components" in LICENSE.md).

## Getting the source code

Every component's source is at the link in its row of the table below.

**MPL-2.0 components.** The following components are licensed under the Mozilla Public License 2.0. Their source code is available at:

${mpl.map((c) => `- ${c.name} ${c.version}: ${c.source}`).join('\n')}
`;
if (df) {
	md += `
**DeepFilterNet model.** The voice isolation model \`deepfilternet3.bin\` is \`models/DeepFilterNet3_onnx.tar.gz\` from DeepFilterNet (${df.source}), distributed there under ${df.license}.
`;
}
md += `
**Server images.** The relay image is built on \`debian:bookworm-slim\` and the web image on \`caddy:2-alpine\`. The operating-system packages and Caddy inside them are separate programs under their own licenses, some of them GPL. Their source code is available from Debian (https://sources.debian.org), Alpine Linux (https://gitlab.alpinelinux.org/alpine/aports) and Caddy (https://github.com/caddyserver/caddy). They are not part of this list.

## Components

${list.length} components.

| Component | Version | Kind | License | Source |
|---|---|---|---|---|
${list.map((c) => `| ${esc(c.name)} | ${esc(c.version)} | ${c.kind} | ${esc(c.license)} | ${c.source} |`).join('\n')}

## License texts
`;
const textList = [...texts.entries()]
	.map(([t, v]) => ({ t, ...v, users: [...v.users].sort() }))
	.sort((a, b) => a.id.localeCompare(b.id) || a.users[0].localeCompare(b.users[0]));
for (const x of textList) {
	md += `\n### ${x.name}\n\nUsed by: ${x.users.join(', ')}\n\n\`\`\`\`text\n${x.t}\n\`\`\`\`\n`;
}
if (notices.size) {
	md += `\n## NOTICE files\n`;
	for (const [t, users] of [...notices.entries()].sort((a, b) => [...a[1]][0].localeCompare([...b[1]][0]))) {
		md += `\n### ${[...users].sort().join(', ')}\n\n\`\`\`\`text\n${t}\n\`\`\`\`\n`;
	}
}

if (process.argv.includes('--check')) {
	const cur = existsSync(OUT) ? readFileSync(OUT, 'utf8').replace(/\r\n/g, '\n') : '';
	if (cur !== md) {
		console.error('THIRD_PARTY_NOTICES.md is out of date: run node scripts/third-party-notices.mjs and commit it.');
		process.exit(1);
	}
	console.log(`THIRD_PARTY_NOTICES.md is up to date (${list.length} components).`);
} else {
	writeFileSync(OUT, md);
	console.log(`Wrote THIRD_PARTY_NOTICES.md: ${list.length} components, ${textList.length} license texts, ${notices.size} NOTICE files.`);
}
