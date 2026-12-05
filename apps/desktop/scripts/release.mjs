// Release build: the MSI and NSIS installers, plus signed update packages
// when the updater's signing key is available.
//
// Without TAURI_SIGNING_PRIVATE_KEY the installers are still built, without
// update packages: they install by hand, and the updater never sees them.
// Extra arguments go to `tauri build`.

import { spawnSync } from 'node:child_process';

const args = ['tauri', 'build'];
if (process.env.TAURI_SIGNING_PRIVATE_KEY?.trim()) {
	args.push('--config', 'src-tauri/tauri.release.conf.json');
} else {
	console.warn(
		'\x1b[33mTAURI_SIGNING_PRIVATE_KEY is not set: building the installers without signed update packages.\x1b[0m'
	);
}
args.push(...process.argv.slice(2));

const r = spawnSync('npx', args, { stdio: 'inherit', shell: process.platform === 'win32' });
process.exit(r.status ?? 1);
