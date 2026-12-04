<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { errText, isWeb } from '#lib/backend.ts';
	import type { Anonymity, Settings, SlotKind, UnlockInfo } from '#lib/types.ts';
	import Icon from './Icon.svelte';
	import Logo from './Logo.svelte';
	import HopChoice from './HopChoice.svelte';

	type Step = 'welcome' | 'create' | 'restore' | 'backup' | 'link' | 'mnemonic' | 'unlock';
	let step = $state<Step>(app.phase === 'locked' ? 'unlock' : 'welcome');
	let name = $state('');
	let pass = $state('');
	let pass2 = $state('');
	let phrase = $state('');
	let anonymity = $state<Anonymity>('standard');
	let socks = $state('socks5h://127.0.0.1:9050');
	// The web edition is served by its relay, so that is the default there.
	let relays = $state(isWeb ? location.origin : 'http://127.0.0.1:7700');
	let hops = $state(3);
	let relayForOthers = $state(true);
	const hopPrefs = () => ({ hops, relayForOthers });
	let mnemonic = $state('');
	let saved = $state(false);
	let backupPass = $state('');
	let backupFile = $state<File | null>(null);
	let busy = $state(false);
	let error = $state('');

	const strength = $derived.by(() => {
		let s = 0;
		if (pass.length >= 10) s++;
		if (pass.length >= 16) s++;
		if (/[A-Z]/.test(pass) && /[a-z]/.test(pass)) s++;
		if (/\d/.test(pass) || /[^A-Za-z0-9]/.test(pass)) s++;
		if (pass.split(/\s+/).length >= 4) s++;
		return Math.min(s, 4);
	});

	function settings(): Settings {
		return {
			relays: relays
				.split(/[\s,]+/)
				.map((r) => r.trim())
				.filter(Boolean),
			anonymity,
			socks5: anonymity === 'high' ? socks.trim() || null : null,
			p2pBootstrap: [],
			linkedPersonas: false,
			iceServers: []
		};
	}

	async function run(f: () => Promise<void>) {
		busy = true;
		error = '';
		try {
			await f();
		} catch (e) {
			error = errText(e);
		} finally {
			busy = false;
		}
	}

	const canCreate = $derived(name.trim().length > 0 && pass.length >= 8 && pass === pass2);

	function create(e: SubmitEvent) {
		e.preventDefault();
		if (!canCreate) return;
		run(async () => {
			mnemonic = await app.createProfile(pass, name.trim(), settings(), hopPrefs());
			pass = pass2 = '';
			step = 'mnemonic';
		});
	}

	function restore(e: SubmitEvent) {
		e.preventDefault();
		run(() => app.restoreProfile(pass, phrase.trim().toLowerCase().replace(/\s+/g, ' '), name.trim() || 'anon', settings(), hopPrefs()));
	}

	const canImport = $derived(backupFile !== null && backupPass.length > 0 && pass.length >= 8 && pass === pass2);

	let linkCode = $state('');
	let deviceName = $state('');
	let linkProxy = $state('');
	let linkDigits = $state('');
	const canLink = $derived(linkCode.trim().startsWith('umbra-link:') && deviceName.trim().length > 0 && pass.length >= 8 && pass === pass2);

	function link(e: SubmitEvent) {
		e.preventDefault();
		if (!canLink) return;
		linkDigits = '';
		run(async () => {
			try {
				await app.linkDevice({ passphrase: pass, code: linkCode.trim(), name: deviceName.trim(), socks5: linkProxy.trim() || null, prefs: hopPrefs() }, (d) => (linkDigits = d));
				linkCode = pass = pass2 = '';
			} finally {
				linkDigits = '';
			}
		});
	}

	function importBackup(e: SubmitEvent) {
		e.preventDefault();
		if (!canImport || !backupFile) return;
		const file = backupFile;
		run(async () => {
			if (file.size > 512 * 1024 * 1024) throw 'That file is too large to be an Umbra backup.';
			await app.importBackup(new Uint8Array(await file.arrayBuffer()), backupPass, pass);
			backupPass = pass = pass2 = '';
		});
	}

	async function copyPhrase() {
		const secs = await app.copySecret(mnemonic).catch(() => undefined);
		if (secs === undefined) app.toast('error', 'Could not copy. Write the phrase down instead.');
		else if (secs === null) app.toast('warn', 'Copied. Clear your clipboard after saving it.');
		else app.toast('info', `Copied. It is kept out of clipboard history and cleared in ${secs} seconds.`);
	}

	const LOCK_REASON: Record<string, string> = {
		idle: 'Locked after a period without activity.',
		system: 'Locked because the computer was locked or went to sleep.'
	};

	function unlock(e: SubmitEvent) {
		e.preventDefault();
		run(() => app.unlock(pass)).then(loadInfo);
	}

	// ---- saved unlock methods (lock screen) -------------------------------
	let info = $state<UnlockInfo | null>(null);
	let wait = $state(0);
	const quick = $derived(info?.methods.filter((m) => m.kind !== 'passphrase' && m.standalone) ?? []);
	const needsKey = $derived(info != null && info.requiredKey !== null);
	const METHOD: Record<SlotKind, [icon: string, text: string]> = {
		passphrase: ['lock', 'Passphrase'],
		device: ['monitor', 'Use this device'],
		hello: ['fingerprint', 'Unlock with Windows Hello'],
		fido2: ['key', 'Unlock with security key']
	};

	async function loadInfo() {
		if (app.phase !== 'locked') return;
		try {
			info = await app.call<UnlockInfo>('unlock_info');
			wait = info.retryAfter;
		} catch {
			info = null;
		}
	}
	if (app.phase === 'locked') loadInfo();

	$effect(() => {
		if (wait <= 0) return;
		const t = setTimeout(() => (wait = Math.max(0, wait - 1)), 1000);
		return () => clearTimeout(t);
	});

	function unlockSlot(id: number) {
		run(() => app.unlockSlot(id)).then(() => {
			if (error === 'cancelled') error = '';
			loadInfo();
		});
	}

	function finish() {
		mnemonic = '';
		run(() => app.enter()).then(() => {
			// Locked itself while the phrase was on screen: go to the lock screen.
			if (error === 'locked') app.phase = 'locked';
		});
	}
</script>

<div class="relative flex h-full overflow-y-auto bg-bg-0 p-6">
	<div class="pointer-events-none absolute inset-0 opacity-60" style="background: radial-gradient(60rem 30rem at 20% 0%, color-mix(in oklab, var(--color-accent) 14%, transparent), transparent 60%), radial-gradient(50rem 30rem at 90% 100%, color-mix(in oklab, var(--color-secure) 8%, transparent), transparent 60%)"></div>

	<div class="pop card relative m-auto w-full max-w-[460px] p-7 shadow-2xl shadow-black/25">
		<div class="mb-6 flex items-center gap-3">
			<div class="grid size-11 place-items-center rounded-[14px] bg-bg-3"><Logo size={30} /></div>
			<div>
				<h1 class="text-xl font-bold tracking-tight">Umbra</h1>
				<p class="text-sm text-muted">Anonymous · post-quantum · yours</p>
			</div>
		</div>

		{#if step === 'welcome'}
			<p class="mb-5 text-[0.95rem] leading-relaxed text-muted">
				No phone number, no email, no account server. Your identity is a hybrid <span class="text-text">Ed25519 + ML-DSA</span> keypair generated on this device, and every
				message is end-to-end encrypted with <span class="text-text">MLS over X-Wing</span>.
			</p>
			<div class="flex flex-col gap-2">
				<button class="btn btn-primary py-2.5" onclick={() => (step = 'create')}>Create a new identity</button>
				<button class="btn py-2.5" onclick={() => (step = 'restore')}>Restore from recovery phrase</button>
				<button class="btn py-2.5" onclick={() => (step = 'link')} data-testid="go-link">Link to an existing device</button>
				<button class="btn py-2.5" onclick={() => (step = 'backup')}>Restore from a backup file</button>
			</div>
			{#if app.demo}
				<p class="mt-5 flex items-start gap-2 rounded-lg bg-bg-3 p-3 text-xs text-muted">
					<Icon name="info" size={14} class="shrink-0 text-secure" />
					Browser demo mode: data is simulated in memory. Run the desktop app for real encryption and networking.
				</p>
			{/if}
		{:else if step === 'create' || step === 'restore'}
			<form class="flex flex-col gap-4" onsubmit={step === 'create' ? create : restore}>
				{#if step === 'restore'}
					<div>
						<label class="label" for="phrase">Recovery phrase</label>
						<textarea id="phrase" class="input h-24 resize-none font-mono text-sm" bind:value={phrase} placeholder="24 words separated by spaces" spellcheck="false"></textarea>
						<p class="mt-1 text-xs text-faint">Restores your identity. Community memberships must be re-joined with an invite.</p>
					</div>
				{/if}
				<div>
					<label class="label" for="name">Display name</label>
					<input id="name" class="input" bind:value={name} maxlength="32" placeholder="What people see" autocomplete="off" />
					<p class="mt-1 text-xs text-faint">Each community gets an unlinkable persona; you can change the name per community.</p>
				</div>
				<div>
					<label class="label" for="pass">Passphrase</label>
					<input id="pass" type="password" class="input" bind:value={pass} autocomplete="new-password" />
					<div class="mt-1.5 flex gap-1">
						{#each [0, 1, 2, 3] as i (i)}
							<div class="h-1 flex-1 rounded-full {i < strength ? (strength < 2 ? 'bg-danger' : strength < 3 ? 'bg-warn' : 'bg-secure') : 'bg-bg-4'}"></div>
						{/each}
					</div>
					<p class="mt-1 text-xs text-faint">Encrypts everything on this device (Argon2id). It cannot be reset.</p>
				</div>
				{#if step === 'create'}
					<div>
						<label class="label" for="pass2">Confirm passphrase</label>
						<input id="pass2" type="password" class="input" bind:value={pass2} autocomplete="new-password" />
						{#if pass2 && pass !== pass2}<p class="mt-1 text-xs text-danger">Passphrases do not match</p>{/if}
					</div>
				{/if}

				{#if !app.caps.hops}
				<p class="flex items-start gap-2 rounded-lg bg-bg-3 p-3 text-xs text-muted">
					<Icon name="info" size={14} class="shrink-0 text-secure" />
					In the browser, Umbra connects straight to your relay: the relay sees your IP address, other members don't. The desktop app can hide it with hops or Tor.
				</p>
				{:else}
				<fieldset>
					<legend class="label">Network anonymity</legend>
					<div class="grid grid-cols-2 gap-2">
						{#each [['standard', 'Standard', 'Through relays, by way of other members. Nobody sees both you and your relay.'], ['high', 'High', 'Through Tor instead. Offline unless the proxy works.']] as [v, t, d] (v)}
							<label class="cursor-pointer rounded-lg border p-3 text-sm transition {anonymity === v ? 'border-accent bg-accent/10' : 'border-line hover:border-bg-4'}">
								<input type="radio" class="sr-only" bind:group={anonymity} value={v} />
								<div class="font-semibold">{t}</div>
								<div class="mt-0.5 text-xs text-muted">{d}</div>
							</label>
						{/each}
					</div>
				</fieldset>
				{#if anonymity === 'high'}
					<div>
						<label class="label" for="socks">Tor SOCKS5 proxy</label>
						<input id="socks" class="input font-mono text-sm" bind:value={socks} />
					</div>
				{:else}
					<HopChoice bind:hops bind:relayForOthers />
				{/if}
				{/if}
				<details class="text-sm">
					<summary class="cursor-pointer text-muted hover:text-text">Advanced: relays</summary>
					<textarea class="input mt-2 h-16 resize-none font-mono text-xs" bind:value={relays}></textarea>
				</details>

				{#if error}<p class="rounded-lg bg-danger/10 p-2.5 text-sm text-danger">{error}</p>{/if}
				<div class="flex gap-2">
					<button type="button" class="btn btn-ghost" onclick={() => (step = 'welcome')}>Back</button>
					<button class="btn btn-primary flex-1" disabled={busy || (step === 'create' ? !canCreate : !phrase.trim() || pass.length < 8)}>
						{busy ? 'Deriving keys…' : step === 'create' ? 'Create identity' : 'Restore'}
					</button>
				</div>
			</form>
		{:else if step === 'link'}
			{#if linkDigits}
				<div data-testid="link-waiting">
					<h2 class="mb-1 font-semibold">Approve on your other device</h2>
					<p class="text-sm text-muted">It should show these digits. If they match, approve there and this device finishes setting up.</p>
					<div class="my-4 rounded-lg bg-bg-3 py-4 text-center font-mono text-3xl tracking-[0.3em]" data-testid="link-digits">{linkDigits}</div>
					<p class="flex items-center gap-2 text-sm text-faint">
						<span class="size-3 animate-spin rounded-full border-2 border-faint border-t-transparent"></span> Waiting for approval…
					</p>
				</div>
			{:else}
				<form class="flex flex-col gap-4" onsubmit={link} data-testid="link-device">
					<p class="text-sm text-muted">
						On a device you already use, open Settings, Devices, and choose “Show a link code”. This device then gets the same identity and joins the same communities.
					</p>
					<div>
						<label class="label" for="lcode">Link code</label>
						<textarea id="lcode" class="input h-20 resize-none font-mono text-xs" bind:value={linkCode} placeholder="umbra-link:…" autocomplete="off" spellcheck="false"></textarea>
					</div>
					<div>
						<label class="label" for="dname">Name for this device</label>
						<input id="dname" class="input" bind:value={deviceName} maxlength="32" placeholder="For example: Laptop" />
					</div>
					<div>
						<label class="label" for="lpass">Passphrase for this device</label>
						<input id="lpass" type="password" class="input" bind:value={pass} autocomplete="new-password" />
						<p class="mt-1 text-xs text-faint">At least 8 characters. It can differ from your other device’s.</p>
					</div>
					<div>
						<label class="label" for="lpass2">Confirm passphrase</label>
						<input id="lpass2" type="password" class="input" bind:value={pass2} autocomplete="new-password" />
						{#if pass2 && pass !== pass2}<p class="mt-1 text-xs text-danger">Passphrases do not match</p>{/if}
					</div>
					{#if app.caps.socks5}
					<div>
						<label class="label" for="lproxy">SOCKS5 proxy (optional)</label>
						<input id="lproxy" class="input font-mono text-sm" bind:value={linkProxy} placeholder="127.0.0.1:9050" />
						<p class="mt-1 text-xs text-faint">Set this to link through Tor instead of hops.</p>
					</div>
					{/if}
					{#if app.caps.hops && !linkProxy.trim()}
						<HopChoice bind:hops bind:relayForOthers />
					{/if}
					{#if error}<p class="rounded-lg bg-danger/10 p-2.5 text-sm text-danger">{error}</p>{/if}
					<div class="flex gap-2">
						<button type="button" class="btn btn-ghost" onclick={() => (step = 'welcome')}>Back</button>
						<button class="btn btn-primary flex-1" disabled={busy || !canLink}>{busy ? 'Contacting the relay…' : 'Link this device'}</button>
					</div>
				</form>
			{/if}
		{:else if step === 'backup'}
			<form class="flex flex-col gap-4" onsubmit={importBackup} data-testid="import-backup">
				<p class="text-sm text-muted">Restores your identity, community memberships, settings and any history saved in the file. Use this on one device only, and stop using the copy the backup came from.</p>
				<div>
					<label class="label" for="bfile">Backup file</label>
					<input id="bfile" type="file" accept=".umbra,application/octet-stream" class="input text-sm file:mr-3 file:rounded file:border-0 file:bg-bg-4 file:px-2 file:py-1 file:text-text" onchange={(e) => (backupFile = e.currentTarget.files?.[0] ?? null)} />
				</div>
				<div>
					<label class="label" for="bpass">Backup passphrase</label>
					<input id="bpass" type="password" class="input" bind:value={backupPass} autocomplete="off" />
					<p class="mt-1 text-xs text-faint">The one you chose when you saved the backup.</p>
				</div>
				<div>
					<label class="label" for="npass">New passphrase for this device</label>
					<input id="npass" type="password" class="input" bind:value={pass} autocomplete="new-password" />
					<p class="mt-1 text-xs text-faint">At least 8 characters. Encrypts everything on this device.</p>
				</div>
				<div>
					<label class="label" for="npass2">Confirm passphrase</label>
					<input id="npass2" type="password" class="input" bind:value={pass2} autocomplete="new-password" />
					{#if pass2 && pass !== pass2}<p class="mt-1 text-xs text-danger">Passphrases do not match</p>{/if}
				</div>
				{#if error}<p class="rounded-lg bg-danger/10 p-2.5 text-sm text-danger">{error}</p>{/if}
				<div class="flex gap-2">
					<button type="button" class="btn btn-ghost" onclick={() => (step = 'welcome')}>Back</button>
					<button class="btn btn-primary flex-1" disabled={busy || !canImport}>{busy ? 'Restoring…' : 'Restore backup'}</button>
				</div>
			</form>
		{:else if step === 'mnemonic'}
			<h2 class="mb-1 font-bold">Your recovery phrase</h2>
			<p class="mb-4 text-sm text-muted">This is the only way to recover your identity. Write it down offline. Anyone with it can impersonate you.</p>
			<ol class="grid grid-cols-3 gap-1.5 rounded-lg border border-line bg-bg-0 p-3 font-mono text-sm">
				{#each mnemonic.split(' ') as w, i (i)}
					<li class="flex gap-1.5 rounded px-1.5 py-1"><span class="w-5 text-right text-faint">{i + 1}</span>{w}</li>
				{/each}
			</ol>
			<button class="btn btn-ghost mt-2 w-full text-xs" onclick={copyPhrase}>
				<Icon name="copy" size={14} /> Copy to clipboard
			</button>
			<label class="mt-4 flex cursor-pointer items-center gap-2 text-sm">
				<input type="checkbox" bind:checked={saved} class="size-4 accent-accent" /> I saved my recovery phrase somewhere safe
			</label>
			<button class="btn btn-primary mt-4 w-full" disabled={!saved || busy} onclick={finish}>Continue</button>
		{:else}
			<form class="flex flex-col gap-4" onsubmit={unlock}>
				{#if app.lockReason && LOCK_REASON[app.lockReason]}
					<p class="flex items-start gap-2 rounded-lg bg-bg-3 p-2.5 text-sm text-muted" data-testid="lock-reason"><Icon name="clock" size={15} class="mt-0.5 shrink-0 text-secure" /> {LOCK_REASON[app.lockReason]}</p>
				{/if}
				<div>
					<label class="label" for="unlock">Passphrase</label>
					<!-- svelte-ignore a11y_autofocus -->
					<input id="unlock" type="password" class="input" bind:value={pass} autofocus autocomplete="current-password" />
				</div>
				{#if needsKey}
					<p class="flex items-start gap-2 text-sm text-muted"><Icon name="key" size={15} class="mt-0.5 shrink-0 text-secure" /> This profile also needs its security key. You will be asked to touch it.</p>
				{/if}
				{#if error}<p class="rounded-lg bg-danger/10 p-2.5 text-sm text-danger">{error}</p>{/if}
				{#if wait > 0}<p class="rounded-lg bg-warn/10 p-2.5 text-sm text-warn">Too many failed attempts. Try again in {wait} s.</p>{/if}
				<button class="btn btn-primary" disabled={busy || !pass || wait > 0}>
					<Icon name="lock" size={16} />
					{busy ? 'Unlocking…' : 'Unlock'}
				</button>
			</form>
			{#if quick.length > 0}
				<div class="my-4 flex items-center gap-3 text-xs text-faint"><span class="h-px flex-1 bg-line"></span>or<span class="h-px flex-1 bg-line"></span></div>
				<div class="flex flex-col gap-2">
					{#each quick as m (m.id)}
						<button class="btn w-full" disabled={busy || wait > 0} onclick={() => unlockSlot(m.id)}>
							<Icon name={METHOD[m.kind][0]} size={16} />
							{METHOD[m.kind][1]}{m.kind === 'fido2' ? ` (${m.label})` : ''}
						</button>
					{/each}
				</div>
			{/if}
		{/if}
	</div>
</div>
