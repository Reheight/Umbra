<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { errText } from '#lib/backend.ts';
	import type { SlotKind, UnlockInfo, UnlockMethod } from '#lib/types.ts';
	import Icon from './Icon.svelte';

	let info = $state<UnlockInfo | null>(null);
	let busy = $state('');
	let keyLabel = $state('');
	let policyPass = $state('');
	let pass = $state('');
	let pass2 = $state('');
	// The current passphrase. Adding a way to unlock or changing the
	// passphrase needs it: an unlocked session alone is not enough.
	let addPass = $state('');
	let oldPass = $state('');

	const has = (k: SlotKind) => info?.methods.some((m) => m.kind === k) ?? false;
	const keys = $derived(info?.methods.filter((m) => m.kind === 'fido2') ?? []);
	const saved = $derived(info?.methods.filter((m) => m.kind !== 'passphrase') ?? []);
	const required = $derived(info?.requiredKey ?? null);

	const META: Record<SlotKind, { icon: string; title: string }> = {
		passphrase: { icon: 'lock', title: 'Passphrase' },
		device: { icon: 'monitor', title: 'Stay signed in on this device' },
		hello: { icon: 'fingerprint', title: 'Windows Hello' },
		fido2: { icon: 'key', title: 'Security key' }
	};

	async function load() {
		try {
			info = await app.call<UnlockInfo>('unlock_info');
		} catch (e) {
			app.toast('error', errText(e));
		}
	}
	load();

	async function run(tag: string, f: () => Promise<unknown>, done: string) {
		busy = tag;
		try {
			await f();
			app.toast('info', done);
		} catch (e) {
			const t = errText(e);
			if (t !== 'cancelled') app.toast('error', t);
		} finally {
			busy = '';
			await load();
		}
	}

	async function enroll(kind: SlotKind, label = '') {
		await run(kind, () => app.call<UnlockMethod>('enroll_method', { kind, label, passphrase: addPass }), `${META[kind].title} is set up`);
		addPass = '';
	}

	const remove = (m: UnlockMethod) => run(`rm${m.id}`, () => app.call('remove_method', { id: m.id }), `${m.label} removed`);

	async function setRequired(id: number, on: boolean) {
		await run('policy', () => app.call('set_key_required', { passphrase: policyPass, id, required: on }), on ? 'Your security key is now required to unlock' : 'Your security key is optional again');
		policyPass = '';
	}

	async function changePass() {
		await run('pass', () => app.call('change_passphrase', { current: oldPass, passphrase: pass }), 'Passphrase changed');
		pass = pass2 = oldPass = '';
	}
</script>

<p class="mb-4 text-sm text-muted">
	Everything on this device is encrypted under one data key. Each sign-in method below holds its own wrapped copy of that key, so you can add or remove methods without re-encrypting anything. The passphrase always works{required !== null ? ' (together with your security key)' : ''}.
</p>

{#if info}
	<div class="mb-5 flex flex-col gap-2">
		{#each saved as m (m.id)}
			<div class="flex items-center gap-3 rounded-lg bg-bg-0 p-3 text-sm">
				<Icon name={META[m.kind].icon} size={17} class="text-secure" />
				<div class="min-w-0 flex-1">
					<div class="truncate font-semibold">{m.label}</div>
					<div class="text-xs text-faint">
						{META[m.kind].title} · added {new Date(m.created * 1000).toLocaleDateString()}
						{#if required === m.id}· <span class="text-warn">required with passphrase</span>{/if}
					</div>
				</div>
				<button class="btn btn-ghost text-danger" disabled={!!busy || required === m.id} onclick={() => remove(m)} title={required === m.id ? 'Make the key optional first' : 'Remove'}>Remove</button>
			</div>
		{/each}
		{#if saved.length === 0}
			<div class="rounded-lg bg-bg-0 p-3 text-sm text-muted">Only your passphrase unlocks Umbra on this device.</div>
		{/if}
	</div>

	{#if !app.caps.hello && !app.caps.hardwareKey}
		<p class="mb-5 rounded-lg bg-bg-0 p-3 text-xs text-muted">
			In the browser your passphrase is the only way to unlock. Windows Hello, "stay signed in" and security keys need the desktop app.
		</p>
	{:else if required === null}
		<div class="mb-5 flex flex-col gap-2">
			<label class="label" for="addpass">Current passphrase, to add a way to unlock</label>
			<input id="addpass" type="password" class="input" bind:value={addPass} autocomplete="current-password" />
			{#if !has('hello')}
				<button class="flex items-start gap-3 rounded-lg border border-line p-3 text-left text-sm hover:bg-bg-3/50 disabled:opacity-50" disabled={!!busy || !addPass || !info.helloAvailable} onclick={() => enroll('hello')}>
					<Icon name="fingerprint" size={18} class="shrink-0 text-accent" />
					<span>
						<span class="font-semibold">Unlock with Windows Hello</span>
						<span class="block text-muted">
							{info.helloAvailable ? 'PIN, fingerprint or face each time. Someone at your unlocked desktop still cannot open Umbra.' : 'Windows Hello is not set up on this computer.'}
						</span>
					</span>
				</button>
			{/if}
			{#if !has('device')}
				<button class="flex items-start gap-3 rounded-lg border border-line p-3 text-left text-sm hover:bg-bg-3/50 disabled:opacity-50" disabled={!!busy || !addPass} onclick={() => enroll('device')}>
					<Icon name="monitor" size={18} class="shrink-0 text-accent" />
					<span>
						<span class="font-semibold">Stay signed in on this device</span>
						<span class="block text-muted">Opens with no prompt. The key sits in your operating system's credential store, so <span class="text-warn">anyone using your computer account can open Umbra</span>.</span>
					</span>
				</button>
			{/if}
			<div class="rounded-lg border border-line p-3 text-sm">
				<div class="flex items-start gap-3">
					<Icon name="key" size={18} class="shrink-0 text-accent" />
					<span>
						<span class="font-semibold">Add a security key</span>
						<span class="block text-muted">
							{info.fido2Available ? 'A FIDO2 key (YubiKey and similar). Touch it to unlock. Add a second key as a spare.' : 'Security keys need a newer version of Windows.'}
						</span>
					</span>
				</div>
				{#if info.fido2Available}
					<div class="mt-2 flex gap-2 pl-8">
						<input class="input" bind:value={keyLabel} maxlength="32" placeholder="Name, e.g. Blue YubiKey" />
						<button class="btn btn-primary shrink-0" disabled={!!busy || !addPass} onclick={() => enroll('fido2', keyLabel).then(() => (keyLabel = ''))}>{busy === 'fido2' ? 'Touch your key…' : 'Add key'}</button>
					</div>
				{/if}
			</div>
		</div>
	{/if}

	{#if keys.length > 0}
		<div class="mb-5 rounded-lg border border-line p-3 text-sm">
			<div class="font-semibold">Security key policy</div>
			{#if required === null}
				<p class="mt-1 text-muted">
					Right now any method unlocks on its own. You can instead require <b>passphrase and key together</b> every time. That removes Windows Hello and "stay signed in", and <span class="text-warn">if you lose the key, the only way back is your 24-word recovery phrase, which does not restore memberships or history</span>.
				</p>
				<div class="mt-2 flex gap-2">
					<input type="password" class="input" bind:value={policyPass} placeholder="Current passphrase" autocomplete="current-password" />
					<button class="btn shrink-0 bg-bg-3 hover:bg-bg-4" disabled={!!busy || !policyPass || keys.length !== 1} onclick={() => setRequired(keys[0].id, true)}>Require key</button>
				</div>
				{#if keys.length > 1}<p class="mt-1 text-xs text-faint">Requiring a key works with exactly one enrolled key. Remove the others first.</p>{/if}
			{:else}
				<p class="mt-1 text-muted">Passphrase and security key are both required. Enter your passphrase and touch the key to make the key optional again.</p>
				<div class="mt-2 flex gap-2">
					<input type="password" class="input" bind:value={policyPass} placeholder="Current passphrase" autocomplete="current-password" />
					<button class="btn shrink-0 bg-bg-3 hover:bg-bg-4" disabled={!!busy || !policyPass} onclick={() => setRequired(required!, false)}>Make key optional</button>
				</div>
			{/if}
		</div>
	{/if}
{/if}

<div class="rounded-lg border border-line p-3">
	<div class="mb-2 text-sm font-semibold">Change passphrase</div>
	<label class="label" for="op">Current passphrase</label>
	<input id="op" type="password" class="input mb-3" bind:value={oldPass} autocomplete="current-password" />
	<label class="label" for="np">New passphrase</label>
	<input id="np" type="password" class="input mb-3" bind:value={pass} autocomplete="new-password" />
	<label class="label" for="np2">Confirm</label>
	<input id="np2" type="password" class="input mb-3" bind:value={pass2} autocomplete="new-password" />
	<button class="btn btn-primary" disabled={!!busy || !oldPass || pass.length < 8 || pass !== pass2} onclick={changePass}>Change passphrase</button>
</div>
