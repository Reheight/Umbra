<script lang="ts">
	import { onMount } from 'svelte';
	import { app } from '#lib/state.svelte.ts';
	import { fmtDay } from '#lib/util.ts';
	import Icon from './Icon.svelte';

	const me = $derived(app.devices.find((d) => d.current));
	const others = $derived(app.devices.filter((d) => !d.current && !d.revoked));
	const revoked = $derived(app.devices.filter((d) => d.revoked && !d.current));

	let name = $state('');
	let history = $state(true);
	let busy = $state(false);
	let confirming = $state<string | null>(null);

	onMount(async () => {
		await app.loadDevices();
		name = app.devices.find((d) => d.current)?.name ?? '';
	});

	async function rename() {
		await app.try(() => app.call('rename_device', { name: name.trim() }), 'Device renamed');
		await app.loadDevices();
	}

	async function start() {
		busy = true;
		const code = await app.try(() => app.call<string>('link_start'));
		busy = false;
		if (code) {
			app.linkCode = code;
			app.linkRequest = null;
		}
	}

	async function cancel() {
		await app.call('link_cancel').catch(() => {});
		app.linkCode = null;
		app.linkRequest = null;
	}

	async function approve() {
		busy = true;
		await app.try(() => app.call('link_confirm', { history }), 'Device linked');
		busy = false;
		app.linkCode = null;
		app.linkRequest = null;
		await app.loadDevices();
	}

	async function unlink(id: string) {
		confirming = null;
		await app.try(() => app.call('revoke_device', { device: id }), 'Device unlinked');
		await app.loadDevices();
	}

	async function copyCode() {
		if (!app.linkCode) return;
		const secs = await app.copySecret(app.linkCode);
		app.toast('info', secs ? `Code copied. It is cleared from the clipboard in ${secs} seconds.` : 'Code copied');
	}
</script>

<div data-testid="devices-settings">
	{#if me?.revoked}
		<p class="mb-5 flex items-start gap-2 rounded-lg bg-danger/10 p-3 text-sm text-danger" data-testid="device-revoked">
			<Icon name="alert" size={16} class="mt-0.5 shrink-0" />
			This device was unlinked from another of your devices. It no longer receives anything. To use it again, link it as a new device.
		</p>
	{/if}

	<label class="label" for="devname">This device</label>
	<div class="mb-6 flex gap-2">
		<input id="devname" class="input" bind:value={name} maxlength="32" placeholder="For example: Desktop" />
		<button class="btn" disabled={!name.trim() || name.trim() === me?.name} onclick={rename}>Save</button>
	</div>

	<div class="label">Other devices</div>
	{#each others as d (d.id)}
		<div class="mb-1.5 flex items-center gap-3 rounded-lg border border-line p-3 text-sm" data-testid="device-row">
			<Icon name="monitor" size={18} class="shrink-0 text-faint" />
			<div class="min-w-0 flex-1">
				<div class="truncate font-semibold">{d.name}</div>
				<div class="text-xs text-faint">Linked {fmtDay(d.created)}</div>
			</div>
			{#if confirming === d.id}
				<button class="btn btn-danger py-1 text-xs" onclick={() => unlink(d.id)}>Unlink now</button>
				<button class="btn btn-ghost py-1 text-xs" onclick={() => (confirming = null)}>Keep</button>
			{:else}
				<button class="btn btn-ghost py-1 text-xs text-danger" onclick={() => (confirming = d.id)}>Unlink</button>
			{/if}
		</div>
	{:else}
		<p class="text-sm text-faint">No other devices. Everything lives on this one.</p>
	{/each}
	{#if revoked.length}
		<p class="mt-2 text-xs text-faint">Unlinked earlier: {revoked.map((d) => d.name).join(', ')}</p>
	{/if}

	<div class="mt-6 rounded-xl border border-line p-4">
		<div class="font-semibold">Link a new device</div>
		{#if !app.linkCode}
			<p class="mt-1 text-sm text-muted">
				The new device gets your identity, joins your communities and conversations, and stays in step with this one. On the new device, choose “Link to an existing device” on
				the first screen.
			</p>
			<button class="btn btn-primary mt-3" disabled={busy || me?.revoked} onclick={start} data-testid="link-start"><Icon name="plus" size={16} /> Show a link code</button>
		{:else if !app.linkRequest}
			<p class="mt-1 text-sm text-muted">Enter this code on the new device. It works once and expires in 10 minutes.</p>
			<div class="mt-3 flex gap-2">
				<input class="input font-mono text-xs" readonly value={app.linkCode} onfocus={(e) => e.currentTarget.select()} data-testid="link-code" />
				<button class="btn" onclick={copyCode} aria-label="Copy code"><Icon name="copy" size={15} /></button>
			</div>
			<p class="mt-3 flex items-center gap-2 text-sm text-faint">
				<span class="size-3 animate-spin rounded-full border-2 border-faint border-t-transparent"></span> Waiting for the new device…
			</p>
			<p class="mt-2 text-xs text-warn">Anyone who gets this code in the next 10 minutes could try to link their own device. Do not send it over a channel you do not trust.</p>
			<button class="btn btn-ghost mt-2" onclick={cancel}>Cancel</button>
		{:else}
			<div data-testid="link-request">
				<p class="mt-1 text-sm">
					<b>{app.linkRequest.name}</b> answered the code. Check that it shows these digits:
				</p>
				<div class="my-3 rounded-lg bg-bg-3 py-3 text-center font-mono text-2xl tracking-[0.3em]" data-testid="link-digits">{app.linkRequest.digits}</div>
				<p class="text-xs text-muted">If the digits differ, someone else answered the code. Cancel and start again.</p>
				<label class="mt-3 flex cursor-pointer items-start gap-2 text-sm">
					<input type="checkbox" class="mt-0.5 size-4 accent-accent" bind:checked={history} />
					<span>
						Send recent message history
						<span class="block text-xs text-muted">Up to the newest 5,000 messages per conversation. Without this the new device starts empty.</span>
					</span>
				</label>
				<div class="mt-3 flex gap-2">
					<button class="btn btn-primary" disabled={busy} onclick={approve} data-testid="link-approve">The digits match, link it</button>
					<button class="btn btn-ghost" onclick={cancel}>Cancel</button>
				</div>
			</div>
		{/if}
	</div>

	<p class="mt-4 text-xs text-faint">
		Every linked device holds your recovery phrase’s secret. Unlinking removes a device from all your communities and conversations, so it reads nothing new, but it cannot make
		that device forget your identity. If a device was stolen while unlocked, treat the identity as exposed.
	</p>
</div>
