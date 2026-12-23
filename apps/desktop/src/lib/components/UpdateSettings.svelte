<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import type { UpdateStatus } from '#lib/types.ts';
	import { fmtRelative } from '#lib/util.ts';
	import Icon from './Icon.svelte';
	import Toggle from './Toggle.svelte';

	const prefs = $derived(app.profile!.prefs);
	let status = $state<UpdateStatus | null>(null);
	let busy = $state(false);

	async function load() {
		status = (await app.call<UpdateStatus>('update_status').catch(() => null)) ?? status;
	}
	$effect(() => {
		load();
		// Follows a download while the page is open.
		const t = setInterval(load, 2000);
		return () => clearInterval(t);
	});

	async function checkNow() {
		busy = true;
		try {
			const s = await app.try(() => app.call<UpdateStatus>('update_check'));
			if (s) {
				status = s;
				if (s.state === 'current') app.toast('info', 'Umbra is up to date');
			}
		} finally {
			busy = false;
		}
	}
	function install() {
		app.confirm('Restart to update?', 'Umbra closes, installs the new version and opens again. Calls in progress end.', () => app.try(() => app.call('update_install')).then(() => {}), false);
	}
	const LABEL: Record<UpdateStatus['state'], string> = {
		unconfigured: 'This build has no update signing key yet',
		locked: 'Checks start once Umbra is unlocked',
		idle: 'Waiting for the next check',
		checking: 'Checking…',
		downloading: 'Downloading',
		ready: 'Ready to install',
		current: 'Up to date',
		error: 'The last check did not work'
	};
</script>

<section data-testid="update-settings">
	{#if status}
		{@const label = status.state === 'idle' && !prefs.autoUpdateChecks ? 'Umbra checks only when you ask' : LABEL[status.state]}
		<div class="mb-5 flex items-center gap-4 rounded-xl border border-line p-4">
			<div class="grid size-10 shrink-0 place-items-center rounded-xl bg-bg-3 {status.state === 'ready' ? 'text-ok' : 'text-muted'}">
				<Icon name="download" size={20} />
			</div>
			<div class="min-w-0 flex-1 text-sm">
				<div class="font-medium" data-testid="update-state">
					{label}{status.available && (status.state === 'downloading' || status.state === 'ready') ? `: version ${status.available}` : ''}
				</div>
				<div class="text-xs text-faint">
					This is version {status.current}.
					{#if status.checkedAt}Last checked {fmtRelative(status.checkedAt)}.{/if}
					{#if status.route === 'proxy'}Checks go through your proxy.{/if}
				</div>
				{#if status.state === 'downloading' && status.progress != null}
					<div class="mt-2 h-1.5 overflow-hidden rounded-full bg-bg-3"><div class="h-full rounded-full bg-accent transition-all" style="width:{Math.round(status.progress * 100)}%"></div></div>
				{/if}
				{#if status.state === 'error' && status.error}<div class="mt-1 text-xs text-danger">{status.error}</div>{/if}
			</div>
			{#if status.state === 'ready'}
				<button class="btn btn-primary" onclick={install} data-testid="update-install">Restart to update</button>
			{:else}
				<button class="btn" disabled={busy || status.state === 'unconfigured' || status.state === 'checking' || status.state === 'downloading'} onclick={checkNow} data-testid="update-check">Check for updates</button>
			{/if}
		</div>
		{#if status.notes && (status.state === 'ready' || status.state === 'downloading')}
			<div class="label">What is new</div>
			<p class="mb-5 rounded-lg bg-bg-0 p-3 text-sm whitespace-pre-wrap">{status.notes}</p>
		{/if}
	{/if}

	<div class="flex items-center gap-4 rounded-xl border border-line p-4">
		<div class="flex-1 text-sm">
			<div class="font-medium">Check for updates automatically</div>
			<p class="mt-0.5 text-xs text-muted">
				Off unless you turn it on. When on, Umbra asks GitHub for a new release every few hours, downloads it in the background, and installs it the next time Umbra restarts or quits. When off, Umbra never contacts GitHub on its own: only "Check for updates" asks, once.
			</p>
		</div>
		<Toggle label="Check for updates automatically" checked={prefs.autoUpdateChecks} onchange={(v) => app.updatePrefs({ ...prefs, autoUpdateChecks: v })} />
	</div>
	<p class="mt-3 text-xs text-faint">
		Updates come from the GitHub releases of Reheight/Umbra. Each one must carry the Umbra release signature for the version it claims to be, or it is refused. Checks follow your privacy settings: none while they keep Umbra offline, and through your SOCKS5 proxy when one is set. Without a proxy, GitHub sees this computer's address when Umbra checks, as any website would.
	</p>
</section>
