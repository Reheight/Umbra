<script lang="ts">
	import { onMount } from 'svelte';
	import { app } from '#lib/state.svelte.ts';
	import { call } from '#lib/call.svelte.ts';
	import { look } from '#lib/theme.svelte.ts';
	import Onboarding from '#lib/components/Onboarding.svelte';
	import ServerRail from '#lib/components/ServerRail.svelte';
	import ChannelSidebar from '#lib/components/ChannelSidebar.svelte';
	import ChatView from '#lib/components/ChatView.svelte';
	import Governance from '#lib/components/Governance.svelte';
	import Modals from '#lib/components/Modals.svelte';
	import Toasts from '#lib/components/Toasts.svelte';
	import CallView from '#lib/components/CallView.svelte';
	import Icon from '#lib/components/Icon.svelte';
	import Logo from '#lib/components/Logo.svelte';
	import QuickSwitcher from '#lib/components/QuickSwitcher.svelte';

	onMount(() => {
		look.init();
		app.init();
		const bye = () => call.leave();
		window.addEventListener('beforeunload', bye);
		return () => window.removeEventListener('beforeunload', bye);
	});

	function keys(e: KeyboardEvent) {
		if (app.phase !== 'ready') return;
		const mod = e.ctrlKey || e.metaKey;
		if (mod && !e.shiftKey && !e.altKey) {
			const k = e.key.toLowerCase();
			if (k === 'k') {
				e.preventDefault();
				app.switcher = !app.switcher;
				return;
			}
			if (k === ',') {
				e.preventDefault();
				app.switcher = false;
				app.modal = app.modal === 'settings' ? null : 'settings';
				return;
			}
			if (k === 'l' && !call.active) {
				e.preventDefault();
				app.lock();
				return;
			}
		}
		// Alt+Up/Down: move between text channels.
		if (e.altKey && (e.key === 'ArrowUp' || e.key === 'ArrowDown') && app.community) {
			e.preventDefault();
			const list = app.community.channels.filter((c) => c.kind !== 'voice').sort((a, b) => a.position - b.position);
			const i = list.findIndex((c) => c.id === app.activeChannel);
			const next = list[(i + (e.key === 'ArrowUp' ? -1 : 1) + list.length) % list.length];
			if (next) app.openChannel(next.id);
		}
		if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'm' && call.active) {
			e.preventDefault();
			call.toggleMute();
		}
	}

	// While in a call the shell must not lock on idle or session lock.
	$effect(() => {
		const busy = call.active;
		if (app.phase === 'ready') app.call('set_busy', { busy }).catch(() => {});
	});

	const relayOk = $derived(app.status.relays.some(([, ok]) => ok));
</script>

<svelte:window onkeydown={keys} />
<svelte:head><title>{app.community && !app.conv?.isDm ? `${app.community.name} · Umbra` : 'Umbra'}</title></svelte:head>

{#if app.phase === 'loading'}
	<div class="grid h-full place-items-center bg-bg-0" role="status" aria-label="Starting Umbra">
		<div class="flex flex-col items-center gap-4">
			<Logo size={44} class="animate-pulse" />
			<p class="text-sm text-faint">Opening your encrypted store…</p>
		</div>
	</div>
{:else if app.phase === 'onboarding' || app.phase === 'locked'}
	{#key app.phase}<Onboarding />{/key}
{:else}
	<div class="flex h-full flex-col bg-bg-0">
		{#if app.demo || !relayOk}
			<div class="flex h-6 shrink-0 items-center justify-center gap-2 text-xs font-medium {app.demo ? 'bg-accent/20 text-accent-2' : 'bg-warn/15 text-warn'}">
				<Icon name={app.demo ? 'info' : 'alert'} size={12} />
				{app.demo ? 'Demo mode: simulated data in your browser, no encryption or networking' : 'Not connected to any relay. Messages will queue and send when a relay is reachable.'}
			</div>
		{/if}
		<div class="flex min-h-0 flex-1">
			<ServerRail />
			{#if app.list.convs.length === 0 && app.list.pending.length === 0}
				<div class="sheet my-2 mr-2 grid flex-1 place-items-center overflow-y-auto p-6">
					<div class="w-full max-w-xl text-center">
						<div class="mx-auto mb-4 grid size-16 place-items-center rounded-[20px] bg-bg-3"><Logo size={40} /></div>
						<h1 class="text-2xl font-semibold tracking-tight">You are not in any community yet</h1>
						<p class="mx-auto mt-2 max-w-md text-muted">There is no directory. Communities are found only through invite links, and people only through contact cards.</p>
						<div class="mt-6 grid gap-3 text-left sm:grid-cols-3">
							{#each [['create', 'plus', 'Create', 'Start a community and pick how it governs itself.'], ['join', 'link', 'Join', 'Paste an invite link someone gave you.'], ['dm', 'message', 'Message', 'Start a private conversation from a contact card.']] as [m, icon, t, d] (m)}
								<button class="rounded-xl border border-line p-4 transition hover:border-accent hover:bg-accent/5" onclick={() => (app.modal = m as 'create' | 'join' | 'dm')}>
									<Icon name={icon} size={20} class="text-accent" />
									<div class="mt-2 font-semibold">{t}</div>
									<div class="mt-0.5 text-xs text-muted">{d}</div>
								</button>
							{/each}
						</div>
						<p class="mt-5 text-xs text-faint">Press <span class="kbd">Ctrl</span> <span class="kbd">K</span> any time to jump around.</p>
					</div>
				</div>
			{:else}
				<ChannelSidebar />
				<div class="sheet my-2 mr-2 flex min-w-0 flex-1">
					{#if app.view === 'governance' && app.community && !app.community.isDm}
						<Governance />
					{:else}
						<ChatView />
					{/if}
				</div>
			{/if}
		</div>
	</div>
	<CallView />
	<Modals />
	{#if app.switcher}<QuickSwitcher />{/if}
{/if}
<Toasts />
