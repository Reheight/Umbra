<script lang="ts">
	import { onMount } from 'svelte';
	import { app } from '#lib/state.svelte.ts';
	import { call } from '#lib/call.svelte.ts';
	import Onboarding from '#lib/components/Onboarding.svelte';
	import ServerRail from '#lib/components/ServerRail.svelte';
	import ChannelSidebar from '#lib/components/ChannelSidebar.svelte';
	import ChatView from '#lib/components/ChatView.svelte';
	import Governance from '#lib/components/Governance.svelte';
	import Modals from '#lib/components/Modals.svelte';
	import Toasts from '#lib/components/Toasts.svelte';
	import CallView from '#lib/components/CallView.svelte';
	import Icon from '#lib/components/Icon.svelte';

	onMount(() => {
		app.init();
		const bye = () => call.leave();
		window.addEventListener('beforeunload', bye);
		return () => window.removeEventListener('beforeunload', bye);
	});

	function keys(e: KeyboardEvent) {
		if (app.phase !== 'ready') return;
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
	<div class="grid h-full place-items-center bg-bg-0">
		<div class="size-8 animate-spin rounded-full border-2 border-accent border-t-transparent"></div>
	</div>
{:else if app.phase === 'onboarding' || app.phase === 'locked'}
	{#key app.phase}<Onboarding />{/key}
{:else}
	<div class="flex h-full flex-col">
		{#if app.demo || !relayOk}
			<div class="flex h-6 shrink-0 items-center justify-center gap-2 text-xs font-medium {app.demo ? 'bg-accent/20 text-accent-2' : 'bg-warn/15 text-warn'}">
				<Icon name={app.demo ? 'info' : 'alert'} size={12} />
				{app.demo ? 'Demo mode: simulated data in your browser, no encryption or networking' : 'Not connected to any relay. Messages will queue and send when a relay is reachable.'}
			</div>
		{/if}
		<div class="flex min-h-0 flex-1">
			<ServerRail />
			{#if app.list.convs.length === 0 && app.list.pending.length === 0}
				<div class="grid flex-1 place-items-center bg-bg-2">
					<div class="max-w-md text-center">
						<h1 class="text-2xl font-bold">No communities yet</h1>
						<p class="mt-2 text-muted">Create one and pick how it governs itself, or join with an invite link. There is no directory: communities are only found through invites.</p>
						<div class="mt-5 flex justify-center gap-2">
							<button class="btn btn-primary" onclick={() => (app.modal = 'create')}><Icon name="plus" size={16} /> Create</button>
							<button class="btn" onclick={() => (app.modal = 'join')}><Icon name="link" size={16} /> Join</button>
							<button class="btn" onclick={() => (app.modal = 'dm')}><Icon name="message" size={16} /> Message someone</button>
						</div>
					</div>
				</div>
			{:else}
				<ChannelSidebar />
				{#if app.view === 'governance' && app.community && !app.community.isDm}
					<Governance />
				{:else}
					<ChatView />
				{/if}
			{/if}
		</div>
	</div>
	<CallView />
	<Modals />
{/if}
<Toasts />
