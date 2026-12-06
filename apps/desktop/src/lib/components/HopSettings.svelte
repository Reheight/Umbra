<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { callHopHint, hopHint, RELAY_OFF_WARNING, ZERO_CALL_HOPS_WARNING, ZERO_HOPS_WARNING } from '#lib/hops.ts';
	import { routeOf } from '#lib/types.ts';
	import Icon from './Icon.svelte';
	import Toggle from './Toggle.svelte';

	const prefs = $derived(app.profile!.prefs);
	const st = $derived(app.status);
	const hop = $derived(st.hops);
	const route = $derived(routeOf(app.profile!.settings));
	// With the Tor route, relay traffic goes through Tor and not hops. With
	// Tor in the route at all, hops ride on Tor and no node runs here
	// (listing one would tell relays where this device is).
	const replaced = $derived(route === 'tor');
	const noNode = $derived(route !== 'hops');
	let hops = $state(app.profile!.prefs.hops);
	let callHops = $state(app.profile!.prefs.callHops);
	let port = $state(app.profile!.prefs.nodePort);
	let busy = $state(false);
	// A choice that weakens protection is confirmed here, in place: the
	// app's confirm dialog would close Settings.
	let ask = $state<{ title: string; body: string; patch: Parameters<typeof app.patchPrefs>[0] } | null>(null);

	$effect(() => {
		const t = setInterval(() => app.refreshStatus(), 4000);
		return () => clearInterval(t);
	});

	async function apply(patch: Parameters<typeof app.patchPrefs>[0]) {
		busy = true;
		await app.patchPrefs(patch);
		await app.refreshStatus();
		hops = app.profile!.prefs.hops;
		callHops = app.profile!.prefs.callHops;
		busy = false;
	}

	function setHops() {
		if (hops === prefs.hops) return;
		// With Tor + hops, 0 hops still leaves Tor between this device and the relays.
		if (hops === 0 && route !== 'both') ask = { title: 'Connect without hops?', body: ZERO_HOPS_WARNING, patch: { hops: 0 } };
		else {
			ask = null;
			apply({ hops });
		}
	}

	function setCallHops() {
		if (callHops === prefs.callHops) return;
		if (callHops === 0) ask = { title: 'Place calls without hops?', body: ZERO_CALL_HOPS_WARNING, patch: { callHops: 0 } };
		else {
			ask = null;
			apply({ callHops });
		}
	}

	function setRelaying(on: boolean) {
		if (on) apply({ relayForOthers: true });
		else ask = { title: 'Stop relaying for others?', body: RELAY_OFF_WARNING, patch: { relayForOthers: false } };
	}

	function answer(yes: boolean) {
		const a = ask;
		ask = null;
		if (a && yes) apply(a.patch);
		else {
			hops = prefs.hops;
			callHops = prefs.callHops;
		}
	}
</script>

<section class="mb-6" data-testid="hop-settings">
	<div class="label">Hops</div>
	<p class="mb-3 text-xs text-muted">
		Your connection to a relay passes through other members’ devices first, each one knowing only the step before and after it. The relay sees the last member’s address, not yours.
		{#if route !== 'hops'}
			Here the hops themselves connect through Tor, so not even the first member on the path sees your IP address.
		{:else}
			The first member on the path does see your IP address, but not what you send or which relay it is for.
		{/if}
	</p>
	{#if replaced}
		<p class="mb-3 flex items-start gap-2 rounded-lg bg-bg-0 p-3 text-xs text-muted" data-testid="hops-replaced">
			<Icon name="info" size={14} class="shrink-0 text-secure" />
			Tor carries your connections to relays in place of hops. Call hops below still apply: calls go through members, over Tor.
		</p>
	{/if}
	<div class="rounded-xl border border-line p-4 {replaced ? 'opacity-50' : ''}">
		<div class="flex items-center gap-3">
			<input type="range" min="0" max="10" step="1" class="flex-1 accent-accent" bind:value={hops} onchange={setHops} disabled={busy || replaced} aria-label="Hops" data-testid="hops-slider" />
			<span class="w-16 text-right font-mono text-sm" data-testid="hops-value">{hops === 0 ? 'Off' : `${hops} hop${hops === 1 ? '' : 's'}`}</span>
		</div>
		{#if route === 'both' && hops === 0}
			<p class="mt-2 text-xs text-muted">Off. Tor alone carries your connections.</p>
		{:else}
			<p class="mt-2 text-xs {hops === 0 ? 'text-danger' : 'text-muted'}">{hopHint(hops)}</p>
		{/if}
		{#if hop && !replaced}
			<div class="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 rounded-lg bg-bg-0 px-3 py-2 text-xs" data-testid="hop-status">
				<span><span class="font-semibold text-text">{hop.nodes}</span> <span class="text-muted">member{hop.nodes === 1 ? '' : 's'} relaying now</span></span>
				{#if prefs.hops > 0}
					<span class="flex items-center gap-1.5">
						<span class="size-2 rounded-full {hop.circuits > 0 ? 'bg-ok' : 'bg-danger'}"></span>
						<span class="text-muted">{hop.circuits > 0 ? 'Path open' : 'No path'}</span>
					</span>
				{/if}
			</div>
			{#if prefs.hops > 0 && hop.nodes < prefs.hops}
				<p class="mt-2 text-xs text-danger" data-testid="hop-short">
					{prefs.hops} hops need {prefs.hops} other members relaying, and {hop.nodes === 0 ? 'none are' : `only ${hop.nodes} ${hop.nodes === 1 ? 'is' : 'are'}`} right now. Umbra stays offline rather than connect
					another way. Choose fewer hops, or wait for more members.
				</p>
			{:else if prefs.hops > 0 && hop.nodes < 20}
				<p class="mt-2 text-xs text-warn">You are hidden among the members relaying. With this few, someone watching the network can narrow down who you are.</p>
			{:else if hop.problem}
				<p class="mt-2 text-xs text-danger">{hop.problem}</p>
			{/if}
		{/if}
	</div>

	<div class="mt-3 rounded-xl border border-line p-4">
		<div class="text-sm font-medium">Call hops</div>
		<p class="mt-0.5 text-xs text-muted">Call audio and video take their own path through members to the relay carrying the call, usually a shorter one, because every hop adds delay.</p>
		<div class="mt-2 flex items-center gap-3">
			<input type="range" min="0" max="10" step="1" class="flex-1 accent-accent" bind:value={callHops} onchange={setCallHops} disabled={busy} aria-label="Call hops" data-testid="call-hops-slider" />
			<span class="w-16 text-right font-mono text-sm" data-testid="call-hops-value">{callHops === 0 ? 'Off' : `${callHops} hop${callHops === 1 ? '' : 's'}`}</span>
		</div>
		<p class="mt-2 text-xs {callHops === 0 ? 'text-danger' : 'text-muted'}">
			{route !== 'hops' && callHops === 0 ? 'Off. With Tor in use, calls are refused: they would show the relay your IP address.' : callHopHint(callHops)}
		</p>
		{#if hop && prefs.callHops > 0 && hop.nodes < prefs.callHops}
			<p class="mt-2 text-xs text-danger">Calls need {prefs.callHops} other members relaying and there are {hop.nodes}. Until then calls are unavailable.</p>
		{/if}
	</div>

	{#if ask}
		<div class="mt-3 rounded-xl border border-danger/50 bg-danger/10 p-4" role="alertdialog" aria-label={ask.title} data-testid="hop-confirm">
			<div class="text-sm font-semibold">{ask.title}</div>
			<p class="mt-1 text-xs text-muted">{ask.body}</p>
			<div class="mt-3 flex justify-end gap-2">
				<button class="btn btn-ghost" onclick={() => answer(false)}>Cancel</button>
				<button class="btn btn-danger" onclick={() => answer(true)}>Confirm</button>
			</div>
		</div>
	{/if}

	<div class="mt-3 flex items-start gap-4 rounded-xl border border-line p-4 {noNode ? 'opacity-50' : ''}">
		<div class="flex-1">
			<div class="text-sm font-medium">Relay for others</div>
			<p class="mt-0.5 text-xs text-muted">
				Carry other members’ connections on this device. You cannot read them, and your own traffic blends in with theirs. Relays you use will see this device’s IP address as a relaying
				member.
			</p>
			{#if noNode}
				<p class="mt-2 text-xs text-muted" data-testid="relay-paused">Paused while Tor is in use: a listed node would tell relays this device’s address.</p>
			{:else if !prefs.relayForOthers}
				<p class="mt-2 text-xs text-warn" data-testid="relay-off-warning">{RELAY_OFF_WARNING}</p>
			{:else if hop}
				<p class="mt-2 text-xs {hop.listedAs && !hop.listingProblem ? 'text-muted' : 'text-warn'}" data-testid="node-listing">
					{#if hop.listingProblem}
						{hop.listingProblem}
					{:else if hop.listedAs}
						Listed as <span class="font-mono">{hop.listedAs}</span> · {hop.carried} connection{hop.carried === 1 ? '' : 's'} carried
					{:else}
						Not listed yet. Other members must be able to reach TCP port {prefs.nodePort} on this device. Umbra asks your router to forward it (UPnP).
					{/if}
				</p>
				{#if hop.upnp}<p class="mt-1 text-xs text-faint">{hop.upnp}</p>{/if}
				<label class="mt-2 flex items-center gap-2 text-xs text-muted">
					Port
					<input type="number" min="1024" max="65535" class="input w-24 py-1 font-mono text-xs" bind:value={port} onchange={() => port >= 1024 && port <= 65535 && port !== prefs.nodePort && apply({ nodePort: port })} />
				</label>
			{/if}
		</div>
		<Toggle label="Relay for others" checked={prefs.relayForOthers && !noNode} disabled={busy || noNode} onchange={setRelaying} />
	</div>
</section>
