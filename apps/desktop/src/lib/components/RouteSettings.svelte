<script lang="ts">
	// How connections to relays leave this device: Umbra's hop network, Tor,
	// or Tor and then hops. Applied at once, like the hop settings below it.
	import { app } from '#lib/state.svelte.ts';
	import { routeOf, type NetRoute, type Profile, type Settings } from '#lib/types.ts';
	import Icon from './Icon.svelte';

	const settings = $derived(app.profile!.settings);
	const route = $derived(routeOf(settings));
	const st = $derived(app.status);
	const tor = $derived(st.tor);
	const high = $derived(settings.anonymity === 'high');
	let proxy = $state(app.profile!.settings.socks5 ?? '');
	let busy = $state(false);

	const ROUTES: [NetRoute, string, string, string][] = [
		[
			'hops',
			'Umbra hops',
			'users',
			'Through other members’ devices, as set below. Fast, and no outside network is involved. The first member on the path sees your IP address.'
		],
		[
			'tor',
			'Tor',
			'shield',
			'Through the Tor network, thousands of volunteer relays worldwide. Relays see a Tor exit, never you. Calls still go through member hops, which then ride on Tor too.'
		],
		[
			'both',
			'Tor + hops',
			'shieldcheck',
			'Through Tor, then through member hops. No member, no Tor relay and no Umbra relay learns both who you are and where you connect. The slowest choice.'
		]
	];

	$effect(() => {
		const t = setInterval(() => app.refreshStatus(), 3000);
		return () => clearInterval(t);
	});

	async function save(patch: Partial<Settings>) {
		busy = true;
		const next: Settings = { ...$state.snapshot(app.profile!.settings), ...patch };
		const ok = await app.try(async () => {
			await app.call('update_settings', { settings: next });
			return true;
		});
		if (ok) {
			app.profile = await app.call<Profile>('profile');
			await app.refreshStatus();
		}
		proxy = app.profile!.settings.socks5 ?? '';
		busy = false;
	}

	function choose(r: NetRoute) {
		if (r === route || busy) return;
		// Hops alone never satisfies High anonymity: switch both together.
		save(r === 'hops' && high ? { route: r, anonymity: 'standard' } : { route: r });
	}

	const torLine = $derived.by(() => {
		if (route === 'hops') return null;
		if (st.path === 'blocked') return { tone: 'text-danger', text: 'Offline: Tor is not available. See the notice for why.' };
		if (tor?.customProxy) return { tone: 'text-muted', text: 'Using your own Tor proxy.' };
		if (!tor) return { tone: 'text-muted', text: 'Starting Tor…' };
		if (tor.problem && !tor.ready) return { tone: 'text-danger', text: `Tor: ${tor.problem}` };
		if (tor.ready) return { tone: 'text-ok', text: 'Connected to Tor.' };
		return { tone: 'text-warn', text: `Connecting to Tor… ${tor.progress}%` };
	});
</script>

<section class="mb-6" data-testid="route-settings">
	<div class="label">Route to relays</div>
	<p class="mb-3 text-xs text-muted">
		Relays carry your community’s encrypted messages. Whichever route you choose, nothing falls back to a direct connection: if the route can’t be used, Umbra stays offline.
	</p>
	<div class="grid grid-cols-3 gap-2 max-md:grid-cols-1" role="radiogroup" aria-label="Route to relays">
		{#each ROUTES as [r, title, icon, desc] (r)}
			<button
				role="radio"
				aria-checked={route === r}
				class="rounded-lg border p-3 text-left text-sm transition {route === r ? 'border-accent bg-accent/10' : 'border-line hover:border-bg-4'} {busy ? 'opacity-60' : ''}"
				disabled={busy}
				onclick={() => choose(r)}
				data-testid="route-{r}"
			>
				<div class="flex items-center gap-1.5 font-semibold"><Icon name={icon} size={15} class={r === 'hops' ? 'text-muted' : 'text-secure'} />{title}</div>
				<div class="mt-1 text-xs text-muted">{desc}</div>
			</button>
		{/each}
	</div>

	{#if torLine}
		<div class="mt-3 rounded-lg bg-bg-0 px-3 py-2 text-xs" data-testid="tor-status">
			<div class="flex items-center gap-2">
				<span class="flex-1 {torLine.tone}">{torLine.text}</span>
				{#if tor && !tor.customProxy && tor.ready}
					<button class="btn btn-ghost py-0.5 text-xs" onclick={() => app.try(() => app.call('tor_new_identity'), 'New connections use fresh Tor circuits')} title="New connections use new Tor circuits">New circuits</button>
				{/if}
			</div>
			{#if tor && !tor.customProxy && !tor.ready && !tor.problem}
				<div class="mt-2 h-1 overflow-hidden rounded bg-bg-3"><div class="h-full bg-accent transition-all" style="width: {tor.progress}%"></div></div>
			{/if}
		</div>
		<p class="mt-2 text-xs text-faint">
			Tor carries no UDP, so call audio and video always go through member hops (set below), and those connect through Tor. With call hops off, calls are refused rather than sent directly. This device
			does not relay for others while Tor is in use: listing it would tell relays its address.
		</p>
	{:else}
		<p class="mt-2 text-xs text-faint">Relays at <span class="font-mono">.onion</span> addresses are still reached through Tor, the only way to reach them.</p>
	{/if}

	<span class="label mt-4 block">Anonymity level</span>
	<div class="mb-2 grid grid-cols-2 gap-2">
		{#each [['standard', 'Standard', 'Any route above.'], ['high', 'High', 'Tor routes only. Umbra never connects with only members’ devices, or nothing, between you and a relay.']] as [v, t, d] (v)}
			<button
				role="radio"
				aria-checked={settings.anonymity === v}
				class="rounded-lg border p-3 text-left text-sm transition {settings.anonymity === v ? 'border-accent bg-accent/10' : 'border-line hover:border-bg-4'}"
				disabled={busy}
				onclick={() => settings.anonymity !== v && save(v === 'high' && route === 'hops' ? { anonymity: 'high', route: 'tor' } : { anonymity: v as Settings['anonymity'] })}
				data-testid="anonymity-{v}"
			>
				<div class="font-semibold">{t}</div>
				<div class="text-xs text-muted">{d}</div>
			</button>
		{/each}
	</div>

	<details class="mt-3 text-sm" open={!!settings.socks5}>
		<summary class="cursor-pointer text-xs text-muted">Use your own Tor instead of the built-in one</summary>
		<div class="mt-2 flex gap-2">
			<input class="input font-mono text-sm" bind:value={proxy} placeholder="socks5h://127.0.0.1:9050" aria-label="Your Tor proxy" data-testid="socks5-input" />
			<button class="btn" disabled={busy || (proxy.trim() || null) === (settings.socks5 ?? null)} onclick={() => save({ socks5: proxy.trim() || null })}>Apply</button>
		</div>
		<p class="mt-1 text-xs text-muted">
			A SOCKS5 address: the tor service (port 9050) or Tor Browser (9150). Used for every Tor connection in place of Umbra’s own Tor. If it can’t be reached, Umbra does not connect at all. Leave empty for the
			built-in Tor.
		</p>
	</details>
</section>
