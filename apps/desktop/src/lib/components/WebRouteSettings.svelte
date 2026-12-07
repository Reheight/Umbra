<script lang="ts">
	// The web edition's routes to relays. A browser page can't open the raw
	// connections hops and the built-in Tor need, but it can choose who sees
	// its address: the relays (directly), this site's server (its gateway),
	// or no one (when the page is open in Tor Browser).
	import { app } from '#lib/state.svelte.ts';
	import { routeOf, type NetRoute, type Profile, type Settings } from '#lib/types.ts';
	import Icon from './Icon.svelte';
	import Toggle from './Toggle.svelte';

	const settings = $derived(app.profile!.settings);
	const route = $derived(routeOf(settings));
	const st = $derived(app.status);
	const prefs = $derived(app.profile!.prefs);
	let gateway = $state<boolean | null>(null);
	let busy = $state(false);
	// Choosing Tor Browser is confirmed in place: Umbra can't check it.
	// 'high': asked for by choosing High anonymity, which needs it.
	let askTor = $state<false | 'route' | 'high'>(false);

	const ROUTES: [NetRoute, string, string][] = [
		['hops', 'Direct', 'globe'],
		['gateway', 'Through this site', 'server'],
		['tor', 'Tor Browser', 'shield']
	];

	$effect(() => {
		app.call<{ available: boolean }>('web_gateway').then(
			(g) => (gateway = g.available),
			() => (gateway = false)
		);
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
		busy = false;
	}

	function choose(r: NetRoute) {
		if (r === route || busy) return;
		if (r === 'gateway' && !gateway) return;
		if (r === 'tor') {
			askTor = 'route';
			return;
		}
		askTor = false;
		// High anonymity needs Tor Browser: leaving it, go back to Standard.
		save(settings.anonymity === 'high' ? { route: r, anonymity: 'standard' } : { route: r });
	}

	function confirmTor(yes: boolean) {
		const why = askTor;
		askTor = false;
		if (yes) save(why === 'high' ? { route: 'tor', anonymity: 'high' } : { route: 'tor' });
	}

	const isOnion = (u: string) => /^[a-z]+:\/\/[^/]*\.onion(:\d+)?\/?$/i.test(u.trim());
	const isLocal = (u: string) => /^[a-z]+:\/\/(localhost|127\.\d+\.\d+\.\d+|\[::1\])(:\d+)?\/?$/i.test(u.trim());
	const pageSecure = typeof location !== 'undefined' && location.protocol === 'https:';

	/** How this browser reaches a relay, on the current route. */
	function reach(u: string): { how: string; note: string; bad?: boolean } {
		if (isOnion(u)) {
			return route === 'tor' ? { how: 'Tor', note: 'onion service' } : { how: 'Unreachable', note: 'a .onion relay needs Tor Browser', bad: true };
		}
		if (isLocal(u)) return { how: 'Direct', note: 'this computer' };
		const plain = u.trim().toLowerCase().startsWith('http://');
		if (route === 'gateway' || (plain && pageSecure)) {
			return { how: 'Through this site', note: route === 'tor' ? 'which sees a Tor exit' : plain && route !== 'gateway' ? 'plain http, which a page can’t open itself' : 'the relay sees the site’s address' };
		}
		if (route === 'tor') return { how: 'Tor', note: 'the relay sees a Tor exit' };
		return { how: 'Direct', note: 'the relay sees your IP address' };
	}

	const headline = $derived.by(() => {
		if (st.path === 'blocked') return { tone: 'text-danger', text: 'Offline: this route can’t be used right now. See the notice for why.' };
		if (route === 'gateway') return { tone: 'text-ok', text: 'Relays see this site’s server, not you.' };
		if (route === 'tor') return { tone: 'text-ok', text: 'Relays and this site see a Tor exit, if this is Tor Browser.' };
		return { tone: 'text-warn', text: 'The relays you use see your IP address.' };
	});
</script>

<section class="mb-6" data-testid="web-route-settings">
	<div class="label">Route to relays</div>
	<p class="mb-3 text-xs text-muted">
		Relays carry your community’s encrypted messages. They never see what you send, but each one you connect to sees where the connection comes from. A browser can’t use hops or a built-in Tor, so
		this is your choice here. Nothing falls back to another route: if the one you chose can’t be used, Umbra stays offline.
	</p>
	<div class="grid grid-cols-3 gap-2 max-md:grid-cols-1" role="radiogroup" aria-label="Route to relays">
		{#each ROUTES as [r, title, icon] (r)}
			{@const off = r === 'gateway' && gateway === false}
			<button
				role="radio"
				aria-checked={route === r}
				class="rounded-lg border p-3 text-left text-sm transition {route === r ? 'border-accent bg-accent/10' : 'border-line hover:border-bg-4'} {busy || off ? 'opacity-60' : ''}"
				disabled={busy || off}
				onclick={() => choose(r)}
				data-testid="web-route-{r}"
			>
				<div class="flex items-center gap-1.5 font-semibold"><Icon name={icon} size={15} class={r === 'hops' ? 'text-muted' : 'text-secure'} />{title}</div>
				<div class="mt-1 text-xs text-muted">
					{#if r === 'hops'}
						Your browser connects to each relay itself. Fastest; every relay you use sees your IP address (other members still don’t).
					{:else if r === 'gateway'}
						{#if gateway === false}
							This site’s server doesn’t forward to relays, so this route isn’t available here.
						{:else}
							Every relay through this site’s server. Relays see the server, not you. The server sees your address and which relays you use, never what you send.
						{/if}
					{:else}
						For when this page is open in Tor Browser. Tor carries everything it fetches: no relay, and not this site, learns your address, and .onion relays can be reached.
					{/if}
				</div>
			</button>
		{/each}
	</div>

	{#if askTor}
		<div class="mt-3 rounded-xl border border-warn/50 bg-warn/10 p-4" role="alertdialog" aria-label="Is this Tor Browser?" data-testid="tor-browser-confirm">
			<div class="text-sm font-semibold">Is this page open in Tor Browser?</div>
			{#if askTor === 'high'}<p class="mt-1 text-xs text-muted">High anonymity uses the Tor Browser route.</p>{/if}
			<p class="mt-1 text-xs text-muted">
				Umbra can’t check which browser it runs in. In Tor Browser this hides your address from everyone. In any other browser it changes nothing: relays would still see your address, while
				Settings says Tor.
			</p>
			<div class="mt-3 flex justify-end gap-2">
				<button class="btn btn-ghost" onclick={() => confirmTor(false)}>Cancel</button>
				<button class="btn" onclick={() => confirmTor(true)} data-testid="tor-browser-yes">Yes, this is Tor Browser</button>
			</div>
		</div>
	{/if}

	<div class="mt-3 rounded-lg bg-bg-0 px-3 py-2 text-xs" data-testid="web-route-status">
		<span class={headline.tone}>{headline.text}</span>
	</div>

	{#if st.relays.length}
		<div class="mt-3 overflow-hidden rounded-xl border border-line" data-testid="web-relay-paths">
			{#each st.relays as [url, up] (url)}
				{@const r = reach(url)}
				<div class="flex items-center gap-3 border-b border-line px-3 py-2 text-xs last:border-b-0">
					<span class="size-2 shrink-0 rounded-full {up ? 'bg-ok' : 'bg-danger'}" title={up ? 'Connected' : 'Not connected'}></span>
					<span class="min-w-0 flex-1 truncate font-mono" title={url}>{url}</span>
					<span class="shrink-0 text-right {r.bad ? 'text-danger' : 'text-muted'}"><span class="font-medium {r.bad ? '' : 'text-text'}">{r.how}</span> · {r.note}</span>
				</div>
			{/each}
		</div>
	{/if}

	<span class="label mt-4 block">Anonymity level</span>
	<div class="mb-2 grid grid-cols-2 gap-2">
		{#each [['standard', 'Standard', 'Any route above.'], ['high', 'High', 'Tor Browser only. Umbra stays offline on any other route.']] as [v, t, d] (v)}
			<button
				role="radio"
				aria-checked={settings.anonymity === v}
				class="rounded-lg border p-3 text-left text-sm transition {settings.anonymity === v ? 'border-accent bg-accent/10' : 'border-line hover:border-bg-4'}"
				disabled={busy}
				onclick={() => {
					if (settings.anonymity === v) return;
					if (v === 'high' && route !== 'tor') askTor = 'high';
					else save({ anonymity: v as Settings['anonymity'] });
				}}
				data-testid="web-anonymity-{v}"
			>
				<div class="font-semibold">{t}</div>
				<div class="text-xs text-muted">{d}</div>
			</button>
		{/each}
	</div>

	{#if route !== 'hops'}
		<div class="mt-3 flex items-start gap-4 rounded-xl border border-line p-4" data-testid="web-direct-calls">
			<div class="flex-1">
				<div class="text-sm font-medium">Allow calls</div>
				<p class="mt-0.5 text-xs text-muted">
					Call audio and video can’t go through {route === 'gateway' ? 'this site’s server' : 'Tor'}: they go straight to the relay carrying the call, which then sees your IP address. Off, calls are
					refused instead.{route === 'tor' ? ' Tor Browser turns off what calls need anyway.' : ''}
				</p>
			</div>
			<Toggle label="Allow calls" checked={prefs.directCalls} disabled={busy} onchange={(on: boolean) => app.patchPrefs({ directCalls: on })} />
		</div>
	{/if}

	<p class="mt-3 flex items-start gap-2 text-xs text-faint">
		<Icon name="info" size={13} class="mt-0.5 shrink-0" />
		The desktop app can also route through other members’ devices (hops) and its own Tor, and can host a relay.
	</p>
</section>
