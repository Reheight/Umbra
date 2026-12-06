<script lang="ts">
	import { onMount } from 'svelte';
	import { app } from '#lib/state.svelte.ts';
	import { P, hasPerm, type RelayHostConfig, type RelayHostStatus, type RelayScope } from '#lib/types.ts';
	import { copy, fmtBytes } from '#lib/util.ts';
	import Icon from './Icon.svelte';
	import Toggle from './Toggle.svelte';

	let st = $state<RelayHostStatus | null>(null);
	let cfg = $state<RelayHostConfig | null>(null);
	let busy = $state(false);
	let detectVia = $state('');
	let takedownId = $state('');
	let rate = $state(0);
	let last: { t: number; posts: number } | null = null;

	const dirty = $derived(!!st && !!cfg && JSON.stringify(st.config) !== JSON.stringify(cfg));
	const relays = $derived(app.status.relays.map(([u]) => u));
	const hop = $derived(app.status.hops);
	const community = $derived(app.community && !app.conv?.isDm ? app.community : null);
	const canAdd = $derived(!!community && hasPerm(community.myPerms, P.MANAGE_COMMUNITY));
	const added = $derived(!!st?.url && !!community?.relays.includes(st.url));

	async function load(reset = false) {
		const s = await app.call<RelayHostStatus>('relay_status');
		if (s.stats) {
			const now = Date.now();
			if (last && now > last.t) rate = Math.max(0, ((s.stats.posts - last.posts) * 60_000) / (now - last.t));
			last = { t: now, posts: s.stats.posts };
		} else last = null;
		st = s;
		if (reset || !cfg) cfg = structuredClone(s.config);
		if (!detectVia && relays.length) detectVia = relays[0];
	}

	onMount(() => {
		load(true).catch((e) => app.toast('error', String(e)));
		const t = setInterval(() => load().catch(() => {}), 2000);
		return () => clearInterval(t);
	});

	async function run(cmd: string, args: Record<string, unknown> = {}, ok?: string) {
		busy = true;
		try {
			const s = await app.try(() => app.call<RelayHostStatus>(cmd, args), ok);
			if (s) {
				st = s;
				cfg = structuredClone(s.config);
			}
		} finally {
			busy = false;
		}
	}

	const save = () => run('relay_save', { config: $state.snapshot(cfg) }, st?.running ? 'Saved; the relay restarted' : 'Saved');

	async function detect(via: string) {
		busy = true;
		const ip = await app.try(() => app.call<string>('relay_detect', { via }));
		busy = false;
		if (ip) {
			app.toast('info', `Your public address is ${ip}`);
			await load();
		}
	}

	async function check() {
		busy = true;
		const url = await app.try(() => app.call<string>('relay_check'));
		busy = false;
		if (url) app.toast('info', `Reachable at ${url}`);
		await load();
	}

	async function takedown() {
		const ok = await app.try(() => app.call<boolean>('relay_takedown', { envId: takedownId.trim() }));
		if (ok !== undefined) app.toast('info', ok ? 'Removed from this relay' : 'This relay does not hold that envelope');
		if (ok) takedownId = '';
	}

	function addToCommunity() {
		if (!community || !st?.url) return;
		app.act({ type: 'setRelays', relays: [...community.relays, st.url] }, `${community.name} now also uses your relay`);
	}

	const SCOPES: [RelayScope, string, string, string][] = [
		['computer', 'monitor', 'This computer', 'Only programs on this computer can connect. For testing, or several profiles side by side.'],
		['lan', 'server', 'Local network', 'Devices on your Wi-Fi or LAN can connect. Nothing is opened on your router.'],
		['internet', 'globe', 'Internet', 'Anyone can connect. Needs port forwarding on your router (or UPnP) and your public address.'],
		['onion', 'shield', 'Tor onion service', 'Anyone with Tor can connect, at a .onion address. No open port, no router setup, and nobody learns your IP address.']
	];

	const onion = $derived(st?.onion ?? null);
	const ONION_STATE: Record<string, [string, string]> = {
		off: ['text-faint', 'Not published'],
		starting: ['text-warn', 'Publishing on Tor…'],
		running: ['text-ok', 'Reachable over Tor'],
		degraded: ['text-warn', 'Reachable, recovering from a problem'],
		down: ['text-danger', 'Not reachable right now']
	};
	// Calls cannot go through Tor: an onion relay runs without them.
	function pickScope(v: RelayScope) {
		cfg!.scope = v;
		if (v === 'onion') {
			cfg!.turn = false;
			cfg!.sfu = false;
			cfg!.upnp = false;
		}
	}

	function uptime(ms: number): string {
		const s = Math.floor((Date.now() - ms) / 1000);
		if (s < 60) return `${s} s`;
		if (s < 3600) return `${Math.floor(s / 60)} min`;
		if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
		return `${Math.floor(s / 86400)} d ${Math.floor((s % 86400) / 3600)} h`;
	}
</script>

{#if st && cfg}
	<div class="flex flex-col gap-5 text-sm" data-testid="relay-settings">
		<!-- Status -->
		<section class="rounded-xl border border-line p-4 {st.running ? 'bg-ok/5' : ''}">
			<div class="flex items-center gap-3">
				<span class="relative grid size-10 place-items-center rounded-full {st.running ? 'bg-ok/15 text-ok' : 'bg-bg-3 text-faint'}">
					<Icon name="server" size={20} />
					{#if st.running}<span class="absolute -right-0.5 -bottom-0.5 size-3 rounded-full border-2 border-bg-1 bg-ok"></span>{/if}
				</span>
				<div class="min-w-0 flex-1">
					<div class="font-semibold">{st.running ? 'Your relay is running' : 'Your relay is stopped'}</div>
					<div class="truncate text-xs text-muted">
						{#if st.running && st.started}
							Up {uptime(st.started)} · {SCOPES.find((s) => s[0] === st!.config.scope)?.[2]}
						{:else}
							Store-and-forward for encrypted messages, run from this app
						{/if}
					</div>
				</div>
				{#if st.running}
					<button class="btn" disabled={busy || st.busy} onclick={() => run('relay_stop', {}, 'Relay stopped')} data-testid="relay-stop">Stop</button>
				{:else}
					<button class="btn btn-primary" disabled={busy || st.busy || dirty} title={dirty ? 'Save your changes first' : ''} onclick={() => run('relay_start', {}, 'Relay started')} data-testid="relay-start">
						Start relay
					</button>
				{/if}
			</div>
			{#if st.error}
				<p class="mt-3 flex items-start gap-2 rounded-lg bg-danger/10 p-2.5 text-xs text-danger"><Icon name="alert" size={14} class="mt-px shrink-0" /> {st.error}</p>
			{/if}
			{#if onion && st.running}
				<div class="mt-3 rounded-lg bg-bg-0 px-3 py-2 text-xs" data-testid="relay-onion-status">
					<span class={ONION_STATE[onion.state][0]}>{ONION_STATE[onion.state][1]}</span>
					{#if onion.state === 'starting' && onion.torProgress < 100}<span class="text-faint"> · Tor {onion.torProgress}%</span>{/if}
					{#if onion.problem}<div class="mt-1 text-danger">{onion.problem}</div>{/if}
					{#if onion.state === 'starting'}<div class="mt-1 text-faint">The first time can take a few minutes. Members reach it through Tor (in the desktop app, automatically).</div>{/if}
				</div>
			{/if}
			{#if st.url}
				<div class="mt-3 flex items-center gap-2 rounded-lg bg-bg-0 p-2 pl-3">
					<span class="text-xs text-faint">Address</span>
					<code class="min-w-0 flex-1 truncate font-mono text-xs" data-testid="relay-url">{st.url}</code>
					<button class="icon-btn size-7" title="Copy address" onclick={() => copy(st!.url!).then(() => app.toast('info', 'Relay address copied'))}><Icon name="copy" size={14} /></button>
				</div>
				{#if st.running}
					<div class="mt-2 flex flex-wrap items-center gap-2">
						{#if community}
							<button
								class="btn py-1 text-xs"
								disabled={!canAdd || added}
								title={!canAdd ? `You need Manage community in ${community.name}` : ''}
								onclick={addToCommunity}
								data-testid="relay-add-community"
							>
								<Icon name="plus" size={13} />
								{added ? `${community.name} uses it` : `Use for ${community.name}`}
							</button>
						{/if}
						{#if st.config.scope !== 'computer'}
							<button class="btn py-1 text-xs" disabled={busy} onclick={check}><Icon name="check" size={13} /> Check reachability</button>
						{/if}
					</div>
					{#if (st.config.scope === 'lan' || st.config.scope === 'internet') && hop}
						<!-- Members connect through each other on the hop port, which the relay check does not cover. -->
						<p class="mt-2 flex items-start gap-1.5 text-xs {hop.listedAs && !hop.listingProblem ? 'text-muted' : 'text-warn'}" data-testid="relay-hop-port">
							<Icon name={hop.listedAs && !hop.listingProblem ? 'check' : 'alert'} size={13} class="mt-px shrink-0" />
							{#if hop.listingProblem}
								Hop port: {hop.listingProblem}
							{:else if hop.listedAs}
								Hop port reachable: other members can connect through this device at <span class="font-mono">{hop.listedAs}</span>.
							{:else if hop.relaying}
								Hop port: not listed yet. Members connect to each other on a separate port, which is checked on its own.
							{:else}
								Relaying for others is off, so members using hops cannot connect through this device.
							{/if}
						</p>
					{/if}
				{/if}
			{/if}
		</section>

		<!-- Warnings -->
		<section class="rounded-xl border border-warn/40 bg-warn/5 p-4 text-xs leading-relaxed">
			<div class="mb-1.5 flex items-center gap-2 text-sm font-semibold text-warn"><Icon name="alert" size={15} /> Before you host</div>
			<ul class="list-disc space-y-1 pl-4 text-muted">
				{#if cfg.scope === 'onion'}
				<li><b class="text-text">As an onion service it does not show your IP address</b> to the people using it, and the communities using it cannot locate it from the relay. Tor's onion services are well studied, but no system is perfect: a well-resourced adversary watching the network over time can sometimes locate one. Umbra's own Tor (Arti) is newer than the classic Tor daemon.</li>
				<li><b class="text-text">No calls:</b> TURN and the media forwarder use UDP, which Tor cannot carry, so they are off. A community can list a second relay for calls.</li>
				<li><b class="text-text">Only Tor users can reach it:</b> the desktop app does so by itself; the web edition cannot. Its .onion address stays the same between runs; the key that holds it is in the <span class="font-mono">tor</span> folder next to your profile.</li>
				{:else}
				<li><b class="text-text">It shows your IP address</b> to everyone whose app connects to it, and to anyone who sees which address a community uses.</li>
				<li><b class="text-text">It links your address to those communities</b>, even when you use high-anonymity mode for your own connections. Someone hosting from home should assume the communities using the relay can find out roughly where it is. A Tor onion service avoids this.</li>
				{/if}
				<li><b class="text-text">It uses bandwidth and disk</b>: every message and file of the communities that use it passes through and is kept for the retention period (up to the storage cap).</li>
				<li><b class="text-text">You are its operator.</b> It can only hold encrypted data it cannot read, but you are responsible for running it under your local law. Remove an envelope by ID below if you get a valid report.</li>
			</ul>
		</section>

		<!-- Reach -->
		<section>
			<div class="label">Who can connect</div>
			<div class="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
				{#each SCOPES as [v, icon, title, desc] (v)}
					<button
						class="flex flex-col justify-start rounded-lg border p-3 text-left transition {cfg.scope === v ? 'border-accent bg-accent/8' : 'border-line hover:border-bg-4'}"
						onclick={() => pickScope(v)}
						aria-pressed={cfg.scope === v}
						data-testid="relay-scope-{v}"
					>
						<div class="flex items-center gap-2 font-semibold"><Icon name={icon} size={15} class={cfg.scope === v ? 'text-accent' : 'text-faint'} /> {title}</div>
						<div class="mt-1 text-xs text-muted">{desc}</div>
					</button>
				{/each}
			</div>
			{#if cfg.scope === 'lan'}
				<p class="mt-2 text-xs text-faint">This computer’s local address: <span class="font-mono">{st.lanIp ?? 'unknown'}</span>. Windows may ask whether Umbra can accept connections on private networks.</p>
			{/if}
		</section>

		{#if cfg.scope === 'internet'}
			<section class="flex flex-col gap-2">
				<div class="label">Public address</div>
				<div class="flex gap-2">
					<input class="input flex-1 font-mono" placeholder={st.publicIp ?? 'Detect it, or enter an IP or host name'} bind:value={cfg.publicHost} aria-label="Public address" />
				</div>
				<div class="flex flex-wrap items-center gap-2 text-xs">
					<span class="text-faint">Detect:</span>
					{#if relays.length}
						<select class="input w-auto py-1 text-xs" bind:value={detectVia} aria-label="Relay to ask">
							{#each relays as r (r)}<option value={r}>{r}</option>{/each}
						</select>
						<button class="btn py-1 text-xs" disabled={busy || !detectVia} onclick={() => detect(detectVia)}>Ask this relay</button>
					{/if}
					<button class="btn py-1 text-xs" disabled={busy} onclick={() => detect('router')}>Ask my router (UPnP)</button>
					{#if st.publicIp}<span class="text-muted">Detected: <span class="font-mono text-text">{st.publicIp}</span></span>{/if}
				</div>
				<p class="text-xs text-faint">Asking a relay connects to it directly, not through Tor, so it sees your address (that is the point). Leave the box empty to use the detected address.</p>
				{#if !cfg.publicHost.trim() || /^[0-9.:[\]]+$/.test(cfg.publicHost.trim())}
					<p class="flex items-start gap-1.5 text-xs text-warn" data-testid="relay-ip-warning">
						<Icon name="alert" size={13} class="mt-px shrink-0" />
						<span>
							Communities will list this relay by its IP address. Most home connections get a new one from time to time, and members who are offline when it changes lose the way back in. A
							host name from a dynamic DNS service (DuckDNS, No-IP, or your router's own) follows the change: enter it here.
						</span>
					</p>
				{/if}
				<label class="mt-1 flex items-center gap-3 rounded-lg bg-bg-0 p-3">
					<span class="min-w-0 flex-1">
						<span class="block font-semibold">Open ports with UPnP</span>
						<span class="block text-xs text-faint">Ask your router to forward TCP {cfg.port}{cfg.turn ? `, UDP ${cfg.turnPort}` : ''}{cfg.sfu ? `, UDP ${cfg.sfuPort}` : ''} to this computer while the relay runs. Otherwise forward them by hand.</span>
					</span>
					<Toggle label="Open ports with UPnP" checked={cfg.upnp} onchange={(v) => (cfg!.upnp = v)} />
				</label>
				{#if st.upnp}<p class="text-xs text-muted">UPnP: {st.upnp}</p>{/if}
			</section>
		{/if}

		<!-- Basics -->
		<section>
			<div class="label">Relay</div>
			<div class="grid gap-3 sm:grid-cols-2">
				<label class="text-xs text-muted">Name<input class="input mt-1" maxlength="64" bind:value={cfg.name} /></label>
				<label class="text-xs text-muted">Port (TCP)<input class="input mt-1" type="number" min="1" max="65535" bind:value={cfg.port} /></label>
				<label class="text-xs text-muted">Keep messages for (days)<input class="input mt-1" type="number" min="1" max="90" bind:value={cfg.ttlDays} /></label>
				<label class="text-xs text-muted">Storage cap (MB, 0 = none)<input class="input mt-1" type="number" min="0" bind:value={cfg.maxMb} /></label>
				<label class="text-xs text-muted">Proof of work (bits)<input class="input mt-1" type="number" min="8" max="24" bind:value={cfg.powBits} /></label>
				<label class="text-xs text-muted">Policy page (optional)<input class="input mt-1" placeholder="https://…" bind:value={cfg.policyUrl} /></label>
			</div>
			<label class="mt-3 flex items-center gap-2 text-sm">
				<input type="checkbox" bind:checked={cfg.files} />
				Carry attachments
			</label>
			<p class="mt-2 text-xs text-faint">
				When storage is full the oldest envelopes are dropped. Higher proof of work slows spam and every sender a little. Without attachments a relay
				needs far less space: messages, joins and calls still work, and communities that use it are told files will not send through it.
			</p>
		</section>

		<!-- Calls -->
		<section class="flex flex-col gap-2 {cfg.scope === 'onion' ? 'pointer-events-none opacity-50' : ''}">
			<div class="label">Calls{cfg.scope === 'onion' ? ' (not over Tor)' : ''}</div>
			<div class="flex items-center gap-3 rounded-lg bg-bg-0 p-3">
				<span class="min-w-0 flex-1">
					<span class="block font-semibold">TURN server</span>
					<span class="block text-xs text-faint">Lets people behind strict networks reach each other in calls. Relays their encrypted media through this computer.</span>
				</span>
				<Toggle label="TURN server" checked={cfg.turn} onchange={(v) => (cfg!.turn = v)} />
			</div>
			{#if cfg.turn}
				<div class="grid grid-cols-3 gap-3">
					<label class="text-xs text-muted">UDP port<input class="input mt-1" type="number" bind:value={cfg.turnPort} /></label>
					<label class="text-xs text-muted">Relay ports from<input class="input mt-1" type="number" bind:value={cfg.turnMinPort} /></label>
					<label class="text-xs text-muted">to<input class="input mt-1" type="number" bind:value={cfg.turnMaxPort} /></label>
				</div>
				{#if cfg.scope === 'internet'}<p class="text-xs text-faint">UPnP does not open the relay port range; forward UDP {cfg.turnMinPort}–{cfg.turnMaxPort} by hand for TURN to work from outside.</p>{/if}
			{/if}
			<div class="flex items-center gap-3 rounded-lg bg-bg-0 p-3">
				<span class="min-w-0 flex-1">
					<span class="block font-semibold">Media forwarder</span>
					<span class="block text-xs text-faint">Forwards end-to-end encrypted audio and video for large calls, so each person uploads once.</span>
				</span>
				<Toggle label="Media forwarder" checked={cfg.sfu} onchange={(v) => (cfg!.sfu = v)} />
			</div>
			{#if cfg.sfu}
				<label class="w-1/3 text-xs text-muted">UDP port<input class="input mt-1" type="number" bind:value={cfg.sfuPort} /></label>
			{/if}
		</section>

		<!-- Startup -->
		<section class="flex flex-col gap-2">
			<div class="label">Startup</div>
			<div class="flex items-center gap-3 rounded-lg bg-bg-0 p-3">
				<span class="min-w-0 flex-1">
					<span class="block font-semibold">Start with Umbra</span>
					<span class="block text-xs text-faint">If it was running when Umbra last closed; stopping it here keeps it stopped. Also before you unlock: the relay needs no keys. Its public address is looked up from your router at launch and every 15 minutes, and the last one is remembered.</span>
				</span>
				<Toggle label="Start with Umbra" checked={cfg.autostart} onchange={(v) => (cfg!.autostart = v)} />
			</div>
			<div class="flex items-center gap-3 rounded-lg bg-bg-0 p-3">
				<span class="min-w-0 flex-1">
					<span class="block font-semibold">Keep running when the window closes</span>
					<span class="block text-xs text-faint">Umbra stays in the tray while the relay runs. Quit from the tray icon.</span>
				</span>
				<Toggle label="Keep running when the window closes" checked={cfg.keepRunning} onchange={(v) => (cfg!.keepRunning = v)} />
			</div>
		</section>

		{#if dirty}
			<div class="sticky bottom-0 flex items-center gap-3 rounded-xl border border-accent/40 bg-bg-1 p-3 shadow-lg shadow-black/30">
				<span class="flex-1 text-xs text-muted">{st.running ? 'Saving restarts the relay; connected apps reconnect on their own.' : 'You have unsaved changes.'}</span>
				<button class="btn btn-ghost" onclick={() => (cfg = structuredClone($state.snapshot(st!.config)))}>Reset</button>
				<button class="btn btn-primary" disabled={busy} onclick={save} data-testid="relay-save">{st.running ? 'Save and restart' : 'Save'}</button>
			</div>
		{/if}

		<!-- Stats -->
		{#if st.running && st.stats}
			{@const s = st.stats}
			<section>
				<div class="label">Activity</div>
				<div class="grid grid-cols-2 gap-2 sm:grid-cols-4" data-testid="relay-stats">
					{#each [['Envelopes', s.blobs.toLocaleString()], ['Connected apps', String(s.wsClients)], ['Posts / min', rate.toFixed(1)], ['Fetches', s.fetches.toLocaleString()], ['Expired', s.expired.toLocaleString()], ['Dropped for space', s.evicted.toLocaleString()], ['TURN logins', String(s.turnCredentials)], ['In forwarded calls', String(s.sfuClients)]] as [k, v] (k)}
						<div class="rounded-lg bg-bg-0 p-3">
							<div class="text-[0.68rem] text-faint">{k}</div>
							<div class="mt-0.5 text-lg font-semibold tabular-nums">{v}</div>
						</div>
					{/each}
				</div>
				<div class="mt-2 rounded-lg bg-bg-0 p-3">
					<div class="flex text-xs"><span class="flex-1 text-faint">Storage</span><span class="tabular-nums">{fmtBytes(s.bytes)}{s.maxBytes ? ` of ${fmtBytes(s.maxBytes)}` : ''}</span></div>
					{#if s.maxBytes}
						<div class="mt-1.5 h-1.5 overflow-hidden rounded-full bg-bg-3">
							<div class="h-full rounded-full {s.bytes / s.maxBytes > 0.9 ? 'bg-warn' : 'bg-accent'}" style="width:{Math.min(100, (s.bytes / s.maxBytes) * 100)}%"></div>
						</div>
					{/if}
				</div>
			</section>

			<section>
				<div class="label">Take down an envelope</div>
				<div class="flex gap-2">
					<input class="input flex-1 font-mono text-xs" placeholder="Envelope ID (64 hex characters)" bind:value={takedownId} maxlength="64" />
					<button class="btn" disabled={!/^[0-9a-fA-F]{64}$/.test(takedownId.trim())} onclick={takedown}>Remove</button>
				</div>
			</section>
		{/if}

		<section>
			<div class="label">Log</div>
			<div class="max-h-48 overflow-y-auto rounded-lg bg-bg-0 p-2 font-mono text-[0.7rem]">
				{#each [...st.log].reverse() as l (l.ts + l.text)}
					<div class="flex gap-2 py-0.5 {l.level === 'error' ? 'text-danger' : 'text-muted'}">
						<span class="shrink-0 text-faint">{new Date(l.ts).toLocaleTimeString()}</span><span class="break-all">{l.text}</span>
					</div>
				{:else}
					<div class="p-2 text-faint">Nothing yet.</div>
				{/each}
			</div>
		</section>
	</div>
{:else}
	<p class="text-sm text-faint">Loading…</p>
{/if}
