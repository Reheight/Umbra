<script lang="ts">
	// The route choice while setting up a profile or linking a device. In
	// Settings it is RouteSettings, which applies at once.
	import type { NetRoute } from '#lib/types.ts';

	let { route = $bindable(), proxy = $bindable() }: { route: NetRoute; proxy: string } = $props();

	const ROUTES: [NetRoute, string, string][] = [
		['hops', 'Umbra hops', 'Through other members’ devices. Fast; the first member sees your IP address.'],
		['tor', 'Tor', 'Through the Tor network. Relays never see you. Built in, nothing to install.'],
		['both', 'Tor + hops', 'Tor, then members. Strongest, and slowest.']
	];
</script>

<fieldset data-testid="route-choice">
	<legend class="label">Route to relays</legend>
	<div class="grid grid-cols-3 gap-2">
		{#each ROUTES as [v, t, d] (v)}
			<label class="cursor-pointer rounded-lg border p-3 text-sm transition {route === v ? 'border-accent bg-accent/10' : 'border-line hover:border-bg-4'}">
				<input type="radio" class="sr-only" bind:group={route} value={v} />
				<div class="font-semibold">{t}</div>
				<div class="mt-0.5 text-xs text-muted">{d}</div>
			</label>
		{/each}
	</div>
	{#if route !== 'hops'}
		<details class="mt-2 text-sm">
			<summary class="cursor-pointer text-xs text-muted hover:text-text">Use your own Tor instead (optional)</summary>
			<input class="input mt-2 font-mono text-sm" bind:value={proxy} placeholder="socks5h://127.0.0.1:9050" aria-label="Your Tor proxy" />
			<p class="mt-1 text-xs text-faint">Leave empty for Umbra’s built-in Tor. If the proxy you give can’t be reached, Umbra stays offline.</p>
		</details>
	{/if}
</fieldset>
