<script lang="ts">
	import { hopHint, RELAY_OFF_WARNING, ZERO_HOPS_WARNING } from '#lib/hops.ts';

	// `overTor`: the hops ride on Tor (the Tor + hops route), so no node runs
	// here and 0 hops still leaves Tor in between.
	let { hops = $bindable(), relayForOthers = $bindable(), overTor = false }: { hops: number; relayForOthers: boolean; overTor?: boolean } = $props();
</script>

<fieldset data-testid="hop-choice">
	<legend class="label">Hops through other members</legend>
	<div class="flex items-center gap-3">
		<input type="range" min="0" max="10" step="1" class="flex-1 accent-accent" bind:value={hops} aria-label="Hops" />
		<span class="w-14 text-right font-mono text-sm">{hops === 0 ? 'Off' : hops}</span>
	</div>
	<p class="mt-1 text-xs {hops === 0 && !overTor ? 'text-danger' : 'text-faint'}">{hops === 0 ? (overTor ? 'Off. Tor alone carries your connections.' : ZERO_HOPS_WARNING) : hopHint(hops)}</p>
	{#if hops > 0}
		<p class="mt-1 text-xs text-faint">Umbra stays offline until at least {hops} other member{hops === 1 ? ' is' : 's are'} relaying. You can change this later in Settings.</p>
	{/if}
	{#if !overTor}
	<label class="mt-3 flex cursor-pointer items-start gap-2 text-sm">
		<input type="checkbox" class="mt-0.5 size-4 accent-accent" bind:checked={relayForOthers} />
		<span>
			Relay for others
			<span class="block text-xs {relayForOthers ? 'text-faint' : 'text-warn'}">
				{relayForOthers ? 'Carry other members’ connections on this device. You cannot read them. Relays see this device’s IP address as a relaying member.' : RELAY_OFF_WARNING}
			</span>
		</span>
	</label>
	{/if}
</fieldset>
