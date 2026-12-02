<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import type { Prefs } from '#lib/types.ts';
	import Icon from './Icon.svelte';

	const prefs = $derived(app.profile!.prefs);
	const OPTIONS: [number, string][] = [
		[1, '1 minute'],
		[5, '5 minutes'],
		[15, '15 minutes'],
		[30, '30 minutes'],
		[60, '1 hour'],
		[0, 'Never']
	];

	const set = (patch: Partial<Prefs>) => app.updatePrefs({ ...prefs, ...patch });
</script>

<section class="mb-5" data-testid="lock-settings">
	<div class="label">Automatic lock</div>
	<div class="flex flex-col gap-2">
		<label class="flex items-center gap-3 rounded-lg bg-bg-0 p-3 text-sm">
			<Icon name="clock" size={17} class="text-secure" />
			<span class="min-w-0 flex-1">
				<span class="block font-semibold">Lock when idle</span>
				<span class="block text-xs text-faint">After this long with no keyboard or mouse input in Umbra. Never during a call.</span>
			</span>
			<select
				class="input w-36 py-1.5 text-sm"
				value={prefs.autoLockMinutes}
				onchange={(e) => set({ autoLockMinutes: Number(e.currentTarget.value) })}
				aria-label="Lock when idle"
			>
				{#each OPTIONS as [v, t] (v)}<option value={v}>{t}</option>{/each}
				{#if !OPTIONS.some(([v]) => v === prefs.autoLockMinutes)}<option value={prefs.autoLockMinutes}>{prefs.autoLockMinutes} minutes</option>{/if}
			</select>
		</label>
		<label class="flex cursor-pointer items-center gap-3 rounded-lg bg-bg-0 p-3 text-sm">
			<Icon name="monitor" size={17} class="text-secure" />
			<span class="min-w-0 flex-1">
				<span class="block font-semibold">Lock with the computer</span>
				<span class="block text-xs text-faint">Lock Umbra when you lock your session or the computer sleeps.</span>
			</span>
			<input type="checkbox" class="size-4 accent-[#8b7cf6]" checked={prefs.lockWithSystem} onchange={(e) => set({ lockWithSystem: e.currentTarget.checked })} />
		</label>
	</div>
	<p class="mt-2 text-xs text-faint">
		Locking closes the encrypted store and disconnects from relays. If "Stay signed in" is enrolled, one click reopens it without the passphrase.
	</p>
</section>
