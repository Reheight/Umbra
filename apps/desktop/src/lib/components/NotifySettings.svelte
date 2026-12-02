<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import type { NotifyMode, NotifyOn, Prefs } from '#lib/types.ts';
	import Icon from './Icon.svelte';

	const prefs = $derived(app.profile!.prefs);
	const set = (patch: Partial<Prefs>) => app.updatePrefs({ ...prefs, ...patch });

	const MODES: [NotifyMode, string, string][] = [
		['off', 'Off', 'No desktop notifications. Unread markers still show inside Umbra.'],
		['private', 'Private', 'Says only that something arrived. No names, places or text, so nothing leaks on a lock screen.'],
		['full', 'Full', 'Shows who wrote, where, and the start of the message.']
	];
	const WHEN: [NotifyOn, string, string][] = [
		['mentions', 'Mentions and direct messages', '@you, replies to you, @everyone from community managers, and private conversations.'],
		['all', 'Every message', 'Anything new in a conversation that is not muted.']
	];
	const muted = $derived(app.list.convs.filter((c) => c.muted));
</script>

<div data-testid="notify-settings">
	<fieldset class="mb-5">
		<legend class="label">Desktop notifications</legend>
		<div class="flex flex-col gap-2">
			{#each MODES as [v, t, d] (v)}
				<label class="cursor-pointer rounded-lg border p-3 text-sm transition {prefs.notifications === v ? 'border-accent bg-accent/10' : 'border-line hover:border-bg-4'}">
					<input type="radio" class="sr-only" name="notify-mode" checked={prefs.notifications === v} onchange={() => set({ notifications: v })} />
					<div class="font-semibold">{t}</div>
					<div class="text-xs text-muted">{d}</div>
				</label>
			{/each}
		</div>
	</fieldset>

	<fieldset class="mb-5" disabled={prefs.notifications === 'off'}>
		<legend class="label">Notify me about</legend>
		<div class="flex flex-col gap-2 {prefs.notifications === 'off' ? 'opacity-50' : ''}">
			{#each WHEN as [v, t, d] (v)}
				<label class="cursor-pointer rounded-lg border p-3 text-sm transition {prefs.notifyOn === v ? 'border-accent bg-accent/10' : 'border-line hover:border-bg-4'}">
					<input type="radio" class="sr-only" name="notify-on" checked={prefs.notifyOn === v} onchange={() => set({ notifyOn: v })} />
					<div class="font-semibold">{t}</div>
					<div class="text-xs text-muted">{d}</div>
				</label>
			{/each}
		</div>
	</fieldset>

	<div class="label">Muted conversations</div>
	{#each muted as c (c.id)}
		<div class="mb-1.5 flex items-center gap-3 rounded-lg bg-bg-0 p-2.5 text-sm">
			<Icon name="belloff" size={16} class="text-faint" />
			<span class="min-w-0 flex-1 truncate">{c.name}</span>
			<button class="btn btn-ghost py-1 text-xs" onclick={() => app.setMuted(c.id, false)}>Unmute</button>
		</div>
	{:else}
		<p class="text-sm text-faint">None. Mute a community from the menu under its name.</p>
	{/each}
	<p class="mt-4 text-xs text-faint">
		The taskbar shows a dot and a count for mentions and direct messages, never their content. Notifications are created on this device only; no push service is involved.
	</p>
</div>
