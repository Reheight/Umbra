<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import Icon from './Icon.svelte';

	const tone = { info: 'border-line text-secure', warn: 'border-warn text-warn', error: 'border-danger text-danger' };
</script>

<div class="pointer-events-none fixed right-4 bottom-4 z-[60] flex w-80 flex-col gap-2">
	{#each app.toasts as t (t.id)}
		<div class="pop pointer-events-auto flex items-start gap-2 rounded-lg border bg-bg-3 px-3 py-2.5 text-sm shadow-xl shadow-black/40 {tone[t.level]}" role="status">
			<span class="mt-0.5"><Icon name={t.level === 'info' ? 'info' : 'alert'} size={16} /></span>
			<span class="flex-1 break-words text-text">{t.text}</span>
			<button class="mt-0.5 text-faint hover:text-text" onclick={() => (app.toasts = app.toasts.filter((x) => x.id !== t.id))} aria-label="Dismiss">
				<Icon name="x" size={14} />
			</button>
		</div>
	{/each}
</div>
