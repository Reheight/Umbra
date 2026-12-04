<script lang="ts">
	import type { Snippet } from 'svelte';
	import Icon from './Icon.svelte';

	let {
		title,
		subtitle = '',
		width = 460,
		onclose,
		children,
		footer
	}: { title: string; subtitle?: string; width?: number; onclose: () => void; children: Snippet; footer?: Snippet } = $props();

	function key(e: KeyboardEvent) {
		if (e.key === 'Escape') onclose();
	}
</script>

<svelte:window onkeydown={key} />

<div
	class="safe-pad fixed inset-0 z-50 grid place-items-center bg-black/60 p-4 backdrop-blur-[2px] max-md:px-2"
	role="presentation"
	onmousedown={(e) => e.target === e.currentTarget && onclose()}
>
	<div
		class="pop card flex max-h-[min(88dvh,calc(100dvh-var(--titlebar,0px)-2rem))] w-full flex-col overflow-hidden shadow-2xl shadow-black/30"
		style="max-width:{width}px"
		role="dialog"
		aria-modal="true"
		aria-label={title}
	>
		<header class="flex items-start gap-3 px-5 pt-5 pb-3 max-md:px-4">
			<div class="min-w-0 flex-1">
				<h2 class="text-lg font-bold">{title}</h2>
				{#if subtitle}<p class="mt-0.5 text-sm text-muted">{subtitle}</p>{/if}
			</div>
			<button class="icon-btn -mt-1 -mr-2" onclick={onclose} aria-label="Close"><Icon name="x" /></button>
		</header>
		<div class="min-h-0 flex-1 overflow-y-auto px-5 pb-5 max-md:px-4">
			{@render children()}
		</div>
		{#if footer}
			<footer class="flex justify-end gap-2 border-t border-line bg-bg-1 px-5 py-3">
				{@render footer()}
			</footer>
		{/if}
	</div>
</div>
