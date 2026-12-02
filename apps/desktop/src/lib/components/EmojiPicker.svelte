<script lang="ts">
	import { EMOJI, frequentEmoji, useEmoji } from '#lib/emoji.ts';

	let { onpick, onclose, class: cls = '' }: { onpick: (e: string) => void; onclose: () => void; class?: string } = $props();

	let q = $state('');
	let el: HTMLDivElement;
	let search: HTMLInputElement;
	// After the click that opened us has finished (it would take focus back).
	$effect(() => {
		const t = setTimeout(() => search?.focus(), 0);
		return () => clearTimeout(t);
	});
	const frequent = frequentEmoji(16);
	const groups = $derived.by(() => {
		const s = q.trim().toLowerCase();
		if (!s) return [...(frequent.length ? [{ name: 'Frequently used', items: frequent.map((e) => [e, ''] as [string, string]) }] : []), ...EMOJI];
		const hits = EMOJI.flatMap((g) => g.items).filter(([, words]) => words.split(' ').some((w) => w.startsWith(s)));
		return [{ name: hits.length ? 'Results' : 'Nothing found', items: hits }];
	});

	function pick(e: string, ev: MouseEvent | KeyboardEvent) {
		useEmoji(e);
		onpick(e);
		// Shift keeps the picker open for several picks.
		if (!ev.shiftKey) onclose();
	}

	function outside(e: MouseEvent) {
		if (el && !el.contains(e.target as Node)) onclose();
	}
</script>

<svelte:window onmousedown={outside} />

<div
	bind:this={el}
	class="pop z-40 flex h-80 w-80 flex-col rounded-xl border border-line bg-bg-1 shadow-xl shadow-black/40 {cls}"
	role="dialog"
	aria-label="Emoji"
	tabindex="-1"
	onkeydown={(e) => {
		if (e.key === 'Escape') {
			e.stopPropagation();
			onclose();
		}
	}}
>
	<div class="p-2">
		<input
			bind:this={search}
			class="input h-8 text-sm"
			placeholder="Find an emoji"
			bind:value={q}
			onkeydown={(e) => {
				const first = groups[0]?.items[0]?.[0];
				if (e.key === 'Enter' && first) {
					e.preventDefault();
					pick(first, e);
				}
			}}
		/>
	</div>
	<div class="min-h-0 flex-1 overflow-y-auto px-2 pb-2">
		{#each groups as g (g.name)}
			<div class="sticky top-0 bg-bg-1 py-1 text-[0.68rem] font-bold tracking-wide text-faint uppercase">{g.name}</div>
			<div class="grid grid-cols-8 gap-0.5">
				{#each g.items as [e, words] (e)}
					<button class="grid size-8 place-items-center rounded text-xl hover:bg-bg-4" title={words.split(' ')[0] || e} onclick={(ev) => pick(e, ev)}>{e}</button>
				{/each}
			</div>
		{/each}
	</div>
	<div class="border-t border-line px-3 py-1 text-[0.65rem] text-faint">Shift+click to pick several</div>
</div>
