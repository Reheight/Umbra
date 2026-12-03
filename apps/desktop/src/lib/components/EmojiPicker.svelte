<script lang="ts">
	import { EMOJI, frequentEmoji, useEmoji } from '#lib/emoji.ts';
	import { app } from '#lib/state.svelte.ts';
	import { emojis, parseToken, tokenOf } from '#lib/cemoji.svelte.ts';
	import Emo from './Emo.svelte';

	interface Group {
		name: string;
		icon?: string | null;
		/** [emoji or custom token, search words]. */
		items: [string, string][];
	}

	let { onpick, onclose, class: cls = '' }: { onpick: (e: string) => void; onclose: () => void; class?: string } = $props();

	let q = $state('');
	let el: HTMLDivElement;
	let search: HTMLInputElement;
	// After the click that opened us has finished (it would take focus back).
	$effect(() => {
		const t = setTimeout(() => search?.focus(), 0);
		return () => clearTimeout(t);
	});
	// Custom emojis: the open community's first, then your other communities'.
	const packs = $derived<Group[]>(
		emojis.usable(app.activeConv).map((p) => ({ name: p.name, icon: p.icon, items: p.emojis.map((e) => [tokenOf(e), e.name.toLowerCase()] as [string, string]) }))
	);
	// A custom emoji you can no longer use (you left, it was deleted) drops out.
	const usable = $derived(new Set(packs.flatMap((g) => g.items.map(([t]) => t))));
	const frequent = frequentEmoji(24);
	const groups = $derived.by((): Group[] => {
		const s = q.trim().toLowerCase().replace(/^:|:$/g, '');
		if (!s) {
			const freq = frequent.filter((e) => !parseToken(e) || usable.has(e)).slice(0, 16);
			return [...(freq.length ? [{ name: 'Frequently used', items: freq.map((e) => [e, ''] as [string, string]) }] : []), ...packs, ...EMOJI];
		}
		const custom = packs.flatMap((g) => g.items).filter(([t, name], i, all) => name.includes(s) && all.findIndex(([x]) => x === t) === i);
		const hits = EMOJI.flatMap((g) => g.items).filter(([, words]) => words.split(' ').some((w) => w.startsWith(s)));
		return [{ name: custom.length + hits.length ? 'Results' : 'Nothing found', items: [...custom, ...hits] }];
	});
	const label = (e: string, words: string) => {
		const t = parseToken(e);
		return t ? `:${t.name}:` : words.split(' ')[0] || e;
	};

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
		{#each groups as g, i (i)}
			<div class="sticky top-0 z-10 flex items-center gap-1.5 bg-bg-1 py-1 text-[0.68rem] font-bold tracking-wide text-faint uppercase">
				{#if g.icon}<img src={g.icon} alt="" class="size-4 rounded" />{/if}<span class="truncate">{g.name}</span>
			</div>
			<div class="grid grid-cols-8 gap-0.5">
				{#each g.items as [e, words] (e)}
					<button class="grid size-8 place-items-center rounded text-xl hover:bg-bg-4" title={label(e, words)} onclick={(ev) => pick(e, ev)}><Emo {e} class="size-7" /></button>
				{/each}
			</div>
		{/each}
	</div>
	<div class="border-t border-line px-3 py-1 text-[0.65rem] text-faint">Shift+click to pick several</div>
</div>
