<script lang="ts">
	import { tick } from 'svelte';
	import { clean, type MenuItem } from '#lib/menu.svelte.ts';
	import Icon from './Icon.svelte';
	import Self from './MenuPanel.svelte';

	let {
		items,
		x,
		y,
		/** The left edge of the parent panel, to open to the left when there is no room. */
		flipX = null,
		onclose,
		onback = null
	}: {
		items: (MenuItem | '-')[];
		x: number;
		y: number;
		flipX?: number | null;
		onclose: () => void;
		onback?: (() => void) | null;
	} = $props();

	let el: HTMLDivElement;
	let left = $state(0);
	let top = $state(0);
	let active = $state(-1);
	let sub = $state<{ i: number; x: number; y: number; flip: number } | null>(null);
	let hoverTimer: ReturnType<typeof setTimeout> | undefined;

	const real = $derived(items.map((it, i) => ({ it, i })).filter((x): x is { it: MenuItem; i: number } => x.it !== '-' && !x.it.disabled));

	// Keep the panel inside the window.
	$effect(() => {
		void items;
		left = x;
		top = y;
		tick().then(() => {
			if (!el) return;
			const r = el.getBoundingClientRect();
			const W = window.innerWidth;
			const H = window.innerHeight;
			if (left + r.width > W - 4) left = flipX !== null ? Math.max(4, flipX - r.width + 4) : Math.max(4, W - r.width - 4);
			if (top + r.height > H - 4) top = Math.max(4, H - r.height - 4);
			el.focus({ preventScroll: true });
		});
	});

	function openSub(i: number, row: HTMLElement | null) {
		const it = items[i];
		if (!row || it === '-' || !it.items) {
			sub = null;
			return;
		}
		const r = row.getBoundingClientRect();
		sub = { i, x: r.right - 2, y: r.top - 5, flip: r.left - 2 };
	}

	function choose(i: number, e: MouseEvent | KeyboardEvent) {
		const it = items[i];
		if (it === '-' || it.disabled) return;
		if (it.items) {
			openSub(i, el.querySelector<HTMLElement>(`[data-i="${i}"]`));
			return;
		}
		onclose();
		it.run?.(e);
	}

	function move(d: number) {
		if (!real.length) return;
		const pos = real.findIndex((r) => r.i === active);
		active = real[(pos + d + real.length) % real.length].i;
	}

	function key(e: KeyboardEvent) {
		if (sub) return; // the submenu has focus
		const k = e.key;
		if (k === 'ArrowDown' || k === 'ArrowUp') {
			e.preventDefault();
			move(k === 'ArrowDown' ? 1 : -1);
		} else if (k === 'Home' || k === 'End') {
			e.preventDefault();
			active = (k === 'Home' ? real[0] : real[real.length - 1])?.i ?? -1;
		} else if (k === 'Enter' || k === ' ') {
			e.preventDefault();
			if (active >= 0) choose(active, e);
		} else if (k === 'ArrowRight') {
			e.preventDefault();
			const it = items[active];
			if (active >= 0 && it !== '-' && it?.items) openSub(active, el.querySelector<HTMLElement>(`[data-i="${active}"]`));
		} else if (k === 'ArrowLeft') {
			e.preventDefault();
			onback?.();
		} else if (k === 'Escape') {
			e.preventDefault();
			e.stopPropagation();
			if (onback) onback();
			else onclose();
		} else if (k === 'Tab') {
			e.preventDefault();
			onclose();
		} else if (k.length === 1 && /\S/.test(k)) {
			// Type-ahead: the next item starting with that letter.
			const from = real.findIndex((r) => r.i === active);
			const order = [...real.slice(from + 1), ...real.slice(0, from + 1)];
			const hit = order.find((r) => r.it.label.toLowerCase().startsWith(k.toLowerCase()));
			if (hit) active = hit.i;
		}
	}

	function hover(i: number, row: HTMLElement) {
		active = i;
		clearTimeout(hoverTimer);
		const it = items[i];
		if (it !== '-' && it.items && !it.disabled) hoverTimer = setTimeout(() => openSub(i, row), 120);
		else hoverTimer = setTimeout(() => (sub = null), 200);
	}
</script>

<div
	bind:this={el}
	class="pop fixed z-[70] min-w-52 max-w-80 rounded-lg border border-line bg-bg-0 p-1.5 text-sm shadow-xl shadow-black/50 outline-none"
	style="left:{left}px;top:{top}px"
	role="menu"
	tabindex="-1"
	onkeydown={key}
	oncontextmenu={(e) => e.preventDefault()}
>
	{#each items as it, i (i)}
		{#if it === '-'}
			<div class="mx-1 my-1 h-px bg-line" role="separator"></div>
		{:else}
			<button
				data-i={i}
				role={it.checked !== undefined ? 'menuitemcheckbox' : 'menuitem'}
				aria-checked={it.checked}
				aria-haspopup={it.items ? 'menu' : undefined}
				aria-expanded={it.items ? sub?.i === i : undefined}
				disabled={it.disabled}
				tabindex="-1"
				class="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left disabled:opacity-40 {active === i
					? it.danger
						? 'bg-danger text-white'
						: 'bg-accent text-on-accent'
					: it.danger
						? 'text-danger'
						: ''}"
				onmouseenter={(e) => hover(i, e.currentTarget)}
				onclick={(e) => choose(i, e)}
			>
				{#if it.checked !== undefined}
					<span class="grid size-4 shrink-0 place-items-center rounded border {it.checked ? 'border-current bg-current/20' : 'border-current/40'}">
						{#if it.checked}<Icon name="check" size={11} stroke={3} />{/if}
					</span>
				{:else if it.icon}
					<Icon name={it.icon} size={15} class="shrink-0 opacity-80" />
				{/if}
				<span class="min-w-0 flex-1 truncate">{it.label}</span>
				{#if it.hint}<span class="shrink-0 text-xs opacity-60">{it.hint}</span>{/if}
				{#if it.items}<Icon name="chevron" size={13} class="shrink-0 -rotate-90 opacity-70" />{/if}
			</button>
		{/if}
	{/each}
</div>

{#if sub}
	{@const parent = items[sub.i]}
	{#if parent !== '-' && parent.items}
		<Self
			items={clean(parent.items)}
			x={sub.x}
			y={sub.y}
			flipX={sub.flip}
			{onclose}
			onback={() => {
				sub = null;
				el?.focus({ preventScroll: true });
			}}
		/>
	{/if}
{/if}
