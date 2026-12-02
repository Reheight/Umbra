<script lang="ts">
	// Virtualized message list with variable row heights.
	//  - Heights are measured with one shared ResizeObserver and cached by key.
	//  - Offsets are prefix sums; the visible window is found by binary search.
	//  - Sticks to the bottom while the user is at the bottom; otherwise keeps
	//    the first visible row anchored when rows above change (older pages
	//    loading, images resizing, edits).
	import { onDestroy, tick } from 'svelte';
	import type { Message } from '#lib/types.ts';
	import { fmtDay, sameDay } from '#lib/util.ts';
	import { app } from '#lib/state.svelte.ts';
	import MessageRow from './MessageRow.svelte';
	import Icon from './Icon.svelte';

	let {
		messages,
		loading,
		loadedAll,
		onLoadOlder,
		header
	}: { messages: Message[]; loading: boolean; loadedAll: boolean; onLoadOlder: () => void; header?: import('svelte').Snippet } = $props();

	type Row =
		| { key: string; kind: 'day'; ts: number }
		| { key: string; kind: 'new' }
		| { key: string; kind: 'msg'; msg: Message; grouped: boolean; parent: Message | null };

	const GROUP_MS = 7 * 60 * 1000;
	const OVERSCAN = 800;
	const HEADER_KEY = '__header';

	const byId = $derived(new Map(messages.map((m) => [m.id, m])));
	const chKey = $derived(app.activeConv && app.activeChannel ? `${app.activeConv}:${app.activeChannel}` : '');
	/** First unread message when the channel was opened. */
	const newSince = $derived(chKey ? (app.newSince[chKey] ?? null) : null);
	const newMsg = $derived(newSince ? byId.get(newSince) : undefined);

	const rows = $derived.by(() => {
		const out: Row[] = [{ key: HEADER_KEY, kind: 'day', ts: -1 }];
		let prev: Message | null = null;
		for (const m of messages) {
			if (!prev || !sameDay(prev.ts, m.ts)) out.push({ key: 'd' + m.ts + m.id, kind: 'day', ts: m.ts });
			const isNew = m.id === newSince && !!prev;
			if (isNew) out.push({ key: 'new', kind: 'new' });
			const grouped =
				!isNew &&
				!!prev &&
				prev.author === m.author && m.ts - prev.ts < GROUP_MS && sameDay(prev.ts, m.ts) && !m.replyTo && !prev.retracted && !m.retracted;
			out.push({ key: m.id, kind: 'msg', msg: m, grouped, parent: m.replyTo ? (byId.get(m.replyTo) ?? null) : null });
			prev = m;
		}
		return out;
	});

	const heights = new Map<string, number>();
	let version = $state(0);
	let viewport: HTMLDivElement;
	let scrollTop = $state(0);
	let viewH = $state(600);
	let atBottom = $state(true);
	let anchor: { key: string; delta: number } | null = null;
	/** Last scrollTop we set ourselves; its scroll event must not move the anchor. */
	let lastSet = -1;

	// Running averages of measured heights by row shape, so unmeasured rows
	// are estimated from real data and the layout barely shifts once they
	// render.
	const avg = { full: { n: 0, sum: 0 }, grouped: { n: 0, sum: 0 } };
	const shapeOf = new Map<string, 'full' | 'grouped' | null>();

	function estimate(r: Row): number {
		if (r.kind === 'day') return r.ts < 0 ? (header ? 140 : 0) : 44;
		if (r.kind === 'new') return 24;
		const a = r.grouped ? avg.grouped : avg.full;
		let h = a.n >= 8 ? a.sum / a.n : r.grouped ? 24 : 48;
		if (r.parent || r.msg.replyTo) h += 22;
		if (r.msg.attachments.length) h += 60;
		if (r.msg.reactions.length) h += 30;
		h += Math.floor(r.msg.text.length / 110) * 20;
		return h;
	}

	const layout = $derived.by(() => {
		void version;
		const offsets = new Float64Array(rows.length + 1);
		for (let i = 0; i < rows.length; i++) offsets[i + 1] = offsets[i] + (heights.get(rows[i].key) ?? estimate(rows[i]));
		const index = new Map<string, number>();
		rows.forEach((r, i) => index.set(r.key, i));
		return { offsets, total: offsets[rows.length], index };
	});

	function find(y: number): number {
		const o = layout.offsets;
		let lo = 0,
			hi = rows.length - 1;
		while (lo < hi) {
			const mid = (lo + hi + 1) >> 1;
			if (o[mid] <= y) lo = mid;
			else hi = mid - 1;
		}
		return lo;
	}

	const range = $derived.by(() => {
		if (!rows.length) return [0, 0] as const;
		const start = find(Math.max(0, scrollTop - OVERSCAN));
		const end = Math.min(rows.length, find(scrollTop + viewH + OVERSCAN) + 1);
		return [start, end] as const;
	});
	const visible = $derived(rows.slice(range[0], range[1]).map((r, i) => ({ r, top: layout.offsets[range[0] + i] })));

	// ---- measurement ----
	let pending = false;
	const ro = new ResizeObserver((entries) => {
		let changed = false;
		for (const e of entries) {
			const el = e.target as HTMLElement;
			const key = el.dataset.key!;
			const h = Math.ceil(e.borderBoxSize?.[0]?.blockSize ?? el.offsetHeight);
			if (h > 0 && heights.get(key) !== h) {
				const shape = shapeOf.get(key);
				if (shape && !heights.has(key)) {
					avg[shape].n++;
					avg[shape].sum += h;
				}
				heights.set(key, h);
				changed = true;
			}
		}
		if (changed && !pending) {
			pending = true;
			requestAnimationFrame(() => {
				pending = false;
				version++;
			});
		}
	});
	onDestroy(() => ro.disconnect());

	function measure(node: HTMLElement, row: Row) {
		if (row.kind === 'msg' && !row.parent && !row.msg.replyTo && !row.msg.attachments.length && !row.msg.reactions.length && row.msg.text.length < 110)
			shapeOf.set(row.key, row.grouped ? 'grouped' : 'full');
		ro.observe(node);
		return { destroy: () => ro.unobserve(node) };
	}

	// ---- scrolling ----
	function captureAnchor() {
		// Never anchor to the history header (row 0): it stays at the top when
		// older pages are prepended, so anchoring to it would jump the view.
		const i = Math.max(1, find(scrollTop));
		const r = rows[i];
		if (r) anchor = { key: r.key, delta: scrollTop - layout.offsets[i] };
	}

	function onScroll() {
		// A scroll event can still be queued when the list is torn down (switching conversations).
		if (!viewport) return;
		scrollTop = viewport.scrollTop;
		viewH = viewport.clientHeight;
		atBottom = viewport.scrollHeight - scrollTop - viewH < 48;
		if (Math.abs(scrollTop - lastSet) > 1) captureAnchor();
		lastSet = -1;
		if (scrollTop < 600 && !loading && !loadedAll) onLoadOlder();
	}

	function setScroll(y: number) {
		const max = Math.max(0, layout.total - viewport.clientHeight);
		const t = Math.max(0, Math.min(max, y));
		if (Math.abs(viewport.scrollTop - t) < 1) return;
		viewport.scrollTop = t;
		scrollTop = viewport.scrollTop;
		lastSet = scrollTop;
	}

	// Re-pin after any layout change.
	$effect(() => {
		const total = layout.total;
		void rows;
		tick().then(() => {
			if (!viewport) return;
			viewH = viewport.clientHeight;
			if (atBottom) setScroll(total);
			else if (anchor) {
				const i = layout.index.get(anchor.key);
				if (i !== undefined) setScroll(layout.offsets[i] + anchor.delta);
			}
			// Short channels: page in more until the viewport is filled.
			if (layout.total < viewH && !loading && !loadedAll) onLoadOlder();
		});
	});

	// Opening a channel with unread messages: start at the first one, unless they all fit.
	let placed = false;
	$effect(() => {
		if (placed || !newSince) return;
		const i = layout.index.get('new');
		if (i === undefined || !viewport) return;
		placed = true;
		tick().then(() => {
			if (layout.total - layout.offsets[i] < viewH) return;
			atBottom = false;
			setScroll(layout.offsets[i] - 80);
			captureAnchor();
		});
	});
	/** The divider is above the viewport: offer a bar to jump back to it. */
	const dividerAbove = $derived.by(() => {
		const i = layout.index.get('new');
		return i !== undefined && layout.offsets[i + 1] < scrollTop;
	});

	function jumpToNew() {
		const i = layout.index.get('new');
		if (i === undefined) return;
		atBottom = false;
		setScroll(layout.offsets[i] - 80);
		captureAnchor();
	}

	// Jump to a highlighted message (from search or a reply preview).
	$effect(() => {
		const id = app.highlight;
		if (!id) return;
		const i = layout.index.get(id);
		if (i === undefined) return;
		atBottom = false;
		tick().then(() => {
			setScroll(layout.offsets[i] - viewH / 3);
			captureAnchor();
		});
	});

	export function toBottom() {
		atBottom = true;
		setScroll(layout.total);
	}

	function resize() {
		if (viewport) viewH = viewport.clientHeight;
	}
</script>

<svelte:window onresize={resize} />

<div class="relative min-h-0 flex-1">
	<div bind:this={viewport} class="absolute inset-0 overflow-x-hidden overflow-y-auto [overflow-anchor:none]" onscroll={onScroll}>
		<div class="relative w-full" style="height:{layout.total}px">
			{#each visible as { r, top } (r.key)}
				<div data-key={r.key} use:measure={r} class="absolute inset-x-0" style="transform:translateY({top}px)">
					{#if r.kind === 'day'}
						{#if r.ts < 0}
							{#if loadedAll && header}
								{@render header()}
							{:else if loading}
								<div class="flex h-10 items-center justify-center gap-2 text-xs text-faint">
									<span class="size-3 animate-spin rounded-full border-2 border-faint border-t-transparent"></span> Loading history…
								</div>
							{/if}
						{:else}
							<div class="flex items-center gap-3 px-4 pt-5 pb-1.5">
								<div class="h-px flex-1 bg-line"></div>
								<span class="text-[0.7rem] font-semibold text-faint">{fmtDay(r.ts)}</span>
								<div class="h-px flex-1 bg-line"></div>
							</div>
						{/if}
					{:else if r.kind === 'new'}
						<div class="relative mx-4 mt-3 flex items-center" role="separator" aria-label="New messages">
							<div class="h-px flex-1 bg-danger/70"></div>
							<span class="rounded-l rounded-r-sm bg-danger px-1.5 text-[0.62rem] leading-4 font-bold tracking-wide text-white uppercase">New</span>
						</div>
					{:else}
						<MessageRow msg={r.msg} grouped={r.grouped} parent={r.parent} />
					{/if}
				</div>
			{/each}
		</div>
		<div class="h-2"></div>
	</div>

	{#if newMsg && dividerAbove}
		<div class="pop absolute inset-x-4 top-2 z-10 flex items-center gap-2 rounded-lg bg-accent px-3 py-1 text-xs font-semibold text-on-accent shadow-lg shadow-black/25">
			<button class="flex-1 text-left" onclick={jumpToNew}>New messages since {new Date(newMsg.ts).toLocaleString([], { hour: 'numeric', minute: '2-digit', month: 'short', day: 'numeric' })}</button>
			<button class="flex items-center gap-1 hover:underline" onclick={() => app.activeConv && app.activeChannel && app.markRead(app.activeConv, app.activeChannel)}>
				Mark as read <Icon name="check" size={13} />
			</button>
		</div>
	{/if}

	{#if !atBottom}
		<button class="pop absolute right-5 bottom-3 flex items-center gap-1.5 rounded-full bg-accent px-3 py-1.5 text-xs font-semibold text-on-accent shadow-lg shadow-black/25" onclick={toBottom}>
			<Icon name="arrowdown" size={14} /> Jump to present
		</button>
	{/if}
</div>
