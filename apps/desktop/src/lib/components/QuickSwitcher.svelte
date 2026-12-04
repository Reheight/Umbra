<script lang="ts">
	import { onMount } from 'svelte';
	import { app } from '#lib/state.svelte.ts';
	import { look } from '#lib/theme.svelte.ts';
	import type { Community } from '#lib/types.ts';
	import Icon from './Icon.svelte';

	type Item = { key: string; icon: string; label: string; hint: string; run: () => unknown };

	let query = $state('');
	let cursor = $state(0);
	let listEl = $state<HTMLElement>();
	let inputEl = $state<HTMLInputElement>();
	// Channels of communities other than the open one, fetched when the switcher opens.
	let others = $state<Community[]>([]);

	const close = () => (app.switcher = false);

	onMount(() => {
		// Take focus from wherever it was (usually the composer) and give it back on close.
		const before = document.activeElement as HTMLElement | null;
		inputEl?.focus();
		loadOthers();
		return () => {
			if (before?.isConnected && !app.modal) before.focus();
		};
	});

	async function loadOthers() {
		const ids = app.communities.filter((c) => c.id !== app.activeConv && c.status !== 'removed').map((c) => c.id);
		const got = await Promise.all(ids.map((conv) => app.call<Community>('community', { conv }).catch(() => null)));
		others = got.filter((c): c is Community => c !== null);
	}

	function channelItems(c: Community, current: boolean): Item[] {
		return c.channels
			.filter((ch) => ch.kind !== 'voice')
			.sort((a, b) => a.position - b.position)
			.map((ch) => ({
				key: `ch:${c.id}:${ch.id}`,
				icon: ch.kind === 'announcement' ? 'megaphone' : 'hash',
				label: ch.name,
				hint: c.name,
				run: async () => {
					if (!current) await app.openConv(c.id);
					await app.openChannel(ch.id);
					app.showMain();
				}
			}));
	}

	const items = $derived.by<Item[]>(() => {
		const out: Item[] = [];
		const cur = app.community && !app.community.isDm ? app.community : null;
		if (cur) {
			out.push(...channelItems(cur, true));
			out.push({ key: `srv:${cur.id}`, icon: 'settings', label: 'Community settings', hint: cur.name, run: () => (app.modal = { kind: 'server' }) });
		}
		for (const c of others) out.push(...channelItems(c, false));
		for (const c of app.communities) out.push({ key: `c:${c.id}`, icon: 'users', label: c.name, hint: 'Community', run: () => app.openConv(c.id) });
		for (const d of app.dms) out.push({ key: `d:${d.id}`, icon: 'message', label: d.name, hint: 'Direct message', run: () => (app.openConv(d.id), app.showMain()) });
		out.push(
			{ key: 'a:settings', icon: 'settings', label: 'Open settings', hint: 'Ctrl ,', run: () => (app.modal = 'settings') },
			{ key: 'a:theme', icon: 'monitor', label: `Switch to ${look.resolved === 'dark' ? 'light' : 'dark'} theme`, hint: 'Action', run: () => look.setTheme(look.resolved === 'dark' ? 'light' : 'dark') },
			{ key: 'a:create', icon: 'plus', label: 'Create a community', hint: 'Action', run: () => (app.modal = 'create') },
			{ key: 'a:join', icon: 'link', label: 'Join with an invite link', hint: 'Action', run: () => (app.modal = 'join') },
			{ key: 'a:dm', icon: 'message', label: 'Message someone', hint: 'Action', run: () => (app.modal = 'dm') },
			{ key: 'a:lock', icon: 'lock', label: 'Lock Umbra', hint: 'Ctrl L', run: () => app.lock() }
		);
		return out;
	});

	/** Every typed word must appear in the label or its hint; label hits at the start rank first. */
	const shown = $derived.by(() => {
		const words = query.toLowerCase().split(/\s+/).filter(Boolean);
		if (!words.length) return items.slice(0, 50);
		const scored: [number, Item][] = [];
		for (const it of items) {
			const label = it.label.toLowerCase();
			const hay = `${label} ${it.hint.toLowerCase()}`;
			if (!words.every((w) => hay.includes(w))) continue;
			scored.push([label.startsWith(words[0]) ? 0 : label.includes(words[0]) ? 1 : 2, it]);
		}
		return scored
			.sort((a, b) => a[0] - b[0])
			.map(([, it]) => it)
			.slice(0, 50);
	});

	$effect(() => {
		void query;
		cursor = 0;
	});

	async function pick(it: Item | undefined) {
		if (!it) return;
		close();
		await it.run();
	}

	function key(e: KeyboardEvent) {
		if (e.key === 'Escape') {
			e.preventDefault();
			e.stopPropagation();
			close();
		} else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
			e.preventDefault();
			const n = shown.length;
			if (!n) return;
			cursor = (cursor + (e.key === 'ArrowDown' ? 1 : -1) + n) % n;
			listEl?.querySelector(`[data-i="${cursor}"]`)?.scrollIntoView({ block: 'nearest' });
		} else if (e.key === 'Enter') {
			e.preventDefault();
			pick(shown[cursor]);
		}
	}
</script>

<div class="fixed inset-0 z-[55] flex items-start justify-center bg-black/50 p-4 pt-[14vh] backdrop-blur-[2px] max-md:px-2 max-md:pt-[max(1rem,env(safe-area-inset-top))]" role="presentation" onmousedown={(e) => e.target === e.currentTarget && close()}>
	<div class="pop card flex max-h-[60vh] w-full max-w-xl flex-col overflow-hidden shadow-2xl shadow-black/30" role="dialog" aria-modal="true" aria-label="Quick switcher" data-testid="quick-switcher">
		<div class="flex items-center gap-2.5 border-b border-line px-4">
			<Icon name="search" size={18} class="shrink-0 text-faint" />
			<input
				bind:this={inputEl}
				class="h-12 min-w-0 flex-1 bg-transparent text-[1.02rem] outline-none placeholder:text-faint"
				placeholder="Jump to a channel, community or action"
				bind:value={query}
				onkeydown={key}
				role="combobox"
				aria-expanded="true"
				aria-controls="qs-list"
				aria-activedescendant={shown[cursor] ? `qs-${cursor}` : undefined}
			/>
			<span class="kbd">Esc</span>
		</div>
		<div bind:this={listEl} id="qs-list" role="listbox" class="min-h-0 flex-1 overflow-y-auto p-1.5">
			{#each shown as it, i (it.key)}
				<button
					id="qs-{i}"
					data-i={i}
					role="option"
					aria-selected={i === cursor}
					class="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left {i === cursor ? 'bg-bg-3 text-text' : 'text-muted'}"
					onmousemove={() => (cursor = i)}
					onclick={() => pick(it)}
				>
					<Icon name={it.icon} size={17} class="shrink-0 opacity-70" />
					<span class="min-w-0 flex-1 truncate">{it.label}</span>
					<span class="shrink-0 text-xs text-faint">{it.hint}</span>
				</button>
			{:else}
				<p class="px-3 py-8 text-center text-sm text-faint">Nothing matches “{query}”.</p>
			{/each}
		</div>
		<footer class="flex items-center gap-3 border-t border-line bg-bg-1 px-4 py-2 text-xs text-faint">
			<span><span class="kbd">↑</span> <span class="kbd">↓</span> to move</span>
			<span><span class="kbd">Enter</span> to open</span>
			<div class="flex-1"></div>
			<span>Alt + ↑ ↓ steps through channels</span>
		</footer>
	</div>
</div>
