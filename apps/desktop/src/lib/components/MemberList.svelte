<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { inkColor } from '#lib/util.ts';
	import type { Member, Role } from '#lib/types.ts';
	import Avatar from './Avatar.svelte';
	import Icon from './Icon.svelte';
	import { contextmenu } from '#lib/menu.svelte.ts';
	import { memberMenu } from '#lib/menus.ts';

	const c = $derived(app.community);

	// Members go under their highest role that is shown separately ("hoisted"),
	// everyone else under "Members", as in Discord.
	const groups = $derived.by(() => {
		if (!c) return [];
		const roles = new Map(c.roles.map((r) => [r.id, r]));
		const g = new Map<string, { role: Role | null; members: Member[] }>();
		for (const m of c.members) {
			const r = m.hoist ? (roles.get(m.hoist) ?? null) : null;
			const k = r?.id ?? '_';
			if (!g.has(k)) g.set(k, { role: r, members: [] });
			g.get(k)!.members.push(m);
		}
		return [...g.values()]
			.sort((a, b) => (b.role?.position ?? -1) - (a.role?.position ?? -1))
			.map((x) => ({ ...x, members: x.members.sort((a, b) => a.name.localeCompare(b.name)) }));
	});
	const now = $derived(Date.now());
</script>

<aside class="w-60 shrink-0 overflow-y-auto border-l border-line px-2 py-2" aria-label="Members">
	{#each groups as g (g.role?.id ?? '_')}
		<h3 class="eyebrow flex items-baseline gap-1.5 px-2 pt-3 pb-1">
			{#if g.role?.icon}<span>{g.role.icon}</span>{/if}{g.role?.name ?? 'Members'} — <span class="font-normal">{g.members.length}</span>
		</h3>
		{#each g.members as m (m.id)}
			<button class="flex w-full items-center gap-2.5 rounded-lg px-2 py-1.5 text-left hover:bg-bg-3/70" onclick={() => (app.modal = { kind: 'member', member: m.id })} use:contextmenu={() => memberMenu(m.id)}>
				<Avatar id={m.id} name={m.name} size={32} color={m.color} />
				<div class="min-w-0 flex-1">
					<div class="flex items-center gap-1 text-sm font-medium" style:color={inkColor(m.color)}>
						<span class="truncate">{m.name}</span>
						{#if m.icon}<span class="shrink-0 text-xs">{m.icon}</span>{/if}
						{#if m.owner}<span title="Community owner" class="shrink-0"><Icon name="crown" size={13} class="text-warn" /></span>{/if}
						{#if m.id === c?.myId}<span class="shrink-0 text-xs font-normal text-faint">(you)</span>{/if}
					</div>
					{#if app.isBlocked(m.id)}
						<div class="text-[0.7rem] text-faint">blocked</div>
					{:else if m.timeoutUntil > now}
						<div class="text-[0.7rem] text-warn">timed out</div>
					{:else if m.nick}
						<div class="truncate text-[0.7rem] text-faint">{m.displayName}</div>
					{/if}
				</div>
			</button>
		{/each}
	{/each}
</aside>
