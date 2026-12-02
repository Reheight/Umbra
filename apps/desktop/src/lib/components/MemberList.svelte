<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { hexColor } from '#lib/util.ts';
	import type { Member, Role } from '#lib/types.ts';
	import Avatar from './Avatar.svelte';

	const c = $derived(app.community);

	// Group members under their highest "hoisted" role (any role with a colour
	// other than @everyone), like a typical community chat.
	const groups = $derived.by(() => {
		if (!c) return [];
		const roles = new Map(c.roles.map((r) => [r.id, r]));
		const top = (m: Member): Role | null =>
			m.roles
				.map((id) => roles.get(id))
				.filter((r): r is Role => !!r)
				.sort((a, b) => b.position - a.position)[0] ?? null;
		const g = new Map<string, { role: Role | null; members: Member[] }>();
		for (const m of c.members) {
			const r = top(m);
			const k = r?.id ?? '_';
			if (!g.has(k)) g.set(k, { role: r, members: [] });
			g.get(k)!.members.push(m);
		}
		return [...g.values()]
			.sort((a, b) => (b.role?.position ?? -1) - (a.role?.position ?? -1))
			.map((x) => ({ ...x, members: x.members.sort((a, b) => a.name.localeCompare(b.name)) }));
	});
</script>

<aside class="w-60 shrink-0 overflow-y-auto bg-bg-1 px-2 py-4" aria-label="Members">
	{#each groups as g (g.role?.id ?? '_')}
		<h3 class="px-2 pt-3 pb-1 text-[0.7rem] font-bold tracking-wider text-faint uppercase">{g.role?.name ?? 'Members'} — {g.members.length}</h3>
		{#each g.members as m (m.id)}
			{@const color = hexColor(m.color ?? g.role?.color)}
			<button class="flex w-full items-center gap-2.5 rounded-md px-2 py-1.5 text-left hover:bg-bg-2" onclick={() => (app.modal = { kind: 'member', member: m.id })}>
				<Avatar id={m.id} name={m.name} size={32} color={m.color} />
				<div class="min-w-0 flex-1">
					<div class="truncate text-sm font-medium" style:color={color}>{m.name}{m.id === c?.myId ? ' (you)' : ''}</div>
					{#if m.timeoutUntil > Date.now()}
						<div class="text-[0.7rem] text-warn">timed out</div>
					{:else if m.id === c?.founder}
						<div class="text-[0.7rem] text-faint">founder</div>
					{/if}
				</div>
			</button>
		{/each}
	{/each}
</aside>
