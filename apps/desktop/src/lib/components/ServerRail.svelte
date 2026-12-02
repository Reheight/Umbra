<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { avatarColor, initials } from '#lib/util.ts';
	import Icon from './Icon.svelte';
	import logo from '#lib/assets/favicon.svg';

	const dmUnread = $derived(app.dms.reduce((n, d) => n + app.unreadFor(d.id), 0) + app.list.dmRequests.length);
	const inDms = $derived(app.conv?.isDm ?? false);

	function openDms() {
		const d = app.dms[0];
		if (d) app.openConv(d.id);
		else app.modal = 'dm';
	}
</script>

<nav class="flex w-[72px] shrink-0 flex-col items-center gap-2 overflow-y-auto bg-bg-0 py-3" aria-label="Communities">
	<button class="group relative" onclick={openDms} title="Direct messages">
		<span class="absolute top-1/2 -left-3 w-1 -translate-y-1/2 rounded-r-full bg-text transition-all {inDms ? 'h-10' : 'h-0 group-hover:h-5'}"></span>
		<div class="grid size-12 place-items-center overflow-hidden bg-bg-2 transition-all {inDms ? 'rounded-2xl' : 'rounded-3xl group-hover:rounded-2xl'}">
			<img src={logo} alt="" class="size-8" />
		</div>
		{#if dmUnread}
			<span class="absolute -right-1 -bottom-1 grid h-5 min-w-5 place-items-center rounded-full border-4 border-bg-0 bg-danger px-1 text-[0.65rem] font-bold text-white">{dmUnread}</span>
		{/if}
	</button>
	<div class="h-0.5 w-8 rounded bg-line"></div>

	{#each app.communities as c (c.id)}
		{@const active = c.id === app.activeConv}
		{@const unread = app.unreadFor(c.id)}
		{@const pings = c.muted ? 0 : app.mentionsFor(c.id)}
		<button class="group relative" onclick={() => app.openConv(c.id)} title={c.muted ? `${c.name} (muted)` : c.name}>
			<span
				class="absolute top-1/2 -left-3 w-1 -translate-y-1/2 rounded-r-full bg-text transition-all {active ? 'h-10' : unread ? 'h-2 group-hover:h-5' : 'h-0 group-hover:h-5'}"
			></span>
			<div
				class="grid size-12 place-items-center text-[0.95rem] font-semibold transition-all {active ? 'rounded-2xl' : 'rounded-3xl group-hover:rounded-2xl'} {c.status ===
				'removed'
					? 'opacity-40 grayscale'
					: ''}"
				style="background:{active ? avatarColor(c.id) : 'var(--color-bg-2)'};color:{active ? '#0b0c12' : 'var(--color-text)'}"
			>
				{initials(c.name)}
			</div>
			{#if pings}
				<span class="absolute -right-1 -bottom-1 grid h-5 min-w-5 place-items-center rounded-full border-4 border-bg-0 bg-danger px-1 text-[0.65rem] font-bold text-white" title="Mentions">
					{pings > 99 ? '99+' : pings}
				</span>
			{:else if c.muted}
				<span class="absolute -right-1 -bottom-1 grid size-5 place-items-center rounded-full border-2 border-bg-0 bg-bg-3 text-faint" title="Muted"><Icon name="belloff" size={11} /></span>
			{/if}
		</button>
	{/each}

	{#each app.list.pending as p (p.id)}
		<div class="relative" title="Joining {p.nameHint}… waiting for a member to admit you">
			<div class="grid size-12 animate-pulse place-items-center rounded-3xl border-2 border-dashed border-bg-4 text-sm text-muted">{initials(p.nameHint)}</div>
		</div>
	{/each}

	<button class="group grid size-12 place-items-center rounded-3xl bg-bg-2 text-secure transition-all hover:rounded-2xl hover:bg-secure hover:text-bg-0" onclick={() => (app.modal = 'create')} title="Create a community">
		<Icon name="plus" size={22} />
	</button>
	<button class="group grid size-12 place-items-center rounded-3xl bg-bg-2 text-secure transition-all hover:rounded-2xl hover:bg-secure hover:text-bg-0" onclick={() => (app.modal = 'join')} title="Join with an invite link">
		<Icon name="link" size={20} />
	</button>
</nav>
