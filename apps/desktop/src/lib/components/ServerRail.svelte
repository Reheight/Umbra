<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { avatarColor, initials } from '#lib/util.ts';
	import Icon from './Icon.svelte';
	import Logo from './Logo.svelte';
	import { contextmenu } from '#lib/menu.svelte.ts';
	import { communityMenu } from '#lib/menus.ts';

	const dmUnread = $derived(
		app.dms.reduce((n, d) => n + app.unreadFor(d.id), 0) + app.list.dmRequests.length + app.dms.filter((d) => d.friend === 'incoming').length
	);
	const inDms = $derived(app.friendsOpen || (app.conv?.isDm ?? false));

	function openDms() {
		app.openFriends();
	}

	function cancelJoin(id: string, name: string) {
		app.confirm(
			`Stop joining ${name}?`,
			'Your request is withdrawn on this device. To try again you need an invite, the same one or a new one.',
			async () => {
				const done = await app.try(() => app.call('cancel_join', { pending: id }).then(() => true), 'Join cancelled');
				if (done) app.list.pending = app.list.pending.filter((p) => p.id !== id);
			}
		);
	}
</script>

<nav class="flex w-[72px] shrink-0 flex-col items-center gap-2 overflow-y-auto py-3" aria-label="Communities">
	<button class="group relative" onclick={openDms} title="Friends and direct messages">
		<span class="absolute top-1/2 -left-3 w-1 -translate-y-1/2 rounded-r-full bg-accent transition-all {inDms ? 'h-10' : 'h-0 group-hover:h-5'}"></span>
		<div class="grid size-12 place-items-center overflow-hidden rounded-[14px] transition {inDms ? 'bg-bg-4' : 'bg-bg-3 group-hover:bg-bg-4'}">
			<Logo size={30} />
		</div>
		{#if dmUnread}
			<span class="absolute -right-1 -bottom-1 grid h-[22px] min-w-[22px] place-items-center rounded-full border-[3px] border-bg-0 bg-danger px-1.5 text-[0.7rem] leading-none font-bold tabular-nums text-white">{dmUnread > 99 ? '99+' : dmUnread}</span>
		{/if}
	</button>
	<div class="h-px w-7 bg-line"></div>

	{#each app.communities as c (c.id)}
		{@const active = c.id === app.activeConv}
		{@const unread = app.unreadFor(c.id)}
		{@const pings = c.muted || app.isMuted(c.id) ? 0 : app.mentionsFor(c.id)}
		{@const quiet = c.muted || app.isMuted(c.id)}
		<button class="group relative" onclick={() => app.openConv(c.id)} use:contextmenu={() => communityMenu(c)} title={quiet ? `${c.name} (muted)` : c.name}>
			<span
				class="absolute top-1/2 -left-3 w-1 -translate-y-1/2 rounded-r-full bg-accent transition-all {active ? 'h-10' : unread ? 'h-2 group-hover:h-5' : 'h-0 group-hover:h-5'}"
			></span>
			<div
				class="grid size-12 place-items-center text-[0.95rem] rounded-[14px] font-semibold transition {active ? '' : 'group-hover:bg-bg-4!'} {c.status ===
				'removed'
					? 'opacity-40 grayscale'
					: ''}"
				style="background:{active ? avatarColor(c.id) : 'var(--color-bg-3)'};color:{active ? 'var(--color-ink)' : 'var(--color-text)'}"
			>
				{initials(c.name)}
			</div>
			{#if pings}
				<span class="absolute -right-1 -bottom-1 grid h-[22px] min-w-[22px] place-items-center rounded-full border-[3px] border-bg-0 bg-danger px-1.5 text-[0.7rem] leading-none font-bold tabular-nums text-white" title="Mentions">
					{pings > 99 ? '99+' : pings}
				</span>
			{:else if quiet}
				<span class="absolute -right-1 -bottom-1 grid size-5 place-items-center rounded-full border-2 border-bg-0 bg-bg-3 text-faint" title="Muted"><Icon name="belloff" size={11} /></span>
			{/if}
		</button>
	{/each}

	{#each app.list.pending as p (p.id)}
		<button
			class="group relative"
			title={p.waitUntil
				? `${p.nameHint} still counts you in, and your seat there was in use lately. You are let back in once it has been quiet for a day; asked again ${new Date(p.waitUntil).toLocaleString()}. Click to cancel.`
				: `Joining ${p.nameHint}… waiting for a member to admit you. Click to cancel.`}
			aria-label="Cancel joining {p.nameHint}"
			data-testid="pending-join"
			onclick={() => cancelJoin(p.id, p.nameHint)}
		>
			<div class="grid size-12 animate-pulse place-items-center rounded-[14px] border-2 border-dashed border-bg-4 text-sm text-muted group-hover:animate-none group-hover:border-danger/60">{initials(p.nameHint)}</div>
			<span class="absolute -top-1 -right-1 hidden size-5 place-items-center rounded-full border-2 border-bg-0 bg-danger text-white group-hover:grid group-focus-visible:grid"><Icon name="x" size={11} /></span>
		</button>
	{/each}

	<button class="group grid size-12 place-items-center rounded-[14px] border border-dashed border-bg-4 text-muted transition hover:border-accent hover:text-accent" onclick={() => (app.modal = 'create')} title="Create a community">
		<Icon name="plus" size={22} />
	</button>
	<button class="group grid size-12 place-items-center rounded-[14px] border border-dashed border-bg-4 text-muted transition hover:border-accent hover:text-accent" onclick={() => (app.modal = 'join')} title="Join with an invite link">
		<Icon name="link" size={20} />
	</button>
</nav>
