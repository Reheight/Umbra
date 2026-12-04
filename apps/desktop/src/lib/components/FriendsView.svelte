<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { copy, shortFp } from '#lib/util.ts';
	import Icon from './Icon.svelte';
	import Avatar from './Avatar.svelte';
	import Logo from './Logo.svelte';
	import { contextmenu } from '#lib/menu.svelte.ts';
	import { dmMenu } from '#lib/menus.ts';
	import type { ConvSummary, DmRequest } from '#lib/types.ts';

	let query = $state('');
	let card = $state('');
	let busy = $state(false);

	const tab = $derived(app.friendTab === 'online' ? 'all' : app.friendTab);
	const shown = $derived(app.friends.filter((f) => f.name.toLowerCase().includes(query.trim().toLowerCase())));
	const incomingReqs = $derived(app.list.dmRequests.filter((r) => r.friend));
	const incomingDms = $derived(app.dms.filter((d) => d.friend === 'incoming' && d.status === 'active'));
	const outgoing = $derived(app.dms.filter((d) => d.friend === 'outgoing' && d.status === 'active'));
	const pendingCount = $derived(incomingReqs.length + incomingDms.length + outgoing.length);
	/** A new profile: no friends, DMs or communities yet. */
	const fresh = $derived(app.list.convs.length === 0 && app.list.pending.length === 0);
	const START = [
		['create', 'plus', 'Create a community', 'Your own roles and channels.'],
		['join', 'link', 'Join a community', 'Paste an invite link someone gave you.'],
		['dm', 'message', 'Message someone', 'Start a private conversation from a contact card.']
	] as const;
	const copyCard = () => copy(app.profile?.card ?? '').then(() => app.toast('info', 'Contact card copied'));

	async function accept(r: DmRequest) {
		const dm = await app.try(() => app.call<string>('accept_dm', { request: r.id }));
		await app.refreshList();
		if (dm) app.toast('info', `You and ${r.fromName} will be friends once the DM connects`);
	}

	async function ignore(r: DmRequest) {
		await app.try(() => app.call('decline_dm', { request: r.id }));
		await app.refreshList();
	}

	async function send() {
		busy = true;
		try {
			const dm = await app.try(() => app.call<string>('add_friend', { card: card.trim() }));
			if (dm) {
				card = '';
				await app.refreshList();
				app.openFriends('pending');
				app.toast('info', 'Friend request sent');
			}
		} finally {
			busy = false;
		}
	}

	function message(d: ConvSummary) {
		app.openConv(d.id);
		app.showMain();
	}
</script>

{#snippet row(d: ConvSummary, sub: string)}
	<div
		class="group flex items-center gap-3 rounded-lg border-t border-line px-2 py-2.5 hover:bg-bg-3/60"
		role="listitem"
		use:contextmenu={() => dmMenu(d)}
	>
		<button class="flex min-w-0 flex-1 items-center gap-3 text-left" onclick={() => message(d)}>
			<Avatar id={d.peer ?? d.id} name={d.name} size={34} />
			<div class="min-w-0">
				<div class="truncate font-semibold">{d.name}</div>
				<div class="truncate text-xs text-muted">{sub}</div>
			</div>
		</button>
		{@render actions(d)}
	</div>
{/snippet}

{#snippet actions(d: ConvSummary)}
	<div class="flex gap-1.5">
		{#if d.friend === 'friends'}
			<button class="grid size-9 place-items-center rounded-full bg-bg-3 text-muted hover:text-text" title="Message" aria-label="Message {d.name}" onclick={() => message(d)}><Icon name="message" size={17} /></button>
		{:else if d.friend === 'incoming'}
			<button class="grid size-9 place-items-center rounded-full bg-bg-3 text-muted hover:text-secure" title="Accept" aria-label="Accept {d.name}" onclick={() => app.setFriend(d.id, true)}><Icon name="check" size={17} /></button>
			<button class="grid size-9 place-items-center rounded-full bg-bg-3 text-muted hover:text-danger" title="Decline" aria-label="Decline {d.name}" onclick={() => app.setFriend(d.id, false)}><Icon name="x" size={17} /></button>
		{:else if d.friend === 'outgoing'}
			<button class="grid size-9 place-items-center rounded-full bg-bg-3 text-muted hover:text-danger" title="Cancel request" aria-label="Cancel request to {d.name}" onclick={() => app.setFriend(d.id, false)}><Icon name="x" size={17} /></button>
		{/if}
		<button
			class="grid size-9 place-items-center rounded-full bg-bg-3 text-muted hover:text-text"
			title="More"
			aria-label="More for {d.name}"
			onclick={(e) => {
				e.stopPropagation();
				e.currentTarget.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, clientX: e.clientX, clientY: e.clientY }));
			}}><Icon name="more" size={17} /></button
		>
	</div>
{/snippet}

<section class="flex min-w-0 flex-1 flex-col bg-bg-2">
	<header class="bar gap-1 overflow-x-auto max-md:px-2">
		<button class="icon-btn shrink-0 md:hidden" aria-label="Back to conversations" title="Back" onclick={() => app.showNav()} data-testid="mobile-back">
			<Icon name="chevron" size={18} class="rotate-90" />
		</button>
		<Icon name="users" size={20} class="shrink-0 text-faint max-md:hidden" />
		<h2 class="mr-3 font-semibold tracking-tight max-md:mr-1">Friends</h2>
		<div class="mr-2 h-5 w-px shrink-0 bg-line max-md:hidden"></div>
		{#each [['all', 'All'], ['pending', 'Pending']] as [id, label] (id)}
			<button
				class="flex shrink-0 items-center gap-1.5 rounded-md px-2.5 py-1 text-sm font-medium {tab === id ? 'bg-bg-4 text-text' : 'text-muted hover:bg-bg-3 hover:text-text'}"
				onclick={() => (app.friendTab = id as 'all' | 'pending')}
			>
				{label}
				{#if id === 'pending' && incomingReqs.length + incomingDms.length}
					<span class="grid h-4 min-w-4 place-items-center rounded-full bg-danger px-1 text-[0.65rem] font-bold text-white">{incomingReqs.length + incomingDms.length}</span>
				{/if}
			</button>
		{/each}
		<button
			class="ml-1 shrink-0 rounded-md px-2.5 py-1 text-sm font-medium whitespace-nowrap {tab === 'add' ? 'text-secure' : 'bg-secure/90 text-bg-0 hover:bg-secure'}"
			onclick={() => (app.friendTab = 'add')}>Add friend</button
		>
	</header>

	<div class="min-h-0 flex-1 overflow-y-auto px-6 py-4 max-md:px-3" role="list">
		{#if tab === 'all' && fresh}
			<div class="mx-auto max-w-xl py-4 text-center" data-testid="welcome">
				<div class="mx-auto mb-4 grid size-16 place-items-center rounded-[20px] bg-bg-3"><Logo size={40} /></div>
				<h1 class="text-2xl font-semibold tracking-tight">Welcome to Umbra</h1>
				<p class="mx-auto mt-2 max-w-md text-muted">There is no directory. Communities are found only through invite links, and people only through contact cards.</p>
				<div class="mt-6 grid gap-3 text-left sm:grid-cols-3">
					{#each START as [m, icon, t, d] (m)}
						<button class="flex flex-col items-start rounded-xl border border-line p-4 text-left transition hover:border-accent hover:bg-accent/5" onclick={() => (app.modal = m)}>
							<Icon name={icon} size={20} class="text-accent" />
							<div class="mt-2 font-semibold">{t}</div>
							<div class="mt-0.5 text-xs text-muted">{d}</div>
						</button>
					{/each}
				</div>
				<div class="mt-3 flex items-center gap-3 rounded-xl border border-line bg-bg-1 p-4 text-left">
					<Icon name="userplus" size={20} class="shrink-0 text-accent" />
					<div class="min-w-0 flex-1">
						<div class="font-semibold">Your contact card</div>
						<div class="text-xs text-muted">Give it to someone so they can send you a friend or message request.</div>
					</div>
					<button class="btn shrink-0" onclick={copyCard}><Icon name="copy" size={15} /> Copy</button>
				</div>
				<button class="mt-3 text-sm text-accent-2 hover:underline" onclick={() => (app.friendTab = 'add')}>Have someone's card? Add a friend</button>
			</div>
		{:else if tab === 'all'}
			<input class="input mb-4" placeholder="Search" bind:value={query} aria-label="Search friends" />
			<div class="eyebrow mb-2">All friends · {app.friends.length}</div>
			{#each shown as d (d.id)}
				{@render row(d, d.muted ? 'Muted' : 'Friend')}
			{:else}
				<div class="mt-10 text-center text-muted">
					<Icon name="users" size={40} class="mx-auto text-faint" />
					<p class="mt-3">{app.friends.length ? 'Nobody matches that.' : 'No friends yet.'}</p>
					{#if !app.friends.length}
						<p class="mt-1 text-sm text-faint">Right-click or long-press someone in a community and choose <b>Add friend</b>, or paste a contact card under Add friend.</p>
					{/if}
				</div>
			{/each}
		{:else if tab === 'pending'}
			<div class="eyebrow mb-2">Pending · {pendingCount}</div>
			{#each incomingReqs as r (r.id)}
				<div class="flex items-center gap-3 border-t border-line px-2 py-2.5">
					<Avatar id={r.fingerprint} name={r.fromName} size={34} />
					<div class="min-w-0 flex-1">
						<div class="truncate font-semibold">{r.fromName} <span class="ml-1 font-mono text-[0.7rem] font-normal text-faint">{shortFp(r.fingerprint)}</span></div>
						<div class="truncate text-xs text-muted">Incoming friend request{r.via ? ` · from ${r.via}` : ''}</div>
					</div>
					<button class="grid size-9 place-items-center rounded-full bg-bg-3 text-muted hover:text-secure" title="Accept" aria-label="Accept {r.fromName}" onclick={() => accept(r)}><Icon name="check" size={17} /></button>
					<button class="grid size-9 place-items-center rounded-full bg-bg-3 text-muted hover:text-danger" title="Ignore" aria-label="Ignore {r.fromName}" onclick={() => ignore(r)}><Icon name="x" size={17} /></button>
				</div>
			{/each}
			{#each incomingDms as d (d.id)}
				{@render row(d, 'Wants to be friends')}
			{/each}
			{#each outgoing as d (d.id)}
				{@render row(d, d.peer ? 'Outgoing friend request' : 'Outgoing friend request · waiting for them to accept')}
			{/each}
			{#if !pendingCount}
				<p class="mt-10 text-center text-muted">No pending friend requests.</p>
			{/if}
		{:else}
			<h3 class="text-base font-semibold">Add friend</h3>
			<p class="mt-1 max-w-xl text-sm text-muted">
				Paste their contact card. To befriend someone you share a community with, right-click or long-press their name there and choose <b>Add friend</b>. Either way, only they can read the request.
			</p>
			<div class="mt-4 flex max-w-xl gap-2 max-md:flex-col">
				<input
					class="input flex-1 font-mono text-xs"
					placeholder="umbra-card:…"
					bind:value={card}
					aria-label="Contact card"
					onkeydown={(e) => e.key === 'Enter' && card.trim().startsWith('umbra-card:') && send()}
				/>
				<button class="btn btn-primary" disabled={!card.trim().startsWith('umbra-card:') || busy} onclick={send}>Send friend request</button>
			</div>
			<div class="mt-6 max-w-xl rounded-xl border border-line bg-bg-1 p-3 text-sm">
				<div class="flex items-center justify-between">
					<span class="font-semibold">Your contact card</span>
					<button class="text-accent-2 hover:underline" onclick={copyCard}>Copy</button>
				</div>
				<p class="mt-1 text-xs text-faint">Anyone with it can send you message and friend requests. It shows your profile name and safety number.</p>
			</div>
		{/if}
	</div>
</section>
