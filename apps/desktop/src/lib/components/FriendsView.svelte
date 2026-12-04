<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { copy, shortFp } from '#lib/util.ts';
	import Icon from './Icon.svelte';
	import Avatar from './Avatar.svelte';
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
	<header class="bar gap-1">
		<Icon name="users" size={20} class="text-faint" />
		<h2 class="mr-3 font-semibold tracking-tight">Friends</h2>
		<div class="mr-2 h-5 w-px bg-line"></div>
		{#each [['all', 'All'], ['pending', 'Pending']] as [id, label] (id)}
			<button
				class="flex items-center gap-1.5 rounded-md px-2.5 py-1 text-sm font-medium {tab === id ? 'bg-bg-4 text-text' : 'text-muted hover:bg-bg-3 hover:text-text'}"
				onclick={() => (app.friendTab = id as 'all' | 'pending')}
			>
				{label}
				{#if id === 'pending' && incomingReqs.length + incomingDms.length}
					<span class="grid h-4 min-w-4 place-items-center rounded-full bg-danger px-1 text-[0.65rem] font-bold text-white">{incomingReqs.length + incomingDms.length}</span>
				{/if}
			</button>
		{/each}
		<button
			class="ml-1 rounded-md px-2.5 py-1 text-sm font-medium {tab === 'add' ? 'text-secure' : 'bg-secure/90 text-bg-0 hover:bg-secure'}"
			onclick={() => (app.friendTab = 'add')}>Add friend</button
		>
	</header>

	<div class="min-h-0 flex-1 overflow-y-auto px-6 py-4" role="list">
		{#if tab === 'all'}
			<input class="input mb-4" placeholder="Search" bind:value={query} aria-label="Search friends" />
			<div class="eyebrow mb-2">All friends · {app.friends.length}</div>
			{#each shown as d (d.id)}
				{@render row(d, d.muted ? 'Muted' : 'Friend')}
			{:else}
				<div class="mt-10 text-center text-muted">
					<Icon name="users" size={40} class="mx-auto text-faint" />
					<p class="mt-3">{app.friends.length ? 'Nobody matches that.' : 'No friends yet.'}</p>
					{#if !app.friends.length}
						<p class="mt-1 text-sm text-faint">Right-click someone in a community and choose <b>Add friend</b>, or paste a contact card under Add friend.</p>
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
				Paste their contact card. To befriend someone you share a community with, right-click their name there and choose <b>Add friend</b>. Either way, only they can read the request.
			</p>
			<div class="mt-4 flex max-w-xl gap-2">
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
					<button class="text-accent-2 hover:underline" onclick={() => copy(app.profile?.card ?? '').then(() => app.toast('info', 'Contact card copied'))}>Copy</button>
				</div>
				<p class="mt-1 text-xs text-faint">Anyone with it can send you message and friend requests. It shows your profile name and safety number.</p>
			</div>
		{/if}
	</div>
</section>
