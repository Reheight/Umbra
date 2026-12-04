<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { fmtStamp } from '#lib/util.ts';
	import Icon from './Icon.svelte';
	import MessageList from './MessageList.svelte';
	import Composer from './Composer.svelte';
	import MemberList from './MemberList.svelte';
	import Avatar from './Avatar.svelte';
	import { P, hasPerm } from '#lib/types.ts';
	import { contextmenu } from '#lib/menu.svelte.ts';
	import { channelMenu, dmMenu, memberMenu } from '#lib/menus.ts';

	let query = $state('');
	let timer: ReturnType<typeof setTimeout>;
	const ch = $derived(app.channel);
	const log = $derived(app.log);
	const isDm = $derived(app.conv?.isDm ?? false);

	function search() {
		clearTimeout(timer);
		timer = setTimeout(() => app.search(query), 250);
	}

	$effect(() => {
		void app.activeConv;
		query = '';
		searchOpen = false;
		membersSheet = false;
	});

	// Phones: search sits behind an icon, and the member list is a sheet
	// over the chat instead of a column beside it.
	let searchOpen = $state(false);
	let membersSheet = $state(false);
	let searchInput = $state<HTMLInputElement>();
	const phone = () => matchMedia('(max-width: 767px)').matches;
	function closeSearch() {
		query = '';
		searchOpen = false;
		app.searchResults = null;
	}

	let pinBox = $state<HTMLDivElement>();
	const canPin = $derived(hasPerm(ch?.myPerms ?? 0, P.MANAGE_MESSAGES));
	function togglePins() {
		if (app.pins) app.pins = null;
		else app.loadPins();
	}
	function outside(e: MouseEvent) {
		if (app.pins && pinBox && !pinBox.contains(e.target as Node)) app.pins = null;
	}
</script>

<svelte:window onmousedown={outside} />

<section class="flex min-w-0 flex-1 flex-col bg-bg-2">
	<header class="bar relative max-md:gap-1 max-md:px-2">
		<button class="icon-btn shrink-0 md:hidden" aria-label="Back to conversations" title="Back" onclick={() => app.showNav()} data-testid="mobile-back">
			<Icon name="chevron" size={18} class="rotate-90" />
		</button>
		{#if isDm}
			<Avatar id={app.activeConv ?? ''} name={app.conv?.name ?? ''} size={24} />
			<h2 class="min-w-0 truncate font-semibold tracking-tight" use:contextmenu={() => (app.conv ? dmMenu(app.conv) : [])}>{app.conv?.name}</h2>
			{#if app.conv?.friend === 'friends'}<span class="chip text-secure"><Icon name="usercheck" size={13} /> Friend</span>{/if}
		{:else if ch}
			<Icon name={ch.kind === 'announcement' ? 'megaphone' : 'hash'} size={20} class="text-faint" />
			<h2 class="min-w-0 truncate font-semibold tracking-tight" use:contextmenu={() => channelMenu(ch)}>{ch.name}</h2>
			{#if ch.topic}
				<div class="mx-2 h-5 w-px bg-line max-md:hidden"></div>
				<p class="truncate text-sm text-muted max-md:hidden" title={ch.topic}>{ch.topic}</p>
			{/if}
		{/if}
		<div class="flex-1"></div>
		<span class="chip hidden text-secure lg:inline-flex" title="Messages are encrypted to MLS epoch {app.community?.epoch} with a post-quantum hybrid ciphersuite">
			<Icon name="shieldcheck" size={13} /> PQ · epoch {app.community?.epoch ?? '–'}
		</span>
		{#if isDm && app.conv}
			{@const c = app.conv}
			{#if c.status === 'active' && c.friend !== 'friends'}
				<button class="btn py-1 text-xs" onclick={() => app.setFriend(c.id, c.friend !== 'outgoing')} data-testid="dm-friend">
					<Icon name={c.friend === 'outgoing' ? 'userminus' : 'userplus'} size={14} />
					<span class="max-md:hidden">{c.friend === 'incoming' ? 'Accept friend request' : c.friend === 'outgoing' ? 'Cancel friend request' : 'Add friend'}</span>
				</button>
				{#if c.friend === 'incoming'}
					<button class="btn py-1 text-xs" onclick={() => app.setFriend(c.id, false)} data-testid="dm-friend-decline">
						<Icon name="userminus" size={14} /> <span class="max-md:hidden">Decline</span>
					</button>
				{/if}
			{/if}
			<button class="icon-btn" title={c.muted ? 'Unmute notifications' : 'Mute notifications'} aria-label={c.muted ? 'Unmute notifications' : 'Mute notifications'} aria-pressed={c.muted} onclick={() => app.setMuted(c.id, !c.muted)} data-testid="dm-mute">
				<Icon name={c.muted ? 'belloff' : 'bell'} size={19} class={c.muted ? 'text-warn' : ''} />
			</button>
		{/if}
		{#if !isDm && ch}
			<div class="relative" bind:this={pinBox}>
				<button class="icon-btn {app.pins ? 'on' : ''}" title="Pinned messages" aria-expanded={!!app.pins} onclick={togglePins} data-testid="pins-button">
					<Icon name="pin" size={19} />
				</button>
				{#if app.pins}
					<div class="pop absolute top-10 right-0 z-30 flex max-h-[70vh] w-96 flex-col max-md:fixed max-md:inset-x-2 max-md:top-14 max-md:w-auto rounded-xl border border-line bg-bg-1 shadow-xl shadow-black/40" role="dialog" aria-label="Pinned messages">
						<header class="flex items-center gap-2 border-b border-line px-4 py-3">
							<Icon name="pin" size={16} class="text-accent" />
							<h3 class="flex-1 text-sm font-semibold">Pinned in #{ch.name}</h3>
							<button class="icon-btn size-7" aria-label="Close" onclick={() => (app.pins = null)}><Icon name="x" size={15} /></button>
						</header>
						<div class="min-h-0 flex-1 overflow-y-auto p-2">
							{#each app.pins as m (m.id)}
								<div class="group mb-1.5 rounded-lg bg-bg-2 p-2.5">
									<div class="flex items-baseline gap-2 text-xs">
										<span class="font-semibold" use:contextmenu={() => memberMenu(m.author)}>{m.authorName}</span>
										<span class="flex-1 text-faint">{fmtStamp(m.ts)}</span>
										<button
											class="text-accent-2 opacity-0 group-hover:opacity-100 hover:underline"
											onclick={() => {
												app.pins = null;
												app.jumpTo(m);
											}}>Jump</button
										>
										{#if canPin}
											<button
												class="self-center text-faint opacity-0 group-hover:opacity-100 hover:text-danger"
												title="Unpin"
												onclick={async () => {
													await app.act({ type: 'unpin', channel: m.channel, message: m.id }, 'Message unpinned');
													app.loadPins();
												}}><Icon name="x" size={13} /></button
											>
										{/if}
									</div>
									<p class="mt-0.5 line-clamp-4 text-sm break-words text-muted">{m.text || 'Attachment'}</p>
								</div>
							{:else}
								<div class="p-6 text-center">
									<Icon name="pin" size={28} class="mx-auto mb-2 text-faint" />
									<p class="text-sm text-muted">Nothing is pinned here yet.</p>
									{#if canPin}<p class="mt-1 text-xs text-faint">Right-click or long-press a message and choose Pin message.</p>{/if}
								</div>
							{/each}
						</div>
					</div>
				{/if}
			</div>
		{/if}
		{#if !isDm}
			<button
				class="icon-btn {app.showMembers ? 'on' : ''}"
				title="Member list"
				onclick={() => (phone() ? (membersSheet = true) : (app.showMembers = !app.showMembers))}
				data-testid="members-button"><Icon name="users" size={19} /></button
			>
		{/if}
		<button
			class="icon-btn md:hidden"
			title="Search"
			aria-label="Search"
			onclick={() => {
				searchOpen = true;
				queueMicrotask(() => searchInput?.focus());
			}}><Icon name="search" size={19} /></button
		>
		<div class="relative {searchOpen ? 'max-md:absolute max-md:inset-x-2 max-md:top-1/2 max-md:z-20 max-md:flex max-md:-translate-y-1/2 max-md:items-center max-md:gap-1 max-md:bg-bg-2' : 'max-md:hidden'}">
			<input
				bind:this={searchInput}
				class="h-8 w-40 rounded-lg border border-line bg-bg-1 pr-7 pl-2.5 text-sm transition-all outline-none placeholder:text-faint focus:w-60 max-md:h-10 max-md:w-auto! max-md:flex-1"
				placeholder="Search"
				bind:value={query}
				oninput={search}
			/>
			<span class="pointer-events-none absolute top-2 right-2 text-faint max-md:hidden"><Icon name="search" size={15} /></span>
			<button class="icon-btn md:hidden" aria-label="Close search" onclick={closeSearch}><Icon name="x" size={18} /></button>
		</div>
	</header>

	<div class="flex min-h-0 flex-1">
		<div class="flex min-w-0 flex-1 flex-col">
			{#if log && ch}
				{#key `${app.activeConv}:${app.activeChannel}`}
					<MessageList messages={log.messages} loading={log.loading} loadedAll={log.loadedAll} onLoadOlder={() => app.loadOlder()}>
						{#snippet header()}
							<div class="px-4 pt-10 pb-4">
								<div class="mb-3 grid size-14 place-items-center rounded-[18px] bg-accent/15 text-accent">
									<Icon name={isDm ? 'lock' : 'hash'} size={28} />
								</div>
								<h1 class="text-2xl font-semibold tracking-tight">{isDm ? app.conv?.name : `Welcome to #${ch.name}`}</h1>
								<p class="mt-1 text-muted">
									{isDm
										? 'This conversation is end-to-end encrypted. Verify fingerprints out of band to rule out impersonation.'
										: `This is the start of #${ch.name}. Messages are end-to-end encrypted; relays only ever see padded ciphertext.`}
								</p>
								{#if !isDm && app.community && app.community.proto >= 4 && app.community.policy.backfill}
									<button class="btn mt-3 text-xs" onclick={() => app.askHistory()} data-testid="ask-history">
										<Icon name="history" size={14} /> Ask members for earlier messages
									</button>
									<p class="mt-1.5 text-xs text-faint">
										This device may not have everything.
										{app.community.policy.historyForNewMembers ? '' : 'Messages from before you joined are not handed out here.'}
									</p>
								{/if}
							</div>
						{/snippet}
					</MessageList>
				{/key}
				{#if isDm && app.conv && app.conv.memberCount < 2}
					<div class="mx-4 mb-1 flex items-center gap-2 rounded-lg bg-warn/10 px-3 py-2 text-xs text-warn" data-testid="dm-waiting">
						<Icon name="clock" size={14} />
						Waiting for {app.conv.name} to accept. They won’t see messages sent before they join.
					</div>
				{/if}
				<Composer />
			{:else}
				{#if !app.community}
					<div class="flex flex-1 flex-col justify-end gap-5 p-4" role="status" aria-label="Loading conversation" data-testid="chat-skeleton">
						{#each [62, 38, 75, 46, 58] as w, i (i)}
							<div class="flex gap-3.5">
								<div class="skeleton size-10 shrink-0 rounded-full!"></div>
								<div class="flex flex-1 flex-col gap-2 pt-1">
									<div class="skeleton h-3 w-28"></div>
									<div class="skeleton h-3" style="width:{w}%"></div>
								</div>
							</div>
						{/each}
					</div>
				{:else}
					<div class="grid flex-1 place-items-center p-6">
						<div class="max-w-sm text-center">
							<div class="mx-auto mb-3 grid size-14 place-items-center rounded-[18px] bg-bg-3 text-faint"><Icon name="hash" size={26} /></div>
							<h2 class="text-lg font-semibold tracking-tight">No text channels here</h2>
							<p class="mt-1 text-sm text-muted">This community has no text channel you can open. Someone with the right role can add one from the menu under the community name.</p>
						</div>
					</div>
				{/if}
			{/if}
		</div>

		{#if app.searchResults}
			<aside class="flex w-96 shrink-0 flex-col border-l border-line bg-bg-1 safe-pad max-md:fixed max-md:inset-0 max-md:z-30 max-md:w-auto max-md:border-0">
				<header class="flex items-center gap-2 px-4 py-3">
					<h3 class="flex-1 text-sm font-semibold">{app.searchResults.length} result{app.searchResults.length === 1 ? '' : 's'}</h3>
					<button class="icon-btn" aria-label="Close search" onclick={closeSearch}><Icon name="x" size={16} /></button>
				</header>
				<p class="px-4 pb-2 text-[0.7rem] text-faint">Searched locally on this device. Nothing leaves your machine.</p>
				<div class="flex-1 overflow-y-auto px-2 pb-3">
					{#each app.searchResults as m (m.id)}
						<button class="mb-1.5 w-full rounded-lg bg-bg-2 p-2.5 text-left hover:bg-bg-3" onclick={() => app.jumpTo(m)}>
							<div class="flex items-baseline gap-2 text-xs">
								<span class="font-semibold" use:contextmenu={() => memberMenu(m.author)}>{m.authorName}</span>
								<span class="text-faint">#{app.community?.channels.find((c) => c.id === m.channel)?.name} · {fmtStamp(m.ts)}</span>
							</div>
							<p class="mt-0.5 line-clamp-3 text-sm text-muted">{m.text}</p>
						</button>
					{:else}
						<p class="p-4 text-center text-sm text-faint">No matches</p>
					{/each}
				</div>
			</aside>
		{:else if app.showMembers && !isDm}
			<div class="flex max-md:hidden"><MemberList /></div>
		{/if}
		{#if membersSheet && !isDm}
			<div class="safe-pad fixed inset-0 z-30 flex flex-col bg-bg-1 md:hidden" role="dialog" aria-modal="true" aria-label="Members">
				<header class="bar">
					<h3 class="flex-1 font-semibold">Members</h3>
					<button class="icon-btn" aria-label="Close members" onclick={() => (membersSheet = false)}><Icon name="x" size={18} /></button>
				</header>
				<div class="flex min-h-0 flex-1 [&>aside]:w-full [&>aside]:border-0">
					<MemberList />
				</div>
			</div>
		{/if}
	</div>
</section>
