<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { call } from '#lib/call.svelte.ts';
	import { P, hasPerm, type Channel, type DmRequest } from '#lib/types.ts';
	import { shortFp } from '#lib/util.ts';
	import Icon from './Icon.svelte';
	import Avatar from './Avatar.svelte';
	import { menu as ctx, contextmenu } from '#lib/menu.svelte.ts';
	import { categoryMenu, channelMenu, communityMenu, dmMenu, memberMenu } from '#lib/menus.ts';

	const collapsed = $derived(app.collapsed);

	const c = $derived(app.community);
	const isDm = $derived(app.conv?.isDm ?? false);
	const me = $derived(c?.members.find((m) => m.id === c.myId));
	const perms = $derived(c?.myPerms ?? 0);
	const manage = $derived(hasPerm(perms, P.MANAGE_CHANNELS));

	/** Uncategorised channels first, then each category in order (Discord's layout). */
	const categories = $derived.by(() => {
		const chans = [...(c?.channels ?? [])].sort((a, b) => a.position - b.position);
		const out: { id: string; name: string; chans: Channel[] }[] = [{ id: '', name: '', chans: chans.filter((ch) => !ch.category) }];
		for (const k of [...(c?.categories ?? [])].sort((a, b) => a.position - b.position)) {
			const inside = chans.filter((ch) => ch.category === k.id);
			// Hide a category with no channels you can see, unless you can manage it.
			if (inside.length || manage) out.push({ id: k.id, name: k.name, chans: inside });
		}
		return out;
	});

	const icon = (ch: Channel) => (ch.kind === 'voice' ? 'volume' : ch.kind === 'announcement' ? 'megaphone' : 'hash');

	function openChannel(ch: Channel) {
		if (ch.kind === 'voice') {
			if (!hasPerm(ch.myPerms, P.CONNECT_VOICE)) return app.toast('warn', 'You do not have permission to join voice');
			if (call.channel === ch.id) call.expanded = true;
			else call.join(app.activeConv!, ch.id, ch.name);
		} else {
			app.openChannel(ch.id);
			app.showMain();
		}
	}

	// ---- drag to reorder (Manage channels) ----
	let drag = $state<{ kind: 'channel' | 'category'; id: string } | null>(null);
	let over = $state<string | null>(null);

	function dragStart(e: DragEvent, kind: 'channel' | 'category', id: string) {
		if (!manage) return;
		drag = { kind, id };
		e.dataTransfer?.setData('text/plain', id);
		if (e.dataTransfer) e.dataTransfer.effectAllowed = 'move';
	}

	function dragOver(e: DragEvent, target: string) {
		if (!drag) return;
		e.preventDefault();
		over = target;
	}

	// ---- drag people between voice channels (Move members) ----
	let moving = $state<{ id: string; name: string; from: string } | null>(null);
	const canMoveFrom = (ch: Channel) => hasPerm(ch.myPerms, P.MOVE_MEMBERS);

	function memberDragStart(e: DragEvent, ch: Channel, p: { id: string; name: string }) {
		if (!canMoveFrom(ch)) return;
		e.stopPropagation();
		moving = { id: p.id, name: p.name, from: ch.id };
		e.dataTransfer?.setData('text/plain', p.id);
		if (e.dataTransfer) e.dataTransfer.effectAllowed = 'move';
	}

	function memberDragOver(e: DragEvent, ch: Channel) {
		if (!moving || ch.kind !== 'voice' || ch.id === moving.from || !canMoveFrom(ch)) return;
		e.preventDefault();
		over = ch.id;
	}

	function memberDrop(ch: Channel) {
		const m = moving;
		moving = null;
		over = null;
		if (m && c && ch.kind === 'voice' && ch.id !== m.from) call.moveMember(c.id, m.id, m.name, m.from, ch);
	}

	function dragEnd() {
		drag = null;
		moving = null;
		over = null;
	}

	/** Drop a channel before another channel, or at the top of a category (`cat:<id>`). */
	function dropChannel(target: Channel | null, category: string | null) {
		const d = drag;
		dragEnd();
		if (!d || d.kind !== 'channel' || !c) return;
		const ch = c.channels.find((x) => x.id === d.id);
		if (!ch || ch.id === target?.id) return;
		const siblings = c.channels
			.filter((x) => x.category === category && x.id !== ch.id)
			.sort((a, b) => a.position - b.position);
		const position = target ? siblings.findIndex((x) => x.id === target.id) : 0;
		const same = ch.category === category;
		// Moving to another category keeps the channel's permissions (never widens access).
		app.act({ type: 'moveChannel', id: ch.id, category, position: Math.max(0, position), sync: same && ch.synced });
	}

	function dropCategory(target: string) {
		const d = drag;
		if (d?.kind === 'channel') return dropChannel(null, target || null);
		dragEnd();
		if (!d || d.kind !== 'category' || !c || d.id === target || !target) return;
		const order = [...c.categories].sort((a, b) => a.position - b.position).map((k) => k.id).filter((id) => id !== d.id);
		order.splice(order.indexOf(target), 0, d.id);
		app.act({ type: 'reorderCategories', order });
	}

	/** "5 min ago", for a request's arrival time. */
	function ago(ms: number): string {
		const mins = Math.max(0, Math.round((Date.now() - ms) / 60_000));
		if (mins < 1) return 'just now';
		if (mins < 60) return `${mins} min ago`;
		if (mins < 60 * 24) return `${Math.round(mins / 60)} h ago`;
		return `${Math.round(mins / 1440)} d ago`;
	}

	function blockRequest(r: DmRequest) {
		app.confirm(`Block ${r.fromName}?`, 'This request is removed and they can no longer send you requests or messages. They are not told.', async () => {
			await app.toggleBlock(r.fromId, 'dm', r.fromName);
			await app.refreshList();
		});
	}

	async function acceptDm(id: string) {
		// What comes back names the pending join, not a conversation: the
		// conversation exists once the other side has let this device in, and
		// the list opens it then.
		const joining = await app.try(() => app.call<string>('accept_dm', { request: id }));
		await app.refreshList();
		if (!joining) return;
		if (app.list.convs.some((c) => c.id === joining)) app.openConv(joining);
		else app.toast('info', 'Request accepted. The conversation opens as soon as it connects.');
	}
</script>

<aside class="flex w-60 shrink-0 flex-col max-md:w-auto max-md:min-w-0 max-md:flex-1">
	{#if isDm || !c || app.friendsOpen}
		<header class="flex h-[3.75rem] items-center px-2">
			<button class="flex h-8 flex-1 items-center gap-2 rounded-lg bg-bg-3 px-2.5 text-left text-sm text-muted hover:bg-bg-4" onclick={() => (app.modal = 'dm')}>
				<Icon name="message" size={15} /> Start a conversation
			</button>
		</header>
		<div class="flex-1 overflow-y-auto px-2 py-3">
			<button
				class="mb-2 flex w-full items-center gap-3 rounded-lg px-2 py-2 text-left font-medium {app.friendsOpen ? 'bg-bg-3 text-text' : 'text-muted hover:bg-bg-3/70 hover:text-text'}"
				onclick={() => {
					app.openFriends();
					app.showMain();
				}}
				data-testid="friends-button"
			>
				<Icon name="users" size={20} />
				<span class="flex-1">Friends</span>
				{#if app.friendPending}<span class="grid h-4 min-w-4 place-items-center rounded-full bg-danger px-1 text-[0.65rem] font-bold text-white">{app.friendPending}</span>{/if}
			</button>
			{#if app.list.dmRequests.some((r) => !r.friend)}
				{@const reqs = app.list.dmRequests.filter((r) => !r.friend)}
				<div class="eyebrow flex items-center gap-1.5 px-2 pb-1.5">
					Message requests
					<span class="grid h-4 min-w-4 place-items-center rounded-full bg-bg-4 px-1 text-[0.65rem] font-bold text-text">{reqs.length}</span>
				</div>
				{#each reqs as r (r.id)}
					<div class="mb-2 overflow-hidden rounded-xl border border-line bg-bg-1" data-testid="dm-request">
						<div class="flex items-center gap-2.5 px-2.5 pt-2.5">
							<Avatar id={r.fingerprint} name={r.fromName} size={32} />
							<div class="min-w-0 flex-1">
								<div class="truncate text-sm font-semibold text-text">{r.fromName}</div>
								<div class="truncate text-[0.7rem] text-faint">{r.via ? `via ${r.via} · ` : ''}{ago(r.received)}</div>
							</div>
						</div>
						{#if r.greeting}
							<p class="mx-2.5 mt-2 line-clamp-4 rounded-lg rounded-tl-sm bg-bg-3 px-2.5 py-1.5 text-[0.8rem] leading-snug break-words text-text">{r.greeting}</p>
						{/if}
						<div class="mx-2.5 mt-2 flex items-center gap-1.5 text-[0.68rem] text-faint" title="Their key fingerprint. Compare it with the one they gave you before you accept.">
							<Icon name="fingerprint" size={12} class="shrink-0" />
							<span class="min-w-0 flex-1 truncate font-mono">{shortFp(r.fingerprint)}</span>
							<button class="shrink-0 rounded px-1 text-faint hover:text-danger" title="Ignore this and every later request from them" data-testid="dm-request-block" onclick={() => blockRequest(r)}>Block</button>
						</div>
						<div class="mt-2.5 grid grid-cols-2 border-t border-line text-xs font-medium">
							<button class="py-2 text-muted hover:bg-bg-3 hover:text-text" onclick={() => app.try(() => app.call('decline_dm', { request: r.id })).then(() => app.refreshList())}>Ignore</button>
							<button class="border-l border-line py-2 text-accent hover:bg-accent/10" onclick={() => acceptDm(r.id)}>Accept</button>
						</div>
					</div>
				{/each}
			{/if}
			<div class="eyebrow mt-1 px-2 pb-1">Direct messages</div>
			{#each app.dms as d (d.id)}
				{@const active = d.id === app.activeConv}
				<button class="mb-0.5 flex w-full items-center gap-2.5 rounded-lg px-2 py-1.5 text-left {active ? 'bg-bg-3 text-text' : 'text-muted hover:bg-bg-3/70 hover:text-text'}" onclick={() => (app.openConv(d.id), app.showMain())} use:contextmenu={() => dmMenu(d)}>
					<Avatar id={d.id} name={d.name} size={32} />
					<span class="flex-1 truncate">{d.name}</span>
					{#if d.friend === 'friends'}<Icon name="usercheck" size={13} class="shrink-0 text-faint" />{/if}
					{#if d.muted}<Icon name="belloff" size={13} class="shrink-0 text-faint" />{/if}
					{#if app.unreadFor(d.id)}<span class="size-2 rounded-full bg-danger"></span>{/if}
				</button>
			{:else}
				<div class="mx-1 mt-1 rounded-xl border border-dashed border-bg-4 p-3 text-sm text-muted">
					<p>No conversations yet.</p>
					<p class="mt-1 text-xs text-faint">Share your contact card from Settings, or paste someone else’s with “Start a conversation”.</p>
				</div>
			{/each}
		</div>
	{:else}
		<header class="relative">
			<button
				class="mt-2 flex h-11 w-full items-center gap-2 rounded-lg px-3 text-left text-[1.02rem] font-semibold tracking-tight transition hover:bg-bg-3 {ctx.open ? 'bg-bg-3' : ''}"
				onclick={(e) => {
					e.stopPropagation();
					if (ctx.open) ctx.close();
					else if (app.conv) ctx.showAt(e.currentTarget, communityMenu(app.conv));
				}}
				use:contextmenu={() => (app.conv ? communityMenu(app.conv) : [])}
				data-testid="community-menu"
			>
				<span class="flex-1 truncate">{c.name}</span>
				{#if app.conv && (app.conv.muted || app.isMuted(app.conv.id))}<Icon name="belloff" size={14} class="text-faint" />{/if}
				<Icon name="chevron" size={16} />
			</button>
		</header>

		<div class="flex-1 overflow-y-auto px-2 pt-3 pb-2">
			{#if c.status === 'removed'}
				<p class="mb-3 rounded-lg bg-danger/10 p-2.5 text-xs text-danger">You were removed from this community. History stays readable on this device.</p>
			{/if}
			{#each categories as { id: cat, name: catName, chans } (cat)}
				{#if cat}
					{@const category = c.categories.find((k) => k.id === cat)}
					<div
						class="group/cat flex items-center pt-4 pb-1 {over === 'cat:' + cat ? 'shadow-[inset_0_2px_0_var(--color-accent)]' : ''}"
						role="group"
						aria-label={catName}
						draggable={manage}
						ondragstart={(e) => dragStart(e, 'category', cat)}
						ondragover={(e) => dragOver(e, 'cat:' + cat)}
						ondragleave={() => (over = null)}
						ondrop={(e) => {
							e.preventDefault();
							dropCategory(cat);
						}}
						ondragend={dragEnd}
						use:contextmenu={() => (category ? categoryMenu(category) : [])}
					>
						<button class="eyebrow flex min-w-0 flex-1 items-center gap-1 px-1 hover:text-muted" onclick={() => app.toggleCollapsed(cat)} aria-expanded={!collapsed[cat]}>
							<Icon name="chevron" size={12} class="shrink-0 transition {collapsed[cat] ? '-rotate-90' : ''}" />
							<span class="truncate">{catName}</span>
						</button>
						{#if manage}
							<button class="mr-1 text-faint opacity-0 group-hover/cat:opacity-100 hover:text-text focus:opacity-100" title="Edit category" aria-label="Edit {catName}" onclick={() => (app.modal = { kind: 'categorySettings', category: cat })}><Icon name="settings" size={13} /></button>
							<button class="mr-1 text-faint hover:text-text" title="Create channel" aria-label="Create channel in {catName}" onclick={() => (app.modal = { kind: 'channel', category: cat })}><Icon name="plus" size={15} /></button>
						{/if}
					</div>
				{/if}
				{#each chans as ch (ch.id)}
					{@const active = ch.id === app.activeChannel}
					{@const unread = app.unreadFor(c.id, ch.id)}
					{@const inCall = ch.kind === 'voice' ? call.inChannel(c.id, ch.id) : []}
					{@const muted = app.isMuted(c.id, ch.id) || app.notifyLevel(c.id, ch.id) === 'none'}
					{#if !collapsed[cat] || active || unread}
						<button
							class="group mb-px flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left {active
								? 'bg-bg-3 text-text'
								: unread
									? 'font-semibold text-text hover:bg-bg-3/70'
									: 'text-muted hover:bg-bg-3/70 hover:text-text'} {call.channel === ch.id ? 'text-secure' : ''} {muted && !active ? 'opacity-50' : ''} {over === ch.id
								? 'shadow-[inset_0_2px_0_var(--color-accent)]'
								: ''}"
							onclick={() => openChannel(ch)}
							title={ch.topic || ch.name}
							draggable={manage}
							ondragstart={(e) => dragStart(e, 'channel', ch.id)}
							ondragover={(e) => (moving ? memberDragOver(e, ch) : drag?.kind === 'channel' && dragOver(e, ch.id))}
							ondragleave={() => (over = null)}
							ondrop={(e) => {
								e.preventDefault();
								if (moving) memberDrop(ch);
								else dropChannel(ch, ch.category);
							}}
							ondragend={dragEnd}
							use:contextmenu={() => channelMenu(ch)}
						>
							<span class="relative shrink-0">
								<Icon name={icon(ch)} size={17} class="opacity-70" />
								{#if ch.private}<Icon name="lock" size={9} class="absolute -right-1 -bottom-0.5 rounded-sm text-muted {active ? 'bg-bg-3' : 'bg-bg-0 group-hover:bg-[color-mix(in_oklab,var(--color-bg-3)_70%,var(--color-bg-0))]'}" />{/if}
							</span>
							<span class="flex-1 truncate">{ch.name}</span>
							{#if muted}<Icon name="belloff" size={12} class="shrink-0 text-faint" />{/if}
							{#if manage}
								<span
									role="button"
									tabindex="-1"
									class="hidden text-faint group-hover:block hover:text-text"
									title="Edit channel"
									onclick={(e) => {
										e.stopPropagation();
										app.modal = { kind: 'channelSettings', channel: ch.id };
									}}
									onkeydown={() => {}}
								><Icon name="settings" size={14} /></span>
							{/if}
							{#if app.mentionsFor(c.id, ch.id)}
								<span class="grid h-4 min-w-4 place-items-center rounded-full bg-danger px-1.5 text-[0.65rem] leading-none font-bold tabular-nums text-white" title="Mentions">{app.mentionsFor(c.id, ch.id)}</span>
							{:else if unread}
								<span class="size-2 rounded-full bg-accent" title="{unread} unread"></span>
							{/if}
						</button>
						{#if inCall.length}
							<div class="mb-1 ml-7 flex flex-col gap-0.5">
								{#each inCall as p (p.id)}
									{@const peer = call.peers.find((x) => x.id === p.id)}
									<div
										class="flex items-center gap-2 rounded py-0.5 text-sm text-muted hover:bg-bg-3/60 {canMoveFrom(ch) ? 'cursor-grab' : ''}"
										role="listitem"
										draggable={canMoveFrom(ch)}
										ondragstart={(e) => memberDragStart(e, ch, p)}
										ondragend={dragEnd}
										use:contextmenu={() => memberMenu(p.id)}
									>
										<Avatar id={p.id} name={p.name} size={22} ring={peer?.speaking || (p.id === c.myId && call.speaking)} />
										<span class="truncate">{p.name}</span>
										{#if peer?.muted || (p.id === c.myId && call.muted)}<Icon name="micoff" size={13} class="shrink-0 text-danger" />{/if}
									</div>
								{/each}
							</div>
						{/if}
					{/if}
				{/each}
			{/each}
		</div>
	{/if}

	{#if call.active}
		<div class="border-t border-bg-0 bg-bg-1 px-3 py-2">
			<div class="flex items-center gap-2">
				<div class="min-w-0 flex-1">
					<div class="flex items-center gap-1.5 text-sm font-semibold {call.peers.some((p) => p.state === 'connected') ? 'text-ok' : 'text-warn'}">
						<Icon name="shieldcheck" size={15} />
						{call.connecting ? 'Connecting…' : call.peers.length === 0 ? 'Waiting for others' : 'Voice connected'}
					</div>
					<button class="block w-full truncate text-left text-xs text-muted hover:underline" onclick={() => (call.expanded = true)}>{call.channelName} · SFrame epoch {call.epoch}</button>
				</div>
				<button class="icon-btn {call.video ? 'text-accent' : ''}" title={call.video ? 'Turn off camera' : 'Turn on camera'} onclick={() => call.toggleVideo()}><Icon name={call.video ? 'video' : 'videooff'} size={17} /></button>
				<button class="icon-btn {call.screen ? 'text-secure' : ''}" title={call.screen ? 'Stop sharing' : 'Share your screen'} onclick={() => call.toggleScreen()}><Icon name="monitor" size={17} /></button>
				<button class="icon-btn hover:text-danger" title="Disconnect" onclick={() => call.leave()}><Icon name="phoneoff" size={17} /></button>
			</div>
		</div>
	{/if}

	<footer class="mx-2 mb-2 flex items-center gap-1 rounded-xl border border-line bg-bg-1 p-1.5">
		<button class="flex min-w-0 flex-1 items-center gap-2 rounded-lg p-1 text-left hover:bg-bg-3" onclick={() => (app.modal = 'settings')} title="Your identity">
			<div class="relative">
				<Avatar id={me?.id ?? app.profile?.homeId ?? 'x'} name={me?.name ?? app.profile?.displayName ?? '?'} size={32} />
				<span class="absolute -right-0.5 -bottom-0.5 size-3.5 rounded-full border-[3px] border-bg-1 bg-ok"></span>
			</div>
			<div class="min-w-0">
				<div class="truncate text-sm font-semibold">{me?.name ?? app.profile?.displayName}</div>
				<div class="truncate font-mono text-[0.65rem] text-faint">{shortFp(me?.fingerprint ?? app.profile?.fingerprint ?? '')}</div>
			</div>
		</button>
		<button class="icon-btn {call.muted ? 'text-danger' : ''}" title={call.muted ? 'Unmute' : 'Mute'} onclick={() => call.toggleMute()} disabled={!call.active}>
			<Icon name={call.muted ? 'micoff' : 'mic'} size={17} />
		</button>
		<button class="icon-btn {call.deafened ? 'text-danger' : ''}" title={call.deafened ? 'Undeafen' : 'Deafen'} onclick={() => call.toggleDeafen()} disabled={!call.active}>
			<Icon name={call.deafened ? 'deafen' : 'headphones'} size={17} />
		</button>
		<button class="icon-btn" title="Settings" onclick={() => (app.modal = 'settings')}><Icon name="settings" size={17} /></button>
	</footer>
</aside>
