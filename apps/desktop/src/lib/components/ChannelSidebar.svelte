<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { call } from '#lib/call.svelte.ts';
	import { P, hasPerm, type Channel } from '#lib/types.ts';
	import { shortFp } from '#lib/util.ts';
	import Icon from './Icon.svelte';
	import Avatar from './Avatar.svelte';

	let menu = $state(false);
	let collapsed = $state<Record<string, boolean>>({});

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
		} else app.openChannel(ch.id);
	}

	function leave() {
		menu = false;
		if (!c) return;
		app.confirm(`Leave ${c.name}?`, 'Your persona leaves the group and its keys are deleted from this device. You need a new invite to come back.', () => app.leave(c.id));
	}

	async function acceptDm(id: string) {
		const conv = await app.try(() => app.call<string>('accept_dm', { request: id }));
		await app.refreshList();
		if (conv) app.openConv(conv);
	}
</script>

<svelte:window onclick={() => (menu = false)} />

<aside class="flex w-60 shrink-0 flex-col">
	{#if isDm || !c}
		<header class="flex h-[3.75rem] items-center px-2">
			<button class="flex h-8 flex-1 items-center gap-2 rounded-lg bg-bg-3 px-2.5 text-left text-sm text-muted hover:bg-bg-4" onclick={() => (app.modal = 'dm')}>
				<Icon name="message" size={15} /> Start a conversation
			</button>
		</header>
		<div class="flex-1 overflow-y-auto px-2 py-3">
			{#if app.list.dmRequests.length}
				<div class="eyebrow px-2 pb-1">Message requests</div>
				{#each app.list.dmRequests as r (r.id)}
					<div class="mb-2 rounded-xl border border-line bg-bg-1 p-2.5 text-sm">
						<div class="font-semibold">{r.fromName}</div>
						<div class="font-mono text-[0.7rem] text-faint">{shortFp(r.fingerprint)}</div>
						{#if r.greeting}<p class="mt-1 text-muted">“{r.greeting}”</p>{/if}
						<div class="mt-2 flex gap-1.5">
							<button class="btn btn-primary flex-1 py-1 text-xs" onclick={() => acceptDm(r.id)}>Accept</button>
							<button class="btn flex-1 py-1 text-xs" onclick={() => app.try(() => app.call('decline_dm', { request: r.id })).then(() => app.refreshList())}>Ignore</button>
						</div>
					</div>
				{/each}
			{/if}
			<div class="eyebrow mt-1 px-2 pb-1">Direct messages</div>
			{#each app.dms as d (d.id)}
				{@const active = d.id === app.activeConv}
				<button class="mb-0.5 flex w-full items-center gap-2.5 rounded-lg px-2 py-1.5 text-left {active ? 'bg-bg-3 text-text' : 'text-muted hover:bg-bg-3/70 hover:text-text'}" onclick={() => app.openConv(d.id)}>
					<Avatar id={d.id} name={d.name} size={32} />
					<span class="flex-1 truncate">{d.name}</span>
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
				class="mt-2 flex h-11 w-full items-center gap-2 rounded-lg px-3 text-left text-[1.02rem] font-semibold tracking-tight transition hover:bg-bg-3"
				onclick={(e) => {
					e.stopPropagation();
					menu = !menu;
				}}
			>
				<span class="flex-1 truncate">{c.name}</span>
				<Icon name={menu ? 'x' : 'chevron'} size={16} />
			</button>
			{#if menu}
				<div class="pop absolute inset-x-2 top-13 z-30 rounded-lg border border-line bg-bg-0 p-1.5 text-sm shadow-xl shadow-black/50" role="menu">
					{#if hasPerm(perms, P.INVITE)}
						<button class="flex w-full items-center gap-2 rounded px-2 py-1.5 text-accent-2 hover:bg-accent hover:text-bg-0" onclick={() => (app.modal = 'invite')}>
							<Icon name="link" size={15} /> Invite people
						</button>
					{/if}
					<button class="flex w-full items-center gap-2 rounded px-2 py-1.5 hover:bg-bg-3" onclick={() => (app.modal = { kind: 'server' })} data-testid="server-settings-open">
						<Icon name="settings" size={15} /> Community settings
					</button>
					{#if manage}
						<button class="flex w-full items-center gap-2 rounded px-2 py-1.5 hover:bg-bg-3" onclick={() => (app.modal = 'channel')}>
							<Icon name="plus" size={15} /> Create channel
						</button>
						<button class="flex w-full items-center gap-2 rounded px-2 py-1.5 hover:bg-bg-3" onclick={() => (app.modal = 'category')}>
							<Icon name="plus" size={15} /> Create category
						</button>
					{/if}
					<button class="flex w-full items-center gap-2 rounded px-2 py-1.5 hover:bg-bg-3" onclick={() => app.setMuted(c.id, !app.conv?.muted)}>
						<Icon name={app.conv?.muted ? 'bell' : 'belloff'} size={15} />
						{app.conv?.muted ? 'Unmute notifications' : 'Mute notifications'}
					</button>
					<div class="my-1 h-px bg-line"></div>
					{#if c.owner !== c.myId || c.members.length === 1}
						<button class="flex w-full items-center gap-2 rounded px-2 py-1.5 text-danger hover:bg-danger hover:text-white" onclick={leave}>
							<Icon name="logout" size={15} /> Leave community
						</button>
					{:else}
						<button class="flex w-full items-center gap-2 rounded px-2 py-1.5 hover:bg-bg-3" onclick={() => (app.modal = { kind: 'server', tab: 'danger' })}>
							<Icon name="crown" size={15} /> Transfer ownership
						</button>
					{/if}
				</div>
			{/if}
		</header>

		<div class="flex-1 overflow-y-auto px-2 pt-3 pb-2">
			{#if c.status === 'removed'}
				<p class="mb-3 rounded-lg bg-danger/10 p-2.5 text-xs text-danger">You were removed from this community. History stays readable on this device.</p>
			{/if}
			{#each categories as { id: cat, name: catName, chans } (cat)}
				{#if cat}
					<div class="group/cat flex items-center pt-4 pb-1">
						<button class="eyebrow flex min-w-0 flex-1 items-center gap-1 px-1 hover:text-muted" onclick={() => (collapsed[cat] = !collapsed[cat])} aria-expanded={!collapsed[cat]}>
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
					{#if !collapsed[cat] || active || unread}
						<button
							class="group mb-px flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left {active
								? 'bg-bg-3 text-text'
								: unread
									? 'font-semibold text-text hover:bg-bg-3/70'
									: 'text-muted hover:bg-bg-3/70 hover:text-text'} {call.channel === ch.id ? 'text-secure' : ''}"
							onclick={() => openChannel(ch)}
							title={ch.topic || ch.name}
						>
							<span class="relative shrink-0">
								<Icon name={icon(ch)} size={17} class="opacity-70" />
								{#if ch.private}<Icon name="lock" size={9} class="absolute -right-1 -bottom-0.5 rounded-sm bg-bg-2 text-muted" />{/if}
							</span>
							<span class="flex-1 truncate">{ch.name}</span>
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
								<span class="grid h-4 min-w-4 place-items-center rounded-full bg-danger px-1 text-[0.6rem] font-bold text-white" title="Mentions">{app.mentionsFor(c.id, ch.id)}</span>
							{:else if unread}
								<span class="size-2 rounded-full bg-accent" title="{unread} unread"></span>
							{/if}
						</button>
						{#if inCall.length}
							<div class="mb-1 ml-7 flex flex-col gap-0.5">
								{#each inCall as p (p.id)}
									{@const peer = call.peers.find((x) => x.id === p.id)}
									<div class="flex items-center gap-2 py-0.5 text-sm text-muted">
										<Avatar id={p.id} name={p.name} size={22} ring={peer?.speaking || (p.id === c.myId && call.speaking)} />
										<span class="truncate">{p.name}</span>
										{#if peer?.muted || (p.id === c.myId && call.muted)}<Icon name="micoff" size={13} class="text-danger" />{/if}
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
					<button class="truncate text-xs text-muted hover:underline" onclick={() => (call.expanded = true)}>{call.channelName} · SFrame epoch {call.epoch}</button>
				</div>
				<button class="icon-btn" title="Video" onclick={() => call.toggleVideo()}><Icon name={call.video ? 'video' : 'videooff'} size={17} /></button>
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
