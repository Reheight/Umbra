<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { errText } from '#lib/backend.ts';
	import { P, hasPerm, type Attachment, type Message } from '#lib/types.ts';
	import { fmtBytes, fmtFull, fmtStamp, fmtTime, inkColor } from '#lib/util.ts';
	import Avatar from './Avatar.svelte';
	import Icon from './Icon.svelte';

	let { msg, grouped, parent }: { msg: Message; grouped: boolean; parent: Message | null } = $props();

	const QUICK = ['👍', '❤️', '😂', '🔐', '🎉', '👀'];
	let picker = $state(false);
	let draft = $state('');

	const editing = $derived(app.editing === msg.id);
	const canModerate = $derived(hasPerm(app.channel?.myPerms ?? app.community?.myPerms ?? 0, P.MANAGE_MESSAGES));
	const hidden = $derived(msg.retracted || msg.removedByMods);
	const nameColor = $derived(inkColor(msg.authorColor));

	function startEdit() {
		draft = msg.text;
		app.editing = msg.id;
	}

	async function saveEdit() {
		const t = draft.trim();
		app.editing = null;
		if (t && t !== msg.text) await app.edit(msg.id, t);
	}

	function editKey(e: KeyboardEvent) {
		if (e.key === 'Enter' && !e.shiftKey) {
			e.preventDefault();
			saveEdit();
		} else if (e.key === 'Escape') app.editing = null;
	}

	function remove() {
		if (msg.mine) {
			app.confirm('Delete message?', 'Everyone’s client will drop the text. Copies already on other devices can’t be forcibly erased.', async () => {
				await app.retract(msg.id);
			});
		} else {
			app.confirm('Remove message for the community?', 'This is a moderation action recorded in the public audit log, and can be reversed by vote.', async () => {
				await app.act({ type: 'deleteMessage', channel: msg.channel, message: msg.id, reason: '' }, 'Message removed');
			});
		}
	}

	function react(emoji: string) {
		picker = false;
		const r = msg.reactions.find((x) => x.emoji === emoji);
		app.react(msg.id, emoji, !r?.mine);
	}

	// Attachments are fetched on demand and decrypted by the core.
	const urls = $state<Record<number, string>>({});
	const blocked = $state<Record<number, boolean>>({});
	async function load(a: Attachment) {
		if (urls[a.index]) return urls[a.index];
		let buf: ArrayBuffer;
		try {
			buf = await app.backend.attachment(app.activeConv!, msg.id, a.index);
		} catch (e) {
			// The core refuses files on a blocklist the community subscribes to.
			if (errText(e).includes('blocked')) blocked[a.index] = true;
			throw e;
		}
		const u = URL.createObjectURL(new Blob([buf], { type: a.mime }));
		urls[a.index] = u;
		return u;
	}
	$effect(() => () => Object.values(urls).forEach((u) => URL.revokeObjectURL(u)));

	async function download(a: Attachment) {
		const u = await app.try(() => load(a));
		if (!u) return;
		const el = document.createElement('a');
		el.href = u;
		el.download = a.name;
		el.click();
	}

	function lazyImage(node: HTMLImageElement, a: Attachment) {
		const io = new IntersectionObserver((es) => {
			if (es.some((e) => e.isIntersecting)) {
				io.disconnect();
				load(a)
					.then((u) => (node.src = u))
					.catch(() => {});
			}
		});
		io.observe(node);
		return { destroy: () => io.disconnect() };
	}
</script>

<div
	class="group relative flex gap-3.5 px-4 hover:bg-bg-3/40 {grouped ? 'py-0.5' : 'mt-3 pt-1 pb-0.5'} {app.highlight === msg.id ? 'flash' : ''} {app.replyTo?.id === msg.id
		? 'bg-accent/8 shadow-[inset_2px_0_0_var(--color-accent)]'
		: msg.mentionsMe
			? 'bg-warn/6 shadow-[inset_2px_0_0_var(--color-warn)]'
			: ''}"
	role="article"
	aria-label="Message from {msg.authorName}"
>
	<div class="w-10 shrink-0">
		{#if !grouped}
			<button class="mt-0.5" onclick={() => (app.modal = { kind: 'member', member: msg.author })} aria-label="View {msg.authorName}">
				<Avatar id={msg.author} name={msg.authorName} color={msg.authorColor} />
			</button>
		{:else}
			<span class="invisible block pt-1 text-right text-[0.65rem] text-faint group-hover:visible" title={fmtFull(msg.ts)}>{fmtTime(msg.ts)}</span>
		{/if}
	</div>

	<div class="min-w-0 flex-1">
		{#if msg.replyTo}
			<button
				class="mb-0.5 flex max-w-full items-center gap-1.5 text-left text-xs text-muted hover:text-text"
				onclick={() => parent && app.jumpTo(parent)}
				disabled={!parent}
			>
				<Icon name="reply" size={13} class="shrink-0 -scale-x-100" />
				{#if parent}
					<span class="font-semibold" style:color={inkColor(parent.authorColor)}>{parent.authorName}</span>
					<span class="truncate">{parent.retracted ? 'deleted message' : parent.text}</span>
				{:else}
					<span class="italic">Original message not loaded</span>
				{/if}
			</button>
		{/if}
		{#if !grouped}
			<div class="flex items-baseline gap-2">
				<button class="font-semibold hover:underline" style:color={nameColor} onclick={() => (app.modal = { kind: 'member', member: msg.author })}>{msg.authorName}</button>
				<span class="text-[0.7rem] text-faint" title={fmtFull(msg.ts)}>{fmtStamp(msg.ts)}</span>
			</div>
		{/if}

		{#if msg.retracted}
			<p class="text-sm text-faint italic">Message deleted by its author</p>
		{:else if msg.removedByMods && !canModerate}
			<p class="flex items-center gap-1.5 text-sm text-faint italic"><Icon name="eyeoff" size={14} /> Removed by community moderation</p>
		{:else if editing}
			<!-- svelte-ignore a11y_autofocus -->
			<textarea class="input mt-1 min-h-10 resize-none text-[0.95rem]" bind:value={draft} onkeydown={editKey} autofocus rows={Math.min(8, draft.split('\n').length)}></textarea>
			<p class="mt-1 text-[0.7rem] text-faint">escape to <button class="text-accent-2 hover:underline" onclick={() => (app.editing = null)}>cancel</button> · enter to <button class="text-accent-2 hover:underline" onclick={saveEdit}>save</button></p>
		{:else}
			<div class="md text-[0.95rem] {msg.removedByMods ? 'opacity-50' : ''}">
				<!-- Sanitized by ammonia in umbra-core. -->
				<!-- eslint-disable-next-line svelte/no-at-html-tags -->
				{@html msg.html}
				{#if msg.edited}<span class="ml-1 text-[0.65rem] text-faint" title="Edited {fmtFull(msg.edited)}">(edited)</span>{/if}
			</div>
			{#if msg.removedByMods}
				<p class="mt-0.5 flex items-center gap-1 text-[0.7rem] text-warn"><Icon name="eyeoff" size={12} /> Hidden from members by moderation (visible to you as a moderator)</p>
			{/if}
		{/if}

		{#if !hidden && msg.attachments.length}
			<div class="mt-1.5 flex flex-wrap gap-2">
				{#each msg.attachments as a (a.index)}
					{#if blocked[a.index]}
						<div class="flex w-80 items-center gap-3 rounded-lg border border-line bg-bg-2 p-3 text-sm text-faint" data-testid="blocked-attachment">
							<Icon name="eyeoff" size={22} class="shrink-0" />
							<span>Hidden: this file is on a blocklist this community subscribes to.</span>
						</div>
					{:else if a.mime.startsWith('image/')}
						<button class="block overflow-hidden rounded-lg border border-line bg-bg-0" onclick={() => download(a)} title="{a.name} · {fmtBytes(a.size)}">
							<img use:lazyImage={a} alt={a.name} class="max-h-80 max-w-sm min-w-24 min-h-16 object-contain" />
						</button>
					{:else}
						<div class="flex w-80 items-center gap-3 rounded-lg border border-line bg-bg-2 p-3">
							<Icon name="file" size={30} class="shrink-0 text-accent" />
							<div class="min-w-0 flex-1">
								<div class="truncate text-sm font-medium text-accent-2">{a.name}</div>
								<div class="text-xs text-faint">{fmtBytes(a.size)} · encrypted</div>
							</div>
							<button class="icon-btn" onclick={() => download(a)} aria-label="Download"><Icon name="download" size={17} /></button>
						</div>
					{/if}
				{/each}
			</div>
		{/if}

		{#if !hidden && msg.reactions.length}
			<div class="mt-1 flex flex-wrap gap-1">
				{#each msg.reactions as r (r.emoji)}
					<button
						class="flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-sm transition {r.mine ? 'border-accent bg-accent/15' : 'border-transparent bg-bg-3 hover:border-bg-4'}"
						onclick={() => react(r.emoji)}
					>
						<span>{r.emoji}</span><span class="text-xs font-semibold {r.mine ? 'text-accent-2' : 'text-muted'}">{r.count}</span>
					</button>
				{/each}
			</div>
		{/if}
	</div>

	{#if !hidden && !editing}
		<div class="absolute -top-3 right-4 z-10 hidden items-center rounded-md border border-line bg-bg-2 shadow-md group-hover:flex {picker ? '!flex' : ''}">
			{#if picker}
				<div class="flex px-1">
					{#each QUICK as e (e)}
						<button class="grid size-8 place-items-center rounded text-lg hover:bg-bg-4" onclick={() => react(e)}>{e}</button>
					{/each}
				</div>
			{/if}
			<button class="icon-btn size-8" title="React" onclick={() => (picker = !picker)}><Icon name="smile" size={16} /></button>
			<button class="icon-btn size-8" title="Reply" onclick={() => (app.replyTo = msg)}><Icon name="reply" size={16} /></button>
			{#if msg.mine}
				<button class="icon-btn size-8" title="Edit" onclick={startEdit}><Icon name="edit" size={16} /></button>
			{/if}
			{#if msg.mine || canModerate}
				<button class="icon-btn size-8 hover:!text-danger" title={msg.mine ? 'Delete' : 'Remove (moderation)'} onclick={remove}><Icon name="trash" size={16} /></button>
			{/if}
		</div>
	{/if}
</div>
