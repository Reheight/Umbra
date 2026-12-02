<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { P, hasPerm } from '#lib/types.ts';
	import { fmtBytes } from '#lib/util.ts';
	import Icon from './Icon.svelte';

	let text = $state('');
	let files = $state<File[]>([]);
	let input: HTMLTextAreaElement;
	let picker: HTMLInputElement;
	let sending = $state(false);

	const ch = $derived(app.channel);
	const perms = $derived(app.community?.myPerms ?? 0);
	const me = $derived(app.community?.members.find((m) => m.id === app.community?.myId));
	const timedOut = $derived((me?.timeoutUntil ?? 0) > Date.now());
	const canSend = $derived(
		app.community?.status === 'active' &&
			!timedOut &&
			(app.conv?.isDm || (hasPerm(perms, P.SEND_MESSAGES) && (ch?.kind !== 'announcement' || hasPerm(perms, P.MANAGE_CHANNELS))))
	);
	const canAttach = $derived(app.conv?.isDm || hasPerm(perms, P.ATTACH_FILES));
	const typers = $derived(app.activeConv && app.activeChannel ? app.typingIn(app.activeConv, app.activeChannel) : []);
	const placeholder = $derived(
		!canSend
			? timedOut
				? 'You are timed out'
				: app.community?.status !== 'active'
					? 'You are no longer a member'
					: 'You do not have permission to post here'
			: `Message ${app.conv?.isDm ? '@' + app.conv.name : '#' + (ch?.name ?? '')}`
	);

	// Keep focus in the composer when switching channels or replying.
	$effect(() => {
		void app.activeChannel;
		void app.replyTo;
		queueMicrotask(() => input?.focus());
	});

	function grow() {
		input.style.height = 'auto';
		input.style.height = Math.min(input.scrollHeight, 320) + 'px';
	}

	async function submit() {
		if (sending) return;
		const t = text.trim();
		if (!t && !files.length) return;
		sending = true;
		const fs = files;
		text = '';
		files = [];
		queueMicrotask(grow);
		try {
			if (fs.length) {
				for (let i = 0; i < fs.length; i++) await app.sendFile(fs[i], i === 0 ? t : '');
			} else await app.send(t);
		} finally {
			sending = false;
		}
	}

	function key(e: KeyboardEvent) {
		if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
			e.preventDefault();
			submit();
		} else if (e.key === 'Escape') {
			app.replyTo = null;
		} else if (e.key === 'ArrowUp' && !text) {
			const log = app.log;
			const mine = log?.messages.findLast((m) => m.mine && !m.retracted);
			if (mine) {
				e.preventDefault();
				app.editing = mine.id;
			}
		} else app.sendTyping();
	}

	function addFiles(list: FileList | null | undefined) {
		if (!list || !canAttach) return;
		files = [...files, ...Array.from(list)].slice(0, 10);
	}

	function paste(e: ClipboardEvent) {
		if (e.clipboardData?.files.length) {
			e.preventDefault();
			addFiles(e.clipboardData.files);
		}
	}
</script>

<div
	class="shrink-0 px-4 pb-1"
	role="region"
	aria-label="Composer"
	ondragover={(e) => e.preventDefault()}
	ondrop={(e) => {
		e.preventDefault();
		addFiles(e.dataTransfer?.files);
	}}
>
	{#if app.replyTo}
		<div class="flex items-center gap-2 rounded-t-xl bg-bg-3 px-3 py-1.5 text-xs text-muted">
			<Icon name="reply" size={13} class="-scale-x-100" /> Replying to <span class="font-semibold text-text">{app.replyTo.authorName}</span>
			<span class="flex-1 truncate opacity-70">{app.replyTo.text}</span>
			<button class="hover:text-text" onclick={() => (app.replyTo = null)} aria-label="Cancel reply"><Icon name="x" size={14} /></button>
		</div>
	{/if}
	{#if files.length}
		<div class="flex gap-2 overflow-x-auto bg-bg-3 p-2 {app.replyTo ? '' : 'rounded-t-xl'}">
			{#each files as f, i (i)}
				<div class="relative flex w-44 shrink-0 items-center gap-2 rounded-md bg-bg-2 p-2 text-xs">
					<Icon name="file" size={22} class="shrink-0 text-accent" />
					<div class="min-w-0">
						<div class="truncate font-medium">{f.name}</div>
						<div class="text-faint {f.size > 25 * 1024 * 1024 ? '!text-danger' : ''}">{fmtBytes(f.size)}</div>
					</div>
					<button class="absolute -top-1.5 -right-1.5 grid size-5 place-items-center rounded-full bg-danger text-white" onclick={() => (files = files.filter((_, j) => j !== i))} aria-label="Remove">
						<Icon name="x" size={11} stroke={3} />
					</button>
				</div>
			{/each}
		</div>
	{/if}
	<div class="flex items-end gap-1 border border-line bg-bg-1 px-2 transition-colors focus-within:border-accent/60 {app.replyTo || files.length ? 'rounded-b-xl' : 'rounded-xl'} {canSend ? '' : 'opacity-60'}">
		<button class="icon-btn mb-1.5 shrink-0" onclick={() => picker.click()} disabled={!canSend || !canAttach} title="Attach files (encrypted, up to 25 MB)">
			<Icon name="paperclip" size={19} />
		</button>
		<input bind:this={picker} type="file" multiple class="hidden" onchange={(e) => addFiles(e.currentTarget.files)} />
		<textarea
			bind:this={input}
			bind:value={text}
			oninput={grow}
			onkeydown={key}
			onpaste={paste}
			disabled={!canSend}
			{placeholder}
			rows="1"
			class="max-h-80 min-h-11 flex-1 resize-none bg-transparent py-2.5 text-[0.95rem] leading-6 outline-none placeholder:text-faint"
		></textarea>
		<button class="icon-btn mb-1.5 shrink-0 {text.trim() || files.length ? 'bg-accent! text-on-accent!' : ''}" onclick={submit} disabled={!canSend || sending} title="Send">
			<Icon name="send" size={18} />
		</button>
	</div>
	<div class="flex h-6 items-center gap-1.5 px-1 text-xs text-muted">
		{#if typers.length}
			<span class="flex gap-0.5">
				{#each [0, 1, 2] as i (i)}<span class="typing-dot size-1.5 rounded-full bg-muted" style="animation-delay:{i * 0.15}s"></span>{/each}
			</span>
			<span>
				<b class="text-text">{typers.slice(0, 3).join(', ')}</b>
				{typers.length === 1 ? 'is' : 'are'} typing…
			</span>
		{:else}
			<span class="flex items-center gap-1 text-faint"><Icon name="lock" size={11} /> End-to-end encrypted · MLS / X-Wing</span>
		{/if}
	</div>
</div>
