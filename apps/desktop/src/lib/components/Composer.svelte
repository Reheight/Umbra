<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { P, hasPerm } from '#lib/types.ts';
	import { fmtBytes } from '#lib/util.ts';
	import Icon from './Icon.svelte';
	import Avatar from './Avatar.svelte';
	import EmojiPicker from './EmojiPicker.svelte';
	import Emo from './Emo.svelte';
	import { EMOJI, useEmoji } from '#lib/emoji.ts';
	import { emojis, expandShortcodes, parseToken, shownText, tokenOf } from '#lib/cemoji.svelte.ts';

	let text = $state('');
	let files = $state<File[]>([]);
	let input: HTMLTextAreaElement;
	let picker: HTMLInputElement;
	let sending = $state(false);

	const ch = $derived(app.channel);
	// Channel permissions (with overwrites), not just the community-wide ones.
	const perms = $derived(ch?.myPerms ?? app.community?.myPerms ?? 0);
	const noKeys = $derived(!!ch?.private && !ch.keys);
	const me = $derived(app.community?.members.find((m) => m.id === app.community?.myId));
	const timedOut = $derived((me?.timeoutUntil ?? 0) > Date.now());
	const canSend = $derived(
		app.community?.status === 'active' &&
			!timedOut &&
			!noKeys &&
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
					: noKeys
						? 'Waiting for this private channel’s keys from another member…'
						: 'You do not have permission to post here'
			: `Message ${app.conv?.isDm ? '@' + app.conv.name : '#' + (ch?.name ?? '')}`
	);

	// Keep focus in the composer when switching channels or replying.
	$effect(() => {
		void app.activeChannel;
		void app.replyTo;
		queueMicrotask(() => input?.focus());
	});

	// Drafts: keep unsent text per channel while switching.
	const chKey = $derived(app.activeConv && app.activeChannel ? `${app.activeConv}:${app.activeChannel}` : '');
	let draftKey = '';
	$effect.pre(() => {
		const k = chKey;
		if (k === draftKey) return;
		if (draftKey) {
			if (text.trim()) app.drafts[draftKey] = text;
			else delete app.drafts[draftKey];
		}
		draftKey = k;
		text = app.drafts[k] ?? '';
		files = [];
		queueMicrotask(grow);
	});

	// Text from elsewhere (Mention, Quote): insert at the caret.
	let lastInsert = 0;
	$effect(() => {
		const r = app.insertReq;
		if (!r || r.n === lastInsert || !input) return;
		lastInsert = r.n;
		const a = input.selectionStart ?? text.length;
		const b = input.selectionEnd ?? a;
		const pre = text.slice(0, a);
		const lead = pre && !/\s$/.test(pre) ? (r.text.startsWith('>') ? '\n' : ' ') : '';
		text = pre + lead + r.text + text.slice(b);
		const at = (pre + lead + r.text).length;
		queueMicrotask(() => {
			input.focus();
			input.setSelectionRange(at, at);
			grow();
		});
	});

	// Slowmode: members without Manage messages or Manage channels wait between posts.
	let now = $state(Date.now());
	const slow = $derived(!app.conv?.isDm && (ch?.slowmode ?? 0) > 0 && !hasPerm(perms, P.MANAGE_MESSAGES) && !hasPerm(perms, P.MANAGE_CHANNELS) ? ch!.slowmode : 0);
	const waitLeft = $derived(slow ? Math.max(0, Math.ceil(((app.lastSent[chKey] ?? 0) + slow * 1000 - now) / 1000)) : 0);
	$effect(() => {
		if (!slow) return;
		const t = setInterval(() => (now = Date.now()), 500);
		return () => clearInterval(t);
	});

	let emoji = $state(false);
	// Custom emojis show as `:name:` while typing; these are the ones picked
	// for this draft (names can repeat across communities).
	const picked = new Map<string, string>();
	function addEmoji(e: string) {
		const t = parseToken(e);
		if (t) picked.set(t.name.toLowerCase(), t.raw);
		app.insert(t ? `:${t.name}: ` : e);
	}

	// Autocomplete: the word after an `@` (members) or a `:` (emojis) just
	// before the caret.
	interface Option {
		id: string;
		name: string;
		color: number | null;
		/** An emoji: the character or custom token. */
		emoji?: string;
		hint?: string;
	}
	let at = $state<{ start: number; query: string; kind: '@' | ':' } | null>(null);
	let pick = $state(0);
	const options = $derived.by((): Option[] => {
		if (!at) return [];
		if (at.kind === ':') {
			const q = at.query.toLowerCase();
			const custom: Option[] = emojis
				.usable(app.activeConv)
				.flatMap((p) => p.emojis.map((e) => ({ e, p })))
				// The same picture can be in several communities.
				.filter(({ e }, i, all) => e.name.toLowerCase().includes(q) && all.findIndex((x) => x.e.id === e.id) === i)
				.sort((a, b) => Number(b.e.name.toLowerCase().startsWith(q)) - Number(a.e.name.toLowerCase().startsWith(q)))
				.map(({ e, p }) => ({ id: e.id, name: e.name, color: null, emoji: tokenOf(e), hint: p.conv === app.activeConv ? '' : p.name }));
			const std: Option[] = EMOJI.flatMap((g) => g.items)
				.filter(([, words]) => words.split(' ').some((w) => w.startsWith(q)))
				.map(([ch, words]) => ({ id: ch, name: words.split(' ')[0], color: null, emoji: ch }));
			return [...custom, ...std].slice(0, 8);
		}
		if (!app.community) return [];
		const q = at.query.toLowerCase();
		const c = app.community;
		const out: { id: string; name: string; color: number | null }[] = c.members
			.filter((m) => m.id !== c.myId && m.name.toLowerCase().includes(q))
			.sort((a, b) => Number(b.name.toLowerCase().startsWith(q)) - Number(a.name.toLowerCase().startsWith(q)) || a.name.localeCompare(b.name))
			.map((m) => ({ id: m.id, name: m.name, color: m.color }));
		if (!app.conv?.isDm && hasPerm(perms, P.MANAGE_COMMUNITY) && 'everyone'.startsWith(q)) out.push({ id: 'everyone', name: 'everyone', color: null });
		return out.slice(0, 8);
	});

	function track() {
		const caret = input.selectionStart ?? text.length;
		const before = text.slice(0, caret);
		const m = /(^|\s)@([^@\n]{0,32})$/.exec(before);
		const c = /(^|[\s(]):([A-Za-z0-9_]{2,32})$/.exec(before);
		const next = m
			? { start: caret - m[2].length - 1, query: m[2], kind: '@' as const }
			: c
				? { start: caret - c[2].length - 1, query: c[2], kind: ':' as const }
				: null;
		if (next?.query !== at?.query) pick = 0;
		at = next;
	}

	function choose(o: Option) {
		if (!at) return;
		const caret = input.selectionStart ?? text.length;
		let ins = '@' + o.name;
		if (o.emoji) {
			useEmoji(o.emoji);
			const t = parseToken(o.emoji);
			if (t) picked.set(t.name.toLowerCase(), t.raw);
			ins = t ? `:${t.name}:` : o.emoji;
		}
		const before = text.slice(0, at.start) + ins + ' ';
		text = before + text.slice(caret);
		at = null;
		queueMicrotask(() => {
			input.focus();
			input.setSelectionRange(before.length, before.length);
			grow();
		});
	}

	function grow() {
		input.style.height = 'auto';
		input.style.height = Math.min(input.scrollHeight, 320) + 'px';
	}

	async function submit() {
		if (sending) return;
		if (waitLeft > 0) {
			app.toast('info', `Slowmode: wait ${waitLeft} s`);
			return;
		}
		const t = expandShortcodes(text.trim(), picked, app.activeConv);
		if (!t && !files.length) return;
		// Other communities' emojis: ask the first time they would go here.
		emojis.withShareOk(app.activeConv, t, () => post(t));
	}

	async function post(t: string) {
		if (sending) return;
		picked.clear();
		sending = true;
		const fs = files;
		text = '';
		files = [];
		delete app.drafts[chKey];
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
		if (at && options.length) {
			if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
				e.preventDefault();
				pick = (pick + (e.key === 'ArrowDown' ? 1 : options.length - 1)) % options.length;
				return;
			}
			if ((e.key === 'Enter' || e.key === 'Tab') && !e.isComposing) {
				e.preventDefault();
				choose(options[pick]);
				return;
			}
			if (e.key === 'Escape') {
				e.preventDefault();
				at = null;
				return;
			}
		}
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
		}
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
			<span class="flex-1 truncate opacity-70">{shownText(app.replyTo.text)}</span>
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
	{#if at && options.length}
		<div class="relative">
			<ul
				class="absolute right-0 bottom-1 left-0 z-20 overflow-hidden rounded-xl border border-line bg-bg-1 p-1 shadow-xl"
				role="listbox"
				id="mention-list"
				aria-label={at.kind === ':' ? 'Emoji' : 'Mention a member'}
				data-testid={at.kind === ':' ? 'emoji-list' : 'mention-list'}
			>
				{#each options as o, i (o.id)}
					<li role="option" aria-selected={i === pick} id="mention-{i}">
						<button
							type="button"
							tabindex="-1"
							class="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-sm {i === pick ? 'bg-bg-3 text-text' : 'text-muted'}"
							onmousedown={(e) => {
								e.preventDefault();
								choose(o);
							}}
							onmouseenter={() => (pick = i)}
						>
							{#if o.emoji}
								<span class="grid size-6 place-items-center text-lg"><Emo e={o.emoji} class="size-6" /></span>
								<span class="flex-1 truncate">:{o.name}:</span>
								{#if o.hint}<span class="truncate text-xs text-faint">{o.hint}</span>{/if}
							{:else if o.id === 'everyone'}
								<span class="grid size-6 place-items-center rounded-full bg-bg-4 text-faint"><Icon name="users" size={14} /></span>
								<span class="flex-1 truncate">@everyone</span>
								<span class="text-xs text-faint">Notifies all members</span>
							{:else}
								<Avatar id={o.id} name={o.name} size={24} color={o.color} />
								<span class="flex-1 truncate">{o.name}</span>
							{/if}
						</button>
					</li>
				{/each}
			</ul>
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
			oninput={() => {
				grow();
				track();
				// Only real text counts: not arrow keys or shortcuts, and not
				// clearing the box.
				if (text.trim()) app.sendTyping();
			}}
			onkeydown={key}
			onkeyup={(e) => {
				if (e.key.startsWith('Arrow') && !(at && (e.key === 'ArrowUp' || e.key === 'ArrowDown'))) track();
			}}
			onclick={track}
			onblur={() => (at = null)}
			role="combobox"
			aria-expanded={!!at && options.length > 0}
			aria-controls="mention-list"
			aria-autocomplete="list"
			aria-activedescendant={at && options.length ? `mention-${pick}` : undefined}
			onpaste={paste}
			disabled={!canSend}
			{placeholder}
			rows="1"
			class="max-h-80 min-h-11 flex-1 resize-none bg-transparent py-2.5 text-[0.95rem] leading-6 outline-none placeholder:text-faint"
		></textarea>
		<div class="relative mb-1.5 shrink-0">
			<button class="icon-btn" onclick={() => (emoji = !emoji)} disabled={!canSend} title="Emoji" aria-expanded={emoji}><Icon name="smile" size={19} /></button>
			{#if emoji}
				<EmojiPicker class="absolute right-0 bottom-11" onpick={addEmoji} onclose={() => (emoji = false)} />
			{/if}
		</div>
		<button class="icon-btn mb-1.5 shrink-0 {text.trim() || files.length ? 'bg-accent! text-on-accent!' : ''}" onclick={submit} disabled={!canSend || sending} title="Send">
			<Icon name="send" size={18} />
		</button>
	</div>
	<div class="flex h-6 items-center gap-1.5 px-1 text-xs text-muted">
		{#if slow}
			<span class="ml-auto flex items-center gap-1 {waitLeft ? 'text-warn' : 'text-faint'} order-last" title="Slowmode is on: one message every {slow} s">
				<Icon name="clock" size={11} /> {waitLeft ? `${waitLeft} s` : `Slowmode ${slow} s`}
			</span>
		{/if}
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
