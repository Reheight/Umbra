<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { P, CHANNEL_PERMS, RETENTION, hasPerm, hasBit, permInfo, togglePerm, type Overwrite } from '#lib/types.ts';
	import { inkColor } from '#lib/util.ts';
	import Icon from './Icon.svelte';
	import Avatar from './Avatar.svelte';

	/** Settings for one channel, or (with `category`) one category. */
	let { channel, category, tab: asked, onclose }: { channel?: string; category?: string; tab?: 'overview' | 'permissions'; onclose: () => void } = $props();
	// svelte-ignore state_referenced_locally
	const start = asked ?? 'overview';

	const c = $derived(app.community);
	const ch = $derived(channel ? (c?.channels.find((x) => x.id === channel) ?? null) : null);
	const cat = $derived(category ? (c?.categories.find((x) => x.id === category) ?? null) : null);
	const scope = $derived<'channel' | 'category'>(category ? 'category' : 'channel');
	const scopeId = $derived(category ?? channel ?? '');
	const label = $derived(cat ? cat.name : ch ? (ch.kind === 'voice' ? ch.name : '#' + ch.name) : '');
	const canManage = $derived(hasPerm(ch ? ch.myPerms : (c?.myPerms ?? 0), P.MANAGE_CHANNELS));
	const EVERYONE = '00'.repeat(16);

	// svelte-ignore state_referenced_locally
	let tab = $state<'overview' | 'permissions'>(start);
	/** Phones show the section list or one section, with a back button. */
	// Opened on a particular section (a link from elsewhere): show it.
	// svelte-ignore state_referenced_locally
	let showNav = $state(!asked);
	const TRI: [-1 | 0 | 1, string, string, string][] = [
		[-1, 'x', 'Deny', 'bg-danger text-white'],
		[0, 'slash', 'Inherit', 'bg-bg-4 text-text'],
		[1, 'check', 'Allow', 'bg-ok text-white']
	];

	// ---- overview
	let name = $state('');
	let topic = $state('');
	let slowmode = $state(0);
	/** Days; -1 follows the community. */
	let keep = $state(-1);
	const keepNow = $derived(ch && c ? (c.policy.channelRetention[ch.id] ?? -1) : -1);
	const canKeep = $derived(!!c && c.proto >= 4 && hasPerm(c.myPerms, P.MANAGE_COMMUNITY));
	let moveTo = $state<string>('');
	$effect.pre(() => {
		// Seed the form once.
		if (ch && !name) {
			name = ch.name;
			topic = ch.topic;
			slowmode = ch.slowmode;
			keep = keepNow;
			moveTo = ch.category ?? '';
		} else if (cat && !name) name = cat.name;
	});
	const SLOW: [number, string][] = [
		[0, 'Off'],
		[5, '5 seconds'],
		[10, '10 seconds'],
		[30, '30 seconds'],
		[60, '1 minute'],
		[300, '5 minutes'],
		[900, '15 minutes'],
		[3600, '1 hour'],
		[21600, '6 hours']
	];

	async function saveOverview() {
		if (ch) {
			const n = ch.kind === 'voice' ? name.trim() : name.trim().toLowerCase().replace(/\s+/g, '-');
			if (n !== ch.name || topic !== ch.topic) await app.act({ type: 'editChannel', id: ch.id, name: n || ch.name, topic }, 'Channel saved');
			if (slowmode !== ch.slowmode) await app.act({ type: 'setSlowmode', channel: ch.id, secs: slowmode }, 'Slowmode updated');
			if (keep !== keepNow && c) {
				const channelRetention = { ...c.policy.channelRetention };
				if (keep < 0) delete channelRetention[ch.id];
				else channelRetention[ch.id] = keep;
				await app.act({ type: 'setStoragePolicy', policy: { ...c.policy, channelRetention } }, 'Retention updated');
			}
			if ((moveTo || null) !== ch.category) await app.act({ type: 'moveChannel', id: ch.id, category: moveTo || null, position: 9999, sync: true }, 'Channel moved');
		} else if (cat && name.trim() !== cat.name) {
			await app.act({ type: 'editCategory', id: cat.id, name: name.trim() }, 'Category renamed');
		}
	}
	const dirty = $derived(ch ? name !== ch.name || topic !== ch.topic || slowmode !== ch.slowmode || keep !== keepNow || (moveTo || null) !== ch.category : cat ? name !== cat.name : false);

	// ---- permissions
	const overwrites = $derived<Overwrite[]>(ch ? ch.overwrites : (cat?.overwrites ?? []));
	let picked = $state<string>(EVERYONE);
	let pickedKind = $state<'role' | 'member'>('role');
	const current = $derived(overwrites.find((o) => o.kind === pickedKind && o.id === picked) ?? { kind: pickedKind, id: picked, allow: 0, deny: 0 });
	let adding = $state('');

	const targets = $derived.by(() => {
		const list: { kind: 'role' | 'member'; id: string; name: string; color: number | null }[] = [{ kind: 'role', id: EVERYONE, name: '@everyone', color: null }];
		for (const o of overwrites) {
			if (o.kind === 'role' && o.id !== EVERYONE) {
				const r = c?.roles.find((x) => x.id === o.id);
				list.push({ kind: 'role', id: o.id, name: r ? r.name : 'deleted role', color: r?.color ?? null });
			} else if (o.kind === 'member') {
				list.push({ kind: 'member', id: o.id, name: app.memberName(o.id), color: null });
			}
		}
		return list;
	});

	/** -1 deny, 0 inherit, 1 allow. */
	const stateOf = (o: Overwrite, bit: number) => (hasBit(o.deny, bit) ? -1 : hasBit(o.allow, bit) ? 1 : 0);

	async function set(bit: number, v: -1 | 0 | 1) {
		const o = current;
		const allow = togglePerm(o.allow, bit, v === 1);
		const deny = togglePerm(o.deny, bit, v === -1);
		if (allow === 0 && deny === 0 && o.id !== EVERYONE) {
			await app.act({ type: 'clearOverwrite', scope, scopeId, target: pickedKind, targetId: picked }, 'Permissions updated');
		} else {
			await app.act({ type: 'setOverwrite', scope, scopeId, target: pickedKind, targetId: picked, allow, deny }, 'Permissions updated');
		}
	}

	async function addTarget() {
		if (!adding) return;
		const [kind, id] = adding.split(':') as ['role' | 'member', string];
		adding = '';
		picked = id;
		pickedKind = kind;
	}

	async function setPrivate(on: boolean) {
		const o = overwrites.find((x) => x.kind === 'role' && x.id === EVERYONE) ?? { allow: 0, deny: 0 };
		await app.act(
			{
				type: 'setOverwrite',
				scope,
				scopeId,
				target: 'role',
				targetId: EVERYONE,
				allow: togglePerm(o.allow, P.VIEW_CHANNEL, false),
				deny: togglePerm(o.deny, P.VIEW_CHANNEL, on)
			},
			on ? 'Now private' : 'Now visible to everyone'
		);
	}
	const isPrivate = $derived(hasBit(overwrites.find((x) => x.kind === 'role' && x.id === EVERYONE)?.deny ?? 0, P.VIEW_CHANNEL) || (!!ch && ch.private));
	const perms = $derived(CHANNEL_PERMS.filter((k) => !ch || ch.kind === 'voice' || !['CONNECT_VOICE', 'SPEAK', 'VIDEO', 'MUTE_MEMBERS', 'MOVE_MEMBERS'].includes(k)));
</script>

<svelte:window onkeydown={(e) => e.key === 'Escape' && onclose()} />

{#if c && (ch || cat)}
	<div class="pop safe-pad fixed inset-0 z-40 flex bg-bg-0" role="dialog" aria-modal="true" aria-label="{label} settings" data-testid="channel-settings">
		<nav class="flex w-64 shrink-0 flex-col gap-0.5 px-3 py-3 {showNav ? 'max-md:w-auto max-md:flex-1' : 'max-md:hidden'}" aria-label="Channel settings sections">
			<div class="mb-1 flex h-11 items-center gap-1.5">
				<button class="icon-btn" onclick={onclose} aria-label="Back" title="Back (Esc)"><Icon name="chevron" size={18} class="rotate-90" /></button>
				<h1 class="truncate font-semibold tracking-tight">{label}</h1>
			</div>
			<div class="eyebrow px-2.5 pt-3 pb-1">{cat ? 'Category' : 'Channel'}</div>
			{#each [['overview', 'Overview', 'settings'], ['permissions', 'Permissions', 'lock']] as [id, l, icon] (id)}
				<button
					class="flex items-center gap-2.5 rounded-lg px-2.5 py-1.5 text-left {tab === id ? 'bg-bg-3 text-text' : 'text-muted hover:bg-bg-3/70 hover:text-text'}"
					onclick={() => ((tab = id as typeof tab), (showNav = false))}
				>
					<Icon name={icon} size={17} class="shrink-0 opacity-70" />{l}
				</button>
			{/each}
			{#if canManage}
				<div class="my-2 h-px bg-line"></div>
				<button
					class="flex items-center gap-2.5 rounded-lg px-2.5 py-1.5 text-left text-danger hover:bg-danger/10"
					onclick={() =>
						app.confirm(
							`Delete ${label}?`,
							cat ? 'Its channels move out of the category; they are not deleted.' : 'Its messages stay on members’ devices but the channel disappears for everyone.',
							async () => {
								await app.act(cat ? { type: 'deleteCategory', id: cat.id } : { type: 'deleteChannel', id: ch!.id }, cat ? 'Category deleted' : 'Channel deleted');
								onclose();
							}
						)}
				>
					<Icon name="trash" size={17} class="shrink-0 opacity-70" />Delete {cat ? 'category' : 'channel'}
				</button>
			{/if}
		</nav>

		<div class="sheet my-2 mr-2 flex min-w-0 flex-1 flex-col max-md:m-0 max-md:rounded-none {showNav ? 'max-md:hidden' : ''}">
			<header class="bar max-md:px-3">
				<button class="icon-btn -ml-2 shrink-0 md:hidden" onclick={() => (showNav = true)} aria-label="Back to sections" title="Back"><Icon name="chevron" size={18} class="rotate-90" /></button>
				<h2 class="min-w-0 max-md:flex-1 max-md:truncate font-semibold tracking-tight">{tab === 'overview' ? 'Overview' : 'Permissions'}</h2>
				<div class="mx-2 h-5 w-px bg-line max-md:hidden"></div>
				<p class="min-w-0 flex-1 truncate text-sm text-muted max-md:hidden">{label}</p>
				<button class="icon-btn" onclick={onclose} aria-label="Close" title="Close (Esc)"><Icon name="x" /></button>
			</header>
			<div class="min-h-0 flex-1 overflow-y-auto">
				{#if tab === 'overview'}
					<div class="mx-auto max-w-2xl px-6 py-6">
						<label class="label" for="csn">{cat ? 'Category' : 'Channel'} name</label>
						<input id="csn" class="input mb-4" bind:value={name} maxlength={cat ? 32 : 48} disabled={!canManage} />
						{#if ch}
							{#if ch.kind !== 'voice'}
								<label class="label" for="cst">Topic</label>
								<textarea id="cst" class="input mb-4 h-20 resize-none" bind:value={topic} maxlength="200" disabled={!canManage}></textarea>
								<label class="label" for="css">Slowmode</label>
								<select id="css" class="input mb-1" bind:value={slowmode} disabled={!canManage}>
									{#each SLOW as [v, l] (v)}<option value={v}>{l}</option>{/each}
								</select>
								<p class="mb-4 text-xs text-faint">How long members wait between messages. Members who can manage messages or channels are exempt. Other members' clients drop messages sent faster.</p>
							{/if}
							{#if ch.kind !== 'voice' && c.proto >= 4}
								<label class="label" for="csk">Keep messages</label>
								<select id="csk" class="input mb-1" bind:value={keep} disabled={!canKeep} data-testid="channel-retention">
									<option value={-1}>Same as the community ({RETENTION.find(([v]) => v === c.policy.retentionDays)?.[1].toLowerCase() ?? `${c.policy.retentionDays} days`})</option>
									{#each RETENTION as [v, l] (v)}<option value={v}>{l}</option>{/each}
								</select>
								<p class="mb-4 text-xs text-faint">Older messages in this channel are deleted from every member's device. Needs permission to manage the community.</p>
							{/if}
							<label class="label" for="csc">Category</label>
							<select id="csc" class="input" bind:value={moveTo} disabled={!canManage}>
								<option value="">No category</option>
								{#each c.categories as k (k.id)}<option value={k.id}>{k.name}</option>{/each}
							</select>
						{/if}
						{#if canManage}
							<div class="mt-6 flex justify-end gap-2">
								{#if dirty}<span class="self-center text-xs text-warn">Unsaved changes</span>{/if}
								<button class="btn btn-primary" disabled={!dirty || !name.trim()} onclick={saveOverview}>Save changes</button>
							</div>
						{/if}
					</div>
				{:else}
					<div class="px-6 py-5">
						{#if ch && ch.category}
							<div class="mb-4 flex items-center gap-3 rounded-xl border border-line p-3 text-sm">
								<Icon name={ch.synced ? 'link' : 'info'} size={16} class={ch.synced ? 'text-secure' : 'text-warn'} />
								<span class="flex-1">
									{#if ch.synced}Permissions are synced with <b>{ch.categoryName}</b>. Changing them here stops the sync.{:else}Permissions are not synced with <b>{ch.categoryName}</b>.{/if}
								</span>
								{#if !ch.synced && canManage}
									<button class="btn py-1 text-xs" onclick={() => app.act({ type: 'moveChannel', id: ch.id, category: ch.category, position: ch.position, sync: true }, 'Synced with category')}>Sync now</button>
								{/if}
							</div>
						{/if}
						<div class="mb-5 flex items-center gap-3 rounded-xl border border-line p-4">
							<Icon name="lock" size={20} class="text-muted" />
							<div class="flex-1 text-sm">
								<div class="font-medium">Private {cat ? 'category' : 'channel'}</div>
								<div class="text-xs text-muted">Only roles and members you add below can see it.</div>
							</div>
							<button class="btn {isPrivate ? 'btn-primary' : ''}" disabled={!canManage} onclick={() => setPrivate(!isPrivate)}>{isPrivate ? 'Private' : 'Make private'}</button>
						</div>

						<div class="flex min-h-0 gap-5 max-md:flex-col">
							<div class="w-60 shrink-0 max-md:w-auto">
								<div class="eyebrow mb-2">Roles and members</div>
								{#each targets as t (t.kind + t.id)}
									<button
										class="mb-0.5 flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-sm {picked === t.id && pickedKind === t.kind ? 'bg-bg-3' : 'hover:bg-bg-3/60'}"
										onclick={() => {
											picked = t.id;
											pickedKind = t.kind;
										}}
									>
										{#if t.kind === 'member'}<Avatar id={t.id} name={t.name} size={20} />{:else}<Icon name="shield" size={15} class="text-faint" />{/if}
										<span class="truncate" style:color={inkColor(t.color)}>{t.name}</span>
									</button>
								{/each}
								{#if canManage}
									<select class="input mt-2 text-sm" bind:value={adding} onchange={addTarget} aria-label="Add a role or member">
										<option value="">+ Add role or member</option>
										<optgroup label="Roles">
											{#each c.roles.filter((r) => r.id !== EVERYONE && !overwrites.some((o) => o.kind === 'role' && o.id === r.id)) as r (r.id)}<option value="role:{r.id}">{r.name}</option>{/each}
										</optgroup>
										<optgroup label="Members">
											{#each c.members.filter((m) => !overwrites.some((o) => o.kind === 'member' && o.id === m.id)) as m (m.id)}<option value="member:{m.id}">{m.name}</option>{/each}
										</optgroup>
									</select>
								{/if}
							</div>
							<div class="min-w-0 flex-1">
								<div class="mb-2 flex items-center gap-2">
									<span class="eyebrow flex-1">Permissions for {targets.find((t) => t.id === picked && t.kind === pickedKind)?.name ?? (pickedKind === 'member' ? app.memberName(picked) : c.roles.find((r) => r.id === picked)?.name)}</span>
									{#if canManage && picked !== EVERYONE && overwrites.some((o) => o.kind === pickedKind && o.id === picked)}
										<button class="btn btn-ghost py-0.5 text-xs text-danger" onclick={() => app.act({ type: 'clearOverwrite', scope, scopeId, target: pickedKind, targetId: picked }, 'Removed').then(() => (picked = EVERYONE, pickedKind = 'role'))}>Remove</button>
									{/if}
								</div>
								<div class="flex flex-col divide-y divide-line rounded-xl border border-line">
									{#each perms as k (k)}
										{@const [l, d] = permInfo(k)}
										{@const s = stateOf(current, P[k])}
										<div class="flex items-center gap-3 p-3">
											<div class="flex-1 text-sm"><div class="font-medium">{l}</div><div class="text-xs text-muted">{d}</div></div>
											<div class="flex overflow-hidden rounded-lg border border-line" role="radiogroup" aria-label={l}>
												{#each TRI as [v, icon, t, on] (v)}
													<button
														class="grid size-8 place-items-center {s === v ? on : 'text-faint hover:bg-bg-3'}"
														role="radio"
														aria-checked={s === v}
														title={t}
														aria-label={t}
														disabled={!canManage || !hasPerm(c.myPerms, P[k])}
														onclick={() => s !== v && set(P[k], v)}
													>
														{#if icon === 'slash'}<span class="text-base leading-none">/</span>{:else}<Icon name={icon} size={15} />{/if}
													</button>
												{/each}
											</div>
										</div>
									{/each}
								</div>
								<p class="mt-3 text-xs text-faint">Order: @everyone, then roles (denies, then allows), then members. Administrators and the owner ignore channel permissions.</p>
							</div>
						</div>
					</div>
				{/if}
			</div>
		</div>
	</div>
{/if}
