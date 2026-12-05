<script lang="ts">
	import { app, type ServerTab } from '#lib/state.svelte.ts';
	import { P, PERM_GROUPS, OWNER_RANK, RETENTION, DEFAULT_POLICY, hasPerm, hasBit, togglePerm, type Footprint, type Policy, type Role } from '#lib/types.ts';
	import { copy, fmtBytes, fmtDay, fmtFull, fmtRelative, hexColor, inkColor, shortFp } from '#lib/util.ts';
	import Icon from './Icon.svelte';
	import Avatar from './Avatar.svelte';
	import Toggle from './Toggle.svelte';
	import SecuritySettings from './SecuritySettings.svelte';
	import { emojiImage, emojiName, squareWebp, toBase64 } from '#lib/images.ts';
	import { emojis } from '#lib/cemoji.svelte.ts';

	let { tab: asked, role: startRole, onclose }: { tab?: ServerTab; role?: string; onclose: () => void } = $props();
	// svelte-ignore state_referenced_locally
	const start: ServerTab = asked ?? 'overview';

	const c = $derived(app.community);
	const perms = $derived(c?.myPerms ?? 0);
	const owner = $derived(!!c && c.owner === c.myId);
	const rank = $derived(c?.myRank ?? 0);
	const can = (bit: number) => hasPerm(perms, bit);
	const EVERYONE = '00'.repeat(16);

	// label, icon, description, visible
	const TABS = $derived<Record<ServerTab, [string, string, string, boolean]>>({
		overview: ['Overview', 'settings', 'Name, icon and rules', true],
		roles: ['Roles', 'shield', 'Who can do what. Higher roles manage the ones below them.', true],
		members: ['Members', 'users', 'Everyone in this community', true],
		emoji: ['Emoji', 'smile', 'Custom emojis, and whether members may use them elsewhere', true],
		storage: ['Storage', 'clock', 'What every member keeps, and for how long', true],
		invites: ['Invites', 'link', 'Links that let people in', can(P.INVITE) || can(P.MANAGE_COMMUNITY)],
		bans: ['Bans', 'x', 'Members removed for good', can(P.BAN)],
		log: ['Audit log', 'history', 'Every change, signed by whoever made it', can(P.VIEW_AUDIT_LOG)],
		safety: ['Relays & safety', 'globe', 'Where messages travel, and shared blocklists', can(P.MANAGE_COMMUNITY)],
		security: ['Security', 'lock', 'Co-signing, probation and the recovery council', true],
		danger: [owner ? 'Ownership' : 'Leave', owner ? 'crown' : 'logout', owner ? 'Hand the community to someone else' : 'Leave this community', true]
	});
	const GROUPS: [string, ServerTab[]][] = [
		['Community', ['overview', 'roles', 'members', 'emoji', 'storage', 'invites']],
		['Moderation', ['bans', 'log', 'safety', 'security']],
		['', ['danger']]
	];
	// svelte-ignore state_referenced_locally
	let tab = $state<ServerTab>(start);
	/** Phones show the section list or one section, with a back button. */
	// Opened on a particular section (a link from elsewhere): show it.
	// svelte-ignore state_referenced_locally
	let showNav = $state(!asked);
	const now = $derived(Date.now());

	// ---- overview
	let name = $state(app.community?.name ?? '');
	let rules = $state(app.community?.rules ?? '');
	let iconBusy = $state(false);

	/** Shrink an image to 128 px and encode it under the 64 KB limit. */
	async function pickIcon(file: File) {
		iconBusy = true;
		try {
			const icon = toBase64(await squareWebp(file, 128, 60_000, true));
			await app.act({ type: 'setIcon', icon }, 'Icon updated');
		} catch (e) {
			app.toast('error', e instanceof Error ? e.message : String(e));
		} finally {
			iconBusy = false;
		}
	}

	// ---- storage
	type Feature = 'attachments' | 'reactions' | 'edits' | 'pins' | 'nicknames' | 'emojis' | 'icon' | 'privateChannels';
	const FEATURES: [Feature, string, string][] = [
		['attachments', 'Attachments', 'Files and pictures in messages. The largest part of most communities.'],
		['reactions', 'Reactions', 'Emoji reactions under messages.'],
		['edits', 'Editing', 'Members change their messages after sending. Off, a message stays as it was sent.'],
		['pins', 'Pinned messages', 'Switching this off removes the pins there are.'],
		['nicknames', 'Nicknames', 'Per-community names. Switching this off clears them.'],
		['emojis', 'Custom emojis', 'Every member keeps every emoji picture. Switching this off deletes them.'],
		['icon', 'Community icon', 'Switching this off removes the icon.'],
		['privateChannels', 'Private channels', 'Each one is a separate encrypted group that every viewer stores. Off, no new channel can be hidden from everyone.']
	];
	const SIZES: [number, string][] = [
		[0, 'App limit'],
		[1, '1 MB'],
		[5, '5 MB'],
		[10, '10 MB'],
		[25, '25 MB']
	];
	const clonePolicy = (p?: Policy): Policy => JSON.parse(JSON.stringify(p ?? DEFAULT_POLICY));
	let pol = $state<Policy>(clonePolicy(app.community?.policy));
	const polDirty = $derived(!!c && JSON.stringify(pol) !== JSON.stringify(c.policy));
	const ownRetention = $derived(c ? Object.keys(c.policy.channelRetention).length : 0);
	let foot = $state<Footprint | null>(null);
	$effect(() => {
		if (tab !== 'storage' || !c) return;
		// Measured again after a change to the policy or the format.
		void [c.proto, c.policy.retentionDays, c.policy.attachments];
		app.call<Footprint>('footprint', { conv: c.id }).then(
			(f) => (foot = f),
			() => (foot = null)
		);
	});
	const WARN = { info: 'border-line text-muted', warn: 'border-warn/40 text-warn', danger: 'border-danger/50 text-danger' };
	async function savePolicy() {
		if (!c) return;
		// Per-channel retention is set from each channel's own settings.
		const policy = { ...clonePolicy(pol), channelRetention: clonePolicy(c.policy).channelRetention };
		if (await app.act({ type: 'setStoragePolicy', policy }, 'Storage settings saved')) pol = policy;
	}
	function upgrade() {
		app.confirm(
			'Upgrade this community?',
			'Members on an older version of the app can no longer take part until they update. A notice is posted for them first. This cannot be undone.',
			() => app.upgradeCommunity()
		);
	}

	// ---- emoji
	const MAX_EMOJIS = 100;
	let emojiBusy = $state(false);
	let emojiFilter = $state('');
	const emojiList = $derived((c?.emojis ?? []).filter((e) => e.name.toLowerCase().includes(emojiFilter.trim().toLowerCase())));
	$effect(() => emojis.need((c?.emojis ?? []).map((e) => e.id)));

	async function uploadEmojis(files: FileList) {
		emojiBusy = true;
		const taken = new Set((c?.emojis ?? []).map((e) => e.name.toLowerCase()));
		let added = 0;
		try {
			for (const f of Array.from(files).slice(0, MAX_EMOJIS - (c?.emojis.length ?? 0))) {
				try {
					const { image, animated } = await emojiImage(f);
					let name = emojiName(f.name);
					for (let i = 2; taken.has(name.toLowerCase()); i++) name = `${emojiName(f.name).slice(0, 29)}_${i}`;
					taken.add(name.toLowerCase());
					if (await app.act({ type: 'addEmoji', name, image, animated })) added++;
				} catch (e) {
					app.toast('error', `${f.name}: ${e instanceof Error ? e.message : String(e)}`);
				}
			}
			if (added) app.toast('info', added === 1 ? 'Emoji added' : `${added} emojis added`);
		} finally {
			emojiBusy = false;
		}
	}

	function renameEmoji(id: string, old: string, input: HTMLInputElement) {
		const name = input.value.trim();
		if (name === old) return;
		if (!/^[A-Za-z0-9_]{2,32}$/.test(name)) {
			app.toast('error', 'Emoji names are 2 to 32 letters, digits or _.');
			input.value = old;
			return;
		}
		app.act({ type: 'renameEmoji', id, name }, `Renamed to :${name}:`).then((ok) => {
			if (!ok) input.value = old;
		});
	}

	// ---- roles
	const roles = $derived(c?.roles ?? []);
	// svelte-ignore state_referenced_locally
	let selected = $state<string | null>(startRole ?? null);
	const sel = $derived(roles.find((r) => r.id === selected) ?? null);
	let roleTab = $state<'display' | 'perms' | 'members'>('display');
	let rName = $state('');
	let rColor = $state('#99aab5');
	let rHoist = $state(false);
	let rMention = $state(false);
	let rIcon = $state('');
	let rPerms = $state(0);
	let permFilter = $state('');
	let addMember = $state('');
	const SWATCHES = [0x1abc9c, 0x2ecc71, 0x3498db, 0x9b59b6, 0xe91e63, 0xf1c40f, 0xe67e22, 0xe74c3c, 0x95a5a6, 0x607d8b];

	const editable = (r: Role) => r.position < rank || owner;
	const toHex = (n: number) => '#' + (n || 0x99aab5).toString(16).padStart(6, '0');

	function load(r: Role | null) {
		if (!r) return;
		rName = r.name;
		rColor = toHex(r.color);
		rHoist = r.hoist;
		rMention = r.mentionable;
		rIcon = r.icon;
		rPerms = r.perms;
	}
	$effect(() => {
		// Reload the editor when another role is picked.
		const id = selected;
		load(roles.find((r) => r.id === id) ?? null);
	});
	const dirty = $derived(
		!!sel && (rName !== sel.name || parseInt(rColor.slice(1), 16) !== (sel.color || 0x99aab5) || rHoist !== sel.hoist || rMention !== sel.mentionable || rIcon !== sel.icon || rPerms !== sel.perms)
	);

	async function saveRole() {
		if (!sel) return;
		const color = parseInt(rColor.slice(1), 16);
		if (rName !== sel.name || color !== (sel.color || 0x99aab5) || rPerms !== sel.perms) {
			await app.act({ type: 'editRole', id: sel.id, name: rName.trim() || sel.name, color, perms: rPerms }, 'Role saved');
		}
		if (sel.id !== EVERYONE && (rHoist !== sel.hoist || rMention !== sel.mentionable || rIcon !== sel.icon)) {
			await app.act({ type: 'setRoleStyle', id: sel.id, hoist: rHoist, mentionable: rMention, icon: rIcon.trim() }, 'Role saved');
		}
	}

	async function newRole() {
		const before = new Set(roles.map((r) => r.id));
		const ok = await app.act({ type: 'createRole', name: 'new role', color: 0x99aab5, perms: 0 }, 'Role created');
		if (!ok) return;
		await app.refreshCommunity();
		const fresh = app.community?.roles.find((r) => !before.has(r.id));
		if (fresh) {
			selected = fresh.id;
			roleTab = 'display';
		}
	}

	// Drag to reorder roles below your own.
	let dragging = $state<string | null>(null);
	let over = $state<string | null>(null);
	async function drop(target: string) {
		const from = dragging;
		dragging = over = null;
		if (!from || from === target) return;
		const movable = roles.filter((r) => r.id !== EVERYONE && editable(r)); // highest first
		const ids = movable.map((r) => r.id).filter((id) => id !== from);
		const at = ids.indexOf(target);
		if (at < 0) return;
		ids.splice(at, 0, from);
		await app.act({ type: 'reorderRoles', order: ids.reverse() }, 'Roles reordered');
	}

	function permsMatching(f: string) {
		const q = f.trim().toLowerCase();
		return PERM_GROUPS.map((g) => ({ ...g, perms: g.perms.filter(([, l, d]) => !q || l.toLowerCase().includes(q) || d.toLowerCase().includes(q)) })).filter((g) => g.perms.length);
	}

	// ---- members
	let mFilter = $state('');
	const members = $derived(
		(c?.members ?? []).filter((m) => {
			const q = mFilter.trim().toLowerCase();
			return !q || m.name.toLowerCase().includes(q) || m.displayName.toLowerCase().includes(q) || m.fingerprint.toLowerCase().includes(q);
		})
	);
	const roleById = (id: string) => roles.find((r) => r.id === id);

	// ---- log
	let logKind = $state('');
	let logActor = $state('');
	const KINDS: Record<string, string> = {
		ban: 'Bans',
		emoji: 'Emoji',
		kick: 'Kicks',
		probation: 'Probation',
		timeout: 'Timeouts',
		message: 'Removed messages',
		pin: 'Pins',
		role: 'Roles',
		memberRoles: 'Member roles',
		nickname: 'Nicknames',
		createChannel: 'Channel created',
		editChannel: 'Channel edited',
		moveChannel: 'Channel moved',
		deleteChannel: 'Channel deleted',
		category: 'Categories',
		permissions: 'Permissions',
		ownership: 'Ownership',
		community: 'Community settings'
	};
	const log = $derived((c?.modLog ?? []).filter((e) => (!logKind || e.kind === logKind) && (!logActor || e.actor === logActor)));

	// ---- safety
	const lines = (t: string) =>
		t
			.split(/\s+/)
			.map((x) => x.trim())
			.filter(Boolean);
	let relays = $state(app.community?.relays.join('\n') ?? '');
	let blocklists = $state(app.community?.blocklists.join('\n') ?? '');

	// ---- ownership
	let heir = $state('');
	let confirmName = $state('');
</script>

<svelte:window onkeydown={(e) => e.key === 'Escape' && !app.switcher && onclose()} />

{#if c}
	<div class="pop safe-pad fixed inset-0 z-40 flex bg-bg-0" role="dialog" aria-modal="true" aria-label="Community settings" data-testid="server-settings">
		<nav class="flex w-64 shrink-0 flex-col gap-0.5 overflow-y-auto px-3 py-3 {showNav ? 'max-md:w-auto max-md:flex-1' : 'max-md:hidden'}" aria-label="Community settings sections">
			<div class="mb-1 flex h-11 items-center gap-1.5">
				<button class="icon-btn" onclick={onclose} aria-label="Back to conversations" title="Back (Esc)"><Icon name="chevron" size={18} class="rotate-90" /></button>
				<h1 class="truncate text-[1.02rem] font-semibold tracking-tight">{c.name}</h1>
			</div>
			{#each GROUPS as [group, ids] (group)}
				{@const shown = ids.filter((id) => TABS[id][3])}
				{#if shown.length}
				{#if group}<div class="eyebrow px-2.5 pt-3 pb-1">{group}</div>{:else}<div class="my-2 h-px bg-line"></div>{/if}
				{#each shown as id (id)}
					{@const [label, icon] = TABS[id]}
					<button
						class="flex items-center gap-2.5 rounded-lg px-2.5 py-1.5 text-left {tab === id ? 'bg-bg-3 text-text' : id === 'danger' && !owner ? 'text-danger hover:bg-danger/10' : 'text-muted hover:bg-bg-3/70 hover:text-text'}"
						aria-current={tab === id ? 'page' : undefined}
						onclick={() => ((tab = id), (showNav = false))}
					>
						<Icon name={icon} size={17} class="shrink-0 opacity-70" />{label}
					</button>
				{/each}
				{/if}
			{/each}
		</nav>

		<div class="sheet my-2 mr-2 flex min-w-0 flex-1 flex-col max-md:m-0 max-md:rounded-none {showNav ? 'max-md:hidden' : ''}">
			<header class="bar max-md:px-3">
				<button class="icon-btn -ml-2 shrink-0 md:hidden" onclick={() => (showNav = true)} aria-label="Back to sections" title="Back"><Icon name="chevron" size={18} class="rotate-90" /></button>
				<h2 class="min-w-0 max-md:flex-1 max-md:truncate font-semibold tracking-tight">{TABS[tab][0]}</h2>
				<div class="mx-2 h-5 w-px bg-line max-md:hidden"></div>
				<p class="min-w-0 flex-1 truncate text-sm text-muted max-md:hidden">{TABS[tab][2]}</p>
				<button class="icon-btn" onclick={onclose} aria-label="Close community settings" title="Close (Esc)"><Icon name="x" /></button>
			</header>
			<div class="min-h-0 flex-1 overflow-y-auto">
				{#if tab === 'roles'}
					<div class="flex h-full min-h-0 max-md:h-auto max-md:flex-col">
						<div class="flex w-64 shrink-0 flex-col border-r border-line max-md:max-h-64 max-md:w-auto max-md:border-r-0 max-md:border-b">
							<div class="flex items-center gap-2 p-3">
								<span class="eyebrow flex-1">Roles · {roles.length}</span>
								{#if can(P.MANAGE_ROLES)}<button class="btn py-1 text-xs" onclick={newRole} data-testid="new-role"><Icon name="plus" size={14} /> Create</button>{/if}
							</div>
							<ul class="min-h-0 flex-1 overflow-y-auto px-2 pb-3" aria-label="Roles, highest first">
								{#each roles as r (r.id)}
									{@const movable = r.id !== EVERYONE && editable(r) && can(P.MANAGE_ROLES)}
									<li
										draggable={movable}
										ondragstart={() => (dragging = r.id)}
										ondragover={(e) => {
											if (dragging && movable) {
												e.preventDefault();
												over = r.id;
											}
										}}
										ondragleave={() => over === r.id && (over = null)}
										ondrop={() => drop(r.id)}
										ondragend={() => (dragging = over = null)}
										class="rounded-lg {over === r.id ? 'ring-2 ring-accent' : ''}"
									>
										<button
											class="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-left text-sm {selected === r.id ? 'bg-bg-3' : 'hover:bg-bg-3/60'}"
											onclick={() => {
												selected = r.id;
												roleTab = r.id === EVERYONE ? 'perms' : 'display';
											}}
										>
											{#if movable}<span class="cursor-grab text-faint" aria-hidden="true">⋮⋮</span>{:else}<Icon name="lock" size={12} class="text-faint" />{/if}
											<span class="size-3 shrink-0 rounded-full" style="background:{(r.color && hexColor(r.color)) || '#99aab5'}"></span>
											<span class="min-w-0 flex-1 truncate" style:color={inkColor(r.color)}>{r.id === EVERYONE ? '@everyone' : r.name}</span>
											{#if r.icon}<span>{r.icon}</span>{/if}
											<span class="text-xs text-faint">{r.members}</span>
										</button>
									</li>
								{/each}
							</ul>
							<p class="border-t border-line p-3 text-xs text-faint">Drag to reorder. You can only change roles below your highest role{owner ? '; as owner you can change all of them' : ''}.</p>
						</div>

						<div class="min-w-0 flex-1 overflow-y-auto">
							{#if sel}
								{@const locked = !editable(sel) || !can(P.MANAGE_ROLES)}
								<div class="flex items-center gap-1 border-b border-line px-5 pt-3">
									{#each (sel.id === EVERYONE ? [['perms', 'Permissions']] : [['display', 'Display'], ['perms', 'Permissions'], ['members', `Members (${sel.members})`]]) as [id, label] (id)}
										<button class="-mb-px border-b-2 px-3 py-2 text-sm font-medium {roleTab === id ? 'border-accent text-text' : 'border-transparent text-muted hover:text-text'}" onclick={() => (roleTab = id as typeof roleTab)}>{label}</button>
									{/each}
								</div>
								<div class="px-5 py-4">
									{#if locked}
										<p class="mb-3 flex items-center gap-2 rounded-lg bg-bg-0 p-2.5 text-xs text-muted"><Icon name="lock" size={13} /> This role is at or above your highest role, so you can look but not change it.</p>
									{/if}
									{#if roleTab === 'display' && sel.id !== EVERYONE}
										<label class="label" for="rn">Role name</label>
										<input id="rn" class="input mb-4" bind:value={rName} maxlength="64" disabled={locked} />
										<span class="label">Colour</span>
										<div class="mb-4 flex flex-wrap items-center gap-2">
											{#each SWATCHES as s (s)}
												<button class="size-8 rounded-md ring-offset-2 ring-offset-bg-2 {parseInt(rColor.slice(1), 16) === s ? 'ring-2 ring-text' : ''}" style="background:{toHex(s)}" aria-label="Colour {toHex(s)}" disabled={locked} onclick={() => (rColor = toHex(s))}></button>
											{/each}
											<input type="color" class="h-8 w-12 cursor-pointer rounded-md border border-line bg-bg-0" bind:value={rColor} disabled={locked} aria-label="Custom colour" />
										</div>
										<label class="label" for="ri">Role icon (an emoji)</label>
										<input id="ri" class="input mb-4 w-24" bind:value={rIcon} maxlength="8" placeholder="🛡️" disabled={locked} />
										<div class="flex flex-col divide-y divide-line rounded-xl border border-line">
											<div class="flex items-center gap-3 p-3">
												<div class="flex-1 text-sm"><div class="font-medium">Show members separately</div><div class="text-xs text-muted">Members with this role get their own group in the member list.</div></div>
												<Toggle checked={rHoist} disabled={locked} label="Show members separately" onchange={(v) => (rHoist = v)} />
											</div>
											<div class="flex items-center gap-3 p-3">
												<div class="flex-1 text-sm"><div class="font-medium">Anyone can @mention this role</div><div class="text-xs text-muted">Otherwise only members allowed to mention everyone can.</div></div>
												<Toggle checked={rMention} disabled={locked} label="Anyone can mention this role" onchange={(v) => (rMention = v)} />
											</div>
										</div>
									{:else if roleTab === 'perms'}
										<input class="input mb-4" placeholder="Search permissions" bind:value={permFilter} aria-label="Search permissions" />
										{#each permsMatching(permFilter) as g (g.title)}
											<h3 class="eyebrow mt-4 mb-2">{g.title}</h3>
											<div class="flex flex-col divide-y divide-line rounded-xl border border-line">
												{#each g.perms as [k, label, desc] (k)}
													{@const mine = hasPerm(perms, P[k])}
													<div class="flex items-center gap-3 p-3">
														<div class="flex-1 text-sm">
															<div class="font-medium {k === 'ADMIN' ? 'text-warn' : ''}">{label}</div>
															<div class="text-xs text-muted">{desc}</div>
														</div>
														<Toggle
															checked={hasBit(rPerms, P[k])}
															disabled={locked || !mine}
															{label}
															onchange={(v) => (rPerms = togglePerm(rPerms, P[k], v))}
														/>
													</div>
												{/each}
											</div>
										{/each}
										<p class="mt-3 text-xs text-faint">You can only grant permissions you hold yourself.</p>
									{:else if roleTab === 'members'}
										{#if !locked}
											<div class="mb-3 flex gap-2">
												<select class="input" bind:value={addMember} aria-label="Member to add">
													<option value="">Add a member…</option>
													{#each c.members.filter((m) => !m.roles.includes(sel.id)) as m (m.id)}<option value={m.id}>{m.name}</option>{/each}
												</select>
												<button class="btn" disabled={!addMember} onclick={() => app.act({ type: 'assignRole', member: addMember, role: sel.id }, 'Role given').then(() => (addMember = ''))}>Add</button>
											</div>
										{/if}
										{#each c.members.filter((m) => m.roles.includes(sel.id)) as m (m.id)}
											<div class="flex items-center gap-3 rounded-lg px-2 py-1.5 hover:bg-bg-3/60">
												<Avatar id={m.id} name={m.name} size={28} color={m.color} />
												<span class="flex-1 text-sm">{m.name}</span>
												{#if !locked}<button class="icon-btn hover:!text-danger" title="Remove role" onclick={() => app.act({ type: 'unassignRole', member: m.id, role: sel.id }, 'Role removed')}><Icon name="x" size={15} /></button>{/if}
											</div>
										{:else}
											<p class="text-sm text-faint">No one has this role yet.</p>
										{/each}
									{/if}
									{#if !locked && roleTab !== 'members'}
										<div class="sticky bottom-0 mt-5 flex items-center gap-2 border-t border-line bg-bg-2 py-3">
											{#if sel.id !== EVERYONE}
												<button class="btn btn-ghost text-danger" onclick={() => app.confirm(`Delete @${sel.name}?`, 'Members lose it and its permissions. This cannot be undone.', async () => { await app.act({ type: 'deleteRole', id: sel.id }, 'Role deleted'); selected = null; })}>Delete role</button>
											{/if}
											<div class="flex-1"></div>
											{#if dirty}<span class="text-xs text-warn">Unsaved changes</span>{/if}
											<button class="btn btn-ghost" disabled={!dirty} onclick={() => load(sel)}>Reset</button>
											<button class="btn btn-primary" disabled={!dirty} onclick={saveRole} data-testid="save-role">Save changes</button>
										</div>
									{/if}
								</div>
							{:else}
								<div class="grid h-full place-items-center p-8 text-center text-sm text-muted">
									<div>
										<Icon name="shield" size={28} class="mx-auto mb-2 text-faint" />
										Pick a role to see or change it. Everyone has <b>@everyone</b>; the owner has every permission without a role.
									</div>
								</div>
							{/if}
						</div>
					</div>
				{:else}
					<div class="mx-auto w-full max-w-2xl px-6 py-6">
						{#if tab === 'overview'}
							{@const edit = can(P.MANAGE_COMMUNITY)}
							<div class="mb-6 flex items-center gap-4">
								<div class="grid size-20 shrink-0 place-items-center overflow-hidden rounded-[22px] bg-bg-3 text-2xl font-semibold">
									{#if c.icon}<img src={c.icon} alt="" class="size-full object-cover" />{:else}{c.name.slice(0, 2)}{/if}
								</div>
								{#if edit}
									<div class="flex flex-col gap-2">
										<label class="btn cursor-pointer {iconBusy ? 'opacity-50' : ''}">
											<Icon name="file" size={15} /> Upload icon
											<input type="file" accept="image/*" class="sr-only" disabled={iconBusy} onchange={(e) => e.currentTarget.files?.[0] && pickIcon(e.currentTarget.files[0])} />
										</label>
										{#if c.icon}<button class="btn btn-ghost text-xs" onclick={() => app.act({ type: 'setIcon', icon: '' }, 'Icon removed')}>Remove icon</button>{/if}
										<span class="text-xs text-faint">Square images work best. It is shrunk to 128 px.</span>
									</div>
								{/if}
							</div>
							<label class="label" for="cname">Community name</label>
							<div class="mb-5 flex gap-2">
								<input id="cname" class="input" bind:value={name} maxlength="64" disabled={!edit} />
								{#if edit}<button class="btn" disabled={name === c.name || !name.trim()} onclick={() => app.act({ type: 'rename', name: name.trim() }, 'Community renamed')}>Save</button>{/if}
							</div>
							<label class="label" for="rules">Rules</label>
							<textarea id="rules" class="input h-40 resize-y" bind:value={rules} disabled={!edit} placeholder="What is and is not OK here."></textarea>
							{#if edit}
								<div class="mt-2 flex justify-end"><button class="btn" disabled={rules === c.rules} onclick={() => app.act({ type: 'setRules', rules }, 'Rules updated')}>Save rules</button></div>
							{/if}
							<div class="mt-6 grid grid-cols-3 gap-3 text-sm">
								<div class="rounded-lg bg-bg-0 p-3"><div class="text-xs text-faint">Owner</div><div class="truncate font-medium">{app.memberName(c.owner)}</div></div>
								<div class="rounded-lg bg-bg-0 p-3"><div class="text-xs text-faint">Members</div><div class="font-medium">{c.members.length}</div></div>
								<div class="rounded-lg bg-bg-0 p-3"><div class="text-xs text-faint">Signed changes</div><div class="font-medium">{c.ledgerOps}</div></div>
							</div>
						{:else if tab === 'members'}
							<input class="input mb-4" placeholder="Search members" bind:value={mFilter} aria-label="Search members" />
							{#each members as m (m.id)}
								<button class="mb-1 flex w-full items-center gap-3 rounded-lg p-2 text-left hover:bg-bg-3/60" onclick={() => (app.modal = { kind: 'member', member: m.id })}>
									<Avatar id={m.id} name={m.name} size={34} color={m.color} />
									<div class="min-w-0 flex-1">
										<div class="flex items-center gap-1.5 font-medium" style:color={inkColor(m.color)}>
											{m.name}
											{#if m.owner}<Icon name="crown" size={14} class="text-warn" />{/if}
											{#if m.id === c.myId}<span class="text-xs font-normal text-faint">(you)</span>{/if}
										</div>
										<div class="flex flex-wrap items-center gap-1 text-xs text-faint">
											{#if m.nick}<span>{m.displayName} ·</span>{/if}
											<span class="font-mono">{shortFp(m.fingerprint)}</span>
											<span>· joined {fmtDay(m.joined)}</span>
											{#if m.probation}<span class="text-warn">· on probation</span>{/if}
											{#if m.rejoined}<span class="text-warn" title="Left and joined again right away: usually a new device, possibly someone else holding their recovery phrase.">· rejoined</span>{/if}
											{#each m.roles as rid (rid)}
												{@const r = roleById(rid)}
												{#if r}<span class="chip py-0" style:color={inkColor(r.color)}>{r.icon} {r.name}</span>{/if}
											{/each}
										</div>
									</div>
									<Icon name="chevron" size={16} class="-rotate-90 text-faint" />
								</button>
							{:else}
								<p class="text-sm text-faint">No member matches.</p>
							{/each}
						{:else if tab === 'emoji'}
							<div class="mb-4 flex items-start gap-4">
								<div class="flex-1 text-sm text-muted">
									<p>Custom emojis for this community. Where allowed below, members can also use them in other communities and DMs: the picture travels with the message, encrypted like it.</p>
									<p class="mt-1 text-xs text-faint">PNG, JPEG, WebP or GIF. Pictures are shrunk to 128 px; animated GIFs and WebPs are kept as they are, up to 128 KB. Names: 2 to 32 letters, digits or _.</p>
								</div>
								{#if can(P.MANAGE_EMOJIS)}
									<label class="btn shrink-0 cursor-pointer {emojiBusy || c.emojis.length >= MAX_EMOJIS ? 'pointer-events-none opacity-50' : ''}">
										<Icon name="plus" size={15} /> {emojiBusy ? 'Uploading…' : 'Upload emoji'}
										<input
											type="file"
											accept="image/png,image/jpeg,image/webp,image/gif"
											multiple
											class="sr-only"
											disabled={emojiBusy || c.emojis.length >= MAX_EMOJIS}
											data-testid="emoji-upload"
											onchange={(e) => {
												const el = e.currentTarget;
												if (el.files?.length) uploadEmojis(el.files).then(() => (el.value = ''));
											}}
										/>
									</label>
								{/if}
							</div>
							<div class="mb-4 flex items-center gap-4 rounded-xl border border-line p-4">
								<div class="flex-1 text-sm">
									<div class="font-medium">Let members use these elsewhere</div>
									<p class="mt-0.5 text-xs text-muted">
										In other communities and DMs. The picture goes along with the message, so people there may tell that the sender is in this community. Turned off, these emojis work only here; pictures already sent elsewhere stay there.
									</p>
								</div>
								<Toggle
									label="Let members use these elsewhere"
									checked={c.emojisShared}
									disabled={!can(P.MANAGE_COMMUNITY)}
									onchange={(v) => app.act({ type: 'setEmojiSharing', allow: v }, v ? 'Members can use these emojis elsewhere' : 'These emojis now work only here')}
								/>
							</div>
							<div class="mb-3 flex items-center gap-3">
								<input class="input flex-1" placeholder="Search emojis" bind:value={emojiFilter} aria-label="Search emojis" />
								<span class="text-xs whitespace-nowrap text-faint" data-testid="emoji-count">{c.emojis.length} / {MAX_EMOJIS}</span>
							</div>
							{#each emojiList as e (e.id)}
								{@const by = c.members.find((m) => m.id === e.by)}
								<div class="group mb-1 flex items-center gap-3 rounded-lg p-2 hover:bg-bg-3/60" data-testid="emoji-row">
									<div class="grid size-10 shrink-0 place-items-center rounded-md bg-bg-0">
										{#if emojis.urls[e.id]}<img src={emojis.urls[e.id]} alt=":{e.name}:" class="size-8 object-contain" />{/if}
									</div>
									{#if can(P.MANAGE_EMOJIS)}
										<span class="text-faint">:</span>
										<input
											class="input -mx-2 h-8 w-48 bg-transparent font-mono text-sm hover:bg-bg-0 focus:bg-bg-0"
											value={e.name}
											maxlength="32"
											aria-label="Name of :{e.name}:"
											onkeydown={(ev) => ev.key === 'Enter' && ev.currentTarget.blur()}
											onblur={(ev) => renameEmoji(e.id, e.name, ev.currentTarget)}
										/>
										<span class="text-faint">:</span>
									{:else}
										<span class="font-mono text-sm">:{e.name}:</span>
									{/if}
									{#if e.animated}<span class="chip py-0 text-[0.65rem]">GIF</span>{/if}
									<span class="flex flex-1 items-center justify-end gap-1.5 truncate text-xs text-faint">
										{#if by}<Avatar id={by.id} name={by.name} size={18} color={by.color} /> {by.name}{:else}a former member{/if}
									</span>
									{#if can(P.MANAGE_EMOJIS)}
										<button
											class="icon-btn opacity-0 group-hover:opacity-100 hover:!text-danger focus:opacity-100"
											title="Delete :{e.name}:"
											aria-label="Delete :{e.name}:"
											onclick={(ev) => {
												const run = () => void app.act({ type: 'deleteEmoji', id: e.id }, `Deleted :${e.name}:`);
												if (ev.shiftKey) run();
												else app.confirm(`Delete :${e.name}:?`, 'It disappears from the community. Messages that used it show its name instead.', run);
											}}><Icon name="trash" size={16} /></button
										>
									{/if}
								</div>
							{:else}
								<p class="text-sm text-faint">{c.emojis.length ? 'No emoji matches.' : 'No custom emojis yet.'}</p>
							{/each}
						{:else if tab === 'storage'}
							{@const edit = can(P.MANAGE_COMMUNITY)}
							{#if foot}
								<div class="mb-3 grid grid-cols-4 gap-3 text-sm" data-testid="footprint">
									<div class="rounded-lg bg-bg-0 p-3"><div class="text-xs text-faint">Size</div><div class="font-medium capitalize">{foot.tier}</div><div class="text-xs text-faint">{foot.members} members · {foot.devices} devices</div></div>
									<div class="rounded-lg bg-bg-0 p-3"><div class="text-xs text-faint">On every device</div><div class="font-medium">{fmtBytes(foot.joinBytes)}</div><div class="text-xs text-faint">group and {foot.ledgerOps} signed changes</div></div>
									<div class="rounded-lg bg-bg-0 p-3"><div class="text-xs text-faint">Messages here</div><div class="font-medium">{fmtBytes(foot.messageBytes)}</div><div class="text-xs text-faint">{foot.messages.toLocaleString()} kept · files {fmtBytes(foot.fileBytes)}</div></div>
									<div class="rounded-lg bg-bg-0 p-3"><div class="text-xs text-faint">{foot.retentionDays ? 'Levels off at' : 'Grows per year'}</div><div class="font-medium">{fmtBytes(foot.yearBytes)}</div><div class="text-xs text-faint">at last month's pace</div></div>
								</div>
								{#each foot.warnings as w (w.text)}
									<div class="mb-2 flex gap-2 rounded-lg border px-3 py-2 text-xs {WARN[w.level]}" data-testid="footprint-warning">
										<Icon name="shield" size={14} class="mt-0.5 shrink-0" /><span>{w.text}</span>
									</div>
								{/each}
								<div class="mb-5"></div>
							{/if}
							{#if c.proto < 4 && !owner}
								<p class="text-sm text-muted" data-testid="upgrade-card">
									This community uses the older format, so its storage settings are fixed. Only the owner, {app.memberName(c.owner)}, can upgrade it.
								</p>
							{:else if c.proto < 4}
								<div class="rounded-xl border border-line p-4" data-testid="upgrade-card">
									<h3 class="font-semibold">This community uses the older format</h3>
									<p class="mt-1 text-sm text-muted">
										In it, the record of every change is kept for good on every member's device, and nothing can be switched off or expire. Upgrading lets devices drop old records, lets the community decide what is kept, and closes several ways a member could tamper with the group while others are offline.
									</p>
									<p class="mt-2 text-sm text-muted">Members on an older version of the app are locked out until they update. A notice is posted in the first channel before the switch.</p>
									<div class="mt-4 flex justify-end"><button class="btn btn-primary" onclick={upgrade} data-testid="upgrade">Upgrade community</button></div>
								</div>
							{:else}
								<label class="label" for="keep">Keep messages</label>
								<select id="keep" class="input mb-1" bind:value={pol.retentionDays} disabled={!edit} data-testid="retention">
									{#each RETENTION as [v, l] (v)}<option value={v}>{l}</option>{/each}
									{#if !RETENTION.some(([v]) => v === pol.retentionDays)}<option value={pol.retentionDays}>{pol.retentionDays} days</option>{/if}
								</select>
								<p class="mb-5 text-xs text-faint">
									Older messages and their files are deleted from every member's device, also for members who come back after a long time. It cannot bring back what was already deleted, and it cannot stop someone from copying a message while they can read it.
									{#if ownRetention}{ownRetention} channel{ownRetention === 1 ? ' has' : 's have'} their own setting.{:else}Single channels can have their own setting in their channel settings.{/if}
								</p>

								<div class="eyebrow mb-2">Features</div>
								<p class="mb-3 text-xs text-muted">Everything switched off here is refused by every member's app, so it takes no room on anyone's device.</p>
								<div class="mb-5 divide-y divide-line rounded-xl border border-line">
									{#each FEATURES as [key, title, text] (key)}
										<div class="flex items-center gap-4 p-3.5">
											<div class="flex-1 text-sm">
												<div class="font-medium">{title}</div>
												<p class="mt-0.5 text-xs text-muted">{text}</p>
											</div>
											{#if key === 'attachments' && pol.attachments}
												<select class="input w-28 text-xs" bind:value={pol.maxAttachmentMb} disabled={!edit} aria-label="Largest attachment">
													{#each SIZES as [v, l] (v)}<option value={v}>{l}</option>{/each}
													{#if !SIZES.some(([v]) => v === pol.maxAttachmentMb)}<option value={pol.maxAttachmentMb}>{pol.maxAttachmentMb} MB</option>{/if}
												</select>
											{/if}
											<Toggle label={title} checked={pol[key]} disabled={!edit} onchange={(v) => (pol[key] = v)} />
										</div>
									{/each}
								</div>

								<div class="eyebrow mb-2">History</div>
								<div class="divide-y divide-line rounded-xl border border-line">
									<div class="flex items-center gap-4 p-3.5">
										<div class="flex-1 text-sm">
											<div class="font-medium">Members fill in what they missed</div>
											<p class="mt-0.5 text-xs text-muted">A member who was away longer than relays hold messages gets them from another member, checked against each author's signature. Off, they see a gap instead, and devices do less work.</p>
										</div>
										<Toggle label="Members fill in what they missed" checked={pol.backfill} disabled={!edit} onchange={(v) => (pol.backfill = v)} />
									</div>
									<div class="flex items-center gap-4 p-3.5">
										<div class="flex-1 text-sm">
											<div class="font-medium">New members read earlier messages</div>
											<p class="mt-0.5 text-xs text-muted">Off, someone who joins sees only what is written from then on.</p>
										</div>
										<Toggle label="New members read earlier messages" checked={pol.historyForNewMembers} disabled={!edit || !pol.backfill} onchange={(v) => (pol.historyForNewMembers = v)} />
									</div>
								</div>
								{#if edit}
									<div class="mt-6 flex items-center justify-end gap-3">
										{#if polDirty}<span class="text-xs text-warn">Unsaved changes</span>{/if}
										<button class="btn" disabled={!polDirty} onclick={() => (pol = clonePolicy(c.policy))}>Reset</button>
										<button class="btn btn-primary" disabled={!polDirty} onclick={savePolicy} data-testid="save-policy">Save</button>
									</div>
								{:else}
									<p class="mt-4 text-xs text-faint">Only members who can manage the community change these.</p>
								{/if}
							{/if}
						{:else if tab === 'invites'}
							<div class="mb-4 flex items-center">
								<p class="flex-1 text-sm text-muted">Anyone holding a link can ask to join; an online member who may invite admits them.</p>
								{#if can(P.INVITE)}<button class="btn" onclick={() => (app.modal = 'invite')}><Icon name="plus" size={15} /> New invite</button>{/if}
							</div>
							{#each c.invites as i (i.id)}
								<div class="mb-2 flex items-center gap-3 rounded-lg bg-bg-0 p-3 text-sm">
									<span class="font-mono text-xs text-muted">{i.id.slice(0, 8)}</span>
									<span class="flex-1 text-xs text-faint">{i.uses}/{i.maxUses || '∞'} uses · expires {fmtRelative(i.expires, now)}{i.mine ? ' · yours' : ''}{#if i.waiting}<span class="text-warn"> · waiting for co-signers</span>{/if}</span>
									{#if i.link}<button class="icon-btn" title="Copy link" onclick={() => copy(i.link ?? '').then(() => app.toast('info', 'Invite copied'))}><Icon name="copy" size={15} /></button>{/if}
									{#if i.mine || can(P.MANAGE_COMMUNITY)}
										<button class="btn btn-ghost py-0.5 text-xs" onclick={() => app.try(() => app.call('revoke_invite', { conv: app.activeConv, invite: i.id }), 'Invite revoked').then(() => app.refreshCommunity())}>Revoke</button>
									{/if}
								</div>
							{:else}
								<p class="text-sm text-faint">No active invites.</p>
							{/each}
						{:else if tab === 'bans'}
							{#each c.banned as [id, reason] (id)}
								<div class="mb-2 flex items-center gap-3 rounded-lg bg-bg-0 p-3 text-sm">
									<Avatar {id} name={id} size={28} />
									<span class="min-w-0 flex-1"><span class="font-mono text-xs text-muted">{id.slice(0, 16)}…</span> <span class="text-faint">{reason || 'No reason given'}</span></span>
									<button class="btn btn-ghost py-1 text-xs" onclick={() => app.act({ type: 'unban', member: id }, 'Ban lifted')}>Revoke ban</button>
								</div>
							{:else}
								<p class="text-sm text-faint">Nobody is banned.</p>
							{/each}
						{:else if tab === 'log'}
							<div class="mb-4 flex gap-2">
								<select class="input" bind:value={logKind} aria-label="Filter by action">
									<option value="">All actions</option>
									{#each Object.entries(KINDS) as [k, l] (k)}<option value={k}>{l}</option>{/each}
								</select>
								<select class="input" bind:value={logActor} aria-label="Filter by member">
									<option value="">Everyone</option>
									{#each c.members as m (m.id)}<option value={m.id}>{m.name}</option>{/each}
								</select>
							</div>
							<ol class="relative border-l border-line pl-5">
								{#each log as e (e.op)}
									<li class="mb-4">
										<span class="absolute -left-[5px] mt-1.5 size-2.5 rounded-full bg-bg-4"></span>
										<div class="text-sm"><b>{e.actorName}</b> · {e.summary}</div>
										<div class="flex gap-2 text-xs text-faint">
											<span title={fmtFull(e.ts)}>{fmtRelative(e.ts, now)}</span>
											<span class="font-mono">op {e.op.slice(0, 12)}</span>
										</div>
									</li>
								{:else}
									<li class="text-sm text-faint">Nothing here.</li>
								{/each}
							</ol>
						{:else if tab === 'safety'}
							<label class="label" for="relays">Relays</label>
							<p class="mb-2 text-xs text-muted">Members post encrypted messages to every relay listed. Relays never see plaintext or who sent what. The first one orders membership changes.</p>
							<textarea id="relays" class="input h-24 resize-y font-mono text-xs" bind:value={relays}></textarea>
							<div class="mt-2 mb-6 flex justify-end"><button class="btn" onclick={() => app.act({ type: 'setRelays', relays: lines(relays) }, 'Relays updated')}>Save relays</button></div>
							<label class="label" for="bl">Shared blocklists</label>
							<p class="mb-2 text-xs text-muted">URLs of hash lists: plain text, one SHA-256 per line. Each member fetches them through their own proxy settings and refuses matching files on their own device. Nothing is reported anywhere.</p>
							{#if c.blocklists.length}
								<p class="mb-2 text-xs text-secure" data-testid="blocklist-status">{c.blocklists.length} list{c.blocklists.length === 1 ? '' : 's'} in force · {c.blockedHashes} hash{c.blockedHashes === 1 ? '' : 'es'} loaded on this device</p>
							{/if}
							<textarea id="bl" class="input h-16 resize-y font-mono text-xs" bind:value={blocklists} placeholder="https://…"></textarea>
							<div class="mt-2 flex justify-end"><button class="btn" onclick={() => app.act({ type: 'setBlocklists', lists: lines(blocklists) }, 'Blocklists updated')}>Save blocklists</button></div>
						{:else if tab === 'security'}
							<SecuritySettings />
						{:else if tab === 'danger'}
							{#if owner}
								<div class="rounded-xl border border-warn/40 p-4">
									<h3 class="font-semibold">Transfer ownership</h3>
									<p class="mt-1 mb-3 text-sm text-muted">The new owner gets every permission and cannot be removed by anyone. You become an ordinary member with the roles you hold. Only the new owner can give it back.</p>
									<select class="input mb-3" bind:value={heir} aria-label="New owner">
										<option value="">Pick a member…</option>
										{#each c.members.filter((m) => m.id !== c.myId) as m (m.id)}<option value={m.id}>{m.name}</option>{/each}
									</select>
									<label class="label" for="cn2">Type the community name to confirm</label>
									<input id="cn2" class="input mb-3" bind:value={confirmName} placeholder={c.name} />
									<button
										class="btn btn-danger"
										disabled={!heir || confirmName.trim() !== c.name}
										onclick={() => app.act({ type: 'transferOwnership', to: heir }, `${app.memberName(heir)} now owns ${c.name}`).then(() => ((heir = ''), (confirmName = '')))}
									>Transfer ownership</button>
								</div>
								<p class="mt-4 text-sm text-muted">As owner you can only leave once you have transferred ownership{c.members.length === 1 ? ', or when you are the last member' : ''}.</p>
								{#if c.members.length === 1}
									<button class="btn btn-danger mt-3" onclick={() => app.confirm(`Leave ${c.name}?`, 'You are the last member, so the community ends with you.', () => app.leave(c.id).then(onclose))}>Leave community</button>
								{/if}
							{:else}
								<p class="mb-3 text-sm text-muted">You will stop receiving messages from {c.name} at once. To come back, you need a new invite.</p>
								<button class="btn btn-danger" onclick={() => app.confirm(`Leave ${c.name}?`, 'You will need a new invite to come back.', () => app.leave(c.id).then(onclose))}>Leave community</button>
							{/if}
						{/if}
					</div>
				{/if}
			</div>
		</div>
	</div>
{/if}
