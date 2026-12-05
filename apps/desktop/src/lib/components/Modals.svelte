<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { type ChannelKind, type InvitePreview } from '#lib/types.ts';
	import { copy, fmtBytes } from '#lib/util.ts';
	import Modal from './Modal.svelte';
	import Icon from './Icon.svelte';
	import SettingsPage from './SettingsPage.svelte';
	import MemberModal from './MemberModal.svelte';
	import ServerSettings from './ServerSettings.svelte';
	import ChannelSettings from './ChannelSettings.svelte';
	import Toggle from './Toggle.svelte';

	const close = () => (app.modal = null);
	const m = $derived(app.modal);
	const memberId = $derived(m && typeof m === 'object' && m.kind === 'member' ? m.member : null);
	let busy = $state(false);

	async function run(f: () => Promise<unknown>) {
		busy = true;
		try {
			await f();
		} finally {
			busy = false;
		}
	}

	// create community
	let cName = $state('');
	let cInvite = $state(false);

	async function create() {
		await run(async () => {
			const id = await app.try(() => app.call<string>('create_community', { name: cName.trim(), membersCanInvite: cInvite }));
			if (id) {
				close();
				cName = '';
				cInvite = false;
				await app.refreshList();
				await app.openConv(id);
				app.showMain();
			}
		});
	}

	// join
	let link = $state('');
	let preview = $state<InvitePreview | null>(null);
	const WARN = { info: 'border-line text-muted', warn: 'border-warn/40 text-warn', danger: 'border-danger/50 text-danger' };
	async function look() {
		await run(async () => {
			preview = (await app.try(() => app.call<InvitePreview>('preview_invite', { link: link.trim() }))) ?? null;
		});
	}
	async function join() {
		await run(async () => {
			const r = await app.try(() => app.call<string>('join', { link: link.trim() }));
			if (r !== undefined) {
				close();
				link = '';
				preview = null;
				app.toast('info', 'Join request sent. An online member admits you automatically, usually within seconds.');
				await app.refreshList();
			}
		});
	}

	// invite
	let maxUses = $state(0);
	let expires = $state(168);
	let invite = $state('');
	/** The invite's own ID (as under Active invites). Every link starts with
	 * the community's ID, so links look alike until this part. */
	const inviteId = $derived.by(() => {
		try {
			const p = invite.split('/join/')[1]?.replace(/-/g, '+').replace(/_/g, '/') ?? '';
			const b = atob(p + '='.repeat((4 - (p.length % 4)) % 4));
			return Array.from(b.slice(64, 80), (c) => c.charCodeAt(0).toString(16).padStart(2, '0')).join('');
		} catch {
			return '';
		}
	});
	async function makeInvite() {
		await run(async () => {
			invite = (await app.try(() => app.call<string>('create_invite', { conv: app.activeConv, maxUses, expiresHours: expires }))) ?? '';
		});
	}

	// dm
	let card = $state('');
	let greeting = $state('');
	async function startDm() {
		await run(async () => {
			const id = await app.try(() => app.call<string>('start_dm', { card: card.trim(), greeting }));
			if (id) {
				close();
				card = '';
				greeting = '';
				await app.refreshList();
				app.toast('info', 'Request sent. The conversation opens once they accept.');
			}
		});
	}

	// channel
	let chName = $state('');
	let chKind = $state<ChannelKind>('text');
	let chTopic = $state('');
	let chCategory = $state('');
	let chPrivate = $state(false);
	let seeded: unknown = null;
	$effect.pre(() => {
		// Preselect the category the dialog was opened from.
		if (m === seeded) return;
		seeded = m;
		if (m && typeof m === 'object' && m.kind === 'channel') chCategory = m.category ?? '';
		else if (m === 'channel') chCategory = app.channel?.category ?? app.community?.categories[0]?.id ?? '';
	});
	async function createChannel() {
		const name = chKind === 'voice' ? chName.trim() : chName.trim().toLowerCase().replace(/\s+/g, '-');
		const priv = chPrivate;
		close();
		const before = new Set(app.community?.channels.map((c) => c.id));
		const ok = await app.act({ type: 'createChannel', name, kind: chKind, topic: chTopic, category: chCategory || null }, `Created ${chKind === 'voice' ? '' : '#'}${name}`);
		chName = chTopic = '';
		chPrivate = false;
		if (ok && priv) {
			await app.refreshCommunity();
			const fresh = app.community?.channels.find((c) => !before.has(c.id));
			if (fresh) app.modal = { kind: 'channelSettings', channel: fresh.id, tab: 'permissions' };
		}
	}

	// category
	let catName = $state('');
	function createCategory() {
		const name = catName.trim();
		close();
		catName = '';
		app.act({ type: 'createCategory', name }, `Created ${name}`);
	}

	// prompt
	let pValue = $state('');
	let pSeed: unknown = null;
	$effect.pre(() => {
		if (m === pSeed) return;
		pSeed = m;
		if (m && typeof m === 'object' && m.kind === 'prompt') pValue = m.value;
	});
</script>

{#if m === 'settings'}
	<SettingsPage onclose={close} />
{:else if m === 'create'}
	<Modal title="Create a community" subtitle="You become its owner. Its roles and permissions live in a signed ledger every member checks for themselves." onclose={close}>
		<label class="label" for="cn">Name</label>
		<!-- svelte-ignore a11y_autofocus -->
		<input id="cn" class="input mb-4" bind:value={cName} maxlength="64" autofocus />
		<div class="mb-4 flex items-center gap-3 rounded-lg border border-line p-3">
			<div class="flex-1 text-sm">
				<div class="font-medium">Members can invite</div>
				<div class="text-xs text-muted">Off: only you and the roles you choose can invite. People a member lets in start on probation either way.</div>
			</div>
			<Toggle checked={cInvite} label="Members can invite" onchange={(v) => (cInvite = v)} />
		</div>
		<p class="text-xs text-faint">You can add roles, channels and an icon afterwards. Content rules and relays are set by the community, not by any platform.</p>
		{#snippet footer()}
			<button class="btn btn-ghost" onclick={close}>Cancel</button>
			<button class="btn btn-primary" disabled={!cName.trim() || busy} onclick={create}>Create</button>
		{/snippet}
	</Modal>
{:else if m === 'join'}
	<Modal title="Join a community" subtitle="Paste an invite link. Invites carry the community’s pinned genesis hash, so a relay can’t swap in a fake community." onclose={close}>
		<!-- svelte-ignore a11y_autofocus -->
		{#if preview}
			<div data-testid="join-preview">
				<div class="mb-3 flex items-center gap-3">
					<div class="grid size-12 shrink-0 place-items-center rounded-[14px] bg-bg-3 font-semibold">{preview.name.slice(0, 2) || '?'}</div>
					<div class="min-w-0">
						<div class="truncate font-semibold">{preview.name || 'Unnamed community'}</div>
						<div class="text-xs text-faint">
							{#if preview.members != null}{preview.members.toLocaleString()} members · {/if}{preview.retentionDays == null ? '' : preview.retentionDays ? `keeps messages ${preview.retentionDays} days` : 'keeps messages for good'}{preview.attachments === false ? ' · no attachments' : ''}
						</div>
					</div>
				</div>
				{#if preview.syncBytes}
					<p class="mb-2 text-sm">Joining downloads about <b>{fmtBytes(preview.syncBytes)}</b> or more, and this device keeps it.</p>
				{/if}
				<div class="mb-2 flex flex-col gap-1 text-xs">
					{#each preview.relays as r (r.url)}
						<div class="flex items-center gap-2 rounded-lg bg-bg-0 px-2.5 py-1.5">
							<span class="size-2 shrink-0 rounded-full {r.reachable ? 'bg-ok' : 'bg-danger'}"></span>
							<span class="min-w-0 flex-1 truncate font-mono">{r.url}</span>
							<span class="text-faint">{r.reachable ? `${r.files ? 'files' : 'no files'} · keeps ${r.ttlDays} days${r.sfu ? ' · large calls' : ''}` : 'no answer'}</span>
						</div>
					{/each}
				</div>
				{#each preview.warnings as w (w.text)}
					<div class="mb-2 rounded-lg border px-3 py-2 text-xs {WARN[w.level]}">{w.text}</div>
				{/each}
				<p class="mt-2 text-xs text-faint">
					{preview.alreadyMember ? 'You are already in this community.' : 'The name and numbers are what the inviter’s app wrote into the link. You join with a fresh persona that can’t be linked to your other communities.'}
				</p>
			</div>
		{:else}
			<textarea class="input h-24 resize-none font-mono text-xs" bind:value={link} placeholder="umbra://join/…" autofocus></textarea>
			<p class="mt-2 text-xs text-faint">Next you see what the link leads to, before anything is sent.</p>
		{/if}
		{#snippet footer()}
			{#if preview}
				<button class="btn btn-ghost" onclick={() => (preview = null)}>Back</button>
				<button class="btn btn-primary" disabled={busy || preview.alreadyMember} onclick={join} data-testid="join-confirm">Join</button>
			{:else}
				<button class="btn btn-ghost" onclick={close}>Cancel</button>
				<button class="btn btn-primary" disabled={!link.trim().startsWith('umbra://join/') || busy} onclick={look}>Continue</button>
			{/if}
		{/snippet}
	</Modal>
{:else if m === 'invite'}
	<Modal title="Invite people to {app.community?.name}" subtitle="Anyone holding the link can ask to join. Treat it like a key." onclose={close}>
		<div class="grid grid-cols-2 gap-3">
			<label class="text-sm"
				><span class="label">Expires after</span>
				<select class="input" bind:value={expires}>
					<option value={1}>1 hour</option>
					<option value={24}>1 day</option>
					<option value={168}>7 days</option>
					<option value={720}>30 days</option>
				</select>
			</label>
			<label class="text-sm"
				><span class="label">Max uses</span>
				<select class="input" bind:value={maxUses}>
					<option value={1}>1 use</option>
					<option value={5}>5 uses</option>
					<option value={25}>25 uses</option>
					<option value={0}>Unlimited</option>
				</select>
			</label>
		</div>
		{#if invite}
			<div class="mt-4 flex gap-2">
				<input class="input font-mono text-xs" readonly value={invite} onfocus={(e) => e.currentTarget.select()} />
				<button class="btn btn-primary" onclick={() => copy(invite).then(() => app.toast('info', 'Invite copied'))}><Icon name="copy" size={15} /></button>
			</div>
			{#if inviteId}
				<p class="mt-1 text-xs text-faint">New invite <span class="font-mono text-muted">{inviteId.slice(0, 8)}</span>. Links to one community start alike; each is its own invite, revoked on its own.</p>
			{/if}
		{/if}
		{#if app.community?.invites.length}
			<h3 class="label mt-5">Active invites</h3>
			{#each app.community.invites as i (i.id)}
				<div class="flex items-center gap-2 py-1 text-sm">
					<span class="font-mono text-xs text-muted">{i.id.slice(0, 8)}</span>
					<span class="flex-1 text-xs text-faint">{i.uses}/{i.maxUses || '∞'} uses</span>
					<button class="btn btn-ghost py-0.5 text-xs" onclick={() => app.try(() => app.call('revoke_invite', { conv: app.activeConv, invite: i.id }), 'Invite revoked')}>Revoke</button>
				</div>
			{/each}
		{/if}
		{#snippet footer()}
			<button class="btn btn-ghost" onclick={close}>Done</button>
			<button class="btn btn-primary" disabled={busy} onclick={makeInvite}>{invite ? 'Generate another' : 'Generate link'}</button>
		{/snippet}
	</Modal>
{:else if m === 'dm'}
	<Modal title="Start a private conversation" subtitle="Paste their contact card. They’ll see your request and can accept or ignore it." onclose={close}>
		<label class="label" for="card">Contact card</label>
		<!-- svelte-ignore a11y_autofocus -->
		<textarea id="card" class="input h-20 resize-none font-mono text-xs" bind:value={card} placeholder="umbra-card:…" autofocus></textarea>
		<label class="label mt-3" for="greet">Greeting (optional)</label>
		<input id="greet" class="input" bind:value={greeting} maxlength="200" placeholder="Hi, it’s…" />
		<div class="mt-4 rounded-lg bg-bg-3 p-3 text-xs text-muted">
			<div class="mb-1 font-semibold text-text">Your contact card</div>
			<div class="flex gap-2">
				<code class="flex-1 truncate font-mono">{app.profile?.card}</code>
				<button class="text-accent-2 hover:underline" onclick={() => copy(app.profile?.card ?? '').then(() => app.toast('info', 'Contact card copied'))}>Copy</button>
			</div>
		</div>
		{#snippet footer()}
			<button class="btn btn-ghost" onclick={close}>Cancel</button>
			<button class="btn btn-primary" disabled={!card.trim().startsWith('umbra-card:') || busy} onclick={startDm}>Send request</button>
		{/snippet}
	</Modal>
{:else if m === 'channel' || (m && typeof m === 'object' && m.kind === 'channel')}
	<Modal title="Create channel" onclose={close}>
		<span class="label">Type</span>
		<div class="mb-4 grid grid-cols-3 gap-2">
			{#each [['text', 'Text', 'hash'], ['voice', 'Voice', 'volume'], ['announcement', 'Announce', 'megaphone']] as [v, t, i] (v)}
				<label class="flex cursor-pointer items-center gap-2 rounded-lg border p-2.5 text-sm transition {chKind === v ? 'border-accent bg-accent/10' : 'border-line hover:border-bg-4'}">
					<input type="radio" class="sr-only" bind:group={chKind} value={v} />
					<Icon name={i} size={16} />
					{t}
				</label>
			{/each}
		</div>
		<label class="label" for="chn">Name</label>
		<input id="chn" class="input mb-3" bind:value={chName} maxlength="48" placeholder={chKind === 'voice' ? 'Hangout' : 'new-channel'} />
		<div class="grid grid-cols-2 gap-3">
			<label
				><span class="label">Topic</span>
				<input class="input" bind:value={chTopic} maxlength="200" />
			</label>
			<label
				><span class="label">Category</span>
				<select class="input" bind:value={chCategory}>
					<option value="">No category</option>
					{#each app.community?.categories ?? [] as k (k.id)}<option value={k.id}>{k.name}</option>{/each}
				</select>
			</label>
		</div>
		<label class="mt-4 flex cursor-pointer items-center gap-3 rounded-lg border border-line p-3 text-sm">
			<Icon name="lock" size={16} class="text-muted" />
			<span class="flex-1"><span class="font-medium">Private channel</span><span class="block text-xs text-muted">Only roles and members you pick can see it. You choose them next.</span></span>
			<input type="checkbox" bind:checked={chPrivate} class="size-4 accent-[var(--color-accent)]" />
		</label>
		{#snippet footer()}
			<button class="btn btn-ghost" onclick={close}>Cancel</button>
			<button class="btn btn-primary" disabled={!chName.trim()} onclick={createChannel}>Create channel</button>
		{/snippet}
	</Modal>
{:else if m === 'category'}
	<Modal title="Create category" width={420} onclose={close}>
		<label class="label" for="catn">Name</label>
		<!-- svelte-ignore a11y_autofocus -->
		<input id="catn" class="input" bind:value={catName} maxlength="32" placeholder="New category" autofocus onkeydown={(e) => e.key === 'Enter' && catName.trim() && createCategory()} />
		{#snippet footer()}
			<button class="btn btn-ghost" onclick={close}>Cancel</button>
			<button class="btn btn-primary" disabled={!catName.trim()} onclick={createCategory}>Create category</button>
		{/snippet}
	</Modal>
{:else if memberId}
	<MemberModal member={memberId} onclose={close} />
{:else if m && typeof m === 'object' && m.kind === 'server'}
	<ServerSettings tab={m.tab} role={m.role} onclose={close} />
{:else if m && typeof m === 'object' && m.kind === 'channelSettings'}
	{#key m.channel}<ChannelSettings channel={m.channel} tab={m.tab} onclose={close} />{/key}
{:else if m && typeof m === 'object' && m.kind === 'categorySettings'}
	{#key m.category}<ChannelSettings category={m.category} onclose={close} />{/key}
{:else if m && typeof m === 'object' && m.kind === 'prompt'}
	{@const pm = m}
	<Modal title={pm.title} width={420} onclose={close}>
		<label class="label" for="pv">{pm.label}</label>
		<!-- svelte-ignore a11y_autofocus -->
		<input
			id="pv"
			class="input"
			bind:value={pValue}
			maxlength={pm.max}
			autofocus
			onkeydown={(e) => e.key === 'Enter' && run(async () => { await pm.run(pValue); close(); })}
		/>
		{#snippet footer()}
			<button class="btn btn-ghost" onclick={close}>Cancel</button>
			<button class="btn btn-primary" disabled={busy} onclick={() => run(async () => { await pm.run(pValue); close(); })}>{pm.ok}</button>
		{/snippet}
	</Modal>
{:else if m && typeof m === 'object' && m.kind === 'confirm'}
	{@const cm = m}
	<Modal title={cm.title} onclose={close} width={420}>
		<p class="text-sm break-words whitespace-pre-line text-muted">{cm.body}</p>
		{#snippet footer()}
			<button class="btn btn-ghost" onclick={close}>Cancel</button>
			<button
				class="btn {cm.danger ? 'btn-danger' : 'btn-primary'}"
				disabled={busy}
				onclick={() =>
					run(async () => {
						await cm.run();
						close();
					})}>Confirm</button
			>
		{/snippet}
	</Modal>
{/if}
