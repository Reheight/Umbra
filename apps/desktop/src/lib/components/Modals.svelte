<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { P, hasPerm, isLowImpact, mayActDirectly, type ChannelKind, type GovModel } from '#lib/types.ts';
	import { copy } from '#lib/util.ts';
	import Modal from './Modal.svelte';
	import Icon from './Icon.svelte';
	import SettingsModal from './SettingsModal.svelte';
	import MemberModal from './MemberModal.svelte';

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
	let cModel = $state<GovModel['type']>('founderLed');

	async function create() {
		const model: GovModel =
			cModel === 'founderLed' ? { type: 'founderLed' } : cModel === 'council' ? { type: 'council', threshold: 2 } : { type: cModel, quorum: 40, pass: 60 };
		await run(async () => {
			const id = await app.try(() => app.call<string>('create_community', { name: cName.trim(), model }));
			if (id) {
				close();
				cName = '';
				await app.refreshList();
				await app.openConv(id);
			}
		});
	}

	// join
	let link = $state('');
	async function join() {
		await run(async () => {
			const r = await app.try(() => app.call<string>('join', { link: link.trim() }));
			if (r !== undefined) {
				close();
				link = '';
				app.toast('info', 'Join request sent. An online member admits you automatically, usually within seconds.');
				await app.refreshList();
			}
		});
	}

	// invite
	let maxUses = $state(0);
	let expires = $state(168);
	let invite = $state('');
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
	function createChannel() {
		const name = chKind === 'voice' ? chName.trim() : chName.trim().toLowerCase().replace(/\s+/g, '-');
		close();
		app.perform({ type: 'createChannel', name, kind: chKind, topic: chTopic, category: chCategory }, `Create channel ${chKind === 'voice' ? '' : '#'}${name}`);
		chName = chTopic = chCategory = '';
	}

	// action / proposal
	let rationale = $state('');
	let hours = $state(48);
	const direct = $derived(m && typeof m === 'object' && m.kind === 'action' && app.community ? mayActDirectly(app.community, m.action) : false);
	const canPropose = $derived(hasPerm(app.community?.myPerms ?? 0, P.PROPOSE));
</script>

{#if m === 'settings'}
	<SettingsModal onclose={close} />
{:else if m === 'create'}
	<Modal title="Create a community" subtitle="You become its founder. Its governance rules live in a signed ledger every member checks for themselves." onclose={close}>
		<label class="label" for="cn">Name</label>
		<!-- svelte-ignore a11y_autofocus -->
		<input id="cn" class="input mb-4" bind:value={cName} maxlength="64" autofocus />
		<span class="label">Governance</span>
		<div class="grid grid-cols-2 gap-2">
			{#each [['founderLed', 'Founder-led', 'Roles and permissions decide'], ['council', 'Council', '2 council approvals for big changes'], ['democracy', 'Democracy', 'Members vote on big changes'], ['liquid', 'Liquid', 'Vote or delegate your vote']] as [v, t, d] (v)}
				<label class="cursor-pointer rounded-lg border p-3 text-sm transition {cModel === v ? 'border-accent bg-accent/10' : 'border-line hover:border-bg-4'}">
					<input type="radio" class="sr-only" bind:group={cModel} value={v} />
					<div class="font-semibold">{t}</div>
					<div class="text-xs text-muted">{d}</div>
				</label>
			{/each}
		</div>
		<p class="mt-3 text-xs text-faint">The model can be changed later by proposal. Content rules and relays are set by the community, not by any platform.</p>
		{#snippet footer()}
			<button class="btn btn-ghost" onclick={close}>Cancel</button>
			<button class="btn btn-primary" disabled={!cName.trim() || busy} onclick={create}>Create</button>
		{/snippet}
	</Modal>
{:else if m === 'join'}
	<Modal title="Join a community" subtitle="Paste an invite link. Invites carry the community’s pinned genesis hash, so a relay can’t swap in a fake community." onclose={close}>
		<!-- svelte-ignore a11y_autofocus -->
		<textarea class="input h-24 resize-none font-mono text-xs" bind:value={link} placeholder="umbra://join/…" autofocus></textarea>
		<p class="mt-2 text-xs text-faint">You join with a fresh persona that can’t be linked to your other communities.</p>
		{#snippet footer()}
			<button class="btn btn-ghost" onclick={close}>Cancel</button>
			<button class="btn btn-primary" disabled={!link.trim().startsWith('umbra://join/') || busy} onclick={join}>Join</button>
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
{:else if m === 'channel'}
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
				<input class="input" bind:value={chCategory} placeholder={chKind === 'voice' ? 'Voice' : 'Text'} maxlength="32" />
			</label>
		</div>
		{#snippet footer()}
			<button class="btn btn-ghost" onclick={close}>Cancel</button>
			<button class="btn btn-primary" disabled={!chName.trim()} onclick={createChannel}>Create</button>
		{/snippet}
	</Modal>
{:else if memberId}
	<MemberModal member={memberId} onclose={close} />
{:else if m && typeof m === 'object' && m.kind === 'action'}
	{@const a = m.action}
	<Modal title={m.title} subtitle={m.detail ?? (isLowImpact(a) ? 'Low-impact action' : 'High-impact action')} onclose={close}>
		{#if direct}
			<p class="text-sm text-muted">You have permission to do this directly. It goes into the public audit log and can be reversed by a community vote.</p>
		{:else if canPropose}
			<p class="mb-3 text-sm text-muted">
				Under this community’s governance model, this needs a vote. Explain why, and members will vote before anyone can enact it.
			</p>
			<label class="label" for="why">Rationale</label>
			<textarea id="why" class="input h-24 resize-none" bind:value={rationale} placeholder="Why should the community do this?"></textarea>
			<label class="mt-3 flex items-center gap-3 text-sm"
				>Voting period
				<select class="input w-40" bind:value={hours}>
					<option value={24}>24 hours</option>
					<option value={48}>2 days</option>
					<option value={168}>7 days</option>
				</select>
			</label>
		{:else}
			<p class="text-sm text-danger">You don’t have permission to do this or to propose it.</p>
		{/if}
		{#snippet footer()}
			<button class="btn btn-ghost" onclick={close}>Cancel</button>
			{#if direct}
				{#if canPropose && !isLowImpact(a)}
					<button
						class="btn"
						onclick={() => {
							const x = a;
							close();
							app.propose(x, rationale, hours);
						}}>Propose instead</button
					>
				{/if}
				<button
					class="btn btn-primary"
					onclick={() => {
						const x = a;
						close();
						app.act(x, 'Done');
					}}>Apply now</button
				>
			{:else if canPropose}
				<button
					class="btn btn-primary"
					onclick={() => {
						const x = a;
						close();
						app.propose(x, rationale, hours);
						rationale = '';
						app.view = 'governance';
					}}><Icon name="vote" size={15} /> Create proposal</button
				>
			{/if}
		{/snippet}
	</Modal>
{:else if m && typeof m === 'object' && m.kind === 'confirm'}
	{@const cm = m}
	<Modal title={cm.title} onclose={close} width={420}>
		<p class="text-sm text-muted">{cm.body}</p>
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
