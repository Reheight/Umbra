<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { P, COSIGN_SCOPE, hasPerm, type Security } from '#lib/types.ts';
	import { fmtRelative } from '#lib/util.ts';
	import Avatar from './Avatar.svelte';

	const c = $derived(app.community);
	const owner = $derived(!!c && c.owner === c.myId);
	const now = $derived(Date.now());
	const DAY = 86_400_000;

	const SCOPES: [number, string][] = [
		[COSIGN_SCOPE.INVITES, 'Invites'],
		[COSIGN_SCOPE.ROLES, 'Giving roles'],
		[COSIGN_SCOPE.BANS, 'Bans and removals'],
		[COSIGN_SCOPE.RELAYS, 'Relay changes'],
		[COSIGN_SCOPE.POLICY, 'These settings']
	];
	const FALLBACK: [Security['fallback'], string, string][] = [
		['none', 'Nobody else', 'Only members who hold a co-signing role. If too few exist, the action waits.'],
		['too_few', 'Other members, if too few co-signers exist', 'Members who joined before the request, and whom the asker did not let in, may co-sign when there are not enough co-signers. Every device can check this.'],
		[
			'no_answer',
			'Other members, if co-signers do not answer',
			'Same members, after a day without an answer. Weaker: nobody can prove a co-signer was away, so this only means two members agreed.'
		]
	];

	const clone = (s: Security | null | undefined): Security | null => (s ? JSON.parse(JSON.stringify(s)) : null);
	// svelte-ignore state_referenced_locally
	let sec = $state<Security | null>(clone(app.community?.security));
	const dirty = $derived(!!c?.security && JSON.stringify(sec) !== JSON.stringify(c.security));
	const canEdit = $derived(!!c && hasPerm(c.myPerms, P.MANAGE_COMMUNITY));
	const textChannels = $derived(c?.channels.filter((ch) => ch.kind === 'text') ?? []);

	function toggleScope(bit: number) {
		if (sec) sec.scope = sec.scope & bit ? sec.scope & ~bit : sec.scope | bit;
	}

	async function save() {
		if (sec && (await app.act({ type: 'setSecurity', security: sec }, 'Security settings saved'))) sec = clone(sec);
	}

	function upgrade() {
		app.confirm(
			'Switch on the new security rules?',
			'Invites become signed and expire if you stop checking in. People let in by members who are not moderators start on probation. Members on an older version of the app are locked out until they update. This cannot be undone.',
			() => app.upgradeCommunity(),
			false
		);
	}

	function answer(req: string, approve: boolean) {
		app.try(() => app.call('answer_cosign', { conv: c?.id, req, approve }), approve ? 'Co-signed' : 'Declined').then(() => app.refreshCommunity());
	}

	// ---- council
	// svelte-ignore state_referenced_locally
	let council = $state<string[]>([...(app.community?.council?.members ?? [])]);
	// svelte-ignore state_referenced_locally
	let councilK = $state(app.community?.council?.k ?? 2);
	const others = $derived(c?.members.filter((m) => m.id !== c.myId && !m.probation) ?? []);
	const onCouncil = $derived(!!c?.council?.members.includes(c.myId));
	const ownerQuietDays = $derived(c?.council ? Math.floor((now - c.council.ownerSeen) / DAY) : 0);
	let heir = $state('');

	function saveCouncil() {
		if (!c) return;
		const k = Math.min(Math.max(1, councilK), Math.max(1, council.length));
		app.try(() => app.call('set_council', { conv: c.id, members: council, k }), council.length ? 'Recovery council set' : 'Recovery council removed').then(() => app.refreshCommunity());
	}

	function takeOver() {
		if (!c || !heir) return;
		const to = heir;
		app.confirm(
			'Hand the community to a new owner?',
			`${app.memberName(to)} becomes the owner once enough council members agree. If the owner comes back and checks in twice, their history wins and this is undone.`,
			() => app.try(() => app.call('council_transfer', { conv: c.id, to }), 'Asked the council').then(() => app.refreshCommunity())
		);
	}

	// ---- re-founding
	let newName = $state('');
	let keep = $state<string[]>([]);

	function refound() {
		if (!c) return;
		const name = newName.trim() || c.name;
		app.confirm(
			`Start ${name} from ${c.name}?`,
			`Channels, categories and roles are copied; messages are not. ${keep.length} member${keep.length === 1 ? '' : 's'} get an invite. ${c.name} stays as it is.`,
			async () => {
				const id = await app.try(() => app.call<string>('refound_community', { conv: c.id, name, members: keep }), `${name} created`);
				if (id) {
					await app.refreshList();
					await app.openConv(id);
				}
			},
			false
		);
	}
</script>

{#if c}
	{#if c.replacedBy}
		<div class="mb-5 rounded-xl border border-warn/40 p-4 text-sm text-warn" data-testid="replaced">
			You started a new community to replace this one.
			<button class="underline" onclick={() => c.replacedBy && app.openConv(c.replacedBy)}>Open it</button>
		</div>
	{/if}

	{#if c.cosignRequests.length}
		<h3 class="mb-2 font-semibold">Waiting for you</h3>
		{#each c.cosignRequests as r (r.req)}
			<div class="mb-2 flex items-center gap-3 rounded-lg bg-bg-0 p-3 text-sm" data-testid="cosign-request">
				<Avatar id={r.from} name={app.memberName(r.from)} size={28} />
				<div class="min-w-0 flex-1">
					<div><b>{app.memberName(r.from)}</b> asks you to co-sign: {r.what}</div>
					<div class="text-xs text-faint">{fmtRelative(r.at, now)}</div>
				</div>
				<button class="btn btn-ghost py-1 text-xs" onclick={() => answer(r.req, false)}>Decline</button>
				<button class="btn btn-primary py-1 text-xs" data-testid="cosign-approve" onclick={() => answer(r.req, true)}>Co-sign</button>
			</div>
		{/each}
		<div class="mb-5"></div>
	{/if}

	{#if c.cosignAsking.length}
		<h3 class="mb-2 font-semibold">Your requests</h3>
		{#each c.cosignAsking as r (r.req)}
			<div class="mb-2 rounded-lg bg-bg-0 p-3 text-sm">
				<div>{r.what}</div>
				<div class="text-xs text-faint">{r.signed} co-signed · {r.declined} declined · {r.asked} asked · {fmtRelative(r.at, now)}</div>
			</div>
		{/each}
		<div class="mb-5"></div>
	{/if}

	{#if c.proto < 5}
		<div class="rounded-xl border border-line p-4" data-testid="v5-card">
			<h3 class="font-semibold">Newer security rules are available</h3>
			<p class="mt-1 text-sm text-muted">
				Invites become signed grants that stop working when the owner has not checked in for a while, so nobody can slip people in while the moderators are away. People let in by ordinary members start on probation, and a moderator can remove everyone a member let in at once. You can also require a second signature for invites, roles and bans, and name a recovery council in case you disappear.
			</p>
			{#if owner}
				<div class="mt-4 flex justify-end"><button class="btn btn-primary" onclick={upgrade} data-testid="upgrade-v5">Switch on</button></div>
			{:else}
				<p class="mt-2 text-sm text-muted">Only the owner, {app.memberName(c.owner)}, can switch them on.</p>
			{/if}
		</div>
	{:else if sec}
		<h3 class="font-semibold">Co-signing</h3>
		<p class="mb-3 text-sm text-muted">Require more than one person for the actions below. The owner never needs a co-signer.</p>
		<label class="label" for="k">Co-signers needed</label>
		<select id="k" class="input mb-3" bind:value={sec.cosign} disabled={!canEdit} data-testid="cosign-k">
			<option value={0}>None (off)</option>
			{#each [1, 2, 3] as k (k)}<option value={k}>{k}</option>{/each}
		</select>
		{#if sec.cosign > 0}
			<div class="label">For</div>
			<div class="mb-3 flex flex-wrap gap-1.5">
				{#each SCOPES as [bit, label] (bit)}
					<button class="chip border {sec.scope & bit ? 'border-current text-text' : 'border-transparent opacity-60'}" disabled={!canEdit} onclick={() => toggleScope(bit)}>{label}</button>
				{/each}
			</div>
			<label class="label" for="fb">When there are not enough co-signers</label>
			<select id="fb" class="input mb-1" bind:value={sec.fallback} disabled={!canEdit}>
				{#each FALLBACK as [v, l] (v)}<option value={v}>{l}</option>{/each}
			</select>
			<p class="mb-3 text-xs text-faint">{FALLBACK.find(([v]) => v === sec?.fallback)?.[2]}</p>
		{/if}

		<h3 class="mt-5 font-semibold">Probation</h3>
		<p class="mb-3 text-sm text-muted">People let in by someone who is not a moderator see only the welcome channel until a moderator ends it or enough members vouch.</p>
		<div class="mb-3 grid grid-cols-2 gap-3">
			<div>
				<label class="label" for="welcome">Welcome channel</label>
				<select id="welcome" class="input" bind:value={sec.welcome} disabled={!canEdit}>
					<option value={null}>First text channel</option>
					{#each textChannels as ch (ch.id)}<option value={ch.id}>#{ch.name}</option>{/each}
				</select>
			</div>
			<div>
				<label class="label" for="vouches">Vouches needed</label>
				<input id="vouches" class="input" type="number" min="1" max="10" bind:value={sec.vouches} disabled={!canEdit} />
			</div>
		</div>

		<h3 class="mt-5 font-semibold">Time limits</h3>
		<div class="mb-3 grid grid-cols-2 gap-3">
			<div>
				<label class="label" for="gd">Invites last up to (days)</label>
				<input id="gd" class="input" type="number" min="1" max="90" bind:value={sec.grantDays} disabled={!canEdit} />
				<p class="mt-1 text-xs text-faint">Counted from the owner's latest check-in. If the owner goes quiet, every invite stops working after this long.</p>
			</div>
			<div>
				<label class="label" for="cd">Council may take over after (days)</label>
				<input id="cd" class="input" type="number" min="7" max="365" bind:value={sec.councilDays} disabled={!canEdit} />
				<p class="mt-1 text-xs text-faint">Of silence from the owner.</p>
			</div>
		</div>
		{#if canEdit}
			<div class="mb-6 flex justify-end"><button class="btn btn-primary" disabled={!dirty} onclick={save} data-testid="save-security">Save</button></div>
		{/if}

		<h3 class="mt-5 font-semibold">Recovery council</h3>
		{#if owner}
			<p class="mb-3 text-sm text-muted">If you lose your devices or disappear, these members can together hand the community to someone else after {sec.councilDays} days without a word from you. Coming back undoes it.</p>
			<div class="mb-3 max-h-48 overflow-y-auto rounded-lg bg-bg-0 p-2">
				{#each others as m (m.id)}
					<label class="flex items-center gap-2 rounded px-2 py-1 text-sm hover:bg-bg-3/60">
						<input type="checkbox" checked={council.includes(m.id)} onchange={() => (council = council.includes(m.id) ? council.filter((x) => x !== m.id) : [...council, m.id].slice(0, 9))} />
						{m.name}
					</label>
				{:else}
					<p class="p-2 text-sm text-faint">No other full members yet.</p>
				{/each}
			</div>
			<div class="mb-6 flex items-center gap-3">
				<label class="text-sm text-muted" for="ck">Members who must agree</label>
				<input id="ck" class="input w-20" type="number" min="1" max={Math.max(1, council.length)} bind:value={councilK} />
				<div class="flex-1"></div>
				<button class="btn" onclick={saveCouncil} data-testid="save-council">Save council</button>
			</div>
		{:else if c.council}
			<p class="mb-2 text-sm text-muted">
				{c.council.members.map((id) => app.memberName(id)).join(', ')} · {c.council.k} must agree. The owner was last heard from {fmtRelative(c.council.ownerSeen, now)}.
			</p>
			{#if onCouncil}
				{#if ownerQuietDays >= sec.councilDays}
					<div class="mb-6 flex gap-2">
						<select class="input" bind:value={heir} aria-label="New owner">
							<option value="">Pick the new owner…</option>
							{#each c.members.filter((m) => !m.owner && !m.probation) as m (m.id)}<option value={m.id}>{m.name}</option>{/each}
						</select>
						<button class="btn btn-danger" disabled={!heir} onclick={takeOver} data-testid="council-transfer">Ask the council</button>
					</div>
				{:else}
					<p class="mb-6 text-xs text-faint">You are on the council. It can act after {sec.councilDays} days of silence from the owner ({sec.councilDays - ownerQuietDays} to go).</p>
				{/if}
			{/if}
		{:else}
			<p class="mb-6 text-sm text-faint">The owner has not named one.</p>
		{/if}
	{/if}

	<h3 class="mt-5 font-semibold">Start over</h3>
	<p class="mb-3 text-sm text-muted">
		When nobody with authority is coming back, start a new community with the same channels and roles, and invite the members you trust. Messages are not copied, and {c.name} stays as it is.
	</p>
	<input class="input mb-2" bind:value={newName} placeholder={c.name} maxlength="64" aria-label="New community name" />
	<div class="mb-3 max-h-48 overflow-y-auto rounded-lg bg-bg-0 p-2">
		{#each c.members.filter((m) => m.id !== c.myId) as m (m.id)}
			<label class="flex items-center gap-2 rounded px-2 py-1 text-sm hover:bg-bg-3/60">
				<input type="checkbox" checked={keep.includes(m.id)} onchange={() => (keep = keep.includes(m.id) ? keep.filter((x) => x !== m.id) : [...keep, m.id])} />
				{m.name}{#if m.probation}<span class="text-xs text-warn">on probation</span>{/if}
			</label>
		{/each}
	</div>
	<div class="flex justify-end"><button class="btn" onclick={refound} data-testid="refound">Start a new community</button></div>
{/if}
