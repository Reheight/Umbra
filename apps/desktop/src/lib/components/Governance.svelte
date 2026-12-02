<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { P, PERM_LABELS, hasPerm, modelLabel, togglePerm, type GovModel, type Proposal, type Role, type VoteChoice } from '#lib/types.ts';
	import { fmtFull, fmtRelative, hexColor, shortFp } from '#lib/util.ts';
	import Icon from './Icon.svelte';
	import Avatar from './Avatar.svelte';

	type Tab = 'proposals' | 'log' | 'roles' | 'members' | 'policy';
	let tab = $state<Tab>('proposals');
	const c = $derived(app.community!);
	const perms = $derived(c?.myPerms ?? 0);
	const me = $derived(c?.members.find((m) => m.id === c.myId));
	const open = $derived(c?.proposals.filter((p) => !p.enacted && !p.expired) ?? []);
	const closed = $derived(c?.proposals.filter((p) => p.enacted || p.expired) ?? []);
	const sections = $derived([
		{ title: 'Open', list: open },
		{ title: 'Closed', list: closed }
	]);
	const CHOICES: VoteChoice[] = ['Yes', 'No', 'Abstain'];
	let now = $state(Date.now());
	$effect(() => {
		const t = setInterval(() => (now = Date.now()), 30000);
		return () => clearInterval(t);
	});

	// ---- roles editor ----
	let editRole = $state<Role | null>(null);
	let roleName = $state('');
	let roleColor = $state('#8b7cf6');
	let rolePerms = $state(0);
	function startRole(r: Role | null) {
		editRole = r;
		roleName = r?.name ?? 'New role';
		roleColor = hexColor(r?.color) ?? '#8b7cf6';
		rolePerms = r?.perms ?? P.SEND_MESSAGES + P.VOTE + P.PROPOSE;
	}
	function saveRole() {
		const color = parseInt(roleColor.slice(1), 16);
		if (editRole?.id) app.perform({ type: 'editRole', id: editRole.id, name: roleName, color, perms: rolePerms }, `Edit role “${roleName}”`);
		else app.perform({ type: 'createRole', name: roleName, color, perms: rolePerms }, `Create role “${roleName}”`);
		editRole = null;
		roleName = '';
	}

	// ---- policy editor ----
	let rules = $state('');
	let relays = $state('');
	let blocklists = $state(app.community?.blocklists.join('\n') ?? '');
	let name = $state('');
	let model = $state<GovModel['type']>('founderLed');
	let threshold = $state(2);
	let quorum = $state(40);
	let pass = $state(60);
	$effect(() => {
		if (!c) return;
		rules = c.rules;
		relays = c.relays.join('\n');
		name = c.name;
		model = c.model.type;
		threshold = c.model.threshold ?? 2;
		quorum = c.model.quorum ?? 40;
		pass = c.model.pass ?? 60;
	});
	function govModel(): GovModel {
		switch (model) {
			case 'founderLed':
				return { type: 'founderLed' };
			case 'council':
				return { type: 'council', threshold };
			case 'democracy':
				return { type: 'democracy', quorum, pass };
			case 'liquid':
				return { type: 'liquid', quorum, pass };
		}
	}

	function pct(p: Proposal, n: number) {
		return p.tally.eligible ? Math.round((n / p.tally.eligible) * 100) : 0;
	}

	const voteBtn: Record<VoteChoice, string> = {
		Yes: 'border-ok text-ok',
		No: 'border-danger text-danger',
		Abstain: 'border-muted text-muted'
	};
</script>

{#if c}
	<section class="flex min-w-0 flex-1 flex-col bg-bg-2">
		<header class="flex h-12 shrink-0 items-center gap-2 border-b border-bg-0 px-4 shadow-sm">
			<Icon name="scale" size={20} class="text-faint" />
			<h2 class="font-bold">Governance</h2>
			<div class="mx-2 h-5 w-px bg-line"></div>
			<p class="truncate text-sm text-muted">{modelLabel(c.model)} · {c.ledgerOps} signed ledger ops</p>
		</header>

		<nav class="flex shrink-0 gap-1 border-b border-line px-4 pt-2">
			{#each [['proposals', 'Proposals', 'vote'], ['log', 'Audit log', 'history'], ['roles', 'Roles', 'shield'], ['members', 'Members', 'users'], ['policy', 'Policy', 'settings']] as [id, label, icon] (id)}
				<button
					class="-mb-px flex items-center gap-1.5 border-b-2 px-3 py-2 text-sm font-medium transition {tab === id ? 'border-accent text-text' : 'border-transparent text-muted hover:text-text'}"
					onclick={() => (tab = id as Tab)}
				>
					<Icon name={icon} size={15} />
					{label}
					{#if id === 'proposals' && open.length}<span class="chip ml-0.5 bg-accent/20 px-1.5 text-accent-2">{open.length}</span>{/if}
				</button>
			{/each}
		</nav>

		<div class="min-h-0 flex-1 overflow-y-auto p-6">
			<div class="mx-auto max-w-3xl">
				{#if tab === 'proposals'}
					{#if c.model.type === 'liquid'}
						<div class="card mb-5 flex items-center gap-3 p-4">
							<Icon name="users" size={20} class="text-accent" />
							<div class="flex-1 text-sm">
								<div class="font-semibold">Vote delegation</div>
								<div class="text-muted">
									{me?.delegate ? `Your vote follows ${app.memberName(me.delegate)} unless you vote yourself.` : 'You vote for yourself. Delegate if you trust someone to vote on your behalf.'}
								</div>
							</div>
							<select class="input w-48" value={me?.delegate ?? ''} onchange={(e) => app.delegate(e.currentTarget.value || null)}>
								<option value="">No delegate</option>
								{#each c.members.filter((m) => m.id !== c.myId) as m (m.id)}<option value={m.id}>{m.name}</option>{/each}
							</select>
						</div>
					{/if}

					{#each sections as { title, list } (title)}
						{#if list.length || title === 'Open'}
							<h3 class="label mt-2 mb-3">{title} proposals</h3>
						{/if}
						{#each list as p (p.id)}
							{@const live = !p.enacted && !p.expired}
							<article class="card mb-3 p-4 {live ? '' : 'opacity-70'}">
								<div class="flex items-start gap-3">
									<Avatar id={p.author} name={p.authorName} size={32} />
									<div class="min-w-0 flex-1">
										<h4 class="font-semibold">{p.summary}</h4>
										<p class="text-xs text-faint">
											by {p.authorName} · {fmtRelative(p.created, now)} ·
											{#if p.enacted}<span class="text-ok">enacted</span>{:else if p.expired}<span class="text-danger">expired</span>{:else}closes {fmtRelative(p.expires, now)}{/if}
										</p>
										{#if p.rationale}<p class="mt-2 text-sm whitespace-pre-wrap text-muted">{p.rationale}</p>{/if}
									</div>
									{#if p.tally.passes && live}<span class="chip bg-ok/15 text-ok">passing</span>{/if}
								</div>

								<div class="mt-3 flex h-2 overflow-hidden rounded-full bg-bg-0" title="{p.tally.yes} yes · {p.tally.no} no · {p.tally.abstain} abstain of {p.tally.eligible} eligible">
									<div class="bg-ok" style="width:{pct(p, p.tally.yes)}%"></div>
									<div class="bg-danger" style="width:{pct(p, p.tally.no)}%"></div>
									<div class="bg-faint" style="width:{pct(p, p.tally.abstain)}%"></div>
								</div>
								<div class="mt-1.5 flex gap-3 text-xs text-muted">
									<span><b class="text-ok">{p.tally.yes}</b> yes</span>
									<span><b class="text-danger">{p.tally.no}</b> no</span>
									<span><b>{p.tally.abstain}</b> abstain</span>
									<span class="ml-auto">{p.tally.eligible} eligible</span>
								</div>

								{#if live}
									<div class="mt-3 flex flex-wrap items-center gap-2">
										{#if hasPerm(perms, P.VOTE)}
											{#each CHOICES as v (v)}
												<button
													class="rounded-md border px-3 py-1 text-sm font-medium transition {p.myVote === v ? voteBtn[v] + ' bg-bg-3' : 'border-line text-muted hover:border-bg-4 hover:text-text'}"
													onclick={() => app.vote(p.id, v)}
												>
													{v}
												</button>
											{/each}
										{/if}
										<div class="flex-1"></div>
										{#if p.tally.passes}
											<button class="btn btn-primary py-1.5" onclick={() => app.enact(p.id)}><Icon name="check" size={15} /> Enact</button>
										{/if}
									</div>
								{/if}
							</article>
						{:else}
							{#if title === 'Open'}
								<div class="card mb-6 p-8 text-center text-sm text-muted">
									No open proposals. High-impact changes (bans, roles, policy) are proposed from the Members, Roles and Policy tabs.
								</div>
							{/if}
						{/each}
					{/each}
				{:else if tab === 'log'}
					<p class="mb-4 text-sm text-muted">Every moderation action is a signed op in the community ledger. Each member’s client checks the signatures and permissions on its own. Nobody can quietly rewrite this history.</p>
					<ol class="relative border-l border-line pl-5">
						{#each c.modLog as e (e.op)}
							<li class="mb-4">
								<span class="absolute -left-[5px] mt-1.5 size-2.5 rounded-full {e.viaProposal ? 'bg-accent' : 'bg-bg-4'}"></span>
								<div class="text-sm"><b>{e.actorName}</b> · {e.summary}</div>
								<div class="flex gap-2 text-xs text-faint">
									<span title={fmtFull(e.ts)}>{fmtRelative(e.ts, now)}</span>
									{#if e.viaProposal}<span class="text-accent-2">via proposal</span>{/if}
									<span class="font-mono">op {e.op.slice(0, 12)}</span>
								</div>
							</li>
						{:else}
							<li class="text-sm text-faint">Nothing yet.</li>
						{/each}
					</ol>
				{:else if tab === 'roles'}
					<div class="mb-4 flex items-center">
						<p class="flex-1 text-sm text-muted">Roles grant permissions. Higher roles can only manage roles below them.</p>
						<button class="btn" onclick={() => startRole(null)}><Icon name="plus" size={15} /> New role</button>
					</div>
					{#if editRole !== null || roleName}
						<div class="card pop mb-4 p-4">
							<div class="mb-3 flex gap-3">
								<input class="input flex-1" bind:value={roleName} maxlength="32" />
								<input type="color" class="h-10 w-14 cursor-pointer rounded-md border border-line bg-bg-0" bind:value={roleColor} />
							</div>
							<div class="grid grid-cols-2 gap-x-6 gap-y-1.5">
								{#each PERM_LABELS as [k, label] (k)}
									<label class="flex cursor-pointer items-center gap-2 text-sm">
										<input
											type="checkbox"
											class="size-4 accent-[#8b7cf6]"
											checked={Math.floor(rolePerms / P[k]) % 2 === 1}
											onchange={(e) => (rolePerms = togglePerm(rolePerms, P[k], e.currentTarget.checked))}
										/>
										{label}
									</label>
								{/each}
							</div>
							<div class="mt-4 flex justify-end gap-2">
								<button
									class="btn btn-ghost"
									onclick={() => {
										editRole = null;
										roleName = '';
									}}>Cancel</button
								>
								<button class="btn btn-primary" onclick={saveRole} disabled={!roleName.trim()}>Save</button>
							</div>
						</div>
					{/if}
					{#each [...c.roles].sort((a, b) => b.position - a.position) as r (r.id)}
						<div class="card mb-2 flex items-center gap-3 p-3">
							<span class="size-3 rounded-full" style="background:{hexColor(r.color)}"></span>
							<div class="flex-1">
								<div class="font-medium" style:color={hexColor(r.color)}>{r.name}</div>
								<div class="text-xs text-faint">
									{c.members.filter((m) => m.roles.includes(r.id)).length} members ·
									{hasPerm(r.perms, P.ADMIN) ? 'all permissions' : PERM_LABELS.filter(([k]) => k !== 'ADMIN' && hasPerm(r.perms, P[k])).length + ' permissions'}
								</div>
							</div>
							{#if r.id !== 'ff'.repeat(16)}
								<button class="icon-btn" title="Edit" onclick={() => startRole(r)}><Icon name="edit" size={16} /></button>
								{#if r.id !== '00'.repeat(16)}
									<button class="icon-btn hover:!text-danger" title="Delete" onclick={() => app.perform({ type: 'deleteRole', id: r.id }, `Delete role “${r.name}”`)}><Icon name="trash" size={16} /></button>
								{/if}
							{/if}
						</div>
					{/each}
				{:else if tab === 'members'}
					{#each c.members as m (m.id)}
						<div class="card mb-2 flex items-center gap-3 p-3">
							<Avatar id={m.id} name={m.name} size={34} color={m.color} />
							<div class="min-w-0 flex-1">
								<div class="font-medium">{m.name}{m.id === c.myId ? ' (you)' : ''}</div>
								<div class="flex flex-wrap items-center gap-1 text-xs text-faint">
									<span class="font-mono">{shortFp(m.fingerprint)}</span>
									{#each m.roles as rid (rid)}
										{@const r = c.roles.find((x) => x.id === rid)}
										{#if r}<span class="chip py-0" style:color={hexColor(r.color)}>{r.name}</span>{/if}
									{/each}
								</div>
							</div>
							{#if m.id !== c.myId}
								<button class="btn btn-ghost py-1 text-xs" onclick={() => (app.modal = { kind: 'member', member: m.id })}>Manage</button>
							{/if}
						</div>
					{/each}
					{#if c.banned.length}
						<h3 class="label mt-6 mb-2">Banned</h3>
						{#each c.banned as [id, reason] (id)}
							<div class="card mb-2 flex items-center gap-3 p-3 text-sm">
								<span class="flex-1 font-mono text-muted">{id.slice(0, 16)}… <span class="font-sans text-faint">{reason}</span></span>
								<button class="btn btn-ghost py-1 text-xs" onclick={() => app.perform({ type: 'unban', member: id }, 'Unban member')}>Unban</button>
							</div>
						{/each}
					{/if}
				{:else if tab === 'policy'}
					<div class="flex flex-col gap-6">
						<div class="card p-4">
							<label class="label" for="cname">Community name</label>
							<div class="flex gap-2">
								<input id="cname" class="input" bind:value={name} maxlength="64" />
								<button class="btn" disabled={name === c.name || !name.trim()} onclick={() => app.perform({ type: 'rename', name }, `Rename community to “${name}”`)}>Save</button>
							</div>
						</div>

						<div class="card p-4">
							<span class="label">Governance model</span>
							<div class="grid grid-cols-2 gap-2">
								{#each [['founderLed', 'Founder-led', 'Permissions decide. Fast, centralized.'], ['council', 'Council', 'k council members must approve high-impact changes.'], ['democracy', 'Direct democracy', 'Every member votes on high-impact changes.'], ['liquid', 'Liquid democracy', 'Vote yourself or delegate your vote.']] as [v, t, d] (v)}
									<label class="cursor-pointer rounded-lg border p-3 text-sm transition {model === v ? 'border-accent bg-accent/10' : 'border-line hover:border-bg-4'}">
										<input type="radio" class="sr-only" bind:group={model} value={v} />
										<div class="font-semibold">{t}</div>
										<div class="text-xs text-muted">{d}</div>
									</label>
								{/each}
							</div>
							{#if model === 'council'}
								<label class="mt-3 flex items-center gap-3 text-sm">Approvals needed <input type="number" min="1" max="15" class="input w-20" bind:value={threshold} /></label>
							{:else if model === 'democracy' || model === 'liquid'}
								<div class="mt-3 grid grid-cols-2 gap-4 text-sm">
									<label>Quorum: <b>{quorum}%</b><input type="range" min="1" max="100" bind:value={quorum} class="w-full accent-[#8b7cf6]" /></label>
									<label>Pass threshold: <b>{pass}%</b><input type="range" min="50" max="100" bind:value={pass} class="w-full accent-[#8b7cf6]" /></label>
								</div>
							{/if}
							<div class="mt-3 flex justify-end">
								<button class="btn" onclick={() => app.perform({ type: 'setGovernance', model: govModel() }, 'Change governance model')}>Propose change</button>
							</div>
						</div>

						<div class="card p-4">
							<label class="label" for="rules">Community rules</label>
							<textarea id="rules" class="input h-32 resize-y" bind:value={rules}></textarea>
							<div class="mt-2 flex justify-end">
								<button class="btn" disabled={rules === c.rules} onclick={() => app.perform({ type: 'setRules', rules }, 'Update community rules')}>Save rules</button>
							</div>
						</div>

						<div class="card p-4">
							<label class="label" for="relays">Relay set</label>
							<p class="mb-2 text-xs text-muted">Members post ciphertext to every relay listed here. Relays never see plaintext or member identities. The first relay orders MLS commits.</p>
							<textarea id="relays" class="input h-24 resize-y font-mono text-xs" bind:value={relays}></textarea>
							<div class="mt-2 flex justify-end">
								<button
									class="btn"
									onclick={() =>
										app.perform(
											{
												type: 'setRelays',
												relays: relays
													.split(/\s+/)
													.map((r) => r.trim())
													.filter(Boolean)
											},
											'Change relay set'
										)}>Save relays</button
								>
							</div>
						</div>

						<div class="card p-4">
							<label class="label" for="bl">Shared blocklists</label>
							<p class="mb-2 text-xs text-muted">URLs of hash blocklists: plain text, one SHA-256 (64 hex characters) per line. Each client fetches them through its own proxy settings and refuses matching files on its own device. Nothing is reported anywhere.</p>
							{#if c.blocklists.length}
								<p class="mb-2 text-xs text-secure" data-testid="blocklist-status">{c.blocklists.length} list{c.blocklists.length === 1 ? '' : 's'} in force · {c.blockedHashes} hash{c.blockedHashes === 1 ? '' : 'es'} loaded on this device</p>
							{/if}
							<textarea id="bl" class="input h-16 resize-y font-mono text-xs" bind:value={blocklists} placeholder="https://…"></textarea>
							<div class="mt-2 flex justify-end">
								<button
									class="btn"
									onclick={() =>
										app.perform(
											{
												type: 'setBlocklists',
												lists: blocklists
													.split(/\s+/)
													.map((r) => r.trim())
													.filter(Boolean)
											},
											'Set shared blocklists'
										)}>Save blocklists</button
								>
							</div>
						</div>
					</div>
				{/if}
			</div>
		</div>
	</section>
{/if}
