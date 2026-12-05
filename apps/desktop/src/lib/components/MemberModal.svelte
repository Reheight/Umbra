<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { P, OWNER_RANK, hasPerm, type Member } from '#lib/types.ts';
	import { fmtDay, inkColor } from '#lib/util.ts';
	import Modal from './Modal.svelte';
	import Avatar from './Avatar.svelte';
	import Icon from './Icon.svelte';
	import { friendAction, messageAction } from '#lib/menus.ts';

	let { member, onclose }: { member: string; onclose: () => void } = $props();

	const EVERYONE = '00'.repeat(16);
	const c = $derived(app.community);
	const m = $derived(c?.members.find((x) => x.id === member));
	const perms = $derived(c?.myPerms ?? 0);
	const self = $derived(member === c?.myId);
	/** A DM is two equals: no moderation, roles, nicknaming the other side or ownership to hand over. */
	const dm = $derived(!!c?.isDm);
	const iOwn = $derived(!!c && !dm && c.owner === c.myId);
	/** Their rank: the owner outranks everyone, otherwise their highest role. */
	const theirRank = $derived(m ? (m.owner ? OWNER_RANK : Math.max(0, ...m.roles.map((id) => c?.roles.find((r) => r.id === id)?.position ?? 0))) : 0);
	/** Discord's rule: you can only act on members below you. */
	const above = $derived(!!c && !dm && !self && !m?.owner && (iOwn || c.myRank > theirRank));
	const assignable = $derived(dm ? [] : (c?.roles.filter((r) => r.id !== EVERYONE) ?? []));
	const me = $derived(c?.members.find((x) => x.id === c.myId));
	/** How many members joined through them, directly or not. */
	const lineage = $derived.by(() => {
		if (!c || !m) return 0;
		const tree = new Set([m.id]);
		for (let grew = true; grew; ) {
			grew = false;
			for (const x of c.members)
				if (!tree.has(x.id) && x.admittedBy && tree.has(x.admittedBy)) {
					tree.add(x.id);
					grew = true;
				}
		}
		return tree.size - 1;
	});
	let reason = $state('');
	let seconds = $state(600);
	let nick = $state('');
	let name = $state('');
	const TIMEOUTS: [number, string][] = [
		[60, '60 seconds'],
		[300, '5 minutes'],
		[600, '10 minutes'],
		[3600, '1 hour'],
		[86400, '1 day'],
		[604800, '1 week']
	];

	function act(kind: 'kick' | 'ban' | 'timeout') {
		// Capture before closing: closing unmounts this component.
		const t = m;
		if (!t) return;
		const secs = seconds;
		const why = reason;
		onclose();
		perform(kind, t, secs, why);
	}

	function perform(kind: 'kick' | 'ban' | 'timeout', m: Member, seconds: number, reason: string) {
		const label = TIMEOUTS.find(([s]) => s === seconds)?.[1] ?? `${seconds} s`;
		if (kind === 'timeout') app.act({ type: 'timeout', member: m.id, seconds, reason }, `${m.name} timed out for ${label}`);
		else if (kind === 'kick')
			app.confirm(`Kick ${m.name}?`, 'They are removed from the encryption group and can rejoin with a new invite.', () => {
				app.act({ type: 'kick', member: m.id, reason }, `${m.name} kicked`);
			});
		else
			app.confirm(`Ban ${m.name}?`, 'They are removed from the encryption group (an MLS remove commit) and cannot rejoin with this identity.', () => {
				app.act({ type: 'ban', member: m.id, reason }, `${m.name} banned`);
			});
	}

	const canNick = $derived(dm ? false : self ?hasPerm(perms, P.CHANGE_NICKNAME) || hasPerm(perms, P.MANAGE_NICKNAMES) : above && hasPerm(perms, P.MANAGE_NICKNAMES));
	let seeded = false;
	$effect.pre(() => {
		if (m && !seeded) {
			seeded = true;
			nick = m.nick ?? '';
		}
	});
</script>

<Modal title={m?.name ?? 'Member'} onclose={onclose} width={480}>
	{#if m && c}
		<div class="mb-4 flex items-center gap-4">
			<Avatar id={m.id} name={m.name} size={64} color={m.color} />
			<div class="min-w-0">
				<div class="flex items-center gap-1.5 text-lg font-bold" style:color={inkColor(m.color)}>
					{m.name}
					{#if m.owner}<span title="Community owner"><Icon name="crown" size={16} class="text-warn" /></span>{/if}
				</div>
				{#if m.nick}<div class="text-sm text-muted">{m.displayName}</div>{/if}
				<div class="text-xs text-faint">Joined {fmtDay(m.joined)}{m.owner ? ' · owner' : ''}</div>
				{#if m.rejoined}
					<div class="text-xs text-warn" title="They left and joined again right away. Usually a new device; it could also be someone else holding their recovery phrase. If it matters, check with them another way.">
						Left and joined again {fmtDay(m.rejoined)}, maybe from a new device
					</div>
				{/if}
				{#if m.probation}
					<div class="text-xs text-warn" data-testid="probation">
						On probation: sees only the welcome channel{m.vouches.length ? ` · ${m.vouches.length} of ${c.security?.vouches ?? 2} vouches` : ''}
					</div>
				{/if}
				{#if m.admittedBy}<div class="text-xs text-faint">Let in by {app.memberName(m.admittedBy)}</div>{/if}
				{#if m.timeoutUntil > Date.now()}
					<div class="flex items-center gap-2 text-xs text-warn">
						Timed out until {new Date(m.timeoutUntil).toLocaleTimeString()}
						{#if above && hasPerm(perms, P.TIMEOUT)}<button class="underline" onclick={() => app.act({ type: 'timeout', member: m.id, seconds: 0, reason: '' }, 'Timeout lifted')}>Lift</button>{/if}
					</div>
				{/if}
			</div>
		</div>

		{#if !self}
			{@const msg = messageAction(m.id)}
			{@const fr = friendAction(m.id)}
			{#if msg || fr}
				<div class="mb-4 flex gap-2">
					{#each [msg, fr] as a, i (i)}
						{#if a}
							<button
								class="btn {i === 0 ? 'btn-primary' : ''} flex-1"
								data-testid={i === 0 ? 'profile-message' : 'profile-friend'}
								onclick={(e) => {
									onclose();
									a.run?.(e);
								}}><Icon name={a.icon ?? 'users'} size={15} /> {a.label}</button
							>
						{/if}
					{/each}
				</div>
			{/if}
		{/if}

		<div class="mb-4 rounded-lg bg-bg-0 p-3">
			<div class="label flex items-center gap-1"><Icon name="fingerprint" size={13} /> Safety fingerprint</div>
			<div class="font-mono text-sm tracking-wide break-all text-secure">{m.fingerprint}</div>
			<p class="mt-1 text-xs text-faint">Compare it with them over another channel. If it matches, nobody is impersonating them in this community.</p>
		</div>

		{#if self}
			<label class="label" for="dname">Your display name in this community</label>
			<div class="mb-4 flex gap-2">
				<input id="dname" class="input" bind:value={name} placeholder={m.displayName} maxlength="32" />
				<button class="btn" disabled={!name.trim()} onclick={() => app.try(() => app.call('set_nickname', { conv: app.activeConv, name: name.trim() }), 'Name updated').then(onclose)}>Save</button>
			</div>
		{/if}
		{#if canNick}
			<label class="label" for="nick">Nickname</label>
			<div class="mb-4 flex gap-2">
				<input id="nick" class="input" bind:value={nick} placeholder="No nickname" maxlength="32" />
				<button class="btn" disabled={nick.trim() === (m.nick ?? '')} onclick={() => app.act({ type: 'setNickname', member: m.id, nick: nick.trim() }, nick.trim() ? 'Nickname set' : 'Nickname cleared')}>Save</button>
			</div>
		{/if}

		{#if assignable.length}
			<div class="label">Roles</div>
			<div class="mb-4 flex flex-wrap gap-1.5">
				{#each assignable as r (r.id)}
					{@const has = m.roles.includes(r.id)}
					{@const may = hasPerm(perms, P.MANAGE_ROLES) && (iOwn || (r.position < c.myRank && (self || above)))}
					{#if has || may}
						<button
							class="chip border transition {has ? 'border-current' : 'border-transparent opacity-60 hover:opacity-100'}"
							style:color={inkColor(r.color)}
							disabled={!may}
							title={may ? (has ? 'Remove role' : 'Give role') : 'You cannot change this role'}
							onclick={() => app.act({ type: has ? 'unassignRole' : 'assignRole', member: m.id, role: r.id }, `${has ? 'Removed' : 'Gave'} ${r.name}`)}
						>
							{#if has}<Icon name="check" size={11} stroke={3} />{:else}<Icon name="plus" size={11} />{/if}
							{r.icon}
							{r.name}
						</button>
					{/if}
				{/each}
			</div>
		{/if}

		{#if m.probation && !self && (!me?.probation || hasPerm(perms, P.KICK))}
			<div class="label">Probation</div>
			<p class="mb-2 text-xs text-muted">Members let in by someone who is not a moderator start here. A moderator can end it, or {c.security?.vouches ?? 2} members can vouch for them. Nobody they let in can vouch.</p>
			<div class="mb-4 flex flex-wrap gap-2">
				{#if !me?.probation && !m.vouches.includes(c.myId)}
					<button class="btn" data-testid="vouch" onclick={() => app.act({ type: 'vouch', member: m.id }, `Vouched for ${m.name}`)}>Vouch for {m.name}</button>
				{/if}
				{#if hasPerm(perms, P.KICK)}
					<button class="btn" data-testid="end-probation" onclick={() => app.act({ type: 'endProbation', member: m.id }, `${m.name} is a full member`)}>End probation</button>
				{/if}
			</div>
		{/if}
		{#if above && lineage > 0 && hasPerm(perms, P.BAN) && c.proto >= 5}
			<div class="label">People they let in</div>
			<p class="mb-2 text-xs text-muted">{lineage} member{lineage === 1 ? '' : 's'} joined through {m.name}, directly or through someone they let in.</p>
			<button
				class="btn btn-danger mb-4"
				data-testid="remove-lineage"
				onclick={() =>
					app.confirm(`Remove everyone ${m.name} let in?`, `${lineage} member${lineage === 1 ? '' : 's'} will be removed. ${m.name} stays; kick or ban them separately.`, () =>
						app.act({ type: 'removeLineage', root: m.id, since: 0 }, `Removed everyone ${m.name} let in`).then(() => {})
					)}>Remove everyone they let in</button
			>
		{/if}

		{#if above && (hasPerm(perms, P.KICK) || hasPerm(perms, P.BAN) || hasPerm(perms, P.TIMEOUT))}
			<div class="label">Moderation</div>
			<input class="input mb-2" bind:value={reason} placeholder="Reason (goes in the audit log)" maxlength="200" />
			<div class="flex flex-wrap gap-2">
				{#if hasPerm(perms, P.TIMEOUT)}
					<div class="flex">
						<select class="input w-32 rounded-r-none" bind:value={seconds} aria-label="Timeout length">
							{#each TIMEOUTS as [s, l] (s)}<option value={s}>{l}</option>{/each}
						</select>
						<button class="btn rounded-l-none" onclick={() => act('timeout')}>Time out</button>
					</div>
				{/if}
				{#if hasPerm(perms, P.KICK)}<button class="btn" onclick={() => act('kick')}>Kick</button>{/if}
				{#if hasPerm(perms, P.BAN)}<button class="btn btn-danger" onclick={() => act('ban')}><Icon name="shield" size={15} /> Ban</button>{/if}
			</div>
		{/if}
		{#if iOwn && !self}
			<button class="btn btn-ghost mt-4 w-full text-warn" onclick={() => (app.modal = { kind: 'server', tab: 'danger' })}><Icon name="crown" size={15} /> Transfer ownership…</button>
		{/if}
	{:else}
		<p class="text-sm text-muted">This member is no longer in the community.</p>
	{/if}
</Modal>
