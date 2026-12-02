<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { P, hasPerm, type ActionInput, type Member } from '#lib/types.ts';
	import { fmtDay, hexColor } from '#lib/util.ts';
	import Modal from './Modal.svelte';
	import Avatar from './Avatar.svelte';
	import Icon from './Icon.svelte';

	let { member, onclose }: { member: string; onclose: () => void } = $props();

	const c = $derived(app.community);
	const m = $derived(c?.members.find((x) => x.id === member));
	const perms = $derived(c?.myPerms ?? 0);
	const self = $derived(member === c?.myId);
	let reason = $state('');
	let minutes = $state(10);
	let nick = $state('');

	function act(kind: 'kick' | 'ban' | 'timeout') {
		// Capture before closing: closing unmounts this component.
		const t = m;
		if (!t) return;
		const mins = minutes;
		const why = reason;
		onclose();
		perform(kind, t, mins, why);
	}

	function perform(kind: 'kick' | 'ban' | 'timeout', m: Member, minutes: number, reason: string) {
		if (kind === 'timeout') app.perform({ type: 'timeout', member: m.id, minutes, reason }, `Time out ${m.name} for ${minutes} min`);
		else if (kind === 'kick') app.perform({ type: 'kick', member: m.id, reason }, `Kick ${m.name}`, 'They are removed from the encryption group and can rejoin with a new invite.');
		else app.perform({ type: 'ban', member: m.id, reason }, `Ban ${m.name}`, 'They are cryptographically removed (MLS remove commit) and cannot rejoin with this identity.');
	}
</script>

<Modal title={m?.name ?? 'Member'} onclose={onclose} width={480}>
	{#if m && c}
		<div class="mb-4 flex items-center gap-4">
			<Avatar id={m.id} name={m.name} size={64} color={m.color} />
			<div class="min-w-0">
				<div class="text-lg font-bold">{m.name}</div>
				<div class="text-xs text-faint">Joined {fmtDay(m.joined)}{m.id === c.founder ? ' · founder' : ''}</div>
				{#if m.timeoutUntil > Date.now()}<div class="text-xs text-warn">Timed out until {new Date(m.timeoutUntil).toLocaleTimeString()}</div>{/if}
			</div>
		</div>

		<div class="mb-4 rounded-lg bg-bg-0 p-3">
			<div class="label flex items-center gap-1"><Icon name="fingerprint" size={13} /> Safety fingerprint</div>
			<div class="font-mono text-sm tracking-wide break-all text-secure">{m.fingerprint}</div>
			<p class="mt-1 text-xs text-faint">Compare it with them over another channel. If it matches, nobody is impersonating them in this community.</p>
		</div>

		{#if self}
			<label class="label" for="nick">Your name in this community</label>
			<div class="flex gap-2">
				<input id="nick" class="input" bind:value={nick} placeholder={m.name} maxlength="32" />
				<button
					class="btn"
					disabled={!nick.trim()}
					onclick={() => app.try(() => app.call('set_nickname', { conv: app.activeConv, name: nick.trim() }), 'Name updated').then(onclose)}>Save</button
				>
			</div>
		{:else}
			{#if c.roles.length > 1}
				<div class="label">Roles</div>
				<div class="mb-4 flex flex-wrap gap-1.5">
					{#each c.roles.filter((r) => r.id !== '00'.repeat(16) && r.id !== 'ff'.repeat(16)) as r (r.id)}
						{@const has = m.roles.includes(r.id)}
						<button
							class="chip border transition {has ? 'border-current' : 'border-transparent opacity-60 hover:opacity-100'}"
							style:color={hexColor(r.color)}
							disabled={!hasPerm(perms, P.MANAGE_ROLES)}
							onclick={() => {
								const action: ActionInput = { type: has ? 'unassignRole' : 'assignRole', member: m.id, role: r.id };
								const title = `${has ? 'Remove' : 'Give'} role “${r.name}” ${has ? 'from' : 'to'} ${m.name}`;
								onclose();
								app.perform(action, title);
							}}
						>
							{#if has}<Icon name="check" size={11} stroke={3} />{/if}
							{r.name}
						</button>
					{/each}
				</div>
			{/if}

			{#if c.model.type === 'liquid'}
				<button class="btn mb-4 w-full" onclick={() => app.delegate(m.id).then(onclose)}><Icon name="users" size={15} /> Delegate my vote to {m.name}</button>
			{/if}

			{#if hasPerm(perms, P.KICK) || hasPerm(perms, P.BAN) || hasPerm(perms, P.TIMEOUT) || hasPerm(perms, P.PROPOSE)}
				<div class="label">Moderation</div>
				<input class="input mb-2" bind:value={reason} placeholder="Reason (goes in the public audit log)" maxlength="200" />
				<div class="flex flex-wrap gap-2">
					<div class="flex">
						<select class="input w-24 rounded-r-none" bind:value={minutes}>
							<option value={10}>10 min</option>
							<option value={60}>1 hour</option>
							<option value={1440}>1 day</option>
							<option value={10080}>1 week</option>
						</select>
						<button class="btn rounded-l-none" onclick={() => act('timeout')}>Time out</button>
					</div>
					<button class="btn" onclick={() => act('kick')}>Kick</button>
					<button class="btn btn-danger" onclick={() => act('ban')}><Icon name="shield" size={15} /> Ban</button>
				</div>
			{/if}
		{/if}
	{:else}
		<p class="text-sm text-muted">This member is no longer in the community.</p>
	{/if}
</Modal>
