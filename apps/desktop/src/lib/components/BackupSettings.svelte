<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import { errText } from '#lib/backend.ts';
	import { fmtBytes } from '#lib/util.ts';
	import Icon from './Icon.svelte';

	let current = $state('');
	let pass = $state('');
	let pass2 = $state('');
	let history = $state(true);
	let busy = $state(false);
	let done = $state('');

	const ok = $derived(!!current && pass.length >= 8 && pass === pass2);

	async function exportNow(e: SubmitEvent) {
		e.preventDefault();
		if (!ok) return;
		busy = true;
		done = '';
		try {
			const buf = await app.backend.exportBackup(current, pass, history);
			const name = `umbra-backup-${new Date().toISOString().slice(0, 10)}.umbra`;
			const url = URL.createObjectURL(new Blob([buf], { type: 'application/octet-stream' }));
			const el = document.createElement('a');
			el.href = url;
			el.download = name;
			el.click();
			setTimeout(() => URL.revokeObjectURL(url), 30_000);
			done = `${name} (${fmtBytes(buf.byteLength)}) was saved to your downloads folder.`;
			current = '';
			pass = '';
			pass2 = '';
		} catch (err) {
			app.toast('error', errText(err));
		} finally {
			busy = false;
		}
	}
</script>

<div data-testid="backup-settings">
	<div class="label">Encrypted backup</div>
	<p class="mb-3 text-sm text-muted">
		A backup file holds your identity, your community memberships and their keys, your settings and, if you choose, your message history. It is encrypted with a passphrase you set here, so
		the file is safe to keep on a USB stick or a cloud drive.
	</p>

	<form class="flex flex-col gap-3" onsubmit={exportNow}>
		<label class="block">
			<span class="label">Your current passphrase</span>
			<input type="password" class="input" bind:value={current} autocomplete="current-password" />
		</label>
		<div class="grid grid-cols-2 gap-3">
			<label class="block">
				<span class="label">Backup passphrase</span>
				<input type="password" class="input" bind:value={pass} autocomplete="new-password" />
			</label>
			<label class="block">
				<span class="label">Confirm</span>
				<input type="password" class="input" bind:value={pass2} autocomplete="new-password" />
			</label>
		</div>
		{#if pass && pass.length < 8}<p class="text-xs text-danger">At least 8 characters</p>{/if}
		{#if pass2 && pass !== pass2}<p class="text-xs text-danger">Passphrases do not match</p>{/if}
		<label class="flex cursor-pointer items-start gap-2 text-sm">
			<input type="checkbox" class="mt-0.5 size-4 accent-accent" bind:checked={history} />
			<span>
				Include message history
				<span class="block text-xs text-muted">Without it the backup is small and restores your memberships only. Downloaded files are never included.</span>
			</span>
		</label>
		<div class="flex justify-end">
			<button class="btn btn-primary" disabled={!ok || busy}><Icon name="download" size={15} /> {busy ? 'Encrypting…' : 'Save backup file'}</button>
		</div>
	</form>
	{#if done}<p class="mt-3 rounded-lg bg-secure/10 p-2.5 text-sm text-secure" data-testid="backup-done">{done}</p>{/if}

	<div class="mt-5 flex flex-col gap-2 text-xs text-muted">
		<p class="flex items-start gap-2 rounded-lg bg-bg-0 p-3">
			<Icon name="info" size={14} class="shrink-0 text-secure" />
			<span>
				To restore, choose <b class="text-text">Restore from a backup file</b> on the welcome screen of a fresh install. Your recovery phrase alone restores your identity but not your
				memberships; a backup restores both.
			</span>
		</p>
		<p class="flex items-start gap-2 rounded-lg bg-warn/10 p-3 text-warn">
			<Icon name="info" size={14} class="shrink-0" />
			<span>
				A backup is a copy of this device, not a second device. After restoring, stop using the old copy: two copies running at once will fall out of step and lose messages. Group keys
				move on over time, so a backup older than about two weeks may need fresh invites.
			</span>
		</p>
	</div>
</div>
