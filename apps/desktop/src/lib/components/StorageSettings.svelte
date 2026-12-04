<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import type { Storage } from '#lib/types.ts';
	import { fmtBytes } from '#lib/util.ts';
	import Icon from './Icon.svelte';
	import { isWeb } from '#lib/backend.ts';
	import InstallPrompt from '#lib/web/InstallPrompt.svelte';

	const prefs = $derived(app.profile!.prefs);
	const CAPS: [number, string][] = [
		[256, '256 MB'],
		[512, '512 MB'],
		[1024, '1 GB'],
		[2048, '2 GB'],
		[5120, '5 GB'],
		[10240, '10 GB']
	];

	let usage = $state<Storage | null>(null);
	let busy = $state(false);
	async function load() {
		usage = (await app.try(() => app.call<Storage>('storage'))) ?? usage;
	}
	$effect(() => {
		load();
	});

	async function setCap(mb: number) {
		await app.updatePrefs({ ...prefs, fileCacheMb: mb });
		await load();
	}
	async function clearCache() {
		busy = true;
		try {
			const freed = await app.try(() => app.call<number>('clear_file_cache'));
			if (freed !== undefined) app.toast('info', freed ? `Freed ${fmtBytes(freed)}` : 'Nothing was cached');
			await load();
		} finally {
			busy = false;
		}
	}
	const other = $derived(usage ? Math.max(0, usage.totalBytes - usage.freeBytes - usage.mlsBytes - usage.fileBytes - usage.convs.reduce((n, c) => n + c.totalBytes - c.fileBytes, 0)) : 0);
	const largest = $derived(usage ? Math.max(1, ...usage.convs.map((c) => c.totalBytes)) : 1);
</script>

<section data-testid="storage-settings">
	{#if usage}
		<div class="mb-5 grid grid-cols-4 gap-3 text-sm">
			<div class="rounded-lg bg-bg-0 p-3"><div class="text-xs text-faint">On disk</div><div class="font-medium" data-testid="storage-total">{fmtBytes(usage.totalBytes)}</div></div>
			<div class="rounded-lg bg-bg-0 p-3"><div class="text-xs text-faint">Cached files</div><div class="font-medium">{fmtBytes(usage.fileBytes)}</div></div>
			<div class="rounded-lg bg-bg-0 p-3"><div class="text-xs text-faint">Group keys</div><div class="font-medium">{fmtBytes(usage.mlsBytes)}</div></div>
			<div class="rounded-lg bg-bg-0 p-3"><div class="text-xs text-faint">Everything else</div><div class="font-medium">{fmtBytes(other)}</div></div>
		</div>

		<div class="label">Cached attachments</div>
		<div class="mb-5 flex items-center gap-3 rounded-lg bg-bg-0 p-3 text-sm">
			<Icon name="file" size={17} class="text-secure" />
			<span class="min-w-0 flex-1">
				<span class="block font-semibold">Keep at most</span>
				<span class="block text-xs text-faint">Files you opened stay on this device up to this size. The ones opened longest ago go first, and download again when you open them, while a relay still has them.</span>
			</span>
			<select class="input w-28 py-1.5 text-sm" value={prefs.fileCacheMb} onchange={(e) => setCap(Number(e.currentTarget.value))} aria-label="Largest attachment cache">
				{#each CAPS as [v, l] (v)}<option value={v}>{l}</option>{/each}
				{#if !CAPS.some(([v]) => v === prefs.fileCacheMb)}<option value={prefs.fileCacheMb}>{prefs.fileCacheMb} MB</option>{/if}
			</select>
			<button class="btn" disabled={busy || !usage.fileBytes} onclick={clearCache}>Clear now</button>
		</div>

		<div class="label">By conversation</div>
		{#if usage.convs.length}
			<div class="divide-y divide-line rounded-xl border border-line">
				{#each usage.convs as c (c.conv)}
					<div class="p-3 text-sm" data-testid="storage-conv">
						<div class="flex items-baseline gap-2">
							<span class="min-w-0 flex-1 truncate font-medium">{c.name || (c.gone ? 'A conversation you left' : 'Unnamed')}{c.isDm ? ' (direct)' : ''}</span>
							<span class="tabular-nums">{fmtBytes(c.totalBytes)}</span>
						</div>
						<div class="mt-1.5 h-1.5 overflow-hidden rounded-full bg-bg-3"><div class="h-full rounded-full bg-accent" style="width:{Math.max(2, (c.totalBytes / largest) * 100)}%"></div></div>
						<div class="mt-1.5 text-xs text-faint">
							{c.messages.toLocaleString()} messages {fmtBytes(c.messageBytes)} · files {fmtBytes(c.fileBytes)} · {c.ledgerOps.toLocaleString()} signed changes {fmtBytes(c.ledgerBytes)}{c.otherBytes ? ` · other ${fmtBytes(c.otherBytes)}` : ''}
						</div>
					</div>
				{/each}
			</div>
		{:else}
			<p class="text-sm text-muted">Nothing stored yet.</p>
		{/if}
		<p class="mt-3 text-xs text-faint">
			How long messages are kept is each community's decision (its settings, under Storage). Leaving a conversation deletes its data from this device.
			{#if usage.freeBytes > 1024 * 1024}{fmtBytes(usage.freeBytes)} freed inside the file is handed back to the disk a little at a time.{/if}
		</p>
	{:else}
		<p class="text-sm text-muted">Measuring…</p>
	{/if}
</section>

{#if isWeb}
	<div class="mt-4"><InstallPrompt variant="panel" /></div>
{/if}
