<script lang="ts">
	// Umbra draws its own title bar (the window has no system frame): drag it
	// to move the window, double-click to maximize. Close follows the tray
	// setting, the same as the system close button did.
	import { onMount } from 'svelte';
	import { getCurrentWindow } from '@tauri-apps/api/window';
	import Logo from './Logo.svelte';

	let { title = 'Umbra' }: { title?: string } = $props();

	const win = getCurrentWindow();
	let maximized = $state(false);
	let focused = $state(true);

	onMount(() => {
		document.documentElement.style.setProperty('--titlebar', '2rem');
		const sync = async () => (maximized = await win.isMaximized().catch(() => false));
		sync();
		const offs = [win.onResized(sync), win.onFocusChanged(({ payload }) => (focused = payload))];
		return () => offs.forEach((p) => p.then((off) => off()));
	});
</script>

<header class="relative z-[100] flex h-8 shrink-0 items-stretch bg-bg-0 select-none {focused ? 'text-muted' : 'text-faint'}" data-testid="titlebar">
	<div class="flex min-w-0 flex-1 items-center gap-2 pl-3" data-tauri-drag-region>
		<Logo size={16} class="pointer-events-none shrink-0" />
		<span class="pointer-events-none truncate text-xs font-semibold tracking-wide">{title}</span>
	</div>
	<button class="tb" title="Minimize" aria-label="Minimize" onclick={() => win.minimize()}>
		<svg width="10" height="10" viewBox="0 0 10 10"><path d="M0 5.5h10" stroke="currentColor" /></svg>
	</button>
	<button class="tb" title={maximized ? 'Restore' : 'Maximize'} aria-label={maximized ? 'Restore' : 'Maximize'} onclick={() => win.toggleMaximize()}>
		{#if maximized}
			<svg width="10" height="10" viewBox="0 0 10 10" fill="none" stroke="currentColor"><path d="M2.5 2.5V.5h7v7h-2" /><path d="M.5 2.5h7v7h-7z" /></svg>
		{:else}
			<svg width="10" height="10" viewBox="0 0 10 10" fill="none" stroke="currentColor"><path d="M.5.5h9v9h-9z" /></svg>
		{/if}
	</button>
	<button class="tb tb-close" title="Close" aria-label="Close" onclick={() => win.close()}>
		<svg width="10" height="10" viewBox="0 0 10 10" stroke="currentColor"><path d="M.5.5l9 9M9.5.5l-9 9" /></svg>
	</button>
</header>

<style>
	.tb {
		display: grid;
		width: 2.875rem;
		place-items: center;
		color: inherit;
		transition: background-color 0.1s;
	}
	.tb:hover {
		background: var(--color-bg-3);
		color: var(--color-text);
	}
	.tb-close:hover {
		background: #e81123;
		color: white;
	}
</style>
