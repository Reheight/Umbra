<script lang="ts">
	// Suggest installing the web edition, with why and how for this device.
	// `banner`: a dismissible card over the app, until installed or "Not now".
	// `panel`: the same, always shown, for Settings → Storage.
	import Icon from '../components/Icon.svelte';
	import Logo from '../components/Logo.svelte';
	import { fmtBytes } from '../util';
	import { benefits, dismissInstall, install, keepData, promptInstall } from './install.svelte';

	let { variant = 'banner' }: { variant?: 'banner' | 'panel' } = $props();

	let open = $state(false);
	// Don't greet people with it before the page has settled.
	let ready = $state(false);
	$effect(() => {
		const t = setTimeout(() => (ready = true), 1500);
		return () => clearTimeout(t);
	});

	const show = $derived(variant === 'panel' || (ready && !install.installed && !install.dismissed));
	const reasons = $derived(benefits(install.platform));

	async function installNow() {
		if (await promptInstall()) await keepData();
	}
</script>

{#snippet steps()}
	{#if install.installed}
		<p class="flex items-center gap-2 text-sm text-secure"><Icon name="check" size={15} /> Umbra is installed and running as an app.</p>
	{:else if install.canPrompt}
		<button class="btn btn-primary self-start" onclick={installNow}><Icon name="download" size={15} /> Install Umbra</button>
	{:else if install.platform === 'ios'}
		<ol class="flex flex-col gap-1.5 text-sm" data-testid="install-steps">
			<li class="flex items-start gap-2"><span class="step">1</span><span>Tap <b>Share</b> <span class="share" aria-hidden="true"></span> in Safari's toolbar (in other browsers, it's in the menu).</span></li>
			<li class="flex items-start gap-2"><span class="step">2</span><span>Scroll down and tap <b>Add to Home Screen</b>.</span></li>
			<li class="flex items-start gap-2"><span class="step">3</span><span>Tap <b>Add</b>, then open Umbra from your Home Screen.</span></li>
		</ol>
		<p class="text-xs text-muted">Your profile is kept per app: one made in Safari doesn't appear in the Home Screen app. Install first, or move it with a backup or by linking the device.</p>
	{:else if install.platform === 'android'}
		<p class="text-sm">Open the browser menu <b>⋮</b> and choose <b>Install app</b> or <b>Add to Home screen</b>.</p>
	{:else if install.platform === 'mac-safari'}
		<p class="text-sm">In Safari's menu bar, choose <b>File → Add to Dock</b> (macOS Sonoma or later).</p>
	{:else}
		<p class="text-sm">Use the <b>Install</b> button in the address bar (Chrome, Edge), or the browser menu. Firefox can't install web apps; on Windows, the Umbra desktop app does more than the web edition.</p>
	{/if}
{/snippet}

{#snippet why()}
	<ul class="flex flex-col gap-2.5">
		{#each reasons as [icon, title, text] (title)}
			<li class="flex items-start gap-2.5">
				<Icon name={icon} size={16} class="mt-0.5 shrink-0 text-accent" />
				<div class="text-sm"><b class="font-medium">{title}.</b> <span class="text-muted">{text}</span></div>
			</li>
		{/each}
	</ul>
{/snippet}

{#if show && variant === 'banner'}
	<div
		class="fixed inset-x-3 bottom-3 z-[90] mx-auto flex max-w-md flex-col gap-3 rounded-2xl border border-line bg-bg-2 p-4 shadow-2xl sm:inset-x-auto sm:right-4 sm:bottom-4"
		role="dialog"
		aria-labelledby="install-title"
		data-testid="install-prompt"
	>
		<div class="flex items-start gap-3">
			<Logo size={36} class="shrink-0" />
			<div class="min-w-0 flex-1">
				<h2 id="install-title" class="font-semibold">
					{install.platform === 'ios' ? 'Add Umbra to your Home Screen' : 'Install Umbra as an app'}
				</h2>
				<p class="text-sm text-muted">No App Store needed. It keeps your profile safe from being cleared, and works like a native app.</p>
			</div>
			<button class="rounded p-1 text-muted hover:bg-bg-3" aria-label="Not now" onclick={dismissInstall}><Icon name="x" size={16} /></button>
		</div>
		{#if open}{@render why()}{/if}
		{@render steps()}
		<div class="flex items-center gap-3 text-sm">
			<button class="text-accent hover:underline" onclick={() => (open = !open)}>{open ? 'Less' : 'Why install?'}</button>
			<span class="flex-1"></span>
			<button class="text-muted hover:underline" onclick={dismissInstall}>Not now</button>
		</div>
	</div>
{:else if show}
	<section class="flex flex-col gap-4 rounded-xl border border-line p-4" data-testid="install-panel">
		<div>
			<h3 class="font-medium">Install as an app</h3>
			<p class="text-sm text-muted">There is no App Store app: on phones and tablets, the installed web edition <i>is</i> Umbra.</p>
		</div>
		{@render why()}
		{@render steps()}
		<div class="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-line pt-3 text-sm">
			{#if install.persisted}
				<span class="flex items-center gap-1.5 text-secure"><Icon name="shieldcheck" size={15} /> The browser keeps this profile's data</span>
			{:else}
				<span class="text-muted">The browser may clear this data when space runs low.</span>
				<button class="text-accent hover:underline" onclick={keepData}>Ask it to keep it</button>
			{/if}
			{#if install.usage}<span class="text-muted">{fmtBytes(install.usage.used)} used of {fmtBytes(install.usage.quota)} available</span>{/if}
		</div>
	</section>
{/if}

<style>
	.step {
		display: inline-flex;
		height: 1.25rem;
		width: 1.25rem;
		flex-shrink: 0;
		align-items: center;
		justify-content: center;
		border-radius: 9999px;
		background: var(--color-bg-3);
		font-size: 0.75rem;
		font-weight: 600;
	}
	/* The iOS share glyph: a box with an arrow out of the top. */
	.share {
		display: inline-block;
		width: 0.8rem;
		height: 0.95rem;
		vertical-align: -0.1rem;
		margin: 0 0.1rem;
		border: 1.5px solid currentColor;
		border-top-color: transparent;
		border-radius: 2px;
		position: relative;
	}
	.share::before {
		content: '';
		position: absolute;
		left: 50%;
		top: -0.35rem;
		width: 1.5px;
		height: 0.7rem;
		background: currentColor;
		transform: translateX(-50%);
	}
	.share::after {
		content: '';
		position: absolute;
		left: 50%;
		top: -0.35rem;
		width: 0.35rem;
		height: 0.35rem;
		border-left: 1.5px solid currentColor;
		border-top: 1.5px solid currentColor;
		transform: translateX(-50%) rotate(45deg);
	}
</style>
