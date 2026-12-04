<script lang="ts">
	import './layout.css';
	import favicon from '#lib/assets/favicon.svg';
	import type { LayoutProps } from './$types';
	import TitleBar from '#lib/components/TitleBar.svelte';
	import { isTauri, isWeb } from '#lib/backend.ts';
	import TabNotice from '#lib/web/TabNotice.svelte';
	import InstallPrompt from '#lib/web/InstallPrompt.svelte';

	let { children }: LayoutProps = $props();
</script>

<svelte:head>
	<link rel="icon" href={favicon} />
	{#if isWeb}
		<!-- Installing to the Home Screen (iOS) or as an app (Android, desktop). -->
		<link rel="manifest" href="/manifest.webmanifest" />
		<link rel="apple-touch-icon" href="/icons/apple-touch-icon.png" />
		<meta name="theme-color" content="#0e0f17" />
		<meta name="mobile-web-app-capable" content="yes" />
		<meta name="apple-mobile-web-app-capable" content="yes" />
		<meta name="apple-mobile-web-app-title" content="Umbra" />
		<meta name="apple-mobile-web-app-status-bar-style" content="black" />
	{/if}
</svelte:head>

{#if isTauri}
	<div class="flex h-full flex-col">
		<TitleBar />
		<div class="min-h-0 flex-1">{@render children()}</div>
	</div>
{:else}
	{@render children()}
	{#if isWeb}<TabNotice /><InstallPrompt />{/if}
{/if}
