<script lang="ts">
	import './layout.css';
	import favicon from '#lib/assets/favicon.svg';
	import type { LayoutProps } from './$types';
	import TitleBar from '#lib/components/TitleBar.svelte';
	import { isTauri, isWeb } from '#lib/backend.ts';
	import TabNotice from '#lib/web/TabNotice.svelte';

	let { children }: LayoutProps = $props();
</script>

<svelte:head>
	<link rel="icon" href={favicon} />
</svelte:head>

{#if isTauri}
	<div class="flex h-full flex-col">
		<TitleBar />
		<div class="min-h-0 flex-1">{@render children()}</div>
	</div>
{:else}
	{@render children()}
	{#if isWeb}<TabNotice />{/if}
{/if}
