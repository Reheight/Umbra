<script lang="ts">
	// The web edition opens the profile in one tab at a time.
	import { tabs, takeOver } from './tabs.svelte';
	import Logo from '../components/Logo.svelte';
</script>

{#if tabs.waiting || tabs.movedAway}
	<div class="fixed inset-0 z-[100] flex items-center justify-center bg-bg-0/95 p-6" role="dialog" aria-modal="true" aria-labelledby="tab-notice">
		<div class="flex max-w-sm flex-col items-center gap-4 text-center">
			<Logo size={48} />
			{#if tabs.movedAway}
				<h1 id="tab-notice" class="text-lg font-semibold">Umbra moved to another tab</h1>
				<p class="text-sm text-muted">Your profile can be open in one tab at a time, and it's open in another one now.</p>
				<button class="btn btn-primary" onclick={() => location.reload()}>Use it here instead</button>
			{:else}
				<h1 id="tab-notice" class="text-lg font-semibold">Umbra is open in another tab</h1>
				<p class="text-sm text-muted">Your profile can be open in one tab at a time. Switch to that tab, or move Umbra here.</p>
				<button class="btn btn-primary" onclick={takeOver}>Use it here</button>
			{/if}
		</div>
	</div>
{/if}
