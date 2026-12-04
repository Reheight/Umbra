<script lang="ts">
	// Stands in for a feature the web edition can't offer, and says why.
	import Icon from './Icon.svelte';

	let { title, children }: { title: string; children?: import('svelte').Snippet } = $props();
</script>

<div class="mb-4 flex items-start gap-3 rounded-lg border border-line bg-bg-0 p-3 text-sm" data-testid="unavailable">
	<Icon name="info" size={17} class="mt-0.5 shrink-0 text-secure" />
	<div class="min-w-0">
		<div class="font-semibold">{title}</div>
		<div class="mt-0.5 text-xs text-muted">
			{#if children}{@render children()}{/if}
			Get the Umbra desktop app for this.
		</div>
	</div>
</div>
