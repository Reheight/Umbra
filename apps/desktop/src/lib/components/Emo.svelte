<script lang="ts">
	// One emoji: a custom emoji token as its image (`:name:` until the image
	// is known), anything else as text.
	import { emojis, parseToken } from '#lib/cemoji.svelte.ts';

	let { e, class: cls = 'size-[1.25em]' }: { e: string; class?: string } = $props();

	const tok = $derived(parseToken(e));
	const url = $derived(tok ? emojis.urls[tok.id] : undefined);
	$effect(() => {
		if (tok && !url) emojis.need([tok.id]);
	});
</script>

{#if tok}
	{#if url}<img src={url} alt=":{tok.name}:" title=":{tok.name}:" draggable="false" class="inline-block object-contain align-[-0.2em] {cls}" />{:else}<span class="text-xs">:{tok.name}:</span>{/if}
{:else}{e}{/if}
