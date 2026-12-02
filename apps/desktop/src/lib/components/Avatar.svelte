<script lang="ts">
	import { avatarColor, hexColor, initials } from '#lib/util.ts';

	let { id, name, size = 40, color = null, ring = false }: { id: string; name: string; size?: number; color?: number | null; ring?: boolean } = $props();
	const bg = $derived(hexColor(color) ?? avatarColor(id));
</script>

<div
	class="grid shrink-0 place-items-center rounded-full font-semibold text-[#0b0c12] select-none {ring ? 'ring-2 ring-secure ring-offset-2 ring-offset-bg-1' : ''}"
	style="width:{size}px;height:{size}px;background:{bg};font-size:{Math.round(size * 0.38)}px"
	title={name}
>
	{initials(name)}
</div>
