<script lang="ts">
	let {
		checked,
		disabled = false,
		label,
		onchange
	}: { checked: boolean; disabled?: boolean; label: string; onchange: (v: boolean) => void } = $props();
</script>

<button
	type="button"
	role="switch"
	aria-checked={checked}
	aria-label={label}
	{disabled}
	class="relative h-6 w-10 shrink-0 rounded-full transition disabled:cursor-not-allowed disabled:opacity-40 {checked ? 'bg-ok' : 'bg-bg-4'}"
	onclick={() => onchange(!checked)}
>
	<span class="absolute top-0.5 size-5 rounded-full bg-white shadow transition-all {checked ? 'left-[1.125rem]' : 'left-0.5'}"></span>
</button>
