<script lang="ts">
	// The crescent on its own (no dark tile), so it sits on any surface in either theme.
	let { size = 32, class: klass = '' }: { size?: number; class?: string } = $props();
	const uid = $props.id();
</script>

<svg width={size} height={size} viewBox="0 0 64 64" class={klass} aria-hidden="true">
	<defs>
		<linearGradient id="{uid}-g" x1="0" y1="0" x2="1" y2="1">
			<stop offset="0" stop-color="var(--color-accent)" />
			<stop offset="1" stop-color="var(--color-secure)" />
		</linearGradient>
		<mask id="{uid}-m">
			<circle cx="30" cy="34" r="22" fill="white" />
			<circle cx="39" cy="27" r="18" fill="black" />
		</mask>
	</defs>
	<rect width="64" height="64" fill="url(#{uid}-g)" mask="url(#{uid}-m)" />
</svg>
