<script lang="ts">
	import { look, type Density, type Theme } from '#lib/theme.svelte.ts';

	const THEMES: [Theme, string][] = [
		['dark', 'Dark'],
		['light', 'Light'],
		['system', 'Match system']
	];
	const DENSITIES: [Density, string, string][] = [
		['compact', 'Compact', 'Smaller text, more on screen.'],
		['cozy', 'Cozy', 'The default.'],
		['roomy', 'Roomy', 'Larger text and more space.']
	];
	// Fixed swatch colours: each preview shows its own theme, whatever is active.
	const SWATCH: Record<'dark' | 'light', { base: string; sheet: string; line: string; text: string; accent: string }> = {
		dark: { base: '#0c0d10', sheet: '#16181d', line: '#262931', text: '#9395a3', accent: '#9d8cff' },
		light: { base: '#eeeef2', sheet: '#ffffff', line: '#dcdbe4', text: '#8b8c99', accent: '#6a55e0' }
	};
</script>

{#snippet preview(kind: 'dark' | 'light')}
	{@const s = SWATCH[kind]}
	<div class="flex h-full gap-1 p-1.5" style="background:{s.base}">
		<div class="flex w-5 flex-col gap-1 pt-0.5">
			<span class="h-1.5 rounded-full" style="background:{s.accent}"></span>
			<span class="h-1.5 rounded-full" style="background:{s.line}"></span>
			<span class="h-1.5 rounded-full" style="background:{s.line}"></span>
		</div>
		<div class="flex flex-1 flex-col justify-end gap-1 rounded-md border p-1.5" style="background:{s.sheet};border-color:{s.line}">
			<span class="h-1.5 w-3/4 rounded-full" style="background:{s.text}"></span>
			<span class="h-1.5 w-1/2 rounded-full" style="background:{s.text}"></span>
			<span class="h-2.5 rounded" style="background:{s.line}"></span>
		</div>
	</div>
{/snippet}

<div data-testid="appearance-settings">
	<fieldset class="mb-6">
		<legend class="label">Theme</legend>
		<div class="grid grid-cols-3 gap-3">
			{#each THEMES as [v, t] (v)}
				<label class="cursor-pointer text-sm">
					<input type="radio" class="peer sr-only" name="theme" checked={look.theme === v} onchange={() => look.setTheme(v)} />
					<div class="h-20 overflow-hidden rounded-lg border-2 transition peer-focus-visible:outline-2 peer-focus-visible:outline-accent {look.theme === v ? 'border-accent' : 'border-line hover:border-bg-4'}">
						{#if v === 'system'}
							<div class="grid h-full grid-cols-2">
								<div class="overflow-hidden">{@render preview('dark')}</div>
								<div class="overflow-hidden">{@render preview('light')}</div>
							</div>
						{:else}
							{@render preview(v)}
						{/if}
					</div>
					<div class="mt-1.5 text-center {look.theme === v ? 'font-semibold text-text' : 'text-muted'}">{t}</div>
				</label>
			{/each}
		</div>
	</fieldset>

	<fieldset>
		<legend class="label">Density</legend>
		<div class="flex flex-col gap-2">
			{#each DENSITIES as [v, t, d] (v)}
				<label class="cursor-pointer rounded-lg border p-3 text-sm transition {look.density === v ? 'border-accent bg-accent/10' : 'border-line hover:border-bg-4'}">
					<input type="radio" class="sr-only" name="density" checked={look.density === v} onchange={() => look.setDensity(v)} />
					<div class="font-semibold">{t}</div>
					<div class="text-xs text-muted">{d}</div>
				</label>
			{/each}
		</div>
	</fieldset>
	<p class="mt-4 text-xs text-faint">Appearance is stored on this device only and applies to the lock screen too.</p>
</div>
