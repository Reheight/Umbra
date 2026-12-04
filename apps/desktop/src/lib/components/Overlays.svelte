<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import Icon from './Icon.svelte';
	import Modal from './Modal.svelte';

	const SHORTCUTS: [string, string[][]][] = [
		[
			'Navigation',
			[
				['Ctrl', 'K'],
				['Alt', '↑ / ↓'],
				['Alt', 'Shift', '↑ / ↓'],
				['Ctrl', 'Alt', '↑ / ↓']
			]
		],
		[
			'Messages',
			[['Esc'], ['Shift', 'Esc'], ['↑'], ['Shift', 'Enter'], ['Shift', 'F10']]
		],
		[
			'App',
			[
				['Ctrl', ','],
				['Ctrl', 'L'],
				['Ctrl', 'Shift', 'M'],
				['Ctrl', '/']
			]
		]
	];
	const LABELS: Record<string, string[]> = {
		Navigation: ['Quick switcher', 'Previous or next channel', 'Previous or next unread channel', 'Previous or next community'],
		Messages: ['Mark channel as read', 'Mark community as read', 'Edit your last message (empty composer)', 'New line', 'Open the menu for the focused item'],
		App: ['Settings', 'Lock Umbra', 'Mute or unmute in a call', 'This list']
	};

	function key(e: KeyboardEvent) {
		if (e.key === 'Escape' && app.lightbox) {
			e.preventDefault();
			e.stopPropagation();
			app.lightbox = null;
		}
	}
</script>

<svelte:window onkeydown={key} />

{#if app.lightbox}
	{@const lb = app.lightbox}
	<div class="fixed inset-0 z-[60] flex flex-col bg-black/85 backdrop-blur-sm" role="dialog" aria-modal="true" aria-label="Image: {lb.name}">
		<div class="flex items-center gap-3 px-4 py-3 text-sm text-white/80">
			<span class="min-w-0 flex-1 truncate">{lb.name}</span>
			<a class="icon-btn text-white/80 hover:text-white" href={lb.src} download={lb.name} title="Save image"><Icon name="download" size={18} /></a>
			<button class="icon-btn text-white/80 hover:text-white" onclick={() => (app.lightbox = null)} title="Close (Esc)"><Icon name="x" size={20} /></button>
		</div>
		<button class="grid min-h-0 flex-1 grid-cols-[minmax(0,1fr)] grid-rows-[minmax(0,1fr)] place-items-center p-6" onclick={() => (app.lightbox = null)} aria-label="Close">
			<img src={lb.src} alt={lb.name} class="max-h-full max-w-full rounded object-contain shadow-2xl" />
		</button>
	</div>
{/if}

{#if app.shortcuts}
	<Modal title="Keyboard shortcuts" onclose={() => (app.shortcuts = false)} width={560}>
		<div class="grid gap-5">
			{#each SHORTCUTS as [group, keys] (group)}
				<section>
					<h3 class="mb-2 text-xs font-bold tracking-wide text-faint uppercase">{group}</h3>
					<div class="divide-y divide-line rounded-lg border border-line">
						{#each keys as combo, i (i)}
							<div class="flex items-center justify-between px-3 py-2 text-sm">
								<span>{LABELS[group][i]}</span>
								<span class="flex gap-1">{#each combo as k (k)}<span class="kbd">{k}</span>{/each}</span>
							</div>
						{/each}
					</div>
				</section>
			{/each}
		</div>
	</Modal>
{/if}
