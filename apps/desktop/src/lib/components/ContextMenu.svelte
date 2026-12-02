<script lang="ts">
	import { menu, type MenuEntry } from '#lib/menu.svelte.ts';
	import { copy } from '#lib/util.ts';
	import { app } from '#lib/state.svelte.ts';
	import MenuPanel from './MenuPanel.svelte';

	// Close on any outside press, scroll or window change.
	function outside(e: Event) {
		if (!menu.open) return;
		const t = e.target as HTMLElement | null;
		if (t?.closest?.('[role="menu"]')) return;
		menu.close();
	}

	/** Menus for things no component claimed: links, selected text, text fields. */
	function fallback(e: MouseEvent) {
		if (e.defaultPrevented) return;
		const t = e.target as HTMLElement;
		const items: MenuEntry[] = [];
		const field = t.closest('input, textarea') as HTMLInputElement | HTMLTextAreaElement | null;
		const link = t.closest('a[href]') as HTMLAnchorElement | null;
		const sel = window.getSelection()?.toString() ?? '';
		if (field && !field.readOnly && !field.disabled && field.type !== 'password') {
			const has = (field.selectionEnd ?? 0) > (field.selectionStart ?? 0);
			items.push(
				{ label: 'Cut', icon: 'edit', hint: 'Ctrl X', disabled: !has, run: () => { field.focus(); document.execCommand('cut'); } },
				{ label: 'Copy', icon: 'copy', hint: 'Ctrl C', disabled: !has, run: () => { field.focus(); document.execCommand('copy'); } },
				{
					label: 'Paste',
					icon: 'file',
					hint: 'Ctrl V',
					run: async () => {
						field.focus();
						try {
							const text = await navigator.clipboard.readText();
							document.execCommand('insertText', false, text);
						} catch {
							app.toast('info', 'Press Ctrl+V to paste');
						}
					}
				},
				'-',
				{ label: 'Select all', hint: 'Ctrl A', run: () => { field.focus(); field.select(); } }
			);
		} else {
			if (link) {
				const href = link.getAttribute('href') ?? '';
				items.push(
					{ label: href.startsWith('umbra://') ? 'Go to message' : 'Open link', icon: 'link', run: () => link.click() },
					{ label: 'Copy link', icon: 'copy', run: () => copy(href).then(() => app.toast('info', 'Link copied')) }
				);
			}
			if (sel.trim()) items.push(link && '-', { label: 'Copy', icon: 'copy', hint: 'Ctrl C', run: () => copy(sel) });
		}
		if (items.length) {
			e.preventDefault();
			menu.show(e.clientX, e.clientY, items);
		} else {
			// No browser menu (Back, Reload, Inspect) inside the app.
			e.preventDefault();
		}
	}
</script>

<svelte:window
	onmousedown={outside}
	onwheel={outside}
	onresize={() => menu.close()}
	onblur={() => menu.close()}
	oncontextmenu={fallback}
/>

{#if menu.open}
	{#key menu.items}
		<MenuPanel items={menu.items} x={menu.x} y={menu.y} onclose={() => menu.close()} />
	{/key}
{/if}
