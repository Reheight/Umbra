// Right-click menus. One menu is open at a time; surfaces build their items
// when the menu opens, so permissions and state are always current.

export interface MenuItem {
	label: string;
	icon?: string;
	/** Shown at the right, e.g. a shortcut. */
	hint?: string;
	danger?: boolean;
	disabled?: boolean;
	/** Renders a check mark (for toggles and radio-like choices). */
	checked?: boolean;
	/** The event that chose it (Shift+click skips confirmations). */
	run?: (e: MouseEvent | KeyboardEvent) => void;
	items?: MenuEntry[];
}
/** `'-'` is a separator; falsy entries are dropped, so `cond && item` works. */
export type MenuEntry = MenuItem | '-' | null | undefined | false | '';

class Menu {
	open = $state(false);
	x = $state(0);
	y = $state(0);
	items = $state.raw<(MenuItem | '-')[]>([]);
	/** Restores focus when the menu closes. */
	private returnTo: HTMLElement | null = null;

	show(x: number, y: number, entries: MenuEntry[]) {
		const items = clean(entries);
		if (!items.length) return;
		this.returnTo = document.activeElement as HTMLElement | null;
		this.x = x;
		this.y = y;
		this.items = items;
		this.open = true;
	}

	/** Open below an element, e.g. a "more" button. */
	showAt(el: HTMLElement, entries: MenuEntry[]) {
		const r = el.getBoundingClientRect();
		this.show(r.left, r.bottom + 4, entries);
	}

	close() {
		if (!this.open) return;
		this.open = false;
		this.items = [];
		this.returnTo?.focus?.();
		this.returnTo = null;
	}
}

export function clean(entries: MenuEntry[]): (MenuItem | '-')[] {
	const out: (MenuItem | '-')[] = [];
	for (const e of entries) {
		if (!e) continue;
		if (e === '-') {
			if (out.length && out[out.length - 1] !== '-') out.push('-');
		} else if (!e.items || clean(e.items).length) out.push(e);
	}
	while (out[out.length - 1] === '-') out.pop();
	return out;
}

export const menu = new Menu();

/** `use:contextmenu={() => items}` on any element. */
export function contextmenu(node: HTMLElement, build: () => MenuEntry[]) {
	let get = build;
	const onContext = (e: MouseEvent) => {
		const items = get();
		if (!clean(items).length) return;
		e.preventDefault();
		e.stopPropagation();
		menu.show(e.clientX, e.clientY, items);
	};
	// Shift+F10 and the context-menu key, for keyboard users.
	const onKey = (e: KeyboardEvent) => {
		if (e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) {
			const items = get();
			if (!clean(items).length) return;
			e.preventDefault();
			e.stopPropagation();
			menu.showAt(node, items);
		}
	};
	node.addEventListener('contextmenu', onContext);
	node.addEventListener('keydown', onKey);
	return {
		update(b: () => MenuEntry[]) {
			get = b;
		},
		destroy() {
			node.removeEventListener('contextmenu', onContext);
			node.removeEventListener('keydown', onKey);
		}
	};
}
