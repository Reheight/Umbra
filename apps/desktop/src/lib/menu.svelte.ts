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

/** How long a finger rests before the menu opens, and how far it may drift. */
const HOLD_MS = 500;
const HOLD_SLOP = 10;
/** When a long-press last opened a menu: the browser's own contextmenu event and the click that follow it are swallowed. */
let pressedAt = 0;
const justPressed = () => performance.now() - pressedAt < 900;

if (typeof window !== 'undefined') {
	// The finger lifting after a long-press would click whatever is under it,
	// possibly an item of the menu that just opened.
	window.addEventListener(
		'click',
		(e) => {
			if (justPressed()) {
				e.preventDefault();
				e.stopPropagation();
				pressedAt = 0;
			}
		},
		true
	);
}

/**
 * `use:contextmenu={() => items}` on any element: right-click, the
 * context-menu key, Shift+F10, or a long-press on touch screens.
 */
export function contextmenu(node: HTMLElement, build: () => MenuEntry[]) {
	let get = build;
	const onContext = (e: MouseEvent) => {
		// Android also fires contextmenu on a long-press we already handled.
		if (justPressed()) {
			e.preventDefault();
			e.stopPropagation();
			return;
		}
		const items = get();
		if (!clean(items).length) return;
		e.preventDefault();
		e.stopPropagation();
		menu.show(e.clientX, e.clientY, items);
	};
	// Long-press. Only the innermost element with a menu takes the press
	// (a member name inside a message row), as with right-click.
	let hold: ReturnType<typeof setTimeout> | undefined;
	let start = { x: 0, y: 0 };
	const cancel = () => {
		clearTimeout(hold);
		hold = undefined;
	};
	const onDown = (e: PointerEvent) => {
		if (e.pointerType === 'mouse' || !e.isPrimary) return;
		const claimed = e as PointerEvent & { umbraHold?: boolean };
		if (claimed.umbraHold) return;
		claimed.umbraHold = true;
		start = { x: e.clientX, y: e.clientY };
		cancel();
		hold = setTimeout(() => {
			hold = undefined;
			const items = get();
			if (!clean(items).length) return;
			pressedAt = performance.now();
			navigator.vibrate?.(10);
			menu.show(start.x, start.y, items);
		}, HOLD_MS);
	};
	const onMove = (e: PointerEvent) => {
		if (hold && Math.hypot(e.clientX - start.x, e.clientY - start.y) > HOLD_SLOP) cancel();
	};
	// No iOS link/image callout over the menu.
	node.style.setProperty('-webkit-touch-callout', 'none');
	node.addEventListener('pointerdown', onDown);
	node.addEventListener('pointermove', onMove);
	node.addEventListener('pointerup', cancel);
	node.addEventListener('pointercancel', cancel);
	node.addEventListener('pointerleave', cancel);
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
			cancel();
			node.removeEventListener('contextmenu', onContext);
			node.removeEventListener('keydown', onKey);
			node.removeEventListener('pointerdown', onDown);
			node.removeEventListener('pointermove', onMove);
			node.removeEventListener('pointerup', cancel);
			node.removeEventListener('pointercancel', cancel);
			node.removeEventListener('pointerleave', cancel);
		}
	};
}
