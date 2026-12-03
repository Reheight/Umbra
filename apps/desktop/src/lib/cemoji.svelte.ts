// Custom emojis: the packs of the communities you are in (for the picker and
// `:name:` completion) and their images, by id, as `data:` URLs.
//
// Messages carry an emoji as `<:name:id>` (`<a:name:id>` when animated) and
// the core renders it as `<span class="cemoji" data-e="id">:name:</span>`.
// Every such span on the page gets its image as soon as the image is known,
// wherever it is shown (chat, search, pins), by watching the document.

import { app } from './state.svelte.ts';
import type { EmojiPack, CustomEmoji } from './types.ts';

export interface Token {
	name: string;
	id: string;
	animated: boolean;
	raw: string;
}

const TOKEN = /<(a?):([A-Za-z0-9_]{2,32}):([0-9a-fA-F]{32})>/g;

/** `conv:community` pairs the user agreed to share emojis between. */
const SHARE_KEY = 'umbra-emoji-share';
function shareOk(): string[] {
	try {
		return JSON.parse(localStorage.getItem(SHARE_KEY) ?? '[]');
	} catch {
		return [];
	}
}

/** The token `s` is, if it is exactly one. */
export function parseToken(s: string): Token | null {
	const m = /^<(a?):([A-Za-z0-9_]{2,32}):([0-9a-fA-F]{32})>$/.exec(s);
	return m ? { animated: !!m[1], name: m[2], id: m[3].toLowerCase(), raw: s } : null;
}

export function tokenOf(e: Pick<CustomEmoji, 'name' | 'id' | 'animated'>): string {
	return `<${e.animated ? 'a' : ''}:${e.name}:${e.id}>`;
}

/** Message text as typed: tokens shown as `:name:`, remembering what they were. */
export function shownText(text: string, picked?: Map<string, string>): string {
	return text.replace(TOKEN, (raw, _a, name) => {
		picked?.set(name.toLowerCase(), raw);
		return `:${name}:`;
	});
}

/**
 * Turn `:name:` into tokens before sending, outside code: emojis picked for
 * this draft first, then this community's, then any other pack's.
 */
export function expandShortcodes(text: string, picked: Map<string, string>, conv: string | null): string {
	if (!text.includes(':')) return text;
	return text
		.split(/(```[\s\S]*?```|`[^`\n]*`)/)
		.map((part, i) =>
			i % 2
				? part
				: part.replace(/(?<![<\w]):([A-Za-z0-9_]{2,32}):/g, (all, name: string) => {
						const t = picked.get(name.toLowerCase()) ?? emojis.byName(name, conv);
						return t ? (typeof t === 'string' ? t : tokenOf(t)) : all;
					})
		)
		.join('');
}

class Emojis {
	packs = $state<EmojiPack[]>([]);
	urls = $state<Record<string, string>>({});
	private want = new Set<string>();
	/** Ids asked for and not known; asked again when images arrive. */
	private missing = new Set<string>();
	private flushTimer: ReturnType<typeof setTimeout> | null = null;
	private loadTimer: ReturnType<typeof setTimeout> | null = null;
	private observer: MutationObserver | null = null;

	/** Reload the packs soon (communities or their emojis changed). */
	refreshSoon() {
		if (this.loadTimer) return;
		this.loadTimer = setTimeout(() => {
			this.loadTimer = null;
			this.load();
		}, 300);
	}

	async load() {
		this.watch();
		try {
			this.packs = await app.call<EmojiPack[]>('emoji_catalog');
			this.need(this.packs.flatMap((p) => p.emojis.map((e) => e.id)));
		} catch {
			/* not signed in yet */
		}
	}

	/** A pack's emoji named `name` (ignoring case), the open community's first. */
	byName(name: string, conv: string | null): CustomEmoji | undefined {
		const n = name.toLowerCase();
		const packs = this.usable(conv);
		return packs.flatMap((p) => p.emojis).find((e) => e.name.toLowerCase() === n);
	}

	/**
	 * Packs usable in `conv`, its own first: other communities' only where
	 * they allow it, and in DMs only with the device setting on. The core
	 * applies the same rules to what is sent.
	 */
	usable(conv: string | null): EmojiPack[] {
		const dm = app.list.convs.find((c) => c.id === conv)?.isDm ?? false;
		const elsewhere = !dm || !!app.profile?.prefs.shareEmojisInDms;
		return this.packs.filter((p) => p.conv === conv || (p.shared && elsewhere)).sort((a, b) => Number(b.conv === conv) - Number(a.conv === conv));
	}

	/** Whether an emoji (or reaction key) can be used in `conv`. */
	canUse(conv: string | null, e: string): boolean {
		const t = parseToken(e);
		return !t || this.usable(conv).some((p) => p.emojis.some((x) => x.id === t.id));
	}

	/**
	 * Run `go` once the user agrees to the other communities whose emojis
	 * `text` (or a reaction key) would carry into `conv`. Asked once per
	 * conversation and community, on this device.
	 */
	withShareOk(conv: string | null, text: string, go: () => void) {
		if (!conv) return go();
		const ids = new Set([...text.matchAll(TOKEN)].map((m) => m[3].toLowerCase()));
		if (!ids.size) return go();
		const own = this.packs.find((p) => p.conv === conv);
		const others = this.usable(conv).filter((p) => p !== own);
		// One community per emoji (the same picture can be in several).
		const from = new Set<EmojiPack>();
		for (const id of ids) {
			if (own?.emojis.some((e) => e.id === id)) continue;
			const p = others.find((p) => p.emojis.some((e) => e.id === id));
			if (p) from.add(p);
		}
		const ok = shareOk();
		const ask = [...from].filter((p) => !ok.includes(`${conv}:${p.conv}`));
		if (!ask.length) return go();
		const names = ask.map((p) => p.name).join(', ');
		const where = app.list.convs.find((c) => c.id === conv);
		app.confirm(
			'Share emojis from another community?',
			`These emojis are from ${names}. Their pictures are sent to ${where?.isDm ? 'this conversation' : 'this channel'}, so people here may tell you are in ${ask.length > 1 ? 'those communities' : names}.\n\nYou won't be asked again for ${ask.length > 1 ? 'them' : 'it'} here.`,
			() => {
				localStorage.setItem(SHARE_KEY, JSON.stringify([...ok, ...ask.map((p) => `${conv}:${p.conv}`)].slice(-500)));
				go();
			},
			false
		);
	}

	need(ids: Iterable<string>) {
		for (const id of ids) if (!(id in this.urls) && !this.missing.has(id)) this.want.add(id);
		if (this.want.size && !this.flushTimer) this.flushTimer = setTimeout(() => this.flush(), 20);
	}

	/** Images arrived from another community's member. */
	arrived(ids: string[]) {
		for (const id of ids) {
			this.missing.delete(id);
			this.want.add(id);
		}
		if (!this.flushTimer) this.flushTimer = setTimeout(() => this.flush(), 20);
	}

	private async flush() {
		this.flushTimer = null;
		const ids = [...this.want];
		this.want.clear();
		if (!ids.length) return;
		try {
			const got = await app.call<Record<string, string>>('emoji_images', { ids });
			for (const id of ids) if (!got[id]) this.missing.add(id);
			if (Object.keys(got).length) {
				this.urls = { ...this.urls, ...got };
				this.hydrate(document.body);
			}
		} catch {
			/* try again on the next need */
		}
	}

	/** Give every custom emoji span under `root` its image, if known. */
	hydrate(root: ParentNode) {
		const ask: string[] = [];
		for (const s of root.querySelectorAll<HTMLElement>('span.cemoji[data-e]')) {
			const id = s.dataset.e!;
			const url = this.urls[id];
			if (!url) {
				ask.push(id);
				continue;
			}
			if (s.firstElementChild?.tagName === 'IMG') continue;
			const img = document.createElement('img');
			img.src = url;
			img.alt = s.title;
			img.draggable = false;
			s.replaceChildren(img);
		}
		if (ask.length) this.need(ask);
	}

	private watch() {
		if (this.observer || typeof MutationObserver === 'undefined') return;
		this.observer = new MutationObserver((records) => {
			for (const r of records)
				for (const n of r.addedNodes) {
					if (n instanceof HTMLElement && (n.matches('span.cemoji') || n.querySelector('span.cemoji'))) this.hydrate(n.parentElement ?? n);
				}
		});
		this.observer.observe(document.body, { childList: true, subtree: true });
		this.hydrate(document.body);
	}
}

export const emojis = new Emojis();
