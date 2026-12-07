// Application state. One instance, fed by a single event stream from the core.
// Message arrays use $state.raw: they are replaced, never mutated, so Svelte
// does not proxy thousands of objects.

import { backend, errText, DESKTOP_CAPS, type Backend, type Caps } from './backend';
import type {
	ActionInput,
	Channel,
	Community,
	ConvList,
	ConvSummary,
	CoreEvent,
	Device,
	Message,
	Prefs,
	Profile,
	Settings,
	Status,
	UnlockInfo,
	NotifyLevel,
	NetRoute
} from './types';
import { FOREVER, OWNER_RANK } from './types';
import { emojis } from './cemoji.svelte.ts';

/** Set across the reload that follows a lock: the reason, or '' for a manual lock. */
const RELOADED_LOCKED = 'umbra-locked';

export type Phase = 'loading' | 'onboarding' | 'locked' | 'ready';
export type View = 'chat';
export type ServerTab = 'overview' | 'roles' | 'members' | 'emoji' | 'storage' | 'invites' | 'bans' | 'log' | 'safety' | 'security' | 'danger';
export type ModalKind =
	| null
	| 'settings'
	| 'create'
	| 'join'
	| 'invite'
	| 'dm'
	| 'channel'
	| 'category'
	| { kind: 'channel'; category: string | null }
	| { kind: 'server'; tab?: ServerTab; role?: string }
	| { kind: 'channelSettings'; channel: string; tab?: 'overview' | 'permissions' }
	| { kind: 'categorySettings'; category: string }
	| { kind: 'member'; member: string }
	| { kind: 'prompt'; title: string; label: string; value: string; max?: number; ok: string; run: (v: string) => Promise<void> | void }
	| { kind: 'confirm'; title: string; body: string; danger?: boolean; run: () => Promise<void> | void };

export interface Toast {
	id: number;
	level: 'info' | 'warn' | 'error';
	text: string;
}

const PAGE = 60;
const key = (conv: string, channel: string) => `${conv}:${channel}`;
/** How often we repeat "typing" while typing, and how long others show it. */
const TYPING_EVERY_MS = 4000;
const TYPING_SHOWN_MS = 6000;

class ChannelLog {
	messages = $state.raw<Message[]>([]);
	loadedAll = $state(false);
	loading = $state(false);
}

export class App {
	phase = $state<Phase>('loading');
	demo = $state(false);
	/** What this edition can do (the web edition lacks hops, proxies, relay hosting...). */
	caps = $state<Caps>(DESKTOP_CAPS);
	profile = $state<Profile | null>(null);
	list = $state<ConvList>({ convs: [], pending: [], dmRequests: [] });
	status = $state<Status>({ relays: [], peers: 0, anonymity: 'standard', path: 'direct', route: 'hops', hops: null, tor: null });
	relayErrors = $state<Record<string, string | null>>({});

	activeConv = $state<string | null>(null);
	/** The Friends page is open (no conversation selected). */
	friendsOpen = $state(false);
	/**
	 * Phones show one pane at a time: the list (community rail and channels
	 * or DMs) or the open conversation. True shows the list. Wider screens
	 * show both and ignore this.
	 */
	mobileNav = $state(true);
	friendTab = $state<'online' | 'all' | 'pending' | 'add'>('all');
	activeChannel = $state<string | null>(null);
	view = $state<View>('chat');
	community = $state<Community | null>(null);
	modal = $state<ModalKind>(null);
	/** Ctrl+K quick switcher. */
	switcher = $state(false);
	devices = $state<Device[]>([]);
	/** A link code this device is showing, and the new device that answered it. */
	linkCode = $state<string | null>(null);
	linkRequest = $state<{ name: string; digits: string } | null>(null);
	toasts = $state<Toast[]>([]);
	replyTo = $state<Message | null>(null);
	editing = $state<string | null>(null);
	showMembers = $state(true);
	searchResults = $state.raw<Message[] | null>(null);

	unread = $state<Record<string, number>>({});
	/** Unseen mentions, replies to me and direct messages, per channel. */
	mentions = $state<Record<string, number>>({});
	/** Why the profile locked itself ('idle' or 'system'), shown on the lock screen. */
	lockReason = $state<string | null>(null);
	/** Who is typing, per channel; each entry lapses at `until`. */
	typing = $state<Record<string, { member: string; name: string; until: number }[]>>({});
	/** Each member's newest message time per channel, `conv:channel:member`:
	 *  a typing signal sent before it is already over. */
	private lastSaid: Record<string, number> = {};
	private typingTimer: ReturnType<typeof setTimeout> | null = null;
	/** Unsent text per channel, kept while switching (not across restarts). */
	drafts: Record<string, string> = {};
	/** The first unread message when a channel was opened: the "new" divider. */
	newSince = $state<Record<string, string>>({});
	/** Collapsed categories, by id. */
	collapsed = $state<Record<string, boolean>>(loadJson('umbra-collapsed', {}));
	/** Pinned-messages popover. */
	pins = $state.raw<Message[] | null>(null);
	/** Image lightbox. */
	lightbox = $state<{ src: string; name: string } | null>(null);
	/** Keyboard shortcut sheet. */
	shortcuts = $state(false);
	/** Text for the composer to insert at the caret (mentions, quotes). */
	insertReq = $state<{ text: string; n: number } | null>(null);
	/** When we last posted per channel, for the slowmode countdown. */
	lastSent = $state<Record<string, number>>({});

	/** Remembers the last channel per conversation. */
	private lastChannel: Record<string, string> = {};
	private logs = new Map<string, ChannelLog>();
	private be!: Backend;
	private toastId = 0;
	private lastTouch = 0;
	private lastNotify = 0;
	private badge = 0;
	private refreshTimer: ReturnType<typeof setTimeout> | null = null;
	/** Hooks for the call controller (set by call.svelte.ts). */
	onCallEvent: ((e: Extract<CoreEvent, { type: 'call' }>) => void) | null = null;
	/** The protected path was lost: whatever used it must stop now. */
	onNetworkCut: (() => void) | null = null;
	onEpoch: ((conv: string, epoch: number) => void) | null = null;

	// ---- derived --------------------------------------------------------

	conv = $derived<ConvSummary | null>(this.list.convs.find((c) => c.id === this.activeConv) ?? null);
	channel = $derived<Channel | null>(
		(this.community?.id === this.activeConv ? this.community?.channels : this.conv?.channels)?.find((c) => c.id === this.activeChannel) ??
			null
	);
	communities = $derived(this.list.convs.filter((c) => !c.isDm));
	dms = $derived(this.list.convs.filter((c) => c.isDm));
	friends = $derived(this.dms.filter((d) => d.friend === 'friends' && d.status === 'active'));
	/** Incoming friend requests (not yet accepted) plus requests either side made in a DM. */
	friendPending = $derived(
		this.list.dmRequests.filter((r) => r.friend).length + this.dms.filter((d) => d.friend === 'incoming').length
	);

	get log(): ChannelLog | null {
		if (!this.activeConv || !this.activeChannel) return null;
		return this.logFor(this.activeConv, this.activeChannel);
	}

	logFor(conv: string, channel: string): ChannelLog {
		const k = key(conv, channel);
		let l = this.logs.get(k);
		if (!l) {
			l = new ChannelLog();
			this.logs.set(k, l);
		}
		return l;
	}

	typingIn(conv: string, channel: string): string[] {
		const now = Date.now();
		return (this.typing[key(conv, channel)] ?? []).filter((t) => t.until > now).map((t) => t.name);
	}

	/** Drop lapsed typing entries, and come back when the next one lapses.
	 *  `typingIn` reads the clock, but nothing reactive changes when an entry
	 *  lapses: without this the indicator stays up until something else does. */
	private pruneTyping() {
		if (this.typingTimer) clearTimeout(this.typingTimer);
		this.typingTimer = null;
		const now = Date.now();
		let next = Infinity;
		let changed = false;
		const out: typeof this.typing = {};
		for (const [k, list] of Object.entries(this.typing)) {
			const live = list.filter((t) => t.until > now);
			if (live.length !== list.length) changed = true;
			if (live.length) out[k] = live;
			for (const t of live) next = Math.min(next, t.until);
		}
		if (changed) this.typing = out;
		if (next !== Infinity) this.typingTimer = setTimeout(() => this.pruneTyping(), next - now + 20);
	}

	// ---- lifecycle ------------------------------------------------------

	async init() {
		this.be = await backend();
		this.demo = this.be.demo;
		this.caps = this.be.caps;
		this.watch();
		// Back from the reload that follows a lock (see `discardPage`): show
		// why it locked, and don't unlock again by "stay signed in".
		let relocked: string | null = null;
		try {
			relocked = sessionStorage.getItem(RELOADED_LOCKED);
			sessionStorage.removeItem(RELOADED_LOCKED);
		} catch {
			/* storage blocked: treat as a fresh start */
		}
		if (relocked !== null) this.lockReason = relocked || null;
		try {
			const exists = await this.be.call<boolean>('profile_exists');
			if (exists && relocked === null && (await this.autoUnlock())) return;
			this.phase = exists ? 'locked' : 'onboarding';
		} catch (e) {
			this.toast('error', errText(e));
			this.phase = 'onboarding';
		}
	}

	call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
		return this.be.call<T>(cmd, args);
	}

	get backend(): Backend {
		return this.be;
	}

	async createProfile(passphrase: string, displayName: string, settings: Settings, prefs?: Partial<Prefs>): Promise<string> {
		const mnemonic = await this.call<string>('create_profile', { passphrase, displayName, settings, prefs });
		return mnemonic;
	}

	async restoreProfile(passphrase: string, mnemonic: string, displayName: string, settings: Settings, prefs?: Partial<Prefs>) {
		await this.call('restore_profile', { passphrase, mnemonic, displayName, settings, prefs });
		await this.enter();
	}

	async unlock(passphrase: string) {
		await this.call('unlock', { passphrase });
		await this.enter();
	}

	/** Unlock with a saved method: this device, Windows Hello or a security key. */
	async unlockSlot(id: number) {
		await this.call('unlock_slot', { id });
		await this.enter();
	}

	/**
	 * On launch, use "stay signed in" silently if it is enrolled. Hello and
	 * security keys show a system prompt, so the lock screen offers those.
	 */
	private async autoUnlock(): Promise<boolean> {
		try {
			const info = await this.call<UnlockInfo>('unlock_info');
			const dev = info.methods.find((m) => m.kind === 'device' && m.standalone);
			if (!dev || info.retryAfter > 0) return false;
			await this.unlockSlot(dev.id);
			return true;
		} catch {
			return false;
		}
	}

	async lock() {
		await this.call('lock');
		this.lockReason = null;
		this.clearSession();
		this.discardPage(null);
	}

	/**
	 * After a lock, reload the page. Clearing state only drops references:
	 * the decrypted messages and names stay in the JavaScript heap, which
	 * cannot be wiped, until it is reused. A reload throws that whole heap
	 * away (and in the web edition, the engine's worker with it).
	 */
	private discardPage(reason: string | null) {
		if (this.demo) return;
		try {
			sessionStorage.setItem(RELOADED_LOCKED, reason ?? '');
		} catch {
			return; // without the marker a reload could unlock again: stay
		}
		location.reload();
	}

	/** Forget everything that was decrypted and show the lock screen. */
	private clearSession() {
		this.logs.clear();
		this.community = null;
		this.activeConv = null;
		this.activeChannel = null;
		this.searchResults = null;
		this.replyTo = null;
		this.editing = null;
		this.modal = null;
		this.switcher = false;
		this.devices = [];
		this.linkCode = null;
		this.linkRequest = null;
		this.unread = {};
		this.mentions = {};
		this.typing = {};
		this.lastSaid = {};
		if (this.typingTimer) clearTimeout(this.typingTimer);
		this.typingTimer = null;
		this.list = { convs: [], pending: [], dmRequests: [] };
		this.profile = null;
		this.syncBadge();
		this.phase = 'locked';
	}

	/**
	 * Report input to the shell (it runs the idle timer, so a throttled or
	 * hidden window cannot delay locking) and react when it locks the profile.
	 */
	private watch() {
		const touch = () => {
			const now = Date.now();
			if (now - this.lastTouch < 15_000) return;
			this.lastTouch = now;
			this.be.call('touch').catch(() => {});
		};
		for (const ev of ['pointerdown', 'pointermove', 'keydown', 'wheel']) window.addEventListener(ev, touch, { passive: true, capture: true });
		window.addEventListener('focus', () => this.seen());
		this.be
			.onLocked((reason) => {
				if (this.phase !== 'ready') return;
				this.lockReason = reason;
				this.clearSession();
				this.discardPage(reason);
			})
			.catch(() => {});
	}

	async updatePrefs(next: Prefs) {
		// A plain copy: parts of it may come from the reactive profile, and
		// the web edition's worker can't be sent Svelte's proxies.
		const prefs = $state.snapshot(next) as Prefs;
		const ok = await this.try(async () => {
			await this.call('update_prefs', { prefs });
			return true;
		});
		if (ok && this.profile) this.profile = { ...this.profile, prefs };
	}

	async setMuted(conv: string, muted: boolean) {
		await this.try(() => this.call('set_muted', { conv, muted }), muted ? 'Notifications muted' : 'Notifications unmuted');
		await this.refreshList();
		if (muted) {
			const m = { ...this.mentions };
			for (const k of Object.keys(m)) if (k.startsWith(conv + ':')) delete m[k];
			this.mentions = m;
			this.syncBadge();
		}
	}

	/**
	 * Copy a secret. On the desktop it is kept out of clipboard history and
	 * cleared automatically; returns the seconds until then, or null when only
	 * the plain clipboard was available.
	 */
	async copySecret(text: string): Promise<number | null> {
		try {
			return await this.call<number>('copy_secret', { text });
		} catch {
			await navigator.clipboard.writeText(text);
			return null;
		}
	}

	async linkDevice(args: { passphrase: string; code: string; name: string; socks5: string | null; route?: NetRoute; prefs?: Partial<Prefs> }, onDigits: (digits: string) => void) {
		await this.be.linkDevice(args, onDigits);
		await this.enter();
	}

	async loadDevices() {
		try {
			this.devices = await this.call<Device[]>('devices');
		} catch {
			/* not fatal */
		}
	}

	async importBackup(bytes: Uint8Array, backupPassphrase: string, passphrase: string) {
		await this.be.importBackup(bytes, backupPassphrase, passphrase);
		await this.enter();
	}

	/** After unlock or create: subscribe, load lists, pick a conversation. */
	async enter() {
		await this.be.subscribe((evs) => this.handle(evs));
		this.lockReason = null;
		this.profile = await this.call<Profile>('profile');
		await this.refreshList();
		await this.refreshStatus();
		await this.loadDevices();
		this.phase = 'ready';
		emojis.refreshSoon();
		const first = this.list.convs.find((c) => c.status === 'active') ?? this.list.convs[0];
		if (first) await this.openConv(first.id);
		else {
			// A new profile: start on Friends (add a friend, your contact
			// card, create or join a community), on phones too.
			this.openFriends();
			this.mobileNav = false;
		}
	}

	/** On a phone, show the open conversation or Friends instead of the list. */
	showMain() {
		this.mobileNav = false;
	}

	/** On a phone, go back to the list of communities, channels and DMs. */
	showNav() {
		this.mobileNav = true;
	}

	async refreshList() {
		const prev = this.list;
		const next = await this.call<ConvList>('conversations');
		this.list = next;
		if (this.phase !== 'ready') return;
		// A pending join (or accepted DM) just turned into a conversation: open
		// it if nothing is open, or if it was the join we were waiting on.
		// "Known" = we already had it active; a rejoin flips removed -> active.
		const known = new Set(prev.convs.filter((c) => c.status === 'active').map((c) => c.id));
		const stillPending = new Set(next.pending.map((p) => p.id));
		const joinDone = prev.pending.some((p) => !stillPending.has(p.id));
		const fresh = next.convs.filter((c) => !known.has(c.id) && c.status === 'active');
		const target = joinDone || (!this.activeConv && !this.friendsOpen) ? fresh[0] : null;
		if (target) {
			if (joinDone) this.toast('info', `Joined ${target.name}`);
			await this.openConv(target.id);
		} else if (!this.activeConv && !this.friendsOpen && next.convs.length) {
			await this.openConv(next.convs[0].id);
		}
	}

	async refreshStatus() {
		try {
			this.status = await this.call<Status>('status');
		} catch {
			/* not fatal */
		}
	}

	async refreshCommunity() {
		if (!this.activeConv) return;
		try {
			const c = await this.call<Community>('community', { conv: this.activeConv });
			if (c.id === this.activeConv) this.community = c;
		} catch (e) {
			this.toast('error', errText(e));
		}
	}

	/** Coalesce bursts of convUpdated into one fetch. */
	private scheduleRefresh() {
		if (this.refreshTimer) return;
		this.refreshTimer = setTimeout(() => {
			this.refreshTimer = null;
			this.refreshCommunity();
		}, 120);
	}

	// ---- navigation -----------------------------------------------------

	/** Show the Friends page. */
	openFriends(tab?: 'all' | 'pending' | 'add') {
		this.friendsOpen = true;
		if (tab) this.friendTab = tab;
		this.activeConv = null;
		this.activeChannel = null;
		this.community = null;
		this.searchResults = null;
		this.replyTo = null;
	}

	/** Your DM with a member, when it is known to be them (same persona). */
	dmWith(member: string): ConvSummary | null {
		return this.dms.find((d) => d.peer === member && d.status === 'active') ?? null;
	}

	/**
	 * Message or befriend a member of the open community. The request goes
	 * sealed to them alone; a DM opens when they accept.
	 */
	async messageMember(member: string, friend: boolean, greeting = '') {
		const conv = this.activeConv;
		if (!conv) return;
		const known = this.dmWith(member);
		if (known && !friend) return this.openConv(known.id);
		const name = this.memberName(member);
		const dm = await this.try(() => this.call<string>('message_member', { conv, member, friend, greeting }));
		if (!dm) return;
		await this.refreshList();
		if (friend) this.toast('info', `Friend request sent to ${name}`);
		else await this.openConv(dm);
	}

	async setFriend(conv: string, on: boolean) {
		const d = this.list.convs.find((c) => c.id === conv);
		const prev = d?.friend ?? null;
		// Show it at once; the list refresh below confirms (or undoes) it.
		if (d) d.friend = on ? (prev === 'incoming' || prev === 'friends' ? 'friends' : 'outgoing') : null;
		const ok = await this.try(() => this.call('set_friend', { conv, on }).then(() => true));
		await this.refreshList();
		if (d && ok) this.toast('info', on ? (prev === 'incoming' ? `You and ${d.name} are now friends` : `Friend request sent to ${d.name}`) : prev === 'friends' ? `Removed ${d.name} from friends` : prev === 'incoming' ? `Declined ${d.name}'s friend request` : 'Friend request cancelled');
	}

	async openConv(id: string) {
		this.friendsOpen = false;
		if (this.activeConv !== id) {
			this.activeConv = id;
			this.community = null;
			this.searchResults = null;
			this.replyTo = null;
			this.editing = null;
		}
		await this.refreshCommunity();
		const c = this.community;
		if (!c) return;
		const remembered = this.lastChannel[id];
		const text = c.channels.filter((ch) => ch.kind !== 'voice').sort((a, b) => a.position - b.position);
		const target = c.channels.find((ch) => ch.id === remembered && ch.kind !== 'voice') ?? text.find((ch) => ch.name === 'general') ?? text[0];
		if (target) await this.openChannel(target.id);
		else this.activeChannel = null;
	}

	async openChannel(id: string) {
		if (!this.activeConv) return;
		const k = key(this.activeConv, id);
		const unread = this.unread[k] ?? 0;
		this.activeChannel = id;
		this.view = 'chat';
		this.replyTo = null;
		this.editing = null;
		this.pins = null;
		this.lastChannel[this.activeConv] = id;
		this.clearUnread(k);
		const log = this.logFor(this.activeConv, id);
		if (log.messages.length === 0 && !log.loadedAll) await this.loadOlder();
		// Mark where the unread messages start.
		const first = unread > 0 ? log.messages[Math.max(0, log.messages.length - unread)] : null;
		const { [k]: _old, ...rest } = this.newSince;
		this.newSince = first ? { ...rest, [k]: first.id } : rest;
	}

	/** The open channel is in front of the user again: nothing in it is new. */
	private seen() {
		if (this.phase !== 'ready' || !this.activeConv || !this.activeChannel || this.view !== 'chat') return;
		this.clearUnread(key(this.activeConv, this.activeChannel));
	}

	/** `tell` = let our other devices know (false when they told us). */
	private clearUnread(k: string, tell = true) {
		if (tell && this.unread[k] && this.devices.length > 1) {
			const [conv, channel] = k.split(':');
			this.be.call('mark_read', { conv, channel }).catch(() => {});
		}
		if (this.unread[k]) {
			const u = { ...this.unread };
			delete u[k];
			this.unread = u;
		}
		if (this.mentions[k]) {
			const m = { ...this.mentions };
			delete m[k];
			this.mentions = m;
		}
		this.syncBadge();
	}

	mentionsFor(conv: string, channel?: string): number {
		if (channel) return this.mentions[key(conv, channel)] ?? 0;
		let n = 0;
		for (const [k, v] of Object.entries(this.mentions)) if (k.startsWith(conv + ':')) n += v;
		return n;
	}

	/** Taskbar dot and window-title count for waiting mentions and DMs. */
	private syncBadge() {
		const n = Object.values(this.mentions).reduce((a, b) => a + b, 0);
		if (n === this.badge) return;
		this.badge = n;
		this.be.call('set_badge', { count: n }).catch(() => {});
	}

	/** Desktop notification for a new message, as far as the preferences allow. */
	private announce(conv: ConvSummary | undefined, m: Message, direct: boolean) {
		const prefs = this.profile?.prefs;
		if (!prefs || prefs.notifications === 'off' || conv?.muted) return;
		if (conv && this.isMuted(conv.id, m.channel)) return;
		const level = conv ? this.notifyLevel(conv.id, m.channel) : null;
		if (level === 'none') return;
		if ((level ?? prefs.notifyOn) === 'mentions' && !direct) return;
		const now = Date.now();
		// Not for history arriving during catch-up, and at most one every few seconds.
		if (now - m.ts > 120_000 || now - this.lastNotify < 3000) return;
		this.lastNotify = now;
		const full = prefs.notifications === 'full';
		const title = full ? (conv && !conv.isDm ? `${m.authorName} in ${conv.name}` : m.authorName) : 'Umbra';
		const body = full ? m.text.slice(0, 140) || 'Sent an attachment' : direct ? 'You have a new mention or direct message' : 'New message';
		this.be.call('notify', { title, body, attention: direct }).catch(() => {});
	}

	unreadFor(conv: string, channel?: string): number {
		if (channel) return this.unread[key(conv, channel)] ?? 0;
		let n = 0;
		for (const [k, v] of Object.entries(this.unread)) if (k.startsWith(conv + ':')) n += v;
		return n;
	}

	async loadOlder() {
		const conv = this.activeConv;
		const channel = this.activeChannel;
		if (!conv || !channel) return;
		const log = this.logFor(conv, channel);
		if (log.loading || log.loadedAll) return;
		log.loading = true;
		try {
			const before = log.messages[0]?.id ?? null;
			const page = await this.call<Message[]>('messages', { conv, channel, before, limit: PAGE });
			if (page.length < PAGE) log.loadedAll = true;
			const seen = new Set(log.messages.map((m) => m.id));
			log.messages = [...page.filter((m) => !seen.has(m.id)), ...log.messages];
		} catch (e) {
			this.toast('error', errText(e));
		} finally {
			log.loading = false;
		}
	}

	// ---- events ---------------------------------------------------------

	private upsert(conv: string, m: Message) {
		const log = this.logFor(conv, m.channel);
		const arr = log.messages;
		const i = arr.findIndex((x) => x.id === m.id);
		if (i >= 0) {
			const next = arr.slice();
			next[i] = m;
			log.messages = next;
			return false;
		}
		// Insert by (lamport, ts) so late deliveries land in order. Usually it
		// belongs at the end, so scan backwards.
		let j = arr.length;
		while (j > 0 && (arr[j - 1].lamport > m.lamport || (arr[j - 1].lamport === m.lamport && arr[j - 1].ts > m.ts))) j--;
		// If we never loaded this channel, don't start a log with one message
		// in the middle of history; the first open will page it in.
		if (arr.length === 0 && !log.loadedAll && !(conv === this.activeConv && m.channel === this.activeChannel)) return true;
		log.messages = [...arr.slice(0, j), m, ...arr.slice(j)];
		return true;
	}

	/** Count a new message from someone else as a mention, and announce it. */
	private notifyNew(conv: ConvSummary | undefined, id: string, m: Message) {
		const k = key(id, m.channel);
		const direct = m.mentionsMe || (conv?.isDm ?? false);
		if (direct && !conv?.muted && !this.isMuted(id, m.channel) && this.notifyLevel(id, m.channel) !== 'none') {
			this.mentions = { ...this.mentions, [k]: (this.mentions[k] ?? 0) + 1 };
			this.syncBadge();
		}
		this.announce(conv, m, direct);
	}

	private handle(evs: CoreEvent[]) {
		let listDirty = false;
		for (const e of evs) {
			switch (e.type) {
				case 'messageUpserted': {
					const added = this.upsert(e.conv, e.message);
					// Someone you blocked never lights up a badge or a notification.
					if (added && !e.message.mine && !e.message.blocked && !this.isBlocked(e.message.author)) {
						const k = key(e.conv, e.message.channel);
						const visible = e.conv === this.activeConv && e.message.channel === this.activeChannel && this.view === 'chat' && document.hasFocus();
						if (!visible) {
							this.unread = { ...this.unread, [k]: (this.unread[k] ?? 0) + 1 };
							const conv = this.list.convs.find((c) => c.id === e.conv);
							// Not listed yet: a closed DM this message just brought back.
							if (conv) this.notifyNew(conv, e.conv, e.message);
							else {
								const m = e.message;
								void this.refreshList().then(() => this.notifyNew(this.list.convs.find((c) => c.id === e.conv), e.conv, m));
							}
						}
					}
					// They sent it, so whatever they were typing is done.
					if (!e.message.mine) {
						const k = key(e.conv, e.message.channel);
						const said = `${k}:${e.message.author}`;
						this.lastSaid[said] = Math.max(this.lastSaid[said] ?? 0, e.message.ts);
						const t = this.typing[k];
						if (t?.some((x) => x.member === e.message.author)) {
							this.typing = { ...this.typing, [k]: t.filter((x) => x.member !== e.message.author) };
						}
					}
					break;
				}
				case 'convUpdated':
					if (e.conv === this.activeConv) this.scheduleRefresh();
					listDirty = true;
					emojis.refreshSoon();
					break;
				case 'convListChanged':
					listDirty = true;
					emojis.refreshSoon();
					break;
				case 'emojis':
					emojis.arrived(e.ids);
					break;
				case 'typing': {
					const k = key(e.conv, e.channel);
					// Sent before their latest message here (it arrived late): already over.
					if (e.ts <= (this.lastSaid[`${k}:${e.member}`] ?? 0) || this.isBlocked(e.member)) break;
					const now = Date.now();
					const cur = (this.typing[k] ?? []).filter((t) => t.until > now && t.member !== e.member);
					this.typing = { ...this.typing, [k]: [...cur, { member: e.member, name: e.name, until: now + TYPING_SHOWN_MS }] };
					this.pruneTyping();
					break;
				}
				case 'call':
					this.onCallEvent?.(e);
					break;
				case 'epochChanged':
					this.onEpoch?.(e.conv, e.epoch);
					if (e.conv === this.activeConv) this.scheduleRefresh();
					break;
				case 'relayStatus':
					this.relayErrors = { ...this.relayErrors, [e.url]: e.connected ? null : (e.error ?? 'disconnected') };
					this.status = {
						...this.status,
						relays: upsertPair(this.status.relays, e.url, e.connected)
					};
					break;
				case 'peers':
					this.status = { ...this.status, peers: e.count };
					break;
				case 'dmRequest':
					listDirty = true;
					this.toast('info', `Message request from ${e.fromName}`);
					break;
				case 'notice':
					this.toast(e.level, e.text);
					break;
				case 'networkCut':
					this.onNetworkCut?.();
					this.toast('warn', `Connection cut: ${e.reason}. Umbra is rebuilding the path and will not connect any other way.`);
					this.refreshStatus();
					break;
				case 'devicesChanged':
					this.loadDevices();
					break;
				case 'profileChanged':
					this.call<Profile>('profile')
						.then((p) => (this.profile = p))
						.catch(() => {});
					break;
				case 'linkRequest':
					this.linkRequest = { name: e.name, digits: e.digits };
					this.toast('info', `${e.name} answered your link code. Check the digits in Settings, Devices.`);
					break;
				case 'linkEnded':
					if (e.reason === 'expired' && this.linkCode) this.toast('warn', 'The device link code expired.');
					this.linkCode = null;
					this.linkRequest = null;
					break;
				case 'readElsewhere':
					this.clearUnread(key(e.conv, e.channel), false);
					break;
				case 'historySynced': {
					// Older messages arrived from another device: drop what we
					// had loaded for that conversation and load it again.
					for (const k of [...this.logs.keys()]) if (k.startsWith(e.conv + ':')) this.logs.delete(k);
					if (e.conv === this.activeConv && this.activeChannel) this.openChannel(this.activeChannel).catch(() => {});
					listDirty = true;
					break;
				}
			}
		}
		if (listDirty) this.refreshList().catch(() => {});
	}

	// ---- actions --------------------------------------------------------

	toast(level: Toast['level'], text: string) {
		const id = ++this.toastId;
		this.toasts = [...this.toasts, { id, level, text }];
		setTimeout(() => (this.toasts = this.toasts.filter((t) => t.id !== id)), level === 'error' ? 7000 : 4000);
	}

	/** Run an action and turn failures into toasts. */
	async try<T>(f: () => Promise<T>, ok?: string): Promise<T | undefined> {
		try {
			const r = await f();
			if (ok) this.toast('info', ok);
			return r;
		} catch (e) {
			this.toast('error', errText(e));
			return undefined;
		}
	}

	async send(text: string) {
		const conv = this.activeConv;
		const channel = this.activeChannel;
		if (!conv || !channel || !text.trim()) return;
		this.typingDone();
		const replyTo = this.replyTo?.id ?? null;
		this.replyTo = null;
		const m = await this.try(() => this.call<Message>('send_message', { conv, channel, text, replyTo }));
		if (m) {
			this.upsert(conv, m);
			this.lastSent = { ...this.lastSent, [key(conv, channel)]: Date.now() };
		}
	}

	async sendFile(file: File, caption: string) {
		const conv = this.activeConv;
		const channel = this.activeChannel;
		if (!conv || !channel) return;
		this.typingDone();
		if (file.size > 25 * 1024 * 1024) {
			this.toast('error', 'Files are limited to 25 MB');
			return;
		}
		const bytes = new Uint8Array(await file.arrayBuffer());
		const m = await this.try(() =>
			this.be.sendFile({ conv, channel, name: file.name, mime: file.type || 'application/octet-stream', caption }, bytes)
		);
		if (m) this.upsert(conv, m);
	}

	edit(message: string, text: string) {
		return this.try(() => this.call('edit_message', { conv: this.activeConv, message, text }));
	}

	retract(message: string) {
		return this.try(() => this.call('retract_message', { conv: this.activeConv, message }));
	}

	react(message: string, emoji: string, add: boolean) {
		const conv = this.activeConv;
		const go = () => this.try(() => this.call('react', { conv, message, emoji, add }));
		if (add) emojis.withShareOk(conv, emoji, go);
		else go();
	}

	/** When we last said we were typing, and where. */
	private lastTyping = { at: 0, where: '' };
	/** Tell the channel we are typing, at most every few seconds while we
	 *  keep typing. There is no "stopped" signal: others drop us after
	 *  TYPING_SHOWN_MS, or as soon as our message arrives. */
	sendTyping() {
		const now = Date.now();
		if (!this.activeConv || !this.activeChannel) return;
		const where = key(this.activeConv, this.activeChannel);
		if (where === this.lastTyping.where && now - this.lastTyping.at < TYPING_EVERY_MS) return;
		this.lastTyping = { at: now, where };
		this.call('typing', { conv: this.activeConv, channel: this.activeChannel }).catch(() => {});
	}

	/** After sending, the next keystroke starts a new "typing" right away. */
	private typingDone() {
		this.lastTyping = { at: 0, where: '' };
	}

	async search(query: string) {
		if (!this.activeConv) return;
		if (!query.trim()) {
			this.searchResults = null;
			return;
		}
		this.searchResults = (await this.try(() => this.call<Message[]>('search', { conv: this.activeConv, query }))) ?? [];
	}

	async jumpTo(m: Message) {
		this.searchResults = null;
		if (m.channel !== this.activeChannel) await this.openChannel(m.channel);
		// Page back until the message is loaded, then let the list scroll to it.
		const log = this.log;
		while (log && !log.messages.some((x) => x.id === m.id) && !log.loadedAll) await this.loadOlder();
		this.highlight = m.id;
		setTimeout(() => {
			if (this.highlight === m.id) this.highlight = null;
		}, 2400);
	}

	highlight = $state<string | null>(null);

	/** Apply a community action. Every client checks it against the ledger. */
	async act(action: ActionInput, ok?: string) {
		const conv = this.activeConv;
		if (!conv) return;
		const r = await this.try(async () => {
			await this.call('act', { conv, action });
			return true;
		}, ok);
		if (r) this.scheduleRefresh();
		return r;
	}

	/** Ask another member for the messages before the oldest one here. */
	async askHistory() {
		const conv = this.activeConv;
		const channel = this.activeChannel;
		if (!conv || !channel) return;
		const asked = await this.try(() => this.call<boolean>('request_history', { conv, channel }));
		if (asked) this.toast('info', 'Asked another member. What they send is checked against each author’s signature.');
		else if (asked === false) this.toast('info', 'Nobody to ask right now. Try again when another member is online.');
	}

	/** Move the open community to the current format. Owner only; cannot be undone. */
	async upgradeCommunity() {
		const conv = this.activeConv;
		if (!conv) return;
		const r = await this.try(async () => {
			await this.call('upgrade_community', { conv });
			return true;
		}, 'Community upgraded');
		if (r) this.scheduleRefresh();
	}

	async leave(conv: string) {
		// Refused while no relay answers: then nothing changed, so stay put.
		const left = await this.try(() => this.call('leave', { conv }).then(() => true));
		if (left) await this.leftConv(conv);
	}

	/**
	 * Close a DM on this side only: it is hidden here and on your other
	 * devices until either of you writes again, and they are not told. A DM
	 * with nobody else in it is forgotten instead, with its messages.
	 */
	closeDm(conv: string) {
		const s = this.list.convs.find((c) => c.id === conv);
		const go = async () => {
			if (await this.try(() => this.call('close_dm', { conv }).then(() => true))) await this.leftConv(conv);
		};
		// Nobody else is in it, so it could never come back: it goes for good.
		if (s && (s.status === 'removed' || !s.peer)) this.confirm(`Remove the conversation with ${s.name}?`, 'Nobody else is in it, so its messages are deleted from your devices.', go);
		else void go();
	}

	/** Move off a conversation that just left the list. */
	private async leftConv(conv: string) {
		if (this.activeConv === conv) {
			this.activeConv = null;
			this.community = null;
			this.activeChannel = null;
		}
		await this.refreshList();
		const first = this.list.convs[0];
		if (first) await this.openConv(first.id);
	}

	/** Apply an action, with `title` as the success message. */
	perform(action: ActionInput, title: string, _detail?: string, ok?: string) {
		return this.act(action, ok ?? title);
	}

	/** Ask for one line of text, then run `run` with it. */
	prompt(title: string, label: string, value: string, ok: string, run: (v: string) => Promise<void> | void, max = 64) {
		this.modal = { kind: 'prompt', title, label, value, max, ok, run };
	}

	confirm(title: string, body: string, run: () => Promise<void> | void, danger = true) {
		this.modal = { kind: 'confirm', title, body, danger, run };
	}

	memberName(id: string): string {
		return this.community?.members.find((m) => m.id === id)?.name ?? id.slice(0, 8);
	}

	// ---- local preferences (encrypted on this device) ---------------------

	get prefs(): Prefs | null {
		return this.profile?.prefs ?? null;
	}

	async patchPrefs(p: Partial<Prefs>) {
		const cur = this.profile?.prefs;
		if (cur) await this.updatePrefs({ ...cur, ...p });
	}

	/** Muted by a timer (or "until turned back on") at community or channel level. */
	isMuted(conv: string, channel?: string): boolean {
		const m = this.prefs?.muteUntil ?? {};
		const now = Date.now();
		return (m[conv] ?? 0) > now || (!!channel && (m[key(conv, channel)] ?? 0) > now);
	}

	muteFor(target: string, ms: number | null) {
		const m = { ...(this.prefs?.muteUntil ?? {}) };
		for (const [k, v] of Object.entries(m)) if (v < Date.now()) delete m[k];
		if (ms === null) delete m[target];
		else m[target] = ms >= FOREVER ? FOREVER : Date.now() + ms;
		return this.patchPrefs({ muteUntil: m });
	}

	/** The notification level that applies: channel, then community, then null (global setting). */
	notifyLevel(conv: string, channel?: string): NotifyLevel | null {
		const n = this.prefs?.notify ?? {};
		return (channel ? n[key(conv, channel)] : undefined) ?? n[conv] ?? null;
	}

	setNotify(target: string, level: NotifyLevel | null) {
		const n = { ...(this.prefs?.notify ?? {}) };
		if (level) n[target] = level;
		else delete n[target];
		return this.patchPrefs({ notify: n });
	}

	note(member: string): string {
		return this.activeConv ? (this.prefs?.notes[key(this.activeConv, member)] ?? '') : '';
	}

	setNote(member: string, text: string) {
		if (!this.activeConv) return;
		const n = { ...(this.prefs?.notes ?? {}) };
		const k = key(this.activeConv, member);
		if (text.trim()) n[k] = text.trim().slice(0, 256);
		else delete n[k];
		return this.patchPrefs({ notes: n });
	}

	/** Entries are `conversation:member`. The member alone decides: an identity
	 *  is the same person in every conversation it appears in. */
	isBlocked(member: string): boolean {
		return (this.prefs?.blocked ?? []).some((b) => b.slice(b.lastIndexOf(':') + 1) === member);
	}

	/** Block or unblock a member. `where` is the conversation shown beside them
	 *  in Settings; `name` is used when the member list can't supply one. */
	toggleBlock(member: string, where = this.activeConv ?? 'dm', name = this.memberName(member)) {
		const b = this.prefs?.blocked ?? [];
		const on = !this.isBlocked(member);
		this.toast('info', on ? `${name} is blocked on this device` : `${name} is unblocked`);
		const rest = b.filter((x) => x.slice(x.lastIndexOf(':') + 1) !== member);
		return this.patchPrefs({ blocked: on ? [...rest, key(where, member)] : rest });
	}

	toggleCollapsed(id: string) {
		this.collapsed = { ...this.collapsed, [id]: !this.collapsed[id] };
		localStorage.setItem('umbra-collapsed', JSON.stringify(this.collapsed));
	}

	// ---- read state ---------------------------------------------------------

	markRead(conv: string, channel?: string) {
		for (const k of Object.keys(this.unread)) if (channel ? k === key(conv, channel) : k.startsWith(conv + ':')) this.clearUnread(k);
		for (const k of Object.keys(this.mentions)) if (channel ? k === key(conv, channel) : k.startsWith(conv + ':')) this.clearUnread(k);
		const ns = { ...this.newSince };
		for (const k of Object.keys(ns)) if (channel ? k === key(conv, channel) : k.startsWith(conv + ':')) delete ns[k];
		this.newSince = ns;
	}

	/** Treat this message and everything after it as unread. */
	markUnread(m: Message) {
		if (!this.activeConv) return;
		const k = key(this.activeConv, m.channel);
		const log = this.logFor(this.activeConv, m.channel);
		const i = log.messages.findIndex((x) => x.id === m.id);
		if (i < 0) return;
		this.unread = { ...this.unread, [k]: log.messages.length - i };
		this.newSince = { ...this.newSince, [k]: m.id };
	}

	/** Ask the composer to insert text at the caret. */
	insert(text: string) {
		this.insertReq = { text, n: (this.insertReq?.n ?? 0) + 1 };
	}

	/** A member's rank: the owner outranks everyone, otherwise their highest role. */
	rankOf(member: string): number {
		const c = this.community;
		const m = c?.members.find((x) => x.id === member);
		if (!c || !m) return 0;
		if (m.owner) return OWNER_RANK;
		return Math.max(0, ...m.roles.map((id) => c.roles.find((r) => r.id === id)?.position ?? 0));
	}

	/** Discord's rule: you can act only on members below your highest role. */
	outranks(member: string): boolean {
		const c = this.community;
		if (!c || member === c.myId) return false;
		if (c.owner === c.myId) return true;
		const m = c.members.find((x) => x.id === member);
		return !!m && !m.owner && c.myRank > this.rankOf(member);
	}

	/** Delete your own message, or remove someone else's as a moderator. Shift skips the question. */
	deleteMessage(m: Message, skipConfirm = false) {
		const run = async () => {
			if (m.mine) await this.retract(m.id);
			else await this.act({ type: 'deleteMessage', channel: m.channel, message: m.id, reason: '' }, 'Message removed');
		};
		if (skipConfirm) return run();
		if (m.mine) this.confirm('Delete message?', 'Everyone’s client drops the text. Copies already on other devices can’t be forcibly erased.', run);
		else this.confirm('Remove message?', 'It is hidden from members and recorded in the audit log. Moderators can restore it.', run);
	}

	// ---- links ----------------------------------------------------------------

	channelLink(channel: string, conv = this.activeConv): string {
		return `umbra://ch/${conv}/${channel}`;
	}

	messageLink(m: Message, conv = this.activeConv): string {
		return `umbra://msg/${conv}/${m.channel}/${m.id}`;
	}

	/** Follow an `umbra://msg/conv/channel/message` link. */
	async openLink(href: string): Promise<boolean> {
		const m = /^umbra:\/\/(msg|ch)\/([0-9a-f]{64})\/([0-9a-f]{32})(?:\/([0-9a-f]{32}))?$/i.exec(href.trim());
		if (!m || (m[1] === 'msg') !== !!m[4]) return false;
		const [, , conv, channel, id] = m;
		if (!this.list.convs.some((c) => c.id === conv)) {
			this.toast('warn', 'That message is in a conversation you are not in.');
			return true;
		}
		if (this.activeConv !== conv) await this.openConv(conv);
		if (!this.community?.channels.some((c) => c.id === channel)) {
			this.toast('warn', 'You cannot see that channel.');
			return true;
		}
		if (id) await this.jumpToId(channel, id);
		else await this.openChannel(channel);
		return true;
	}

	async jumpToId(channel: string, id: string) {
		if (channel !== this.activeChannel) await this.openChannel(channel);
		const log = this.log;
		while (log && !log.messages.some((x) => x.id === id) && !log.loadedAll) await this.loadOlder();
		if (!log?.messages.some((x) => x.id === id)) {
			this.toast('warn', 'That message is not on this device.');
			return;
		}
		this.highlight = id;
		setTimeout(() => {
			if (this.highlight === id) this.highlight = null;
		}, 2400);
	}

	async loadPins() {
		if (!this.activeConv || !this.activeChannel) return;
		this.pins = (await this.try(() => this.call<Message[]>('pinned', { conv: this.activeConv, channel: this.activeChannel }))) ?? [];
	}

	// ---- keyboard navigation ---------------------------------------------------

	/** Text channels in sidebar order. */
	private orderedChannels(): Channel[] {
		const c = this.community;
		if (!c) return [];
		const cats = new Map(c.categories.map((k) => [k.id, k.position]));
		return c.channels
			.filter((ch) => ch.kind !== 'voice')
			.sort((a, b) => (a.category ? 1 + (cats.get(a.category) ?? 0) : 0) - (b.category ? 1 + (cats.get(b.category) ?? 0) : 0) || a.position - b.position);
	}

	stepChannel(d: 1 | -1, unreadOnly = false) {
		const conv = this.activeConv;
		if (!conv) return;
		const list = this.orderedChannels().filter((ch) => !unreadOnly || ch.id === this.activeChannel || this.unreadFor(conv, ch.id));
		if (!list.length) return;
		const i = list.findIndex((ch) => ch.id === this.activeChannel);
		const next = list[(i + d + list.length) % list.length];
		if (next && next.id !== this.activeChannel) this.openChannel(next.id);
	}

	stepCommunity(d: 1 | -1) {
		const list = this.communities;
		if (!list.length) return;
		const i = list.findIndex((c) => c.id === this.activeConv);
		const next = list[(i + d + list.length) % list.length];
		if (next) this.openConv(next.id);
	}
}

function loadJson<T>(k: string, fallback: T): T {
	try {
		return JSON.parse(localStorage.getItem(k) ?? '') as T;
	} catch {
		return fallback;
	}
}

function upsertPair(list: [string, boolean][], url: string, v: boolean): [string, boolean][] {
	const out = list.filter(([u]) => u !== url);
	out.push([url, v]);
	return out.sort((a, b) => a[0].localeCompare(b[0]));
}

export const app = new App();
