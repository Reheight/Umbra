// Application state. One instance, fed by a single event stream from the core.
// Message arrays use $state.raw: they are replaced, never mutated, so Svelte
// does not proxy thousands of objects.

import { backend, errText, type Backend } from './backend';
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
	VoteChoice
} from './types';
import { isLowImpact, mayActDirectly } from './types';

export type Phase = 'loading' | 'onboarding' | 'locked' | 'ready';
export type View = 'chat' | 'governance';
export type ModalKind =
	| null
	| 'settings'
	| 'create'
	| 'join'
	| 'invite'
	| 'dm'
	| 'channel'
	| { kind: 'member'; member: string }
	| { kind: 'action'; action: ActionInput; title: string; detail?: string }
	| { kind: 'confirm'; title: string; body: string; danger?: boolean; run: () => Promise<void> | void };

export interface Toast {
	id: number;
	level: 'info' | 'warn' | 'error';
	text: string;
}

const PAGE = 60;
const key = (conv: string, channel: string) => `${conv}:${channel}`;

class ChannelLog {
	messages = $state.raw<Message[]>([]);
	loadedAll = $state(false);
	loading = $state(false);
}

export class App {
	phase = $state<Phase>('loading');
	demo = $state(false);
	profile = $state<Profile | null>(null);
	list = $state<ConvList>({ convs: [], pending: [], dmRequests: [] });
	status = $state<Status>({ relays: [], peers: 0, anonymity: 'standard' });
	relayErrors = $state<Record<string, string | null>>({});

	activeConv = $state<string | null>(null);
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
	typing = $state<Record<string, { name: string; until: number }[]>>({});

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
	onEpoch: ((conv: string, epoch: number) => void) | null = null;

	// ---- derived --------------------------------------------------------

	conv = $derived<ConvSummary | null>(this.list.convs.find((c) => c.id === this.activeConv) ?? null);
	channel = $derived<Channel | null>(
		(this.community?.id === this.activeConv ? this.community?.channels : this.conv?.channels)?.find((c) => c.id === this.activeChannel) ??
			null
	);
	communities = $derived(this.list.convs.filter((c) => !c.isDm));
	dms = $derived(this.list.convs.filter((c) => c.isDm));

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

	// ---- lifecycle ------------------------------------------------------

	async init() {
		this.be = await backend();
		this.demo = this.be.demo;
		this.watch();
		try {
			const exists = await this.be.call<boolean>('profile_exists');
			if (exists && (await this.autoUnlock())) return;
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

	async createProfile(passphrase: string, displayName: string, settings: Settings): Promise<string> {
		const mnemonic = await this.call<string>('create_profile', { passphrase, displayName, settings });
		return mnemonic;
	}

	async restoreProfile(passphrase: string, mnemonic: string, displayName: string, settings: Settings) {
		await this.call('restore_profile', { passphrase, mnemonic, displayName, settings });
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
			})
			.catch(() => {});
	}

	async updatePrefs(prefs: Prefs) {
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

	async linkDevice(args: { passphrase: string; code: string; name: string; socks5: string | null }, onDigits: (digits: string) => void) {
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
		const first = this.list.convs.find((c) => c.status === 'active') ?? this.list.convs[0];
		if (first) await this.openConv(first.id);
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
		const target = joinDone || !this.activeConv ? fresh[0] : null;
		if (target) {
			if (joinDone) this.toast('info', `Joined ${target.name}`);
			await this.openConv(target.id);
		} else if (!this.activeConv && next.convs.length) {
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

	async openConv(id: string) {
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
		this.activeChannel = id;
		this.view = 'chat';
		this.replyTo = null;
		this.editing = null;
		this.lastChannel[this.activeConv] = id;
		this.clearUnread(key(this.activeConv, id));
		const log = this.logFor(this.activeConv, id);
		if (log.messages.length === 0 && !log.loadedAll) await this.loadOlder();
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
		if (prefs.notifyOn === 'mentions' && !direct) return;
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

	private handle(evs: CoreEvent[]) {
		let listDirty = false;
		for (const e of evs) {
			switch (e.type) {
				case 'messageUpserted': {
					const added = this.upsert(e.conv, e.message);
					if (added && !e.message.mine) {
						const k = key(e.conv, e.message.channel);
						const visible = e.conv === this.activeConv && e.message.channel === this.activeChannel && this.view === 'chat' && document.hasFocus();
						if (!visible) {
							this.unread = { ...this.unread, [k]: (this.unread[k] ?? 0) + 1 };
							const conv = this.list.convs.find((c) => c.id === e.conv);
							const direct = e.message.mentionsMe || (conv?.isDm ?? false);
							if (direct && !conv?.muted) {
								this.mentions = { ...this.mentions, [k]: (this.mentions[k] ?? 0) + 1 };
								this.syncBadge();
							}
							this.announce(conv, e.message, direct);
						}
						const t = this.typing[k];
						if (t) this.typing = { ...this.typing, [k]: t.filter((x) => x.name !== e.message.authorName) };
					}
					break;
				}
				case 'convUpdated':
					if (e.conv === this.activeConv) this.scheduleRefresh();
					listDirty = true;
					break;
				case 'convListChanged':
					listDirty = true;
					break;
				case 'typing': {
					const k = key(e.conv, e.channel);
					const now = Date.now();
					const cur = (this.typing[k] ?? []).filter((t) => t.until > now && t.name !== e.name);
					this.typing = { ...this.typing, [k]: [...cur, { name: e.name, until: now + 6000 }] };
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
		const replyTo = this.replyTo?.id ?? null;
		this.replyTo = null;
		const m = await this.try(() => this.call<Message>('send_message', { conv, channel, text, replyTo }));
		if (m) this.upsert(conv, m);
	}

	async sendFile(file: File, caption: string) {
		const conv = this.activeConv;
		const channel = this.activeChannel;
		if (!conv || !channel) return;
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
		return this.try(() => this.call('react', { conv: this.activeConv, message, emoji, add }));
	}

	private lastTyping = 0;
	sendTyping() {
		const now = Date.now();
		if (now - this.lastTyping < 4000 || !this.activeConv || !this.activeChannel) return;
		this.lastTyping = now;
		this.call('typing', { conv: this.activeConv, channel: this.activeChannel }).catch(() => {});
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

	/** Perform a governance action directly, or propose it if the model requires. */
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

	async propose(action: ActionInput, rationale: string, expiresHours = 48) {
		const conv = this.activeConv;
		if (!conv) return;
		const r = await this.try(() => this.call<string>('propose', { conv, action, rationale, expiresHours }), 'Proposal created');
		this.scheduleRefresh();
		return r;
	}

	vote(proposal: string, choice: VoteChoice) {
		return this.try(() => this.call('vote', { conv: this.activeConv, proposal, choice }));
	}

	enact(proposal: string) {
		return this.try(() => this.call('enact', { conv: this.activeConv, proposal }), 'Enacted');
	}

	delegate(to: string | null) {
		return this.try(() => this.call('delegate', { conv: this.activeConv, to }), to ? 'Vote delegated' : 'Delegation cleared');
	}

	async leave(conv: string) {
		await this.try(() => this.call('leave', { conv }));
		if (this.activeConv === conv) {
			this.activeConv = null;
			this.community = null;
			this.activeChannel = null;
		}
		await this.refreshList();
		const first = this.list.convs[0];
		if (first) await this.openConv(first.id);
	}

	/**
	 * Apply a governance action: low-impact actions we may take directly run
	 * at once; anything else opens the action dialog (apply or propose).
	 */
	perform(action: ActionInput, title: string, detail?: string, ok?: string) {
		const c = this.community;
		if (!c) return;
		if (isLowImpact(action) && mayActDirectly(c, action)) return this.act(action, ok ?? title);
		this.modal = { kind: 'action', action, title, detail };
	}

	confirm(title: string, body: string, run: () => Promise<void> | void, danger = true) {
		this.modal = { kind: 'confirm', title, body, danger, run };
	}

	memberName(id: string): string {
		return this.community?.members.find((m) => m.id === id)?.name ?? id.slice(0, 8);
	}
}

function upsertPair(list: [string, boolean][], url: string, v: boolean): [string, boolean][] {
	const out = list.filter(([u]) => u !== url);
	out.push([url, v]);
	return out.sort((a, b) => a[0].localeCompare(b[0]));
}

export const app = new App();
