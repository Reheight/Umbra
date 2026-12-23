// In-browser demo backend. It mimics umbra-core's API with in-memory data, so
// the UI can be developed and previewed without the Rust core. No crypto or
// networking happens here, but roles and channel permissions follow the same
// rules as umbra-ledger so the settings screens behave realistically.

import { DESKTOP_CAPS, type Backend } from './backend';
import type { ActionInput, Category, Channel, ChannelKind, Community, Council, CustomEmoji, ConvList, CoreEvent, Device, DmRequest, FriendState, Member, Message, ModLog, Overwrite, Profile, Role, Security, Settings } from './types';
import { P, OWNER_RANK, DEFAULT_POLICY, routeOf, type Policy } from './types';
import { randomHex } from './util';

const WORDS =
	'abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual'.split(
		' '
	);
const EVERYONE = '00'.repeat(16);

// Permission maths with BigInt: Administrator is bit 62.
const B = (n: number) => BigInt(n);
const N = (b: bigint) => Number(b);
const has = (p: bigint, bit: number) => (p & B(bit)) !== 0n;
const ALL = (1n << 26n) - 1n + B(P.ADMIN);
const DEFAULT_EVERYONE =
	P.SEND_MESSAGES + P.INVITE + P.CONNECT_VOICE + P.ATTACH_FILES + P.VIEW_CHANNEL + P.READ_HISTORY + P.CHANGE_NICKNAME + P.ADD_REACTIONS + P.SPEAK + P.VIDEO;

interface RawMember {
	id: string;
	displayName: string;
	nick: string | null;
	roles: string[];
	timeoutUntil: number;
	fingerprint: string;
	joined: number;
	probation?: boolean;
	vouches?: string[];
	admittedBy?: string | null;
}
interface RawChannel {
	id: string;
	name: string;
	kind: ChannelKind;
	topic: string;
	category: string | null;
	position: number;
	synced: boolean;
	overwrites: Overwrite[];
	slowmode: number;
	pins: string[];
}
interface Conv {
	id: string;
	name: string;
	owner: string;
	rules: string;
	icon: string | null;
	emojis: (CustomEmoji & { url: string })[];
	emojisShared: boolean;
	members: RawMember[];
	roles: Omit<Role, 'members'>[];
	categories: Category[];
	channels: RawChannel[];
	modLog: ModLog[];
	banned: [string, string][];
	relays: string[];
	blocklists: string[];
	ops: number;
	proto?: number;
	policy?: Policy;
	security?: Security;
	council?: Council;
	replacedBy?: string;
	msgs: Map<string, Message[]>;
	/** A direct message: friendship and whether the other person has joined. */
	dm?: { friend: FriendState | null; joined: boolean };
}

function esc(s: string) {
	return s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]!);
}

function mention(h: string): string {
	return h.replace(/@you\b/g, '<span class="mention me">@you</span>');
}

/** A demo emoji: a round face in a colour, as an SVG data: URL. */
function demoEmoji(fill: string, mouth: string): string {
	const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><circle cx="16" cy="16" r="15" fill="${fill}"/><circle cx="11" cy="13" r="2.5" fill="#111"/><circle cx="21" cy="13" r="2.5" fill="#111"/><path d="${mouth}" stroke="#111" stroke-width="2.5" fill="none" stroke-linecap="round"/></svg>`;
	return 'data:image/svg+xml;base64,' + btoa(svg);
}

function md(s: string): string {
	return mention(
		'<p>' +
			esc(s)
				.replace(/\|\|(.+?)\|\|/g, '<span class="spoiler">$1</span>')
				.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
				.replace(/\*(.+?)\*/g, '<em>$1</em>')
				.replace(/`(.+?)`/g, '<code>$1</code>')
				.replace(/&lt;a?:([A-Za-z0-9_]{2,32}):([0-9a-f]{32})&gt;/g, '<span class="cemoji" data-e="$2" title=":$1:">:$1:</span>')
				.replace(/\n/g, '<br>') +
			'</p>'
	);
}

// ---- the permission model, mirroring umbra-ledger's State

function basePerms(c: Conv, member: string): bigint {
	if (member === c.owner) return ALL;
	const m = c.members.find((x) => x.id === member);
	if (!m) return 0n;
	let p = B(c.roles.find((r) => r.id === EVERYONE)?.perms ?? 0);
	for (const id of m.roles) p |= B(c.roles.find((r) => r.id === id)?.perms ?? 0);
	return has(p, P.ADMIN) ? ALL : p;
}

function rank(c: Conv, member: string): number {
	if (member === c.owner) return OWNER_RANK;
	const m = c.members.find((x) => x.id === member);
	return Math.max(0, ...(m?.roles.map((id) => c.roles.find((r) => r.id === id)?.position ?? 0) ?? []));
}

function owsOf(c: Conv, ch: RawChannel): Overwrite[] {
	if (ch.synced && ch.category) return c.categories.find((k) => k.id === ch.category)?.overwrites ?? [];
	return ch.overwrites;
}

function apply(p: bigint, o: { allow: number; deny: number }): bigint {
	return (p & ~B(o.deny)) | B(o.allow);
}

function channelPerms(c: Conv, member: string, ch: RawChannel): bigint {
	const base = basePerms(c, member);
	if (has(base, P.ADMIN)) return base;
	const m = c.members.find((x) => x.id === member);
	if (!m) return 0n;
	const ows = owsOf(c, ch);
	let p = base;
	const ev = ows.find((o) => o.kind === 'role' && o.id === EVERYONE);
	if (ev) p = apply(p, ev);
	let allow = 0n;
	let deny = 0n;
	for (const o of ows) {
		if (o.kind === 'role' && o.id !== EVERYONE && m.roles.includes(o.id)) {
			allow |= B(o.allow);
			deny |= B(o.deny);
		}
	}
	p = (p & ~deny) | allow;
	const mo = ows.find((o) => o.kind === 'member' && o.id === member);
	if (mo) p = apply(p, mo);
	return has(p, P.VIEW_CHANNEL) ? p : 0n;
}

function isPrivate(c: Conv, ch: RawChannel): boolean {
	const ev = owsOf(c, ch).find((o) => o.kind === 'role' && o.id === EVERYONE);
	const base = B(c.roles.find((r) => r.id === EVERYONE)?.perms ?? 0);
	return !has(ev ? apply(base, ev) : base, P.VIEW_CHANNEL);
}

function memberDto(c: Conv, m: RawMember): Member {
	const roles = m.roles
		.map((id) => c.roles.find((r) => r.id === id))
		.filter((r): r is Omit<Role, 'members'> => !!r)
		.sort((a, b) => b.position - a.position);
	return {
		id: m.id,
		name: m.nick ?? m.displayName,
		displayName: m.displayName,
		nick: m.nick,
		roles: m.roles,
		color: roles.find((r) => r.color && r.color !== 0x99aab5)?.color ?? null,
		hoist: roles.find((r) => r.hoist)?.id ?? null,
		icon: roles.find((r) => r.icon)?.icon ?? '',
		owner: m.id === c.owner,
		timeoutUntil: m.timeoutUntil,
		fingerprint: m.fingerprint,
		joined: m.joined,
		rejoined: null,
		probation: !!m.probation,
		vouches: [...(m.vouches ?? [])],
		admittedBy: m.admittedBy ?? null
	};
}

function channelDto(c: Conv, ch: RawChannel, me: string): Channel {
	return {
		...structuredClone(ch),
		overwrites: structuredClone(owsOf(c, ch)),
		categoryName: c.categories.find((k) => k.id === ch.category)?.name ?? '',
		private: isPrivate(c, ch),
		myPerms: N(channelPerms(c, me, ch)),
		keys: true
	};
}

const DEFAULT_SECURITY: Security = {
	cosign: 0,
	scope: 31,
	signers: P.BAN,
	fallback: 'none',
	vouches: 2,
	grantDays: 14,
	councilDays: 30,
	welcome: null
};

function view(c: Conv, me: string): Community {
	const mine = basePerms(c, me);
	return {
		id: c.id,
		name: c.name,
		isDm: !!c.dm,
		status: 'active',
		myId: me,
		myPerms: N(mine),
		myRank: rank(c, me),
		rules: c.rules,
		icon: c.icon,
		emojisShared: c.emojisShared,
		emojis: c.emojis.map(({ id, name, animated, by }) => ({ id, name, animated, by })),
		members: c.members.map((m) => memberDto(c, m)),
		roles: [...c.roles].sort((a, b) => b.position - a.position).map((r) => ({ ...r, members: c.members.filter((m) => m.roles.includes(r.id)).length || (r.id === EVERYONE ? c.members.length : 0) })),
		categories: structuredClone([...c.categories].sort((a, b) => a.position - b.position)),
		channels: c.channels.filter((ch) => channelPerms(c, me, ch) !== 0n).map((ch) => channelDto(c, ch, me)),
		modLog: has(mine, P.VIEW_AUDIT_LOG) ? structuredClone(c.modLog) : [],
		invites: [],
		banned: structuredClone(c.banned),
		relays: [...c.relays],
		epoch: 42,
		ledgerOps: c.ops,
		owner: c.owner,
		blocklists: [...c.blocklists],
		blockedHashes: 0,
		proto: c.proto ?? 0,
		policy: structuredClone(c.policy ?? DEFAULT_POLICY),
		security: (c.proto ?? 0) >= 5 ? structuredClone(c.security ?? DEFAULT_SECURITY) : null,
		council: c.council ? structuredClone(c.council) : null,
		cosignRequests: [],
		cosignAsking: [],
		welcome: (c.proto ?? 0) >= 5 ? (c.security?.welcome ?? c.channels.find((ch) => ch.kind === 'text')?.id ?? null) : null,
		replacedBy: c.replacedBy ?? null
	};
}

// ---- the bundled relay, simulated -------------------------------------------
const relayHost = {
	running: false,
	started: null as number | null,
	publicIp: null as string | null,
	log: [] as { ts: number; level: 'info' | 'error'; text: string }[],
	config: {
		autostart: true,
		scope: 'computer' as 'computer' | 'lan' | 'internet' | 'onion',
		port: 7700,
		name: 'umbra-relay',
		ttlDays: 14,
		maxMb: 2048,
		files: true,
		powBits: 14,
		policyUrl: '',
		turn: false,
		turnPort: 3478,
		turnMinPort: 49160,
		turnMaxPort: 49200,
		sfu: false,
		sfuPort: 7701,
		publicHost: '',
		upnp: false,
		keepRunning: true
	}
};
function relayLog(level: 'info' | 'error', text: string) {
	relayHost.log = [...relayHost.log.slice(-199), { ts: Date.now(), level, text }];
}
const MOCK_ONION = 'umbrademo7x2qk4bq3xw6r5yfdlkx3vpp2l4kd4nhv7yq2vh5nw3fwqd.onion';
function relayStatus() {
	const c = relayHost.config;
	const onion = c.scope === 'onion';
	const ip = onion ? null : c.scope === 'computer' ? '127.0.0.1' : c.scope === 'lan' ? '192.168.1.20' : c.publicHost || relayHost.publicIp;
	const up = relayHost.started ? (Date.now() - relayHost.started) / 1000 : 0;
	// The simulated onion service takes a few seconds to be published.
	const torProgress = onion && relayHost.started ? Math.min(100, Math.floor(up * 25)) : 0;
	return {
		onion: onion
			? { address: MOCK_ONION, state: !relayHost.running ? 'off' : torProgress < 100 ? 'starting' : 'running', torProgress, problem: null }
			: null,
		running: relayHost.running,
		busy: false,
		config: { ...c },
		error: null,
		started: relayHost.started,
		url: onion ? `http://${MOCK_ONION}` : ip ? `http://${ip}:${c.port}` : null,
		localUrl: `http://127.0.0.1:${c.port}`,
		lanIp: '192.168.1.20',
		publicIp: relayHost.publicIp,
		upnp: relayHost.running && c.scope === 'internet' && c.upnp ? `Mapped TCP ${c.port}` : null,
		stats: relayHost.running
			? {
					blobs: Math.floor(120 + up * 3),
					bytes: Math.floor((120 + up * 3) * 6100),
					maxBytes: c.maxMb * 1024 * 1024,
					wsClients: 3,
					posts: Math.floor(up * 3),
					fetches: Math.floor(up * 5),
					rejectedPow: 0,
					takedowns: 0,
					expired: 0,
					evicted: 0,
					turnCredentials: c.turn ? 2 : 0,
					sfuJoins: 0,
					sfuClients: 0,
					turnPort: c.turn ? c.turnPort : null,
					sfuAddr: c.sfu ? `${ip}:${c.sfuPort}` : null
				}
			: null,
		log: relayHost.log
	};
}

let mockTorSince = 0;
/** The demo as the web edition (localStorage 'umbra-demo-web' = '1'). */
const WEB_DEMO = typeof localStorage !== 'undefined' && localStorage.getItem('umbra-demo-web') === '1';
const WEB_DEMO_CAPS = { hops: false, p2p: false, socks5: false, hostRelay: false, webRoute: true, hello: false, hardwareKey: false, updater: false, tray: false };

export function mockBackend(): Backend {
	let listener: ((e: CoreEvent[]) => void) | null = null;
	const emit = (...e: CoreEvent[]) => setTimeout(() => listener?.(e), 0);
	const devices: Device[] = [
		{ id: 'dev-0', name: 'This browser', created: Date.now() - 40 * 86_400_000, current: true, revoked: false },
		{ id: 'dev-1', name: 'Phone', created: Date.now() - 9 * 86_400_000, current: false, revoked: false }
	];
	let created = localStorage.getItem('umbra-demo') === '1';
	const settings: Settings = {
		relays: ['https://relay-a.example', 'https://relay-b.example'],
		anonymity: 'standard',
		socks5: null,
		route: 'hops',
		p2pBootstrap: [],
		linkedPersonas: false,
		iceServers: []
	};
	const me = randomHex(32);
	const profile: Profile = {
		displayName: 'you',
		homeId: me,
		fingerprint: 'a1f3-9c2e-77b0-41d8-e5aa-0c19-3b6f-d204',
		card: 'umbra-card:DEMO' + randomHex(40),
		settings,
		prefs: { autoLockMinutes: 15, lockWithSystem: true, notifications: 'private', notifyOn: 'mentions', devMode: false, notes: {}, blocked: [], notify: {}, muteUntil: {}, hops: 3, callHops: 2, relayForOthers: true, nodePort: 7711, shareEmojisInDms: false, directCalls: false, fileCacheMb: 2048, autoUpdateChecks: false }
	};
	const muted = new Set<string>();
	/** DMs closed on this side only; a message from them brings one back. */
	const closed = new Set<string>();

	const people: RawMember[] = ['ada', 'bashō', 'cypher', 'dot', 'echo', 'ferris'].map((name, i) => ({
		id: randomHex(32),
		displayName: name,
		nick: i === 5 ? 'ferris 🦀' : null,
		roles: i === 0 ? ['admin'] : i === 2 ? ['mod'] : i === 4 ? ['crew'] : [],
		timeoutUntil: 0,
		fingerprint: randomHex(16).match(/.{4}/g)!.join('-'),
		joined: Date.now() - 86400000 * (30 - i)
	}));

	function mkCommunity(name: string, ownedByMe: boolean): Conv {
		const id = randomHex(32);
		const text = randomHex(16);
		const voice = randomHex(16);
		const staff = randomHex(16);
		const ch = (n: string, kind: ChannelKind, category: string | null, position: number, topic = '', overwrites: Overwrite[] = []): RawChannel => ({
			id: randomHex(16),
			name: n,
			kind,
			topic,
			category,
			position,
			synced: overwrites.length === 0,
			overwrites,
			slowmode: 0,
			pins: []
		});
		const self: RawMember = {
			id: me,
			displayName: profile.displayName,
			nick: null,
			roles: ownedByMe ? [] : ['crew'],
			timeoutUntil: 0,
			fingerprint: profile.fingerprint,
			joined: Date.now() - 86400000 * 40
		};
		const members = [self, ...people.map((p) => structuredClone(p))];
		const owner = ownedByMe ? me : people[0].id;
		const c: Conv = {
			id,
			name,
			owner,
			rules: '1. No doxxing.\n2. No illegal content.\n3. Disagree with ideas, not people.',
			icon: null,
			emojis: [
				{ id: 'c0ffee00c0ffee00c0ffee00c0ffee01', name: 'umbra_happy', animated: false, by: owner, url: demoEmoji('#8b7cf6', 'M10 20q6 6 12 0') },
				{ id: 'c0ffee00c0ffee00c0ffee00c0ffee02', name: 'umbra_hmm', animated: false, by: owner, url: demoEmoji('#5eead4', 'M11 22h10') },
				{ id: 'c0ffee00c0ffee00c0ffee00c0ffee03', name: 'umbra_sad', animated: false, by: owner, url: demoEmoji('#f0b232', 'M10 23q6 -5 12 0') }
			],
			emojisShared: true,
			members,
			roles: [
				{ id: 'admin', name: 'Admin', color: 0xf0b232, perms: P.ADMIN, position: 3, hoist: true, mentionable: false, icon: '' },
				{ id: 'mod', name: 'Moderator', color: 0x5eead4, perms: P.MANAGE_MESSAGES + P.TIMEOUT + P.KICK + P.VIEW_AUDIT_LOG + P.MANAGE_NICKNAMES, position: 2, hoist: true, mentionable: true, icon: '🛡️' },
				{ id: 'crew', name: 'Crew', color: 0x8b7cf6, perms: 0, position: 1, hoist: false, mentionable: true, icon: '' },
				{ id: EVERYONE, name: 'everyone', color: 0, perms: DEFAULT_EVERYONE, position: 0, hoist: false, mentionable: false, icon: '' }
			],
			categories: [
				{ id: text, name: 'Text Channels', position: 0, overwrites: [] },
				{ id: staff, name: 'Staff', position: 1, overwrites: [{ kind: 'role', id: EVERYONE, allow: 0, deny: P.VIEW_CHANNEL }, { kind: 'role', id: 'mod', allow: P.VIEW_CHANNEL, deny: 0 }] },
				{ id: voice, name: 'Voice Channels', position: 2, overwrites: [] }
			],
			channels: [
				ch('welcome', 'announcement', null, 0, 'Read the rules. Be kind.'),
				ch('general', 'text', text, 1, 'Anything goes (within the rules)'),
				ch('crypto-talk', 'text', text, 2, 'Post-quantum nerdery'),
				ch('mod-chat', 'text', staff, 3, 'Moderators only'),
				ch('Lounge', 'voice', voice, 4),
				ch('Study Hall', 'voice', voice, 5)
			],
			modLog: [],
			banned: [],
			relays: settings.relays,
			blocklists: [],
			ops: 318,
			proto: 4,
			msgs: new Map()
		};
		const lines = [
			'has anyone benchmarked ML-KEM-768 encaps on ARM yet?',
			'about **40µs** on an M-series, X25519 is still the cheap half',
			'the hybrid combiner is basically free compared to the network round trip',
			'can we get an #art channel? somewhere for the generative stuff',
			'+1, ||and a place to dump screenshots||',
			'does the relay see who is talking to whom?',
			'no, it only sees rotating mailbox IDs and padded blobs. even MLS commit metadata is inside the envelope',
			'and with Tor on, it does not see your IP either',
			'nice. what happens if a relay goes down?',
			'clients write to every relay in the community list, so the others keep working'
		];
		const general = c.channels[1];
		const list: Message[] = [];
		let t = Date.now() - 1000 * 60 * 60 * 30;
		for (let i = 0; i < 160; i++) {
			const a = memberDto(c, members[(i * 7 + (i % 3)) % members.length]);
			t += 1000 * (30 + ((i * 97) % 900));
			const body = lines[i % lines.length];
			list.push({
				id: randomHex(16),
				channel: general.id,
				author: a.id,
				authorName: a.name,
				authorColor: a.color,
				ts: t,
				lamport: i + 1,
				text: body,
				html: md(body),
				replyTo: null,
				attachments: [],
				edited: null,
				reactions: i % 9 === 0 ? [{ emoji: '🔐', count: 2 + (i % 4), mine: false }] : [],
				removedByMods: i === 40,
				retracted: false,
				mine: a.id === me,
				blocked: false,
				mentionsMe: a.id !== me && /@you\b/.test(body),
				pinned: i === 12
			});
		}
		general.pins = [list[12].id];
		c.msgs.set(general.id, list);
		c.modLog = [
			{ op: randomHex(32), ts: Date.now() - 7200_000, actor: people[2].id, actorName: 'cypher', kind: 'message', summary: 'Removed a message in #general (spam link)' },
			{ op: randomHex(32), ts: Date.now() - 86400_000 * 2, actor: people[0].id, actorName: 'ada', kind: 'ban', summary: 'Banned mallory (doxxing)' }
		];
		return c;
	}

	/** A DM with `person`. Not joined = they have not accepted yet. */
	function mkDm(person: RawMember, friend: FriendState | null, joined: boolean, lines: [boolean, string][] = []): Conv {
		const self: RawMember = { id: me, displayName: profile.displayName, nick: null, roles: [], timeoutUntil: 0, fingerprint: profile.fingerprint, joined: Date.now() };
		const chan = randomHex(16);
		const c: Conv = {
			id: randomHex(32),
			name: person.displayName,
			owner: me,
			rules: '',
			icon: null,
			emojis: [],
			emojisShared: true,
			members: [self, structuredClone(person)],
			roles: [{ id: EVERYONE, name: 'everyone', color: 0, perms: DEFAULT_EVERYONE, position: 0, hoist: false, mentionable: false, icon: '' }],
			categories: [],
			channels: [{ id: chan, name: 'dm', kind: 'text', topic: '', category: null, position: 0, synced: true, overwrites: [], slowmode: 0, pins: [] }],
			modLog: [],
			banned: [],
			relays: [...settings.relays],
			blocklists: [],
			ops: 3,
			msgs: new Map(),
			dm: { friend, joined }
		};
		lines.forEach(([mine, text]) => mkMsg(c, chan, mine ? me : person.id, text));
		return c;
	}

	const convs = new Map<string, Conv>();
	const requests: (DmRequest & { person: RawMember })[] = [];
	/** A friend to talk to and a friend request waiting. */
	function seedDms() {
		const f = mkDm(people[3], 'friends', true, [
			[false, 'did the relay come back up?'],
			[true, 'yep, running from the app now'],
			[false, 'nice 🎉']
		]);
		convs.set(f.id, f);
		const echo = people[4];
		requests.push({ id: randomHex(16), fromId: echo.id, fromName: echo.displayName, fingerprint: echo.fingerprint, greeting: '', received: Date.now() - 600_000, friend: true, via: 'Umbra Commons', person: echo });
		const stranger = people[5] ?? people[2];
		requests.push({ id: randomHex(16), fromId: stranger.id, fromName: stranger.displayName, fingerprint: stranger.fingerprint, greeting: 'Hey, saw your question about relays in Commons. Mind if I message you here?', received: Date.now() - 300_000, friend: false, via: 'Umbra Commons', person: stranger });
	}
	if (created) {
		const a = mkCommunity('Umbra Commons', false);
		const b = mkCommunity('Lattice Lab', true);
		convs.set(a.id, a);
		convs.set(b.id, b);
		seedDms();
	}

	const list = (): ConvList => ({
		convs: [...convs.values()].filter((c) => !closed.has(c.id)).map((c) => {
			const v = view(c, me);
			const peer = c.dm?.joined ? (c.members.find((m) => m.id !== me)?.id ?? null) : null;
			return {
				id: c.id,
				name: c.name,
				isDm: !!c.dm,
				status: 'active',
				myId: me,
				memberCount: c.dm && !c.dm.joined ? 1 : c.members.length,
				friend: c.dm?.friend ?? null,
				peer,
				channels: v.channels,
				muted: muted.has(c.id),
				icon: c.icon
			};
		}),
		pending: [],
		dmRequests: requests.map(({ person: _p, ...r }) => r)
	});

	function get(conv: string): Conv {
		const c = convs.get(conv);
		if (!c) throw 'not found: conversation';
		return c;
	}

	function mkMsg(conv: Conv, channel: string, author: string, text: string, replyTo: string | null = null): Message {
		if (conv.dm && closed.delete(conv.id)) emit({ type: 'convListChanged' });
		const arr = conv.msgs.get(channel) ?? [];
		const raw = conv.members.find((m) => m.id === author)!;
		const a = memberDto(conv, raw);
		const m: Message = {
			id: randomHex(16),
			channel,
			author: a.id,
			authorName: a.name,
			authorColor: a.color,
			ts: Date.now(),
			lamport: (arr.at(-1)?.lamport ?? 0) + 1,
			text,
			html: md(text),
			replyTo,
			attachments: [],
			edited: null,
			reactions: [],
			removedByMods: false,
			retracted: false,
			mine: a.id === me,
			blocked: false,
			mentionsMe: a.id !== me && /@you\b/.test(text),
			pinned: false
		};
		arr.push(m);
		conv.msgs.set(channel, arr);
		return m;
	}

	function findMsg(conv: Conv, id: string): Message | undefined {
		for (const arr of conv.msgs.values()) {
			const m = arr.find((x) => x.id === id);
			if (m) return m;
		}
	}

	/** Rejects what umbra-ledger would reject, with the same wording. */
	function check(c: Conv, ok: boolean, why = 'not allowed: missing permission') {
		if (!ok) throw why;
	}

	function perform(c: Conv, act: ActionInput): string {
		const p = basePerms(c, me);
		const can = (bit: number) => has(p, bit);
		const myRank = rank(c, me);
		const owner = c.owner === me;
		const roleBelow = (id: string) => owner || (c.roles.find((r) => r.id === id)?.position ?? OWNER_RANK) < myRank;
		const memberBelow = (id: string) => id !== c.owner && (owner || rank(c, id) < myRank);
		const chan = (id: string) => c.channels.find((x) => x.id === id) ?? (() => { throw 'not found: channel'; })();
		const mem = (id: string) => c.members.find((x) => x.id === id) ?? (() => { throw 'not found: member'; })();
		const nameOf = (id: string) => {
			const m = c.members.find((x) => x.id === id);
			return m ? (m.nick ?? m.displayName) : id.slice(0, 8);
		};
		switch (act.type) {
			case 'createChannel': {
				check(c, can(P.MANAGE_CHANNELS));
				c.channels.push({ id: randomHex(16), name: act.name, kind: act.kind, topic: act.topic, category: act.category, position: c.channels.length, synced: !!act.category, overwrites: [], slowmode: 0, pins: [] });
				return `Created ${act.kind === 'voice' ? '' : '#'}${act.name}|createChannel`;
			}
			case 'editChannel': {
				check(c, can(P.MANAGE_CHANNELS));
				const ch = chan(act.id);
				ch.name = act.name;
				ch.topic = act.topic;
				return `Edited #${act.name}|editChannel`;
			}
			case 'deleteChannel': {
				check(c, can(P.MANAGE_CHANNELS));
				const ch = chan(act.id);
				c.channels = c.channels.filter((x) => x !== ch);
				return `Deleted #${ch.name}|deleteChannel`;
			}
			case 'moveChannel': {
				check(c, can(P.MANAGE_CHANNELS));
				const ch = chan(act.id);
				if (act.category !== ch.category && !act.sync) ch.overwrites = structuredClone(owsOf(c, ch));
				ch.category = act.category;
				ch.synced = act.sync && !!act.category;
				const sib = c.channels.filter((x) => x.category === act.category && x !== ch).sort((a, b) => a.position - b.position);
				sib.splice(Math.min(act.position, sib.length), 0, ch);
				sib.forEach((x, i) => (x.position = i));
				return `Moved #${ch.name}|moveChannel`;
			}
			case 'setSlowmode': {
				check(c, can(P.MANAGE_CHANNELS));
				chan(act.channel).slowmode = act.secs;
				return `Set slowmode in #${chan(act.channel).name} to ${act.secs}s|editChannel`;
			}
			case 'createCategory':
				check(c, can(P.MANAGE_CHANNELS));
				c.categories.push({ id: randomHex(16), name: act.name, position: c.categories.length, overwrites: [] });
				return `Created category ${act.name}|category`;
			case 'editCategory': {
				check(c, can(P.MANAGE_CHANNELS));
				const k = c.categories.find((x) => x.id === act.id)!;
				k.name = act.name;
				return `Renamed category to ${act.name}|category`;
			}
			case 'deleteCategory':
				check(c, can(P.MANAGE_CHANNELS));
				for (const ch of c.channels) if (ch.category === act.id) {
					if (ch.synced) ch.overwrites = structuredClone(owsOf(c, ch));
					ch.category = null;
					ch.synced = false;
				}
				c.categories = c.categories.filter((x) => x.id !== act.id);
				return 'Deleted a category|category';
			case 'reorderCategories':
				check(c, can(P.MANAGE_CHANNELS));
				act.order.forEach((id, i) => {
					const k = c.categories.find((x) => x.id === id);
					if (k) k.position = i;
				});
				return 'Reordered categories|category';
			case 'setOverwrite':
			case 'clearOverwrite': {
				check(c, can(P.MANAGE_CHANNELS) || can(P.MANAGE_ROLES));
				let list: Overwrite[];
				if (act.scope === 'category') list = c.categories.find((k) => k.id === act.scopeId)!.overwrites;
				else {
					const ch = chan(act.scopeId);
					if (ch.synced) {
						ch.overwrites = structuredClone(owsOf(c, ch));
						ch.synced = false;
					}
					list = ch.overwrites;
				}
				if (act.type === 'setOverwrite') check(c, ((B(act.allow) | B(act.deny)) & ~p) === 0n, 'not allowed: you cannot grant permissions you lack');
				const i = list.findIndex((o) => o.kind === act.target && o.id === act.targetId);
				if (i >= 0) list.splice(i, 1);
				if (act.type === 'setOverwrite') list.push({ kind: act.target, id: act.targetId, allow: act.allow, deny: act.deny });
				return `Changed permissions|permissions`;
			}
			case 'createRole':
				check(c, can(P.MANAGE_ROLES));
				check(c, (B(act.perms) & ~p) === 0n, 'not allowed: you cannot grant permissions you lack');
				for (const r of c.roles) if (r.id !== EVERYONE) r.position++;
				c.roles.push({ id: randomHex(16), name: act.name, color: act.color, perms: act.perms, position: 1, hoist: false, mentionable: false, icon: '' });
				return `Created role ${act.name}|role`;
			case 'editRole': {
				check(c, can(P.MANAGE_ROLES) && (act.id === EVERYONE || roleBelow(act.id)), 'not allowed: role is above yours');
				const r = c.roles.find((x) => x.id === act.id)!;
				check(c, ((B(act.perms) ^ B(r.perms)) & ~p) === 0n, 'not allowed: you cannot grant permissions you lack');
				Object.assign(r, { name: act.name, color: act.color, perms: act.perms });
				return `Edited role ${act.name}|role`;
			}
			case 'setRoleStyle': {
				check(c, can(P.MANAGE_ROLES) && roleBelow(act.id), 'not allowed: role is above yours');
				Object.assign(c.roles.find((x) => x.id === act.id)!, { hoist: act.hoist, mentionable: act.mentionable, icon: act.icon });
				return 'Changed a role style|role';
			}
			case 'reorderRoles':
				check(c, can(P.MANAGE_ROLES));
				act.order.forEach((id, i) => {
					const r = c.roles.find((x) => x.id === id);
					if (r && roleBelow(id)) r.position = i + 1;
				});
				return 'Reordered roles|role';
			case 'deleteRole':
				check(c, can(P.MANAGE_ROLES) && roleBelow(act.id), 'not allowed: role is above yours');
				c.roles = c.roles.filter((r) => r.id !== act.id);
				for (const m of c.members) m.roles = m.roles.filter((r) => r !== act.id);
				return 'Deleted a role|role';
			case 'assignRole':
			case 'unassignRole': {
				check(c, can(P.MANAGE_ROLES) && roleBelow(act.role) && (act.member === me || memberBelow(act.member)), 'not allowed: role or member is above yours');
				const m = mem(act.member);
				m.roles = m.roles.filter((r) => r !== act.role);
				if (act.type === 'assignRole') m.roles.push(act.role);
				return `${act.type === 'assignRole' ? 'Gave' : 'Took'} ${c.roles.find((r) => r.id === act.role)?.name} ${act.type === 'assignRole' ? 'to' : 'from'} ${nameOf(act.member)}|memberRoles`;
			}
			case 'setNickname':
				check(c, act.member === me ? can(P.CHANGE_NICKNAME) || can(P.MANAGE_NICKNAMES) : can(P.MANAGE_NICKNAMES) && memberBelow(act.member));
				mem(act.member).nick = act.nick || null;
				return `Changed ${nameOf(act.member)}'s nickname|nickname`;
			case 'transferOwnership':
				check(c, owner, 'not allowed: only the owner can do this');
				c.owner = mem(act.to).id;
				return `Transferred ownership to ${nameOf(act.to)}|ownership`;
			case 'kick':
			case 'ban':
				check(c, can(act.type === 'kick' ? P.KICK : P.BAN) && memberBelow(act.member), 'not allowed: member is above you');
				c.members = c.members.filter((m) => m.id !== act.member);
				if (act.type === 'ban') c.banned.push([act.member, act.reason]);
				return `${act.type === 'kick' ? 'Kicked' : 'Banned'} ${act.member.slice(0, 8)}${act.reason ? ` (${act.reason})` : ''}|${act.type}`;
			case 'unban':
				check(c, can(P.BAN));
				c.banned = c.banned.filter(([id]) => id !== act.member);
				return 'Lifted a ban|ban';
			case 'timeout':
				check(c, can(P.TIMEOUT) && memberBelow(act.member), 'not allowed: member is above you');
				mem(act.member).timeoutUntil = act.seconds ? Date.now() + act.seconds * 1000 : 0;
				return `${act.seconds ? 'Timed out' : 'Lifted the timeout of'} ${nameOf(act.member)}|timeout`;
			case 'deleteMessage':
			case 'restoreMessage':
			case 'pin':
			case 'unpin': {
				check(c, has(channelPerms(c, me, chan(act.channel)), P.MANAGE_MESSAGES));
				const m = findMsg(c, act.message);
				const ch = chan(act.channel);
				if (m) {
					if (act.type === 'deleteMessage') m.removedByMods = true;
					else if (act.type === 'restoreMessage') m.removedByMods = false;
					else {
						m.pinned = act.type === 'pin';
						ch.pins = ch.pins.filter((x) => x !== m.id);
						if (m.pinned) ch.pins.unshift(m.id);
					}
					emit({ type: 'messageUpserted', conv: c.id, message: structuredClone(m) });
				}
				return act.type === 'pin' || act.type === 'unpin' ? `${act.type === 'pin' ? 'Pinned' : 'Unpinned'} a message in #${ch.name}|pin` : `Removed a message in #${ch.name}|message`;
			}
			case 'setRelays':
				check(c, can(P.MANAGE_COMMUNITY));
				c.relays = act.relays;
				return 'Changed relays|community';
			case 'setBlocklists':
				check(c, can(P.MANAGE_COMMUNITY));
				c.blocklists = act.lists;
				return 'Changed blocklists|community';
			case 'setRules':
				check(c, can(P.MANAGE_COMMUNITY));
				c.rules = act.rules;
				return 'Changed the rules|community';
			case 'rename':
				check(c, can(P.MANAGE_COMMUNITY));
				c.name = act.name;
				return `Renamed the community to ${act.name}|community`;
			case 'setIcon':
				check(c, can(P.MANAGE_COMMUNITY));
				c.icon = act.icon ? `data:image/webp;base64,${act.icon}` : null;
				return 'Changed the icon|community';
			case 'addEmoji': {
				check(c, can(P.MANAGE_EMOJIS));
				check(c, /^[A-Za-z0-9_]{2,32}$/.test(act.name), 'invalid: emoji names are 2 to 32 letters, digits or _');
				check(c, !c.emojis.some((e) => e.name.toLowerCase() === act.name.toLowerCase()), 'invalid: an emoji with that name exists');
				check(c, c.emojis.length < 100, 'invalid: this community has 100 emojis');
				const mime = act.image.startsWith('R0lG') ? 'gif' : act.image.startsWith('iVBOR') ? 'png' : 'webp';
				c.emojis.push({ id: randomHex(16), name: act.name, animated: act.animated, by: me, url: `data:image/${mime};base64,${act.image}` });
				return `Added the emoji :${act.name}:|emoji`;
			}
			case 'renameEmoji': {
				check(c, can(P.MANAGE_EMOJIS));
				const e = c.emojis.find((x) => x.id === act.id);
				check(c, !!e, 'not found: emoji');
				check(c, /^[A-Za-z0-9_]{2,32}$/.test(act.name), 'invalid: emoji names are 2 to 32 letters, digits or _');
				e!.name = act.name;
				return `Renamed an emoji to :${act.name}:|emoji`;
			}
			case 'setSecurity': {
				check(c, can(P.MANAGE_COMMUNITY));
				check(c, (c.proto ?? 0) >= 5, 'invalid: upgrade the community first');
				c.security = structuredClone(act.security);
				return `${act.security.cosign ? `Changed the security settings (${act.security.cosign} co-signer(s) needed)` : 'Changed the security settings'}|community`;
			}
			case 'vouch': {
				const m = mem(act.member);
				check(c, !!m.probation, 'invalid: not on probation');
				m.vouches = [...new Set([...(m.vouches ?? []), me])];
				if (m.vouches.length >= (c.security?.vouches ?? 2)) m.probation = false;
				return `Vouched for ${nameOf(act.member)}|probation`;
			}
			case 'endProbation': {
				check(c, can(P.KICK));
				mem(act.member).probation = false;
				return `Ended the probation of ${nameOf(act.member)}|probation`;
			}
			case 'removeLineage': {
				check(c, can(P.BAN) && memberBelow(act.root));
				const gone = new Set([act.root]);
				for (let grew = true; grew; ) {
					grew = false;
					for (const m of c.members)
						if (!gone.has(m.id) && m.admittedBy && gone.has(m.admittedBy) && m.joined >= act.since) {
							gone.add(m.id);
							grew = true;
						}
				}
				gone.delete(act.root);
				c.members = c.members.filter((m) => !gone.has(m.id) || !memberBelow(m.id));
				return `Removed everyone ${nameOf(act.root)} let in|kick`;
			}
			case 'setStoragePolicy': {
				check(c, can(P.MANAGE_COMMUNITY));
				check(c, (c.proto ?? 0) >= 4, 'invalid: upgrade the community first');
				const pol = structuredClone(act.policy);
				if (!pol.emojis) c.emojis = [];
				if (!pol.icon) c.icon = null;
				if (!pol.pins) for (const ch of c.channels) ch.pins = [];
				c.policy = pol;
				return `${pol.retentionDays ? `Changed what the community keeps (messages for ${pol.retentionDays} days)` : 'Changed what the community keeps'}|community`;
			}
			case 'setEmojiSharing':
				check(c, can(P.MANAGE_COMMUNITY));
				c.emojisShared = act.allow;
				return `${act.allow ? 'Let members use the emojis elsewhere' : 'Kept the emojis to this community'}|emoji`;
			case 'deleteEmoji':
				check(c, can(P.MANAGE_EMOJIS));
				c.emojis = c.emojis.filter((x) => x.id !== act.id);
				return 'Deleted an emoji|emoji';
		}
	}

	let methodSeq = 1;
	let requiredKey: number | null = null;
	let methods: { id: number; kind: string; label: string; created: number; standalone: boolean }[] = [
		{ id: 1, kind: 'passphrase', label: 'Passphrase', created: Math.floor(Date.now() / 1000), standalone: true }
	];

	const handlers: Record<string, (a: any) => unknown> = {
		profile_exists: () => created,
		create_profile: (a) => {
			created = true;
			localStorage.setItem('umbra-demo', '1');
			profile.displayName = a.displayName;
			Object.assign(settings, a.settings);
			Object.assign(profile.prefs, a.prefs ?? {});
			const x = mkCommunity('Umbra Commons', false);
			convs.set(x.id, x);
			seedDms();
			return Array.from({ length: 24 }, (_, i) => WORDS[(i * 7) % WORDS.length]).join(' ');
		},
		restore_profile: () => {
			created = true;
			localStorage.setItem('umbra-demo', '1');
		},
		unlock: (a) => {
			if (!a.passphrase) throw 'wrong passphrase';
			if (convs.size === 0) {
				const x = mkCommunity('Umbra Commons', false);
				convs.set(x.id, x);
			}
		},
		lock: () => undefined,
		profile: () => structuredClone(profile),
		set_display_name: (a) => (profile.displayName = a.name),
		update_settings: (a) => {
			const before = routeOf(settings);
			Object.assign(settings, a.settings);
			if (routeOf(settings) !== before) mockTorSince = 0;
		},
		change_passphrase: (a) => {
			if (!a.current) throw 'wrong passphrase';
		},
		update_prefs: (a) => {
			// A plain copy: the app passes live (proxied) state.
			Object.assign(profile.prefs, JSON.parse(JSON.stringify(a.prefs)));
			// Like the core: requests from people you blocked go away.
			const gone = new Set((profile.prefs.blocked as string[]).map((x) => x.slice(x.lastIndexOf(':') + 1)));
			for (let i = requests.length - 1; i >= 0; i--) if (gone.has(requests[i].fromId)) requests.splice(i, 1);
		},
		set_muted: (a) => {
			if (a.muted) muted.add(a.conv);
			else muted.delete(a.conv);
		},
		devices: () => structuredClone(devices),
		rename_device: (a) => {
			devices[0].name = a.name;
		},
		revoke_device: (a) => {
			const d = devices.find((x) => x.id === a.device);
			if (d) d.revoked = true;
			emit({ type: 'devicesChanged' });
		},
		link_start: () => {
			// The demo plays the part of the new device a moment later.
			setTimeout(() => emit({ type: 'linkRequest', name: 'Laptop', digits: '428 913' }), 2500);
			return 'umbra-link:DEMO-7Qm2xT4nR8kLw0cVbY5uPz1sGhJd3fA6eNoMiKtXrWq';
		},
		link_cancel: () => undefined,
		link_confirm: () => {
			devices.push({ id: 'dev-' + devices.length, name: 'Laptop', created: Date.now(), current: false, revoked: false });
			emit({ type: 'devicesChanged' }, { type: 'linkEnded', reason: 'linked' });
		},
		mark_read: () => undefined,
		relay_status: () => relayStatus(),
		relay_save: (a) => {
			relayHost.config = { ...(a.config as typeof relayHost.config) };
			relayLog('info', 'Settings saved');
			return relayStatus();
		},
		relay_start: () => {
			relayHost.running = true;
			relayHost.started = Date.now();
			relayLog('info', `Started on ${relayHost.config.scope === 'computer' ? '127.0.0.1' : '0.0.0.0'}:${relayHost.config.port}`);
			return relayStatus();
		},
		relay_stop: () => {
			relayHost.running = false;
			relayHost.started = null;
			relayLog('info', 'Stopped');
			return relayStatus();
		},
		relay_detect: () => {
			relayHost.publicIp = '203.0.113.7';
			relayLog('info', 'Public address is 203.0.113.7');
			return relayHost.publicIp;
		},
		relay_check: () => {
			const s = relayStatus();
			if (!s.url) throw new Error('no address to check yet');
			return s.url;
		},
		relay_takedown: () => false,
		open_url: (a) => {
			window.open(String(a.url), '_blank', 'noopener');
		},
		touch: () => undefined,
		set_busy: () => undefined,
		notify: () => undefined,
		set_badge: (a) => {
			document.title = a.count ? `(${a.count}) Umbra` : 'Umbra';
		},
		copy_secret: () => {
			throw 'demo mode: plain clipboard';
		},
		unlock_info: () => ({ methods: structuredClone(methods), requiredKey, retryAfter: 0, helloAvailable: true, fido2Available: true }),
		unlock_slot: (a) => handlers.unlock({ passphrase: `slot ${a.id}` }),
		enroll_method: (a) => {
			if (!a.passphrase) throw 'wrong passphrase';
			const label = a.kind === 'device' ? 'This device' : a.kind === 'hello' ? 'Windows Hello' : a.label || 'Security key';
			const m = { id: ++methodSeq, kind: a.kind, label, created: Math.floor(Date.now() / 1000), standalone: true };
			methods.push(m);
			return m;
		},
		remove_method: (a) => {
			methods = methods.filter((m) => m.id !== a.id);
		},
		set_key_required: (a) => {
			if (a.required) {
				methods = methods.filter((m) => m.kind === 'passphrase' || m.id === a.id);
				methods.forEach((m) => (m.standalone = m.kind === 'passphrase'));
				requiredKey = a.id;
			} else {
				methods.forEach((m) => (m.standalone = true));
				requiredKey = null;
			}
		},
		status: () => {
			const p = profile.prefs;
			const route = routeOf(settings);
			if (WEB_DEMO) {
				const blocked = (settings.anonymity === 'high' && route !== 'tor') || route === 'both';
				return {
					relays: settings.relays.map((r) => [r, !blocked && (route === 'tor' || !/\.onion(:|\/|$)/.test(r))]),
					peers: 0,
					anonymity: settings.anonymity,
					route,
					path: blocked ? 'blocked' : route === 'gateway' ? 'gateway' : route === 'tor' ? 'torBrowser' : 'direct',
					hops: null,
					tor: null
				};
			}
			const custom = !!settings.socks5?.trim();
			const blocked = settings.anonymity === 'high' && route === 'hops';
			const hops = route === 'tor' ? 0 : p.hops;
			const relaying = route === 'hops' && p.relayForOthers;
			const on = !blocked && (hops > 0 || p.callHops > 0 || relaying);
			const nodes = 42;
			// The simulated Tor connects in a few seconds.
			mockTorSince ||= route !== 'hops' ? Date.now() : 0;
			const progress = mockTorSince ? Math.min(100, Math.floor((Date.now() - mockTorSince) / 40)) : 0;
			return {
				relays: settings.relays.map((r) => [r, true]),
				peers: 3,
				anonymity: settings.anonymity,
				route,
				path: blocked ? 'blocked' : route === 'hops' ? (hops > 0 ? 'hops' : 'direct') : hops > 0 && route === 'both' ? 'torHops' : custom ? 'proxy' : 'tor',
				hops: on ? { hops, nodes, circuits: hops > 0 ? 1 : 0, relaying, listedAs: relaying ? `tcp://203.0.113.24:${p.nodePort}` : null, listingProblem: null, upnp: relaying ? `Router forwards TCP ${p.nodePort} here` : null, carried: relaying ? 17 : 0, problem: null } : null,
				tor: route === 'hops' ? null : { started: true, progress, ready: progress >= 100, problem: null, customProxy: custom }
			};
		},
		tor_new_identity: () => undefined,
		web_gateway: () => ({ available: true }),
		conversations: list,
		community: (a) => view(get(a.conv), me),
		emoji_catalog: () =>
			[...convs.values()]
				.filter((c) => !c.dm && c.emojis.length)
				.map((c) => ({ conv: c.id, name: c.name, icon: c.icon, shared: c.emojisShared, emojis: view(c, me).emojis })),
		emoji_images: (a) =>
			Object.fromEntries([...convs.values()].flatMap((c) => c.emojis).filter((e) => a.ids.includes(e.id)).map((e) => [e.id, e.url])),
		create_community: (a) => {
			const x = mkCommunity(a.name, true);
			x.msgs.clear();
			x.proto = 5;
			const everyone = x.roles.find((r) => r.id === EVERYONE);
			if (everyone && !a.membersCanInvite) everyone.perms = N(BigInt(everyone.perms) & ~BigInt(P.INVITE));
			convs.set(x.id, x);
			emit({ type: 'convListChanged' });
			return x.id;
		},
		create_invite: () => 'umbra://join/DEMO' + randomHex(48),
		revoke_invite: () => undefined,
		join: () => {
			throw 'demo mode: joining needs the desktop app and a relay';
		},
		cancel_join: () => undefined,
		request_history: () => false,
		update_status: () => ({ state: 'unconfigured', current: '0.3.0', available: null, notes: null, progress: null, checkedAt: null, error: null, route: null }),
		update_check: () => {
			throw 'this build has no update address yet';
		},
		update_install: () => {
			throw 'no update is ready to install';
		},
		storage: () => ({
			totalBytes: 96_468_992,
			freeBytes: 2_097_152,
			mlsBytes: 1_310_720,
			fileBytes: 61_865_984,
			fileCacheMb: 2048,
			convs: [...convs.values()].map((c, i) => {
				const messages = [...c.msgs.values()].reduce((n, m) => n + m.length, 0);
				const fileBytes = i === 0 ? 58_720_256 : 3_145_728;
				return { conv: c.id, name: c.name, isDm: !!c.dm, gone: false, messages, messageBytes: messages * 640, ledgerOps: c.ops, ledgerBytes: c.ops * 5400, fileBytes, otherBytes: 20_480, totalBytes: messages * 640 + c.ops * 5400 + fileBytes + 20_480 };
			})
		}),
		clear_file_cache: () => 61_865_984,
		footprint: (a) => {
			const c = get(a.conv);
			const messages = [...c.msgs.values()].reduce((n, m) => n + m.length, 0);
			const devices = c.members.length + 3;
			const warnings: { level: string; text: string }[] = [];
			if ((c.proto ?? 0) < 4) warnings.push({ level: 'warn', text: 'In the older format the record of changes only grows, on every member\u2019s device. Upgrading lets devices drop the old part.' });
			if ((c.policy ?? DEFAULT_POLICY).attachments) warnings.push({ level: 'warn', text: 'Some of this community\u2019s relays do not carry attachments. Files only travel through the others.' });
			return {
				members: c.members.length,
				devices,
				tier: 'small',
				upgraded: (c.proto ?? 0) >= 4,
				treeBytes: devices * 5500,
				ledgerOps: c.ops,
				ledgerBytes: c.ops * 5400,
				joinBytes: devices * 5500 + c.ops * 5400,
				messages,
				messageBytes: messages * 640,
				fileBytes: 58_720_256,
				monthMessages: messages,
				monthBytes: messages * 640,
				yearBytes: messages * 640 * 12,
				retentionDays: (c.policy ?? DEFAULT_POLICY).retentionDays,
				relays: c.relays.map((url, i) => ({ url, reachable: true, files: i === 0, sfu: false, turn: i === 0, ttlDays: 14, maxBlobKb: 2048 })),
				warnings
			};
		},
		preview_invite: (a) => {
			if (!String(a.link).trim().startsWith('umbra://join/')) throw 'invalid: not an umbra invite';
			return {
				community: randomHex(32),
				name: 'Night Owls',
				alreadyMember: false,
				members: 412,
				retentionDays: 90,
				attachments: true,
				upgraded: true,
				syncBytes: 412 * 5500 + 200_000,
				relays: [{ url: 'https://relay.example.org', reachable: true, files: true, sfu: true, turn: true, ttlDays: 14, maxBlobKb: 2048 }],
				warnings: [{ level: 'warn', text: 'A large community: joining downloads at least 2.4 MB and this device keeps that much for the encrypted group, before any messages.' }]
			};
		},
		upgrade_community: (a) => {
			const c = get(a.conv);
			if (c.owner !== me) throw 'not allowed: only the owner can upgrade the community';
			c.proto = 5;
			c.ops++;
		},
		answer_cosign: () => undefined,
		set_council: (a) => {
			const c = get(a.conv);
			if (c.owner !== me) throw 'not allowed: only the owner can do that';
			if ((c.proto ?? 0) < 5) throw 'invalid: upgrade the community first';
			c.council = a.members.length ? { members: [...a.members], k: a.k, lastAnchor: 0, ownerSeen: Date.now() } : undefined;
			c.ops++;
			emit({ type: 'convUpdated', conv: c.id });
		},
		council_transfer: () => {
			throw 'not allowed: the owner has been seen too recently';
		},
		refound_community: (a) => {
			const old = get(a.conv);
			const x = mkCommunity(a.name, true);
			x.msgs.clear();
			x.proto = 5;
			convs.set(x.id, x);
			old.replacedBy = x.id;
			emit({ type: 'convListChanged' });
			return x.id;
		},
		close_dm: (a) => {
			const c = get(a.conv);
			if (!c.dm) throw 'bad input: only a direct message can be closed';
			closed.add(c.id);
			emit({ type: 'convListChanged' });
		},
		leave: (a) => {
			const c = get(a.conv);
			if (!c.dm && c.owner === me && c.members.length > 1) throw 'not allowed: transfer ownership before leaving';
			convs.delete(a.conv);
			emit({ type: 'convListChanged' });
		},
		messages: (a) => {
			const arr = get(a.conv).msgs.get(a.channel) ?? [];
			let end = arr.length;
			if (a.before) {
				const i = arr.findIndex((m) => m.id === a.before);
				if (i >= 0) end = i;
			}
			return structuredClone(arr.slice(Math.max(0, end - a.limit), end));
		},
		send_message: (a) => {
			const conv = get(a.conv);
			const ch = conv.channels.find((x) => x.id === a.channel);
			if (ch && !has(channelPerms(conv, me, ch), P.SEND_MESSAGES)) throw 'not allowed: you cannot post in this channel';
			const m = mkMsg(conv, a.channel, me, a.text, a.replyTo ?? null);
			setTimeout(() => {
				const who = conv.members.filter((x) => x.id !== me)[Math.floor(Math.random() * (conv.members.length - 1))];
				if (!who) return;
				emit({ type: 'typing', conv: a.conv, channel: a.channel, member: who.id, name: who.nick ?? who.displayName, ts: Date.now() });
				setTimeout(() => {
					const replies = ['agreed', 'interesting, say more?', '🔐 nice', 'source?', 'that tracks with the threat model'];
					const r = mkMsg(conv, a.channel, who.id, replies[Math.floor(Math.random() * replies.length)]);
					emit({ type: 'messageUpserted', conv: a.conv, message: structuredClone(r) });
				}, 1600);
			}, 600);
			return structuredClone(m);
		},
		edit_message: (a) => {
			const conv = get(a.conv);
			const m = findMsg(conv, a.message);
			if (m) {
				m.text = a.text;
				m.html = md(a.text);
				m.edited = Date.now();
				emit({ type: 'messageUpserted', conv: a.conv, message: structuredClone(m) });
			}
		},
		retract_message: (a) => {
			const conv = get(a.conv);
			const m = findMsg(conv, a.message);
			if (m) {
				m.retracted = true;
				m.text = '';
				m.html = '';
				emit({ type: 'messageUpserted', conv: a.conv, message: structuredClone(m) });
			}
		},
		react: (a) => {
			const conv = get(a.conv);
			const m = findMsg(conv, a.message);
			if (!m) return;
			const r = m.reactions.find((x) => x.emoji === a.emoji);
			if (a.add) {
				if (r) {
					if (!r.mine) {
						r.count++;
						r.mine = true;
					}
				} else m.reactions.push({ emoji: a.emoji, count: 1, mine: true });
			} else if (r && r.mine) {
				r.count--;
				r.mine = false;
				if (r.count === 0) m.reactions = m.reactions.filter((x) => x !== r);
			}
			emit({ type: 'messageUpserted', conv: a.conv, message: structuredClone(m) });
		},
		typing: () => undefined,
		pinned: (a) => {
			const conv = get(a.conv);
			const ch = conv.channels.find((x) => x.id === a.channel);
			return structuredClone((ch?.pins ?? []).map((id) => findMsg(conv, id)).filter((m): m is Message => !!m));
		},
		search: (a) => {
			const q = String(a.query).toLowerCase();
			const out: Message[] = [];
			for (const arr of get(a.conv).msgs.values()) for (const m of arr) if (m.text.toLowerCase().includes(q)) out.push(m);
			return structuredClone(out.slice(-100).reverse());
		},
		act: (a) => {
			const conv = get(a.conv);
			const [summary, kind] = perform(conv, a.action as ActionInput).split('|');
			const self = conv.members.find((m) => m.id === me);
			conv.ops++;
			conv.modLog.unshift({ op: randomHex(32), ts: Date.now(), actor: me, actorName: self ? (self.nick ?? self.displayName) : 'you', kind, summary });
			emit({ type: 'convUpdated', conv: a.conv }, { type: 'convListChanged' });
		},
		set_nickname: (a) => {
			const m = get(a.conv).members.find((x) => x.id === me);
			if (m) m.displayName = a.name;
			emit({ type: 'convUpdated', conv: a.conv });
		},
		start_dm: () => {
			throw 'demo mode: DMs need the desktop app and a relay';
		},
		accept_dm: (a) => {
			const i = requests.findIndex((r) => r.id === a.request);
			if (i < 0) throw 'not found: DM request';
			const [r] = requests.splice(i, 1);
			const d = mkDm(r.person, r.friend ? 'friends' : null, true);
			convs.set(d.id, d);
			emit({ type: 'convListChanged' });
			return d.id;
		},
		decline_dm: (a) => {
			const i = requests.findIndex((r) => r.id === a.request);
			if (i >= 0) requests.splice(i, 1);
			emit({ type: 'convListChanged' });
		},
		message_member: (a) => {
			const person = get(a.conv).members.find((m) => m.id === a.member);
			if (!person || person.id === me) throw 'not found: member';
			const d = mkDm(person, a.friend ? 'outgoing' : null, false);
			convs.set(d.id, d);
			// Simulate them accepting a few seconds later.
			setTimeout(() => {
				if (!d.dm || !convs.has(d.id)) return;
				d.dm.joined = true;
				if (d.dm.friend === 'outgoing') d.dm.friend = 'friends';
				if (a.greeting) mkMsg(d, d.channels[0].id, me, String(a.greeting));
				mkMsg(d, d.channels[0].id, person.id, a.friend ? 'hey, accepted 👋' : 'hi! got your message');
				emit({ type: 'convListChanged' });
			}, 3000);
			emit({ type: 'convListChanged' });
			return d.id;
		},
		set_friend: (a) => {
			const d = get(a.conv).dm;
			if (!d) throw 'bad input: friends are made in direct messages';
			const f = d.friend;
			d.friend = a.on ? (f === 'incoming' || f === 'friends' ? 'friends' : 'outgoing') : null;
			emit({ type: 'convListChanged' });
		},
		add_friend: () => {
			throw 'demo mode: friend requests by contact card need the desktop app and a relay';
		},
		call_key: () => ({ epoch: 42, key: btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))) }),
		call_signal: () => undefined,
		move_member: () => undefined,
		call_servers: () => ({ ice: [], sfu: [], hops: false }),
		sfu_labels: () => ({ mine: '00', labels: [] }),
		sfu_join: () => {
			throw new Error('no relay in the demo');
		}
	};

	return {
		demo: true,
		caps: WEB_DEMO ? WEB_DEMO_CAPS : DESKTOP_CAPS,
		async call<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
			await new Promise((r) => setTimeout(r, 30));
			const h = handlers[cmd];
			if (!h) throw `demo mode: ${cmd} not available`;
			return h(args) as T;
		},
		async subscribe(cb) {
			listener = cb;
		},
		async sendFile(meta, bytes) {
			const conv = get(meta.conv);
			const m = mkMsg(conv, meta.channel, me, meta.caption);
			m.attachments = [{ index: 0, name: meta.name, mime: meta.mime, size: bytes.length }];
			(m as any)._bytes = bytes;
			return structuredClone({ ...m, _bytes: undefined });
		},
		async attachment(conv, message) {
			const m = findMsg(get(conv), message) as any;
			const b = m?._bytes as Uint8Array | undefined;
			return b ? (b.slice().buffer as ArrayBuffer) : new ArrayBuffer(0);
		},
		async exportBackup(current: string) {
			if (!current) throw 'wrong passphrase';
			await new Promise((r) => setTimeout(r, 400));
			return new TextEncoder().encode('UMBRABK1 demo backup: nothing real is stored in demo mode').buffer as ArrayBuffer;
		},
		async importBackup() {
			created = true;
			localStorage.setItem('umbra-demo', '1');
			handlers.unlock({ passphrase: 'backup' });
		},
		async linkDevice(_args, onDigits) {
			onDigits('428 913');
			await new Promise((r) => setTimeout(r, 2500));
			created = true;
			localStorage.setItem('umbra-demo', '1');
			handlers.unlock({ passphrase: 'link' });
		},
		async onLocked(cb) {
			// Lets the demo show the automatic-lock screen: __umbraDemoLock('idle').
			(window as unknown as Record<string, unknown>).__umbraDemoLock = cb;
		}
	};
}
