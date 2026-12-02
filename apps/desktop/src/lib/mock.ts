// In-browser demo backend. It mimics umbra-core's API with in-memory data, so
// the UI can be developed and previewed without the Rust core. No crypto or
// networking happens here.

import type { Backend } from './backend';
import type {
	ActionInput,
	Channel,
	Community,
	ConvList,
	CoreEvent,
	Device,
	Member,
	Message,
	Profile,
	Proposal,
	Settings,
	VoteChoice
} from './types';
import { P } from './types';
import { randomHex } from './util';

const WORDS =
	'abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual'.split(
		' '
	);

interface Conv {
	c: Community;
	msgs: Map<string, Message[]>;
}

function esc(s: string) {
	return s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]!);
}

function mention(h: string): string {
	return h.replace(/@you\b/g, '<span class="mention me">@you</span>');
}

function md(s: string): string {
	return mention(
		'<p>' +
		esc(s)
			.replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
			.replace(/\*(.+?)\*/g, '<em>$1</em>')
			.replace(/`(.+?)`/g, '<code>$1</code>')
			.replace(/\n/g, '<br>') +
		'</p>'
	);
}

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
		prefs: { autoLockMinutes: 15, lockWithSystem: true, notifications: 'private', notifyOn: 'mentions' }
	};
	const muted = new Set<string>();

	const people: Member[] = [
		['ada', 0x8b7cf6],
		['bashō', null],
		['cypher', 0x5eead4],
		['dot', null],
		['echo', null],
		['ferris', 0xf59e0b]
	].map(([name, color], i) => ({
		id: randomHex(32),
		name: name as string,
		roles: i === 0 ? ['ff'.repeat(16)] : i === 2 ? ['mod'] : [],
		color: color as number | null,
		timeoutUntil: 0,
		fingerprint: randomHex(16).match(/.{4}/g)!.join('-'),
		delegate: null,
		joined: Date.now() - 86400000 * (30 - i)
	}));

	function mkCommunity(name: string, model: Community['model'], founderIsMe: boolean): Conv {
		const id = randomHex(32);
		const ch = (n: string, kind: Channel['kind'], category: string, position: number, topic = ''): Channel => ({
			id: randomHex(16),
			name: n,
			kind,
			topic,
			category,
			position
		});
		const channels = [
			ch('welcome', 'announcement', 'Info', 0, 'Read the rules. Be kind.'),
			ch('general', 'text', 'Text', 1, 'Anything goes (within the rules)'),
			ch('crypto-talk', 'text', 'Text', 2, 'Post-quantum nerdery'),
			ch('governance', 'text', 'Text', 3, 'Discuss proposals before voting'),
			ch('Lounge', 'voice', 'Voice', 4),
			ch('Study Hall', 'voice', 'Voice', 5)
		];
		const self: Member = {
			id: me,
			name: profile.displayName,
			roles: founderIsMe ? ['ff'.repeat(16)] : [],
			color: founderIsMe ? 0xf0b232 : null,
			timeoutUntil: 0,
			fingerprint: profile.fingerprint,
			delegate: null,
			joined: Date.now() - 86400000 * 40
		};
		const members = [self, ...people];
		const c: Community = {
			id,
			name,
			isDm: false,
			status: 'active',
			myId: me,
			myPerms: founderIsMe ? P.ADMIN : P.SEND_MESSAGES + P.INVITE + P.PROPOSE + P.VOTE + P.CONNECT_VOICE + P.ATTACH_FILES,
			model,
			rules: '1. No doxxing.\n2. No illegal content.\n3. Disagree with ideas, not people.',
			members,
			roles: [
				{ id: 'ff'.repeat(16), name: 'Founder', color: 0xf0b232, perms: P.ADMIN, position: 2 ** 32 - 1 },
				{ id: 'mod', name: 'Moderator', color: 0x5eead4, perms: P.DELETE_MESSAGES + P.TIMEOUT + P.KICK, position: 1 },
				{ id: '00'.repeat(16), name: 'everyone', color: 0x99aab5, perms: P.SEND_MESSAGES + P.VOTE + P.PROPOSE, position: 0 }
			],
			channels,
			proposals: [],
			modLog: [],
			invites: [],
			banned: [],
			relays: settings.relays,
			epoch: 42,
			ledgerOps: 318,
			founder: founderIsMe ? me : people[0].id,
			blocklists: [],
			blockedHashes: 0
		};
		const msgs = new Map<string, Message[]>();
		const lines = [
			'has anyone benchmarked ML-KEM-768 encaps on ARM yet?',
			'about **40µs** on an M-series, X25519 is still the cheap half',
			'the hybrid combiner is basically free compared to the network round trip',
			'reminder: proposal to add a #art channel closes tomorrow, go vote',
			'voted yes. we need somewhere for the generative stuff',
			'does the relay see who is talking to whom?',
			'no, it only sees rotating mailbox IDs and padded blobs. even MLS commit metadata is inside the envelope',
			'and with Tor on, it does not see your IP either',
			'nice. what happens if a relay goes down?',
			'clients write to every relay in the community list, so the others keep working'
		];
		const general = channels[1].id;
		const list: Message[] = [];
		let t = Date.now() - 1000 * 60 * 60 * 30;
		for (let i = 0; i < 160; i++) {
			const a = members[(i * 7 + (i % 3)) % members.length];
			t += 1000 * (30 + ((i * 97) % 900));
			const text = lines[i % lines.length];
			list.push({
				id: randomHex(16),
				channel: general,
				author: a.id,
				authorName: a.name,
				authorColor: a.color,
				ts: t,
				lamport: i + 1,
				text,
				html: md(text),
				replyTo: null,
				attachments: [],
				edited: null,
				reactions: i % 9 === 0 ? [{ emoji: '🔐', count: 2 + (i % 4), mine: false }] : [],
				removedByMods: i === 40,
				retracted: false,
				mine: a.id === me,
				mentionsMe: a.id !== me && /@you\b/.test(text)
			});
		}
		msgs.set(general, list);
		const prop = (summary: string, yes: number, no: number, rationale: string): Proposal => ({
			id: randomHex(32),
			author: people[1].id,
			authorName: people[1].name,
			summary,
			rationale,
			created: Date.now() - 3600_000 * 20,
			expires: Date.now() + 3600_000 * 28,
			enacted: false,
			expired: false,
			myVote: null,
			tally: { yes, no, abstain: 0, eligible: members.length, passes: yes * 2 > members.length },
			votes: []
		});
		c.proposals = [
			prop('Create text channel #art', 3, 1, 'A home for generative art and screenshots.'),
			prop('Change governance to liquid democracy (40% quorum, 60% to pass)', 2, 2, 'Lets people delegate when they are busy.')
		];
		c.modLog = [
			{
				op: randomHex(32),
				ts: Date.now() - 7200_000,
				actor: people[2].id,
				actorName: people[2].name,
				summary: 'Remove a message in #general (spam link)',
				viaProposal: null
			},
			{
				op: randomHex(32),
				ts: Date.now() - 86400_000 * 2,
				actor: people[0].id,
				actorName: people[0].name,
				summary: 'Ban mallory (doxxing)',
				viaProposal: randomHex(32)
			}
		];
		return { c, msgs };
	}

	const convs = new Map<string, Conv>();
	if (created) {
		const a = mkCommunity('Umbra Commons', { type: 'liquid', threshold: null, quorum: 40, pass: 60 }, false);
		const b = mkCommunity('Lattice Lab', { type: 'founderLed', threshold: null, quorum: null, pass: null }, true);
		convs.set(a.c.id, a);
		convs.set(b.c.id, b);
	}

	const list = (): ConvList => ({
		convs: [...convs.values()].map(({ c }) => ({
			id: c.id,
			name: c.name,
			isDm: c.isDm,
			status: c.status,
			myId: c.myId,
			memberCount: c.members.length,
			channels: c.channels,
			muted: muted.has(c.id)
		})),
		pending: [],
		dmRequests: []
	});

	function get(conv: string): Conv {
		const c = convs.get(conv);
		if (!c) throw 'not found: conversation';
		return c;
	}

	function mkMsg(conv: Conv, channel: string, author: Member, text: string, replyTo: string | null = null): Message {
		const arr = conv.msgs.get(channel) ?? [];
		const m: Message = {
			id: randomHex(16),
			channel,
			author: author.id,
			authorName: author.name,
			authorColor: author.color,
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
			mine: author.id === me,
			mentionsMe: author.id !== me && /@you\b/.test(text)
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
			const x = mkCommunity('Umbra Commons', { type: 'liquid', threshold: null, quorum: 40, pass: 60 }, false);
			convs.set(x.c.id, x);
			return Array.from({ length: 24 }, (_, i) => WORDS[(i * 7) % WORDS.length]).join(' ');
		},
		restore_profile: () => {
			created = true;
			localStorage.setItem('umbra-demo', '1');
		},
		unlock: (a) => {
			if (!a.passphrase) throw 'wrong passphrase';
			if (convs.size === 0) {
				const x = mkCommunity('Umbra Commons', { type: 'liquid', threshold: null, quorum: 40, pass: 60 }, false);
				convs.set(x.c.id, x);
			}
		},
		lock: () => undefined,
		profile: () => structuredClone(profile),
		set_display_name: (a) => (profile.displayName = a.name),
		update_settings: (a) => Object.assign(settings, a.settings),
		change_passphrase: () => undefined,
		update_prefs: (a) => Object.assign(profile.prefs, a.prefs),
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
		status: () => ({ relays: settings.relays.map((r) => [r, true]), peers: 3, anonymity: settings.anonymity }),
		conversations: list,
		community: (a) => structuredClone(get(a.conv).c),
		create_community: (a) => {
			const x = mkCommunity(a.name, { type: a.model.type, threshold: a.model.threshold ?? null, quorum: a.model.quorum ?? null, pass: a.model.pass ?? null }, true);
			x.msgs.clear();
			convs.set(x.c.id, x);
			emit({ type: 'convListChanged' });
			return x.c.id;
		},
		create_invite: () => 'umbra://join/DEMO' + randomHex(48),
		revoke_invite: () => undefined,
		join: () => {
			throw 'demo mode: joining needs the desktop app and a relay';
		},
		cancel_join: () => undefined,
		leave: (a) => {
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
			const self = conv.c.members.find((m) => m.id === me)!;
			const m = mkMsg(conv, a.channel, self, a.text, a.replyTo ?? null);
			setTimeout(() => {
				const who = people[Math.floor(Math.random() * people.length)];
				emit({ type: 'typing', conv: a.conv, channel: a.channel, member: who.id, name: who.name });
				setTimeout(() => {
					const replies = ['agreed', 'interesting, say more?', '🔐 nice', 'source?', 'that tracks with the threat model'];
					const r = mkMsg(conv, a.channel, who, replies[Math.floor(Math.random() * replies.length)]);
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
		search: (a) => {
			const q = String(a.query).toLowerCase();
			const out: Message[] = [];
			for (const arr of get(a.conv).msgs.values()) for (const m of arr) if (m.text.toLowerCase().includes(q)) out.push(m);
			return structuredClone(out.slice(-100).reverse());
		},
		act: (a) => {
			const conv = get(a.conv);
			const act: ActionInput = a.action;
			const self = conv.c.members.find((m) => m.id === me)!;
			if (act.type === 'createChannel') {
				conv.c.channels.push({ id: randomHex(16), name: act.name.replace(/\s+/g, '-'), kind: act.kind, topic: act.topic, category: act.category || (act.kind === 'voice' ? 'Voice' : 'Text'), position: conv.c.channels.length });
			} else if (act.type === 'deleteMessage') {
				const m = findMsg(conv, act.message);
				if (m) {
					m.removedByMods = true;
					emit({ type: 'messageUpserted', conv: a.conv, message: structuredClone(m) });
				}
			} else if (act.type === 'ban') {
				conv.c.members = conv.c.members.filter((m) => m.id !== act.member);
				conv.c.banned.push([act.member, act.reason]);
			} else if (act.type === 'rename') {
				conv.c.name = act.name;
			} else if (act.type === 'setRules') {
				conv.c.rules = act.rules;
			}
			conv.c.modLog.unshift({ op: randomHex(32), ts: Date.now(), actor: me, actorName: self.name, summary: act.type, viaProposal: null });
			emit({ type: 'convUpdated', conv: a.conv }, { type: 'convListChanged' });
		},
		propose: (a) => {
			const conv = get(a.conv);
			const p: Proposal = {
				id: randomHex(32),
				author: me,
				authorName: profile.displayName,
				summary: `${a.action.type}${a.action.name ? ' “' + a.action.name + '”' : ''}`,
				rationale: a.rationale,
				created: Date.now(),
				expires: Date.now() + a.expiresHours * 3600_000,
				enacted: false,
				expired: false,
				myVote: 'Yes',
				tally: { yes: 1, no: 0, abstain: 0, eligible: conv.c.members.length, passes: false },
				votes: [[me, profile.displayName, 'Yes']]
			};
			conv.c.proposals.unshift(p);
			emit({ type: 'convUpdated', conv: a.conv });
			return p.id;
		},
		vote: (a) => {
			const conv = get(a.conv);
			const p = conv.c.proposals.find((x) => x.id === a.proposal)!;
			const prev = p.myVote;
			const key = (v: VoteChoice) => (v === 'Yes' ? 'yes' : v === 'No' ? 'no' : 'abstain') as 'yes' | 'no' | 'abstain';
			if (prev) p.tally[key(prev)]--;
			p.tally[key(a.choice)]++;
			p.myVote = a.choice;
			p.tally.passes = p.tally.yes * 2 > p.tally.eligible;
			emit({ type: 'convUpdated', conv: a.conv });
		},
		enact: (a) => {
			const conv = get(a.conv);
			const p = conv.c.proposals.find((x) => x.id === a.proposal)!;
			if (!p.tally.passes) throw 'not allowed: proposal has not passed';
			p.enacted = true;
			emit({ type: 'convUpdated', conv: a.conv });
		},
		delegate: (a) => {
			const conv = get(a.conv);
			conv.c.members.find((m) => m.id === me)!.delegate = a.to;
			emit({ type: 'convUpdated', conv: a.conv });
		},
		set_nickname: () => undefined,
		start_dm: () => {
			throw 'demo mode: DMs need the desktop app and a relay';
		},
		accept_dm: () => undefined,
		decline_dm: () => undefined,
		call_key: () => ({ epoch: 42, key: btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))) }),
		call_signal: () => undefined,
		call_servers: () => ({ ice: [], sfu: [] }),
		sfu_labels: () => ({ mine: '00', labels: [] }),
		sfu_join: () => {
			throw new Error('no relay in the demo');
		}
	};

	return {
		demo: true,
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
			const self = conv.c.members.find((m) => m.id === me)!;
			const m = mkMsg(conv, meta.channel, self, meta.caption);
			m.attachments = [{ index: 0, name: meta.name, mime: meta.mime, size: bytes.length }];
			(m as any)._bytes = bytes;
			return structuredClone({ ...m, _bytes: undefined });
		},
		async attachment(conv, message) {
			const m = findMsg(get(conv), message) as any;
			const b = m?._bytes as Uint8Array | undefined;
			return b ? (b.slice().buffer as ArrayBuffer) : new ArrayBuffer(0);
		},
		async exportBackup() {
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
