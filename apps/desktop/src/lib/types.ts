// Mirrors umbra-core's api.rs (camelCase JSON).

export type Anonymity = 'standard' | 'high';

export type SlotKind = 'passphrase' | 'device' | 'hello' | 'fido2';

/** One enrolled way to unlock this profile on this machine. */
export interface UnlockMethod {
	id: number;
	kind: SlotKind;
	label: string;
	/** Unix seconds. */
	created: number;
	/** False for a security key that only works together with the passphrase. */
	standalone: boolean;
}

export interface UnlockInfo {
	methods: UnlockMethod[];
	/** Security key that must accompany the passphrase, if any. */
	requiredKey: number | null;
	/** Seconds until another unlock attempt is allowed. */
	retryAfter: number;
	helloAvailable: boolean;
	fido2Available: boolean;
}

export interface Settings {
	relays: string[];
	anonymity: Anonymity;
	socks5: string | null;
	p2pBootstrap: string[];
	linkedPersonas: boolean;
	iceServers: string[];
}

export type NotifyMode = 'off' | 'private' | 'full';
export type NotifyOn = 'mentions' | 'all';

/** Device-local preferences. */
export interface Prefs {
	/** Lock after this many idle minutes; 0 = never. */
	autoLockMinutes: number;
	lockWithSystem: boolean;
	notifications: NotifyMode;
	notifyOn: NotifyOn;
}

/** One device linked to this identity. */
export interface Device {
	id: string;
	name: string;
	created: number;
	/** The device you are using. */
	current: boolean;
	revoked: boolean;
}

export interface Profile {
	displayName: string;
	homeId: string;
	fingerprint: string;
	card: string;
	settings: Settings;
	prefs: Prefs;
}

export type ChannelKind = 'text' | 'voice' | 'announcement';

export interface Channel {
	id: string;
	name: string;
	kind: ChannelKind;
	topic: string;
	category: string;
	position: number;
}

export interface ConvSummary {
	id: string;
	name: string;
	isDm: boolean;
	status: 'active' | 'removed';
	myId: string;
	memberCount: number;
	channels: Channel[];
	/** Notifications are silenced for this conversation on this device. */
	muted: boolean;
}

export interface PendingJoin {
	id: string;
	nameHint: string;
	since: number;
}

export interface DmRequest {
	id: string;
	fromName: string;
	fingerprint: string;
	greeting: string;
	received: number;
}

export interface ConvList {
	convs: ConvSummary[];
	pending: PendingJoin[];
	dmRequests: DmRequest[];
}

export interface Member {
	id: string;
	name: string;
	roles: string[];
	color: number | null;
	timeoutUntil: number;
	fingerprint: string;
	delegate: string | null;
	joined: number;
}

export interface Role {
	id: string;
	name: string;
	color: number;
	perms: number;
	position: number;
}

export type VoteChoice = 'Yes' | 'No' | 'Abstain';

export interface Proposal {
	id: string;
	author: string;
	authorName: string;
	summary: string;
	rationale: string;
	created: number;
	expires: number;
	enacted: boolean;
	expired: boolean;
	myVote: VoteChoice | null;
	tally: { yes: number; no: number; abstain: number; eligible: number; passes: boolean };
	votes: [string, string, VoteChoice][];
}

export interface ModLog {
	op: string;
	ts: number;
	actor: string;
	actorName: string;
	summary: string;
	viaProposal: string | null;
}

export interface InviteInfo {
	id: string;
	uses: number;
	maxUses: number;
	expires: number;
	mine: boolean;
	link: string | null;
}

export type GovModel =
	| { type: 'founderLed' }
	| { type: 'council'; threshold: number }
	| { type: 'democracy'; quorum: number; pass: number }
	| { type: 'liquid'; quorum: number; pass: number };

export interface Community {
	id: string;
	name: string;
	isDm: boolean;
	status: 'active' | 'removed';
	myId: string;
	myPerms: number;
	model: { type: GovModel['type']; threshold: number | null; quorum: number | null; pass: number | null };
	rules: string;
	members: Member[];
	roles: Role[];
	channels: Channel[];
	proposals: Proposal[];
	modLog: ModLog[];
	invites: InviteInfo[];
	banned: [string, string][];
	relays: string[];
	epoch: number;
	ledgerOps: number;
	founder: string;
	blocklists: string[];
	/** Hashes this device loaded from the community's shared blocklists. */
	blockedHashes: number;
}

export interface Attachment {
	index: number;
	name: string;
	mime: string;
	size: number;
}

export interface Reaction {
	emoji: string;
	count: number;
	mine: boolean;
}

export interface Message {
	id: string;
	channel: string;
	author: string;
	authorName: string;
	authorColor: number | null;
	ts: number;
	lamport: number;
	text: string;
	html: string;
	replyTo: string | null;
	attachments: Attachment[];
	edited: number | null;
	reactions: Reaction[];
	removedByMods: boolean;
	retracted: boolean;
	mine: boolean;
	/** Someone else's message that mentions or replies to the local user. */
	mentionsMe: boolean;
}

export type CallSignal =
	| { type: 'join'; video: boolean }
	| { type: 'leave' }
	| { type: 'offer'; sdp: string }
	| { type: 'answer'; sdp: string }
	| { type: 'ice'; candidate: string }
	| { type: 'state'; muted: boolean; video: boolean; screen: boolean }
	| { type: 'heartbeat' }
	| { type: 'sfu'; relay: string; secret: string };

export type CoreEvent =
	| { type: 'messageUpserted'; conv: string; message: Message }
	| { type: 'convUpdated'; conv: string }
	| { type: 'convListChanged' }
	| { type: 'typing'; conv: string; channel: string; member: string; name: string }
	| { type: 'call'; conv: string; channel: string; callId: string; from: string; fromName: string; signal: CallSignal }
	| { type: 'epochChanged'; conv: string; epoch: number }
	| { type: 'relayStatus'; url: string; connected: boolean; error: string | null }
	| { type: 'peers'; count: number }
	| ({ type: 'dmRequest' } & DmRequest)
	| { type: 'notice'; level: 'info' | 'warn' | 'error'; text: string }
	| { type: 'devicesChanged' }
	| { type: 'profileChanged' }
	| { type: 'linkRequest'; name: string; digits: string }
	| { type: 'linkEnded'; reason: 'linked' | 'expired' }
	| { type: 'readElsewhere'; conv: string; channel: string }
	| { type: 'historySynced'; conv: string };

export interface Status {
	relays: [string, boolean][];
	peers: number;
	anonymity: Anonymity;
}

export interface CallServers {
	ice: { urls: string[]; username?: string; credential?: string }[];
	sfu: string[];
}

export interface CallKey {
	epoch: number;
	key: string;
}

export type ActionInput =
	| { type: 'createChannel'; name: string; kind: ChannelKind; topic: string; category: string }
	| { type: 'editChannel'; id: string; name: string; topic: string; category: string }
	| { type: 'deleteChannel'; id: string }
	| { type: 'createRole'; name: string; color: number; perms: number }
	| { type: 'editRole'; id: string; name: string; color: number; perms: number }
	| { type: 'deleteRole'; id: string }
	| { type: 'assignRole'; member: string; role: string }
	| { type: 'unassignRole'; member: string; role: string }
	| { type: 'kick'; member: string; reason: string }
	| { type: 'ban'; member: string; reason: string }
	| { type: 'unban'; member: string }
	| { type: 'timeout'; member: string; minutes: number; reason: string }
	| { type: 'deleteMessage'; channel: string; message: string; reason: string }
	| { type: 'restoreMessage'; channel: string; message: string }
	| { type: 'setGovernance'; model: GovModel }
	| { type: 'setRelays'; relays: string[] }
	| { type: 'setBlocklists'; lists: string[] }
	| { type: 'setRules'; rules: string }
	| { type: 'rename'; name: string };

/** Permission bits (umbra-ledger `Perms`). */
export const P = {
	SEND_MESSAGES: 1 << 0,
	INVITE: 1 << 1,
	MANAGE_CHANNELS: 1 << 2,
	MANAGE_ROLES: 1 << 3,
	KICK: 1 << 4,
	BAN: 1 << 5,
	TIMEOUT: 1 << 6,
	DELETE_MESSAGES: 1 << 7,
	PROPOSE: 1 << 8,
	VOTE: 1 << 9,
	MANAGE_COMMUNITY: 1 << 10,
	CONNECT_VOICE: 1 << 11,
	ATTACH_FILES: 1 << 12,
	COUNCIL: 1 << 20,
	ADMIN: 2 ** 62
} as const;

export const PERM_LABELS: [keyof typeof P, string][] = [
	['SEND_MESSAGES', 'Send messages'],
	['ATTACH_FILES', 'Attach files'],
	['CONNECT_VOICE', 'Join voice'],
	['INVITE', 'Create invites'],
	['PROPOSE', 'Create proposals'],
	['VOTE', 'Vote'],
	['MANAGE_CHANNELS', 'Manage channels'],
	['DELETE_MESSAGES', 'Remove messages'],
	['TIMEOUT', 'Time out members'],
	['KICK', 'Kick members'],
	['BAN', 'Ban members'],
	['MANAGE_ROLES', 'Manage roles'],
	['MANAGE_COMMUNITY', 'Manage community'],
	['COUNCIL', 'Council seat'],
	['ADMIN', 'Administrator']
];

/** JS bitwise ops are 32-bit; ADMIN is bit 62, so test with arithmetic. */
export function hasPerm(perms: number, bit: number): boolean {
	if (Math.floor(perms / P.ADMIN) % 2 === 1) return true;
	return Math.floor(perms / bit) % 2 === 1;
}

export function togglePerm(perms: number, bit: number, on: boolean): number {
	const has = Math.floor(perms / bit) % 2 === 1;
	if (has === on) return perms;
	return on ? perms + bit : perms - bit;
}

/** Mirrors `Action::required_perm` in umbra-ledger. */
export function requiredPerm(a: ActionInput): number {
	switch (a.type) {
		case 'createChannel':
		case 'editChannel':
		case 'deleteChannel':
			return P.MANAGE_CHANNELS;
		case 'createRole':
		case 'editRole':
		case 'deleteRole':
		case 'assignRole':
		case 'unassignRole':
			return P.MANAGE_ROLES;
		case 'kick':
			return P.KICK;
		case 'ban':
		case 'unban':
			return P.BAN;
		case 'timeout':
			return P.TIMEOUT;
		case 'deleteMessage':
		case 'restoreMessage':
			return P.DELETE_MESSAGES;
		default:
			return P.MANAGE_COMMUNITY;
	}
}

/** Mirrors `Action::impact`: low-impact actions never need a vote. */
export function isLowImpact(a: ActionInput): boolean {
	return ['createChannel', 'editChannel', 'kick', 'timeout', 'deleteMessage', 'restoreMessage'].includes(a.type);
}

/** Mirrors `State::may_act_directly`. */
export function mayActDirectly(c: Community, a: ActionInput): boolean {
	if (!hasPerm(c.myPerms, requiredPerm(a))) return false;
	if (c.model.type === 'founderLed' || isLowImpact(a)) return true;
	return c.model.type === 'council' && (c.model.threshold ?? 2) <= 1 && hasPerm(c.myPerms, P.COUNCIL);
}

export function modelLabel(m: Community['model']): string {
	switch (m.type) {
		case 'founderLed':
			return 'Founder-led';
		case 'council':
			return `Council (${m.threshold} approvals)`;
		case 'democracy':
			return `Direct democracy (${m.quorum}% quorum, ${m.pass}% to pass)`;
		case 'liquid':
			return `Liquid democracy (${m.quorum}% quorum, ${m.pass}% to pass)`;
	}
}
