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

/**
 * How connections to relays leave this device: through other members
 * (`hops`), through Tor (`tor`), or through Tor and then members (`both`).
 */
/** 'gateway' is the web edition's: every relay through the site's server. In
 * the web edition, 'tor' means the page is open in Tor Browser. */
export type NetRoute = 'hops' | 'tor' | 'both' | 'gateway';

export interface Settings {
	relays: string[];
	anonymity: Anonymity;
	/** Your own Tor (SOCKS5) proxy, used in place of the built-in Tor. */
	socks5: string | null;
	/** Always set by the engine; older profiles get one worked out for them. */
	route: NetRoute | null;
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
	/** Show "Copy ID" in menus. */
	devMode: boolean;
	/** Private notes about members, keyed `conv:member`. */
	notes: Record<string, string>;
	/** Members hidden on this device, as `conv:member`. */
	blocked: string[];
	/** Per community (`conv`) or channel (`conv:channel`). */
	notify: Record<string, NotifyLevel>;
	/** Muted until (ms), per community or channel. */
	muteUntil: Record<string, number>;
	/** Members' devices each relay connection passes through, 0 to 10. 0 = direct. */
	hops: number;
	callHops: number;
	/** Carry other members' connections on this device. */
	relayForOthers: boolean;
	nodePort: number;
	/** Use other communities' emojis in DMs (their pictures go to the DM). */
	shareEmojisInDms: boolean;
	/** Web edition: allow calls while relay traffic is hidden (call media
	 * then goes straight to the call's relay, which sees this device's address). */
	directCalls: boolean;
	/** Most disk space cached attachments may take, in MiB. */
	fileCacheMb: number;
	/** Ask GitHub for new versions every few hours, download them in the
	 * background and install them at restart. Off by default: with it off,
	 * only "Check for updates" contacts GitHub. */
	autoUpdateChecks: boolean;
}

export type NotifyLevel = 'all' | 'mentions' | 'none';
/** "Until I turn it back on". */
export const FOREVER = 8_000_000_000_000_000;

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

export interface Overwrite {
	kind: 'role' | 'member';
	id: string;
	allow: number;
	deny: number;
}

export interface Channel {
	id: string;
	name: string;
	kind: ChannelKind;
	topic: string;
	/** Category id, or null when uncategorized. */
	category: string | null;
	categoryName: string;
	position: number;
	/** Uses its category's permissions. */
	synced: boolean;
	/** Only some members can see it; it has its own key group. */
	private: boolean;
	/** Seconds between messages per member; 0 = off. */
	slowmode: number;
	pins: string[];
	/** The overwrites in effect (the category's while synced). */
	overwrites: Overwrite[];
	/** What you may do in this channel. */
	myPerms: number;
	/** This device holds the private channel's keys (always true for public channels). */
	keys: boolean;
}

export interface Category {
	id: string;
	name: string;
	position: number;
	overwrites: Overwrite[];
}

export interface ConvSummary {
	id: string;
	name: string;
	isDm: boolean;
	status: 'active' | 'removed';
	myId: string;
	memberCount: number;
	/** For a DM: friends, a request you sent, or one they sent. */
	friend: FriendState | null;
	/** For a DM: the other person's member id, once they have joined. */
	peer: string | null;
	channels: Channel[];
	/** Notifications are silenced for this conversation on this device. */
	muted: boolean;
	/** Community icon as a data: URL. */
	icon: string | null;
}

export interface PendingJoin {
	id: string;
	nameHint: string;
	since: number;
	/** The community still counts this identity in and its seat was in use
	 * lately: the join is asked again at this time (ms). 0: not waiting. */
	waitUntil: number;
}

export type FriendState = 'friends' | 'outgoing' | 'incoming';

export interface DmRequest {
	id: string;
	/** The sender's identity, as used in the block list. */
	fromId: string;
	fromName: string;
	fingerprint: string;
	greeting: string;
	received: number;
	/** A friend request rather than a message request. */
	friend: boolean;
	/** The community it came through, if any. */
	via: string | null;
}

export interface ConvList {
	convs: ConvSummary[];
	pending: PendingJoin[];
	dmRequests: DmRequest[];
}

export interface Member {
	id: string;
	/** Nickname if set, else display name. */
	name: string;
	displayName: string;
	nick: string | null;
	/** Role ids, highest first. */
	roles: string[];
	color: number | null;
	/** Highest hoisted role: groups the member list. */
	hoist: string | null;
	icon: string;
	owner: boolean;
	timeoutUntil: number;
	fingerprint: string;
	joined: number;
	/** Joined again right after leaving (ms): often a new device, possibly
	 * someone else holding this identity. */
	rejoined: number | null;
	/** On probation (protocol 5): sees only the welcome channel. */
	probation: boolean;
	/** Who vouched for them while on probation. */
	vouches: string[];
	/** Who let them in. */
	admittedBy: string | null;
}

export interface Role {
	id: string;
	name: string;
	color: number;
	perms: number;
	position: number;
	hoist: boolean;
	mentionable: boolean;
	icon: string;
	members: number;
}

export interface ModLog {
	op: string;
	ts: number;
	actor: string;
	actorName: string;
	kind: string;
	summary: string;
}

export interface InviteInfo {
	id: string;
	uses: number;
	maxUses: number;
	expires: number;
	mine: boolean;
	link: string | null;
	/** Waiting for co-signatures before it works. */
	waiting: boolean;
}

/** A community's security settings (protocol 5). */
export interface Security {
	/** Co-signatures needed besides the author's; 0 is off. */
	cosign: number;
	/** Bits: see `COSIGN_SCOPE`. */
	scope: number;
	/** Permission bits whose holders co-sign. */
	signers: number;
	fallback: 'none' | 'too_few' | 'no_answer';
	vouches: number;
	grantDays: number;
	councilDays: number;
	/** Channel id members on probation see. */
	welcome: string | null;
}

export const COSIGN_SCOPE = { INVITES: 1, ROLES: 2, BANS: 4, RELAYS: 8, POLICY: 16 } as const;

/** A co-sign request: one sent to you (`from` set) or one of yours. */
export interface CosignRequest {
	req: string;
	from: string;
	/** What is asked, in words. */
	what: string;
	signed: number;
	declined: number;
	asked: number;
	at: number;
}

/** The recovery council (protocol 5). */
export interface Council {
	members: string[];
	k: number;
	/** Time of the council's latest check-in. */
	lastAnchor: number;
	/** Time of the owner's latest op. */
	ownerSeen: number;
}

export interface Community {
	id: string;
	name: string;
	isDm: boolean;
	status: 'active' | 'removed';
	myId: string;
	/** Community-wide permissions of the local member. */
	myPerms: number;
	/** Your highest role position (OWNER_RANK for the owner). */
	myRank: number;
	rules: string;
	icon: string | null;
	/** Custom emojis (images come from `emoji_images`). */
	emojis: CustomEmoji[];
	/** Members may use them in other communities and DMs. */
	emojisShared: boolean;
	members: Member[];
	/** Highest first. */
	roles: Role[];
	categories: Category[];
	/** Only channels you can see, in display order. */
	channels: Channel[];
	modLog: ModLog[];
	invites: InviteInfo[];
	banned: [string, string][];
	relays: string[];
	epoch: number;
	ledgerOps: number;
	owner: string;
	blocklists: string[];
	/** Hashes this device loaded from the community's shared blocklists. */
	blockedHashes: number;
	/** 0 until the owner upgrades the community, then 4 or later. */
	proto: number;
	policy: Policy;
	/** Protocol 5 only. */
	security: Security | null;
	council: Council | null;
	/** Co-sign requests sent to you. */
	cosignRequests: CosignRequest[];
	/** Co-sign requests you sent, still waiting. */
	cosignAsking: CosignRequest[];
	/** The channel members on probation see. */
	welcome: string | null;
	/** This device started a new community to replace this one. */
	replacedBy: string | null;
}

/** Where automatic updates stand. */
export interface UpdateStatus {
	state: 'unconfigured' | 'locked' | 'idle' | 'checking' | 'downloading' | 'ready' | 'current' | 'error';
	current: string;
	available: string | null;
	notes: string | null;
	progress: number | null;
	checkedAt: number | null;
	error: string | null;
	route: 'proxy' | 'direct' | null;
}

/** Disk use of this profile. */
export interface Storage {
	totalBytes: number;
	freeBytes: number;
	mlsBytes: number;
	fileBytes: number;
	fileCacheMb: number;
	/** Largest first. */
	convs: {
		conv: string;
		name: string;
		isDm: boolean;
		gone: boolean;
		messages: number;
		messageBytes: number;
		ledgerOps: number;
		ledgerBytes: number;
		fileBytes: number;
		otherBytes: number;
		totalBytes: number;
	}[];
}

export interface RelayCaps {
	url: string;
	reachable: boolean;
	files: boolean;
	sfu: boolean;
	turn: boolean;
	ttlDays: number;
	maxBlobKb: number;
}

export interface Warning {
	level: 'info' | 'warn' | 'danger';
	text: string;
}

/** What a community costs on every member's device and on this one. */
export interface Footprint {
	members: number;
	devices: number;
	tier: string;
	upgraded: boolean;
	treeBytes: number;
	ledgerOps: number;
	ledgerBytes: number;
	joinBytes: number;
	messages: number;
	messageBytes: number;
	fileBytes: number;
	monthMessages: number;
	monthBytes: number;
	yearBytes: number;
	retentionDays: number;
	relays: RelayCaps[];
	warnings: Warning[];
}

/** What an invite link leads to. All but the relay checks is the inviter's word. */
export interface InvitePreview {
	community: string;
	name: string;
	alreadyMember: boolean;
	members: number | null;
	retentionDays: number | null;
	attachments: boolean | null;
	upgraded: boolean | null;
	syncBytes: number;
	relays: RelayCaps[];
	warnings: Warning[];
}

/** What a community keeps and which features it uses. */
export interface Policy {
	/** Days messages are kept; 0 = for good. */
	retentionDays: number;
	/** Channels with their own retention: channel id to days (0 = for good). */
	channelRetention: Record<string, number>;
	attachments: boolean;
	/** MiB; 0 = the app's own limit. */
	maxAttachmentMb: number;
	reactions: boolean;
	edits: boolean;
	pins: boolean;
	nicknames: boolean;
	emojis: boolean;
	icon: boolean;
	privateChannels: boolean;
	backfill: boolean;
	historyForNewMembers: boolean;
}

export const DEFAULT_POLICY: Policy = {
	retentionDays: 0,
	channelRetention: {},
	attachments: true,
	maxAttachmentMb: 0,
	reactions: true,
	edits: true,
	pins: true,
	nicknames: true,
	emojis: true,
	icon: true,
	privateChannels: true,
	backfill: true,
	historyForNewMembers: false
};

/** Retention choices offered in settings: days and label. */
export const RETENTION: [number, string][] = [
	[0, 'Keep for good'],
	[1, '1 day'],
	[7, '7 days'],
	[30, '30 days'],
	[90, '90 days'],
	[180, '6 months'],
	[365, '1 year']
];

export interface CustomEmoji {
	id: string;
	name: string;
	animated: boolean;
	/** Member who added it. */
	by: string;
}

/** One community's emojis, for the picker. */
export interface EmojiPack {
	conv: string;
	name: string;
	icon: string | null;
	/** Members may use these outside the community. */
	shared: boolean;
	emojis: CustomEmoji[];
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
	/** The author is blocked on this device: collapse it, never notify. */
	blocked: boolean;
	mentionsMe: boolean;
	pinned: boolean;
}

export type CallSignal =
	| { type: 'join'; video: boolean }
	| { type: 'leave' }
	| { type: 'offer'; sdp: string }
	| { type: 'answer'; sdp: string }
	| { type: 'ice'; candidate: string }
	| { type: 'state'; muted: boolean; video: boolean; screen: boolean }
	| { type: 'heartbeat' }
	| { type: 'sfu'; relay: string; secret: string }
	/** A moderator moved you to channel `to`, or disconnected you (null). */
	| { type: 'move'; to: string | null };

export type CoreEvent =
	| { type: 'messageUpserted'; conv: string; message: Message }
	| { type: 'convUpdated'; conv: string }
	| { type: 'convListChanged' }
	| { type: 'typing'; conv: string; channel: string; member: string; name: string; ts: number }
	| { type: 'call'; conv: string; channel: string; callId: string; from: string; fromName: string; signal: CallSignal }
	| { type: 'epochChanged'; conv: string; epoch: number }
	| { type: 'relayStatus'; url: string; connected: boolean; error: string | null }
	| { type: 'peers'; count: number }
	| ({ type: 'dmRequest' } & DmRequest)
	| { type: 'notice'; level: 'info' | 'warn' | 'error'; text: string }
	| { type: 'networkCut'; reason: string }
	| { type: 'devicesChanged' }
	| { type: 'profileChanged' }
	| { type: 'linkRequest'; name: string; digits: string }
	| { type: 'linkEnded'; reason: 'linked' | 'expired' }
	| { type: 'readElsewhere'; conv: string; channel: string }
	| { type: 'historySynced'; conv: string }
	/** Images arrived for these custom emojis. */
	| { type: 'emojis'; ids: string[] };

export interface Status {
	relays: [string, boolean][];
	peers: number;
	anonymity: Anonymity;
	/** How relay traffic leaves this device. `torHops`: Tor, then hops. `proxy`: your own Tor proxy. */
	path: 'direct' | 'proxy' | 'hops' | 'tor' | 'torHops' | 'gateway' | 'torBrowser' | 'blocked';
	route: NetRoute;
	hops: HopStatus | null;
	/** The built-in Tor, while this profile uses it. */
	tor: TorStatus | null;
}

export interface TorStatus {
	/** Tor has been asked to connect (it starts at first use). */
	started: boolean;
	/** Bootstrapping, 0 to 100. */
	progress: number;
	ready: boolean;
	problem: string | null;
	/** Relay traffic uses your own proxy; this Tor only reaches onion relays. */
	customProxy: boolean;
}

/** The route a profile uses, worked out the way the engine does for older profiles. */
export function routeOf(s: Pick<Settings, 'route' | 'socks5'>): NetRoute {
	return s.route ?? (s.socks5?.trim() ? 'tor' : 'hops');
}

export interface HopStatus {
	hops: number;
	/** Other members relaying right now. */
	nodes: number;
	circuits: number;
	relaying: boolean;
	listedAs: string | null;
	/** Why no relay lists this device's node. */
	listingProblem: string | null;
	/** What the router said about forwarding the node's port. */
	upnp: string | null;
	carried: number;
	problem: string | null;
}

export interface CallServers {
	ice: { urls: string[]; username?: string; credential?: string }[];
	sfu: string[];
	/** Call media goes through hops: `ice` holds local tunnels, and no other server may be used. */
	hops: boolean;
}

export interface CallKey {
	epoch: number;
	key: string;
}

export type ActionInput =
	| { type: 'createChannel'; name: string; kind: ChannelKind; topic: string; category: string | null }
	| { type: 'editChannel'; id: string; name: string; topic: string }
	| { type: 'deleteChannel'; id: string }
	| { type: 'moveChannel'; id: string; category: string | null; position: number; sync: boolean }
	| { type: 'setSlowmode'; channel: string; secs: number }
	| { type: 'createCategory'; name: string }
	| { type: 'editCategory'; id: string; name: string }
	| { type: 'deleteCategory'; id: string }
	| { type: 'reorderCategories'; order: string[] }
	| {
			type: 'setOverwrite';
			scope: 'channel' | 'category';
			scopeId: string;
			target: 'role' | 'member';
			targetId: string;
			allow: number;
			deny: number;
	  }
	| { type: 'clearOverwrite'; scope: 'channel' | 'category'; scopeId: string; target: 'role' | 'member'; targetId: string }
	| { type: 'createRole'; name: string; color: number; perms: number }
	| { type: 'editRole'; id: string; name: string; color: number; perms: number }
	| { type: 'setRoleStyle'; id: string; hoist: boolean; mentionable: boolean; icon: string }
	/** Roles bottom to top. */
	| { type: 'reorderRoles'; order: string[] }
	| { type: 'deleteRole'; id: string }
	| { type: 'assignRole'; member: string; role: string }
	| { type: 'unassignRole'; member: string; role: string }
	| { type: 'setNickname'; member: string; nick: string }
	| { type: 'transferOwnership'; to: string }
	| { type: 'kick'; member: string; reason: string }
	| { type: 'ban'; member: string; reason: string }
	| { type: 'unban'; member: string }
	/** 0 seconds lifts a timeout. */
	| { type: 'timeout'; member: string; seconds: number; reason: string }
	| { type: 'deleteMessage'; channel: string; message: string; reason: string }
	| { type: 'restoreMessage'; channel: string; message: string }
	| { type: 'pin'; channel: string; message: string }
	| { type: 'unpin'; channel: string; message: string }
	| { type: 'setRelays'; relays: string[] }
	| { type: 'setBlocklists'; lists: string[] }
	| { type: 'setRules'; rules: string }
	| { type: 'rename'; name: string }
	/** Base64 image; empty removes it. */
	| { type: 'setIcon'; icon: string }
	/** Base64 PNG, GIF or WebP. */
	| { type: 'addEmoji'; name: string; image: string; animated: boolean }
	| { type: 'renameEmoji'; id: string; name: string }
	| { type: 'deleteEmoji'; id: string }
	| { type: 'setEmojiSharing'; allow: boolean }
	| { type: 'setStoragePolicy'; policy: Policy }
	| { type: 'vouch'; member: string }
	| { type: 'endProbation'; member: string }
	/** Removes everyone `root` let in since `since` (ms; 0 for all). */
	| { type: 'removeLineage'; root: string; since: number }
	| { type: 'setSecurity'; security: Security };

/** Permission bits (umbra-ledger `Perms`). */
export const P = {
	SEND_MESSAGES: 1 << 0,
	INVITE: 1 << 1,
	MANAGE_CHANNELS: 1 << 2,
	MANAGE_ROLES: 1 << 3,
	KICK: 1 << 4,
	BAN: 1 << 5,
	TIMEOUT: 1 << 6,
	MANAGE_MESSAGES: 1 << 7,
	MANAGE_COMMUNITY: 1 << 10,
	CONNECT_VOICE: 1 << 11,
	ATTACH_FILES: 1 << 12,
	VIEW_CHANNEL: 1 << 13,
	READ_HISTORY: 1 << 14,
	MENTION_EVERYONE: 1 << 15,
	CHANGE_NICKNAME: 1 << 16,
	MANAGE_NICKNAMES: 1 << 17,
	ADD_REACTIONS: 1 << 18,
	SPEAK: 1 << 19,
	VIDEO: 1 << 21,
	MUTE_MEMBERS: 1 << 22,
	MOVE_MEMBERS: 1 << 23,
	VIEW_AUDIT_LOG: 1 << 24,
	MANAGE_EMOJIS: 1 << 25,
	ADMIN: 2 ** 62
} as const;

export type PermKey = keyof typeof P;

/** Permission groups as shown in role and channel settings. */
export const PERM_GROUPS: { title: string; perms: [PermKey, string, string][] }[] = [
	{
		title: 'General',
		perms: [
			['VIEW_CHANNEL', 'View channels', 'See channels and receive their messages.'],
			['MANAGE_CHANNELS', 'Manage channels', 'Create, edit, move and delete channels and categories, and change their permissions.'],
			['MANAGE_ROLES', 'Manage roles', 'Create and edit roles below their own highest role, and give them to members.'],
			['MANAGE_COMMUNITY', 'Manage community', 'Change the name, icon, rules, relays and blocklists, and revoke any invite.'],
			['MANAGE_EMOJIS', 'Manage emoji', 'Add, rename and delete the community’s custom emojis.'],
			['VIEW_AUDIT_LOG', 'View audit log', 'See who changed what.']
		]
	},
	{
		title: 'Membership',
		perms: [
			['INVITE', 'Create invites', 'Invite people, and admit those who join with an invite.'],
			['CHANGE_NICKNAME', 'Change nickname', 'Change their own nickname in this community.'],
			['MANAGE_NICKNAMES', 'Manage nicknames', 'Change the nicknames of other members.'],
			['KICK', 'Kick members', 'Remove members; they can rejoin with a new invite.'],
			['BAN', 'Ban members', 'Remove members for good, and lift bans.'],
			['TIMEOUT', 'Time out members', 'Stop members from posting, reacting and talking for a while.']
		]
	},
	{
		title: 'Text',
		perms: [
			['SEND_MESSAGES', 'Send messages', 'Post in text channels.'],
			['ATTACH_FILES', 'Attach files', 'Upload files and images.'],
			['ADD_REACTIONS', 'Add reactions', 'React to messages.'],
			['MENTION_EVERYONE', 'Mention @everyone and all roles', 'Notify everyone, or roles that are not mentionable.'],
			['MANAGE_MESSAGES', 'Manage messages', 'Remove messages by others, and pin messages.'],
			['READ_HISTORY', 'Read message history', 'Load earlier messages.']
		]
	},
	{
		title: 'Voice',
		perms: [
			['CONNECT_VOICE', 'Connect', 'Join voice channels.'],
			['SPEAK', 'Speak', 'Talk in voice channels.'],
			['VIDEO', 'Video', 'Share camera and screen.'],
			['MUTE_MEMBERS', 'Mute members', 'Mute others in calls.'],
			['MOVE_MEMBERS', 'Move members', 'Disconnect others from calls.']
		]
	},
	{
		title: 'Advanced',
		perms: [
			[
				'ADMIN',
				'Administrator',
				'Every permission, and channel permissions do not apply. Still cannot act on higher roles or the owner.'
			]
		]
	}
];

/** Permissions a channel or category overwrite may set. */
export const CHANNEL_PERMS: PermKey[] = [
	'VIEW_CHANNEL',
	'MANAGE_CHANNELS',
	'INVITE',
	'SEND_MESSAGES',
	'ATTACH_FILES',
	'ADD_REACTIONS',
	'MENTION_EVERYONE',
	'MANAGE_MESSAGES',
	'READ_HISTORY',
	'CONNECT_VOICE',
	'SPEAK',
	'VIDEO',
	'MUTE_MEMBERS',
	'MOVE_MEMBERS'
];

/** The label and description of a permission. */
export function permInfo(k: PermKey): [string, string] {
	for (const g of PERM_GROUPS) {
		const f = g.perms.find((p) => p[0] === k);
		if (f) return [f[1], f[2]];
	}
	return [k, ''];
}

/** The owner's rank. */
export const OWNER_RANK = 4294967295;

/** JS bitwise ops are 32-bit; ADMIN is bit 62, so test with arithmetic. */
export function hasPerm(perms: number, bit: number): boolean {
	if (Math.floor(perms / P.ADMIN) % 2 === 1) return true;
	return Math.floor(perms / bit) % 2 === 1;
}

/** Like hasPerm, without the Administrator shortcut. */
export function hasBit(perms: number, bit: number): boolean {
	return Math.floor(perms / bit) % 2 === 1;
}

export function togglePerm(perms: number, bit: number, on: boolean): number {
	if (hasBit(perms, bit) === on) return perms;
	return on ? perms + bit : perms - bit;
}

/** Mirrors `Action::required_perm` in umbra-ledger. */
export function requiredPerm(a: ActionInput): number {
	switch (a.type) {
		case 'createRole':
		case 'editRole':
		case 'deleteRole':
		case 'assignRole':
		case 'unassignRole':
		case 'reorderRoles':
		case 'setRoleStyle':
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
		case 'pin':
		case 'unpin':
			return P.MANAGE_MESSAGES;
		case 'setNickname':
			return P.MANAGE_NICKNAMES;
		case 'setRelays':
		case 'setBlocklists':
		case 'setRules':
		case 'rename':
		case 'setIcon':
		case 'transferOwnership':
		case 'setEmojiSharing':
		case 'setStoragePolicy':
			return P.MANAGE_COMMUNITY;
		case 'addEmoji':
		case 'renameEmoji':
		case 'deleteEmoji':
			return P.MANAGE_EMOJIS;
		default:
			return P.MANAGE_CHANNELS;
	}
}

// ---- bundled relay (Settings → Relay) ----------------------------------------

export type RelayScope = 'computer' | 'lan' | 'internet' | 'onion';

export interface RelayHostConfig {
	autostart: boolean;
	scope: RelayScope;
	port: number;
	name: string;
	ttlDays: number;
	/** Storage cap in MB; 0 = none. */
	maxMb: number;
	/** Carry attachments. */
	files: boolean;
	powBits: number;
	policyUrl: string;
	turn: boolean;
	turnPort: number;
	turnMinPort: number;
	turnMaxPort: number;
	sfu: boolean;
	sfuPort: number;
	publicHost: string;
	upnp: boolean;
	keepRunning: boolean;
}

export interface RelayStats {
	blobs: number;
	bytes: number;
	maxBytes: number;
	wsClients: number;
	posts: number;
	fetches: number;
	rejectedPow: number;
	takedowns: number;
	expired: number;
	evicted: number;
	turnCredentials: number;
	sfuJoins: number;
	sfuClients: number;
	turnPort: number | null;
	sfuAddr: string | null;
}

export interface RelayHostStatus {
	running: boolean;
	busy: boolean;
	config: RelayHostConfig;
	error: string | null;
	started: number | null;
	url: string | null;
	localUrl: string;
	lanIp: string | null;
	publicIp: string | null;
	upnp: string | null;
	stats: RelayStats | null;
	log: { ts: number; level: 'info' | 'error'; text: string }[];
	/** The onion service, when the relay is offered over Tor. */
	onion: RelayOnionStatus | null;
}

export interface RelayOnionStatus {
	/** `….onion`, known after the first start. */
	address: string | null;
	state: 'off' | 'starting' | 'running' | 'degraded' | 'down';
	/** Tor's bootstrap progress, 0 to 100. */
	torProgress: number;
	problem: string | null;
}
