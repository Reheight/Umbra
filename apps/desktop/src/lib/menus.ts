// Right-click menus for messages, members, channels, categories and
// communities. Built when the menu opens, so permissions are current.

import { app } from './state.svelte';
import { P, FOREVER, hasPerm, type Category, type Channel, type ConvSummary, type Message, type NotifyLevel } from './types';
import { quickReactions, useEmoji } from './emoji';
import { emojis, shownText } from './cemoji.svelte';
import { copy } from './util';
import type { MenuEntry, MenuItem } from './menu.svelte';
import { call } from './call.svelte';

const EVERYONE = '00'.repeat(16);

function copied(text: string, what: string) {
	copy(text).then((ok) => app.toast(ok ? 'info' : 'error', ok ? `${what} copied` : 'Could not copy'));
}

/** Right-click on a custom emoji. */
export function emojiMenu(id: string, name: string): MenuEntry[] {
	const c = app.community;
	const own = c?.emojis.find((e) => e.id === id);
	const pack = emojis.packs.find((p) => p.emojis.some((e) => e.id === id));
	return [
		{ label: pack ? `From ${pack.name}` : 'From a community you are not in', icon: 'smile', disabled: true },
		'-',
		{ label: 'Copy name', icon: 'copy', run: () => copied(`:${own?.name ?? name}:`, 'Name') },
		!!own &&
			!!c &&
			hasPerm(c.myPerms, P.MANAGE_EMOJIS) && {
				label: 'Delete emoji',
				icon: 'trash',
				danger: true,
				run: (e) => {
					const run = () => void app.act({ type: 'deleteEmoji', id }, `Deleted :${own.name}:`);
					if (e.shiftKey) run();
					else app.confirm(`Delete :${own.name}:?`, 'It disappears from the community. Messages that used it show its name instead.', run);
				}
			}
	];
}

function devId(id: string): MenuEntry {
	return app.prefs?.devMode ? { label: 'Copy ID', icon: 'fingerprint', run: () => copied(id, 'ID') } : null;
}

const MUTES: [string, number][] = [
	['For 15 minutes', 15 * 60_000],
	['For 1 hour', 3_600_000],
	['For 8 hours', 8 * 3_600_000],
	['For 24 hours', 24 * 3_600_000],
	['Until I turn it back on', FOREVER]
];

/** Mute ▸ or Unmute for a community (`conv`) or channel (`conv:channel`). */
function muteItem(target: string, muted: boolean, what: string): MenuItem {
	if (muted)
		return {
			label: `Unmute ${what}`,
			icon: 'bell',
			run: () => app.muteFor(target, null)
		};
	return {
		label: `Mute ${what}`,
		icon: 'belloff',
		items: MUTES.map(([label, ms]) => ({ label, run: () => app.muteFor(target, ms) }))
	};
}

function notifyItem(target: string, current: NotifyLevel | null, inherit: string): MenuItem {
	const opt = (label: string, level: NotifyLevel | null): MenuItem => ({
		label,
		checked: current === level,
		run: () => app.setNotify(target, level)
	});
	return {
		label: 'Notification settings',
		icon: 'bell',
		items: [opt(inherit, null), '-', opt('All messages', 'all'), opt('Only @mentions', 'mentions'), opt('Nothing', 'none')]
	};
}

// ---- messages ------------------------------------------------------------------

export function messageMenu(m: Message, actions: { edit: () => void; react: (e: string) => void; more: () => void }): MenuEntry[] {
	const ch = app.channel;
	const perms = ch?.myPerms ?? app.community?.myPerms ?? 0;
	const dm = app.conv?.isDm ?? false;
	const mod = !dm && hasPerm(perms, P.MANAGE_MESSAGES);
	const gone = m.retracted || (m.removedByMods && !mod);
	const canReact = dm || hasPerm(perms, P.ADD_REACTIONS);
	const sel = window.getSelection()?.toString() ?? '';
	if (gone) return [devId(m.id)];
	return [
		canReact && {
			label: 'Add reaction',
			icon: 'smile',
			items: [
				...quickReactions(6, (e) => emojis.canUse(app.activeConv, e)).map((e) => ({
					label: shownText(e),
					checked: m.reactions.some((r) => r.emoji === e && r.mine) || undefined,
					run: () => {
						useEmoji(e);
						actions.react(e);
					}
				})),
				'-',
				{ label: 'More reactions…', run: actions.more }
			]
		},
		'-',
		m.mine && !m.removedByMods && { label: 'Edit message', icon: 'edit', run: actions.edit },
		{ label: 'Reply', icon: 'reply', hint: '', run: () => (app.replyTo = m) },
		!!m.text && {
			label: 'Quote',
			icon: 'message',
			run: () => app.insert(m.text.split('\n').map((l) => '> ' + l).join('\n') + '\n')
		},
		!dm &&
			ch &&
			(mod
				? {
						label: m.pinned ? 'Unpin message' : 'Pin message',
						icon: 'pin',
						run: () => app.act({ type: m.pinned ? 'unpin' : 'pin', channel: m.channel, message: m.id }, m.pinned ? 'Message unpinned' : 'Message pinned')
					}
				: null),
		'-',
		{ label: 'Mark unread', icon: 'inbox', run: () => app.markUnread(m) },
		sel.trim() ? { label: 'Copy selection', icon: 'copy', run: () => copied(sel, 'Text') } : null,
		!!m.text && { label: 'Copy text', icon: 'copy', run: () => copied(m.text, 'Text') },
		{ label: 'Copy message link', icon: 'link', run: () => copied(app.messageLink(m), 'Link') },
		'-',
		(m.mine || mod) && {
			label: m.mine ? 'Delete message' : 'Remove message',
			icon: 'trash',
			hint: 'Shift skips',
			danger: true,
			run: (e) => app.deleteMessage(m, e.shiftKey)
		},
		mod &&
			m.removedByMods && {
				label: 'Restore message',
				icon: 'history',
				run: () => app.act({ type: 'restoreMessage', channel: m.channel, message: m.id }, 'Message restored')
			},
		'-',
		devId(m.id)
	];
}

// ---- members -------------------------------------------------------------------

const TIMEOUTS: [string, number][] = [
	['60 seconds', 60],
	['5 minutes', 300],
	['10 minutes', 600],
	['1 hour', 3600],
	['1 day', 86400],
	['1 week', 604800]
];

/** Add / accept / cancel / remove, for a DM (or none yet with `dm` null). */
function friendItem(dm: ConvSummary | null, name: string, request: () => void): MenuItem {
	switch (dm?.friend) {
		case 'friends':
			return {
				label: 'Remove friend',
				icon: 'userminus',
				danger: true,
				run: () => app.confirm(`Remove ${name} from friends?`, 'Your DM stays. They see that you are no longer friends.', () => app.setFriend(dm.id, false))
			};
		case 'outgoing':
			return { label: 'Cancel friend request', icon: 'userminus', run: () => app.setFriend(dm.id, false) };
		case 'incoming':
			return { label: 'Accept friend request', icon: 'userplus', run: () => app.setFriend(dm.id, true) };
		default:
			return { label: 'Add friend', icon: 'userplus', run: dm ? () => app.setFriend(dm.id, true) : request };
	}
}

/** "Message" for a member of the open community (or the open DM's partner). */
export function messageAction(id: string): MenuItem | null {
	const c = app.community;
	const m = c?.members.find((x) => x.id === id);
	if (!c || !m || id === c.myId) return null;
	if (c.isDm) return null;
	const dm = app.dmWith(id);
	return {
		label: 'Message',
		icon: 'message',
		run: () =>
			dm
				? app.openConv(dm.id)
				: app.prompt(
						`Message ${m.name}`,
						`They get a message request with this text, sealed so only they can read it. Accepting shows them your profile name and safety number.`,
						'',
						'Send request',
						(v) => app.messageMember(id, false, v),
						500
					)
	};
}

/** Add / accept / cancel / remove friend for a member of the open community or DM. */
export function friendAction(id: string): MenuItem | null {
	const c = app.community;
	const m = c?.members.find((x) => x.id === id);
	if (!c || !m || id === c.myId) return null;
	if (c.isDm) return app.conv ? friendItem(app.conv, m.name, () => {}) : null;
	return friendItem(app.dmWith(id), m.name, () =>
		app.confirm(
			`Send ${m.name} a friend request?`,
			`Only ${m.name} can read the request. If they accept, you become friends in a direct message. They will see your profile name and safety number, which identify you outside this community.`,
			() => app.messageMember(id, true),
			false
		)
	);
}

/** The other person in the open DM. */
function dmPartnerMenu(id: string): MenuEntry[] {
	const c = app.community;
	const d = app.conv;
	if (!c || !d) return [];
	const m = c.members.find((x) => x.id === id);
	if (!m) return [];
	const self = id === c.myId;
	return [
		{ label: 'Profile', icon: 'users', run: () => (app.modal = { kind: 'member', member: id }) },
		friendAction(id),
		'-',
		!self && {
			label: app.note(id) ? 'Edit note' : 'Add note',
			icon: 'edit',
			run: () => app.prompt(`Note about ${m.name}`, 'Only you can see this, on this device.', app.note(id), 'Save', (v) => app.setNote(id, v), 256)
		},
		{ label: 'Copy safety number', icon: 'key', run: () => copied(m.fingerprint, 'Safety number') },
		devId(id),
		'-',
		!self && {
			label: 'Close conversation',
			icon: 'logout',
			danger: true,
			run: () => app.confirm(`Leave the conversation with ${d.name}?`, 'Its messages are deleted from your devices.', () => app.leave(d.id))
		}
	];
}

/** Move to another voice channel, or disconnect: for someone in a call, with Move members. */
function voiceItems(id: string, name: string): MenuEntry[] {
	const c = app.community;
	if (!c) return [];
	const from = call.whereIs(c.id, id);
	const src = c.channels.find((x) => x.id === from);
	const may = (ch: Channel) => hasPerm(ch.myPerms, P.MOVE_MEMBERS);
	if (!from || !src || !may(src)) return [];
	const dests = c.channels.filter((x) => x.kind === 'voice' && x.id !== from && may(x));
	return [
		dests.length > 0 && {
			label: 'Move to',
			icon: 'volume',
			items: dests.map((ch) => ({ label: ch.name, icon: ch.private ? 'lock' : 'volume', run: () => call.moveMember(c.id, id, name, from, ch) }))
		},
		{ label: 'Disconnect', icon: 'phoneoff', danger: true, run: () => call.moveMember(c.id, id, name, from, null) }
	];
}

export function memberMenu(id: string): MenuEntry[] {
	const c = app.community;
	if (!c) return [];
	if (c.isDm) return dmPartnerMenu(id);
	const m = c.members.find((x) => x.id === id);
	if (!m) return [];
	const self = id === c.myId;
	const perms = c.myPerms;
	const iOwn = c.owner === c.myId;
	const above = app.outranks(id);
	const blocked = app.isBlocked(id);
	const roles = c.roles.filter((r) => r.id !== EVERYONE);
	const canRole = hasPerm(perms, P.MANAGE_ROLES) && (iOwn || above || self);
	const canNick = self ? hasPerm(perms, P.CHANGE_NICKNAME) || hasPerm(perms, P.MANAGE_NICKNAMES) : above && hasPerm(perms, P.MANAGE_NICKNAMES);
	const timedOut = m.timeoutUntil > Date.now();
	return [
		{ label: 'Profile', icon: 'users', run: () => (app.modal = { kind: 'member', member: id }) },
		messageAction(id),
		friendAction(id),
		'-',
		!self && { label: 'Mention', icon: 'at', run: () => app.insert(`@${m.name} `) },
		!self && {
			label: app.note(id) ? 'Edit note' : 'Add note',
			icon: 'edit',
			run: () => app.prompt(`Note about ${m.name}`, 'Only you can see this, on this device.', app.note(id), 'Save', (v) => app.setNote(id, v), 256)
		},
		canNick && {
			label: self ? 'Change nickname' : 'Change nickname',
			icon: 'edit',
			run: () =>
				app.prompt(`Nickname${self ? '' : ` for ${m.displayName}`}`, 'Leave empty to use the display name.', m.nick ?? '', 'Save', (v) =>
					app.act({ type: 'setNickname', member: id, nick: v.trim() }, v.trim() ? 'Nickname set' : 'Nickname cleared').then(() => {}),
				32)
		},
		canRole &&
			roles.length > 0 && {
				label: 'Roles',
				icon: 'shield',
				items: roles.map((r) => {
					const has = m.roles.includes(r.id);
					// Only roles below your own highest role, unless you own the community.
					const allowed = iOwn || r.position < c.myRank;
					return {
						label: r.name,
						checked: has,
						disabled: !allowed,
						run: () => app.act({ type: has ? 'unassignRole' : 'assignRole', member: id, role: r.id }, `${has ? 'Removed' : 'Gave'} ${r.name}`)
					};
				})
			},
		'-',
		...voiceItems(id, m.name),
		'-',
		above &&
			hasPerm(perms, P.TIMEOUT) &&
			(timedOut
				? { label: 'Remove timeout', icon: 'clock', run: () => app.act({ type: 'timeout', member: id, seconds: 0, reason: '' }, 'Timeout lifted') }
				: {
						label: `Time out ${m.name}`,
						icon: 'clock',
						danger: true,
						items: TIMEOUTS.map(([label, seconds]) => ({
							label,
							run: () => app.act({ type: 'timeout', member: id, seconds, reason: '' }, `${m.name} timed out for ${label}`)
						}))
					}),
		above &&
			hasPerm(perms, P.KICK) && {
				label: `Kick ${m.name}`,
				icon: 'logout',
				danger: true,
				run: (e) => {
					const go = () => app.act({ type: 'kick', member: id, reason: '' }, `${m.name} kicked`).then(() => {});
					if (e.shiftKey) go();
					else app.confirm(`Kick ${m.name}?`, 'They are removed from the encryption group and can rejoin with a new invite.', go);
				}
			},
		above &&
			hasPerm(perms, P.BAN) && {
				label: `Ban ${m.name}`,
				icon: 'shield',
				danger: true,
				run: () =>
					app.confirm(`Ban ${m.name}?`, 'They are removed from the encryption group and cannot rejoin with this identity.', () =>
						app.act({ type: 'ban', member: id, reason: '' }, `${m.name} banned`).then(() => {})
					)
			},
		iOwn &&
			!self && {
				label: 'Transfer ownership',
				icon: 'crown',
				danger: true,
				run: () =>
					app.confirm(
						`Make ${m.name} the owner?`,
						`${m.name} gets full control of ${c.name}, including over you. Only they can give it back.`,
						() => app.act({ type: 'transferOwnership', to: id }, `${m.name} now owns ${c.name}`).then(() => {})
					)
			},
		'-',
		!self && { label: blocked ? 'Unblock' : 'Block', icon: 'eyeoff', danger: !blocked, run: () => app.toggleBlock(id) },
		{ label: 'Copy safety number', icon: 'key', run: () => copied(m.fingerprint, 'Safety number') },
		devId(id)
	];
}

// ---- channels and categories ------------------------------------------------------

export function channelMenu(ch: Channel): MenuEntry[] {
	const conv = app.activeConv;
	const c = app.community;
	if (!conv || !c) return [];
	const target = `${conv}:${ch.id}`;
	const manage = hasPerm(ch.myPerms, P.MANAGE_CHANNELS);
	const unread = app.unreadFor(conv, ch.id) > 0;
	const text = ch.kind !== 'voice';
	return [
		text && { label: 'Mark as read', icon: 'check', disabled: !unread, run: () => app.markRead(conv, ch.id) },
		'-',
		text && muteItem(target, app.isMuted(conv, ch.id) && !app.isMuted(conv), 'channel'),
		text && notifyItem(target, app.prefs?.notify[target] as NotifyLevel | undefined ?? null, 'Use community default'),
		'-',
		manage && { label: 'Edit channel', icon: 'edit', run: () => (app.modal = { kind: 'channelSettings', channel: ch.id }) },
		manage && { label: 'Permissions', icon: 'lock', run: () => (app.modal = { kind: 'channelSettings', channel: ch.id, tab: 'permissions' }) },
		manage &&
			!ch.private && {
				label: 'Duplicate channel',
				icon: 'copy',
				run: () =>
					app.act({ type: 'createChannel', name: `${ch.name}-copy`.slice(0, 32), kind: ch.kind, topic: ch.topic, category: ch.category }, `Created ${ch.name}-copy`)
			},
		'-',
		{ label: 'Copy link', icon: 'link', run: () => copied(app.channelLink(ch.id), 'Link') },
		devId(ch.id),
		'-',
		manage && {
			label: 'Delete channel',
			icon: 'trash',
			danger: true,
			run: () =>
				app.confirm(`Delete #${ch.name}?`, 'Its messages stay on devices that have them, but nobody can post there again.', () =>
					app.act({ type: 'deleteChannel', id: ch.id }, `#${ch.name} deleted`).then(() => {})
				)
		}
	];
}

export function categoryMenu(cat: Category): MenuEntry[] {
	const conv = app.activeConv;
	const c = app.community;
	if (!conv || !c) return [];
	const manage = hasPerm(c.myPerms, P.MANAGE_CHANNELS);
	const inside = c.channels.filter((ch) => ch.category === cat.id);
	const unread = inside.some((ch) => app.unreadFor(conv, ch.id) > 0);
	return [
		{
			label: 'Mark as read',
			icon: 'check',
			disabled: !unread,
			run: () => inside.forEach((ch) => app.markRead(conv, ch.id))
		},
		{ label: app.collapsed[cat.id] ? 'Expand category' : 'Collapse category', icon: 'chevron', run: () => app.toggleCollapsed(cat.id) },
		'-',
		manage && { label: 'Edit category', icon: 'edit', run: () => (app.modal = { kind: 'categorySettings', category: cat.id }) },
		manage && { label: 'Create channel', icon: 'plus', run: () => (app.modal = { kind: 'channel', category: cat.id }) },
		devId(cat.id),
		'-',
		manage && {
			label: 'Delete category',
			icon: 'trash',
			danger: true,
			run: () =>
				app.confirm(`Delete ${cat.name}?`, 'Its channels are kept and move to the top of the list.', () =>
					app.act({ type: 'deleteCategory', id: cat.id }, `${cat.name} deleted`).then(() => {})
				)
		}
	];
}

// ---- communities and DMs ------------------------------------------------------------

/** For a rail icon: the community may not be the open one. */
export function communityMenu(s: ConvSummary): MenuEntry[] {
	const open = async () => {
		if (app.activeConv !== s.id) await app.openConv(s.id);
	};
	const active = app.activeConv === s.id ? app.community : null;
	const perms = active?.myPerms ?? 0;
	const removed = s.status === 'removed';
	const unread = app.unreadFor(s.id) > 0;
	const muted = s.muted || app.isMuted(s.id);
	return [
		{ label: 'Mark as read', icon: 'check', disabled: !unread, run: () => app.markRead(s.id) },
		'-',
		!removed && { label: 'Invite people', icon: 'link', run: () => open().then(() => (app.modal = 'invite')) },
		'-',
		muted
			? {
					label: 'Unmute community',
					icon: 'bell',
					run: async () => {
						if (s.muted) await app.setMuted(s.id, false);
						if (app.isMuted(s.id)) await app.muteFor(s.id, null);
					}
				}
			: {
					label: 'Mute community',
					icon: 'belloff',
					items: MUTES.map(([label, ms]) => ({ label, run: () => (ms >= FOREVER ? app.setMuted(s.id, true) : app.muteFor(s.id, ms)) }))
				},
		notifyItem(s.id, (app.prefs?.notify[s.id] as NotifyLevel | undefined) ?? null, 'Use my default'),
		'-',
		!removed && { label: 'Community settings', icon: 'server', run: () => open().then(() => (app.modal = { kind: 'server' })) },
		!removed &&
			(!active || hasPerm(perms, P.MANAGE_CHANNELS)) && {
				label: 'Create channel',
				icon: 'plus',
				run: () =>
					open().then(() => {
						if (hasPerm(app.community?.myPerms ?? 0, P.MANAGE_CHANNELS)) app.modal = { kind: 'channel', category: null };
						else app.toast('warn', 'You cannot create channels here.');
					})
			},
		!removed &&
			(!active || hasPerm(perms, P.MANAGE_CHANNELS)) && {
				label: 'Create category',
				icon: 'plus',
				run: () =>
					open().then(() => {
						if (hasPerm(app.community?.myPerms ?? 0, P.MANAGE_CHANNELS)) app.modal = 'category';
						else app.toast('warn', 'You cannot create categories here.');
					})
			},
		'-',
		devId(s.id),
		active && active.owner === active.myId && active.members.length > 1 && !removed
			? { label: 'Transfer ownership to leave', icon: 'crown', run: () => (app.modal = { kind: 'server', tab: 'danger' }) }
			: {
			label: removed ? 'Remove from list' : 'Leave community',
			icon: 'logout',
			danger: true,
			run: () =>
				app.confirm(`Leave ${s.name}?`, 'Your devices leave its encryption group and delete its messages. You need a new invite to come back.', () =>
					app.leave(s.id)
				)
		}
	];
}

/** Blocking in a DM also ends the friendship, as it would look odd otherwise. */
function dmBlockItem(s: ConvSummary, peer: string): MenuEntry {
	const blocked = app.isBlocked(peer);
	return {
		label: blocked ? 'Unblock' : 'Block',
		icon: 'eyeoff',
		danger: !blocked,
		run: () => {
			if (blocked) return void app.toggleBlock(peer, s.id, s.name);
			app.confirm(
				`Block ${s.name}?`,
				'Their messages are collapsed, they can no longer notify, call or send you requests, and they are removed from your friends. They are not told.',
				async () => {
					await app.toggleBlock(peer, s.id, s.name);
					if (s.friend === 'friends' || s.friend === 'outgoing') await app.setFriend(s.id, false);
				}
			);
		}
	};
}

export function dmMenu(s: ConvSummary): MenuEntry[] {
	return [
		{ label: 'Mark as read', icon: 'check', disabled: !app.unreadFor(s.id), run: () => app.markRead(s.id) },
		{ label: s.muted ? 'Unmute' : 'Mute', icon: s.muted ? 'bell' : 'belloff', run: () => app.setMuted(s.id, !s.muted) },
		'-',
		s.status === 'active' && !(s.peer && app.isBlocked(s.peer)) && friendItem(s, s.name, () => app.setFriend(s.id, true)),
		s.status === 'active' && s.friend === 'incoming' && { label: 'Decline friend request', icon: 'userminus', run: () => app.setFriend(s.id, false) },
		!!s.peer && dmBlockItem(s, s.peer),
		'-',
		devId(s.id),
		{
			label: 'Close conversation',
			icon: 'logout',
			danger: true,
			run: () => app.confirm(`Leave the conversation with ${s.name}?`, 'Its messages are deleted from your devices.', () => app.leave(s.id))
		}
	];
}
