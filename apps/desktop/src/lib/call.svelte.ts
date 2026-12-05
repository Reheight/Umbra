// Voice/video calls with SFrame end-to-end encryption on every frame.
// Signaling travels inside the community's MLS group (call_signal), so relays
// never see who is calling whom.
//
// Small calls are a WebRTC full mesh (up to MESH_LIMIT people). When one more
// person joins, everyone moves to a media forwarder (SFU) on one of the
// community's relays: a single connection each, and the relay passes on
// frames it cannot decrypt. A member announces the move with an `sfu` signal
// carrying a random secret; the room and each member's stream label derive
// from it, so the relay cannot tell which community or member a stream is.
//
// Nobody in a call learns another member's IP address. Member-to-member
// connections only use relayed (TURN) addresses, and the offers, answers and
// candidates that set them up are sealed to the one member they are for.
//
// To avoid offer glare, for each pair the member with the smaller id offers.
// Newcomers broadcast `join`; everyone already in the call answers with a
// directed `heartbeat` so the newcomer learns who is there.

import { app } from './state.svelte';
import { capture, media } from './media.svelte';
import { P, hasPerm, type CallKey, type CallServers, type CallSignal, type Channel, type Community, type CoreEvent } from './types';

/** People in a mesh call before it moves to a relay's forwarder. */
export const MESH_LIMIT = (() => {
	// Development builds can lower this to try the forwarder with few windows.
	const dev = import.meta.env.DEV && typeof localStorage !== 'undefined' ? Number(localStorage.getItem('umbra-dev-mesh-limit')) : 0;
	return dev >= 2 ? dev : 6;
})();
const HEARTBEAT_MS = 5000;
const PEER_TIMEOUT_MS = 16000;

export interface Peer {
	id: string;
	name: string;
	pc: RTCPeerConnection | null;
	stream: MediaStream;
	muted: boolean;
	video: boolean;
	screen: boolean;
	speaking: boolean;
	state: RTCPeerConnectionState | 'new';
	lastSeen: number;
	volume: number;
	/** Inbound RTP stats (bytes, decoded video frames), refreshed every 2 s. */
	rxAudio: number;
	rxVideo: number;
	framesDecoded: number;
}

type CallEv = Extract<CoreEvent, { type: 'call' }>;

/** Devices Umbra asks for before it ever touches them. */
export type MediaKind = 'mic' | 'cam';
const CONSENT_KEY = 'umbra-media-consent';

function loadConsent(): Record<MediaKind, boolean> {
	try {
		const v = JSON.parse(localStorage.getItem(CONSENT_KEY) ?? '{}');
		return { mic: v.mic === true, cam: v.cam === true };
	} catch {
		return { mic: false, cam: false };
	}
}

/** Turn a getUserMedia failure into something a person can act on. */
function mediaError(e: unknown, what: string): string {
	const name = e instanceof DOMException ? e.name : '';
	if (name === 'NotAllowedError' || name === 'SecurityError')
		return `Your system is blocking the ${what}. On Windows, open Settings → Privacy & security → ${what === 'camera' ? 'Camera' : 'Microphone'} and turn on "Let desktop apps access your ${what}", then try again.`;
	if (name === 'NotFoundError' || name === 'OverconstrainedError') return `No ${what} was found. Plug one in and try again.`;
	if (name === 'NotReadableError' || name === 'AbortError') return `The ${what} is in use by another app or could not be started.`;
	return `The ${what} is unavailable: ${e instanceof Error ? e.message : e}`;
}

const isTurn = (u: string) => /^turns?:/i.test(u.trim());

const supportsScript = typeof window !== 'undefined' && 'RTCRtpScriptTransform' in window;
const supportsStreams = typeof window !== 'undefined' && 'createEncodedStreams' in (globalThis.RTCRtpSender?.prototype ?? {});
export const e2eeSupported = supportsScript || supportsStreams;

class CallController {
	conv = $state<string | null>(null);
	channel = $state<string | null>(null);
	channelName = $state('');
	peers = $state<Peer[]>([]);
	local = $state.raw<MediaStream | null>(null);
	muted = $state(false);
	deafened = $state(false);
	video = $state(false);
	screen = $state(false);
	speaking = $state(false);
	epoch = $state(0);
	connecting = $state(false);
	/** Who is in which voice channel, learned from signals (for the sidebar). */
	roster = $state<Record<string, { id: string; name: string; seen: number }[]>>({});
	expanded = $state(false);
	/** What the user has allowed Umbra to use on this device. */
	consent = $state<Record<MediaKind, boolean>>(loadConsent());
	/** A pending in-app permission question, shown by CallView. */
	permRequest = $state<{ kinds: MediaKind[]; resolve: (ok: boolean) => void } | null>(null);
	/** Frame counters from the SFrame worker, for the diagnostics readout. */
	e2ee = $state({ encrypted: 0, decrypted: 0, failed: 0, noKey: 0 });

	private worker: Worker | null = null;
	private timers: ReturnType<typeof setInterval>[] = [];
	private localMeter: ReturnType<typeof setInterval> | null = null;
	private screenTrack: MediaStreamTrack | null = null;
	private attached = new WeakSet<object>();
	private audioCtx: AudioContext | null = null;
	private pendingIce = new Map<string, RTCIceCandidateInit[]>();
	/** Our member id in the call's own community, which need not be the one on screen. */
	private me = '';
	/** 'sfu' once the call has moved to a relay's media forwarder. */
	mode = $state<'mesh' | 'sfu'>('mesh');
	/** TURN/STUN servers and forwarders offered by this community's relays. */
	private servers: CallServers = { ice: [], sfu: [], hops: false };
	private sfu: { relay: string; secret: string } | null = null;
	private sfuPc: RTCPeerConnection | null = null;
	private sfuGen = 0;
	/** Stream label in the forwarding room -> member id. */
	private labels = new Map<string, string>();
	private receivers = new Map<string, RTCRtpReceiver[]>();

	get active() {
		return this.conv !== null;
	}

	constructor() {
		app.onCallEvent = (e) => this.onSignal(e);
		// Media must not outlive the path it was allowed on.
		app.onNetworkCut = () => {
			if (this.active) this.leave();
		};
		app.onEpoch = (conv) => {
			if (conv === this.conv) this.refreshKey();
		};
	}

	/** The voice channel `member` is in, as far as this device has seen. */
	whereIs(conv: string, member: string): string | null {
		if (this.conv === conv && member === this.me) return this.channel;
		const now = Date.now();
		for (const [k, list] of Object.entries(this.roster)) {
			const [c, ch] = k.split(':');
			if (c === conv && list.some((p) => p.id === member && now - p.seen < PEER_TIMEOUT_MS)) return ch;
		}
		return null;
	}

	/**
	 * Move someone to another voice channel (or disconnect them, `to` = null).
	 * If they can't connect to it, offer to give them access first: their own
	 * permission to view and join it, which for a hidden channel also hands
	 * them its keys.
	 */
	async moveMember(conv: string, member: string, name: string, from: string, to: Channel | null) {
		const go = () => app.call('move_member', { conv, member, from, to: to?.id ?? null });
		try {
			await go();
			app.toast('info', to ? `Moved ${name} to ${to.name}` : `Disconnected ${name}`);
		} catch (e) {
			if (!to || !/can't connect/.test(String(e))) return app.toast('error', String(e));
			if (to.synced && to.category) return app.toast('warn', `${name} can't join ${to.name}. It uses its category's permissions: give them access there, or unsync it, then move them.`);
			app.confirm(
				`Give ${name} access to ${to.name}?`,
				`${name} can't ${to.private ? 'see or ' : ''}join ${to.name}. This lets them view and connect to it from now on (you can take it back in the channel's permissions), then moves them.`,
				async () => {
					const o = to.overwrites.find((x) => x.kind === 'member' && x.id === member) ?? { allow: 0, deny: 0 };
					const bits = P.VIEW_CHANNEL | P.CONNECT_VOICE;
					const ok = await app.act({ type: 'setOverwrite', scope: 'channel', scopeId: to.id, target: 'member', targetId: member, allow: o.allow | bits, deny: o.deny & ~bits });
					if (!ok) return;
					try {
						await go();
						app.toast('info', `Moved ${name} to ${to.name}`);
					} catch (err) {
						app.toast('error', String(err));
					}
				},
				false
			);
		}
	}

	/** Someone moved this device's user, already checked by the core. */
	private async onMove(e: CallEv, to: string | null) {
		if (e.conv !== this.conv || e.channel !== this.channel) return;
		const was = this.channelName;
		if (!to) {
			await this.leave();
			app.toast('info', `${e.fromName} disconnected you from ${was}`);
			return;
		}
		if (to === this.channel) return;
		// A channel just opened to us may need a moment: the permission has to
		// arrive, and for a hidden channel its keys too.
		let ch: Channel | undefined;
		for (let i = 0; i < 12 && !ch; i++) {
			if (i) await new Promise((r) => setTimeout(r, 1500));
			if (this.conv !== e.conv || this.channel !== e.channel) return;
			try {
				const c = await app.call<Community>('community', { conv: e.conv });
				ch = c.channels.find((x) => x.id === to && x.keys && hasPerm(x.myPerms, P.CONNECT_VOICE));
			} catch {
				/* try again */
			}
		}
		if (!ch) return app.toast('warn', `${e.fromName} tried to move you to a channel you can't join yet.`);
		const { muted, deafened, video } = this;
		await this.join(e.conv, ch.id, ch.name, video);
		if (!this.active) return;
		if (muted && !this.muted) this.toggleMute();
		if (deafened && !this.deafened) this.toggleDeafen();
		app.toast('info', `${e.fromName} moved you to ${ch.name}`);
	}

	inChannel(conv: string, channel: string) {
		const now = Date.now();
		const list = (this.roster[`${conv}:${channel}`] ?? []).filter((p) => now - p.seen < PEER_TIMEOUT_MS);
		if (this.conv === conv && this.channel === channel && app.profile) {
			const me = this.me;
			if (!list.some((p) => p.id === me)) list.unshift({ id: me, name: app.community?.members.find((m) => m.id === me)?.name ?? app.profile.displayName, seen: now });
		}
		return list;
	}

	private see(conv: string, channel: string, id: string, name: string, gone = false) {
		const k = `${conv}:${channel}`;
		const cur = (this.roster[k] ?? []).filter((p) => p.id !== id);
		this.roster = { ...this.roster, [k]: gone ? cur : [...cur, { id, name, seen: Date.now() }] };
	}

	// ---- permission ---------------------------------------------------

	/**
	 * Ask before the first use of the microphone or camera. Nothing is
	 * captured until the user says yes here; the choice is remembered on
	 * this device and can be withdrawn in Settings.
	 */
	private async ensure(kinds: MediaKind[]): Promise<boolean> {
		const missing = kinds.filter((k) => !this.consent[k]);
		if (missing.length === 0) return true;
		this.permRequest?.resolve(false);
		const ok = await new Promise<boolean>((resolve) => (this.permRequest = { kinds: missing, resolve }));
		this.permRequest = null;
		if (ok) for (const k of missing) this.setConsent(k, true);
		return ok;
	}

	answerPermission(ok: boolean) {
		this.permRequest?.resolve(ok);
	}

	/** Allow or withdraw access. Withdrawing stops any capture in progress. */
	async setConsent(kind: MediaKind, on: boolean) {
		this.consent = { ...this.consent, [kind]: on };
		try {
			localStorage.setItem(CONSENT_KEY, JSON.stringify(this.consent));
		} catch {
			/* storage unavailable: the choice lasts for this session */
		}
		if (on) return;
		if (kind === 'cam' && this.video) await this.toggleVideo();
		if (kind === 'mic' && this.active) await this.leave();
	}

	// ---- lifecycle ----------------------------------------------------

	async join(conv: string, channel: string, name: string, withVideo = false) {
		if (this.conv === conv && this.channel === channel) return;
		if (this.active) await this.leave();
		if (!e2eeSupported) {
			app.toast('error', 'This WebView cannot encrypt media frames end to end, so calls are disabled.');
			return;
		}
		const occupants = this.inChannel(conv, channel).length;
		// Ask the community's relays what they offer; never wait long for it.
		const servers = await Promise.race([
			app.call<CallServers>('call_servers', { conv }).catch(() => null),
			new Promise<null>((r) => setTimeout(() => r(null), 8000))
		]);
		if (occupants >= MESH_LIMIT && !servers?.sfu.length) {
			app.toast('warn', `This call already has ${MESH_LIMIT} people, and none of this community's relays forwards media for larger calls.`);
			return;
		}
		// Calls never connect member to member directly: that would show each
		// person's IP address to the others. Without a relay to carry the
		// media there is no call.
		// Through hops only the tunnels count: a TURN server from Settings
		// would be contacted directly and see this device's address.
		const hasTurn = !!servers?.ice.some((i) => i.urls.some(isTurn)) || (!servers?.hops && !!app.profile?.settings.iceServers.some(isTurn));
		if (!hasTurn && !servers?.sfu.length) {
			{
				const ch = app.profile?.prefs.callHops ?? 0;
				const nodes = app.status.hops?.nodes ?? 0;
				if (app.status.hops && ch > 0 && nodes < ch) app.toast('error', `Calls are set to ${ch} hop${ch === 1 ? '' : 's'} and ${nodes} member${nodes === 1 ? ' is' : 's are'} relaying right now. Umbra does not place the call another way. Lower call hops in Settings, or try again later.`);
				else app.toast('error', 'Calls are unavailable here: none of this community\'s relays carries call media (TURN or forwarding). Umbra does not connect callers directly, because that would show them each other\'s IP address.');
			}
			return;
		}
		if (!(await this.ensure(withVideo ? ['mic', 'cam'] : ['mic']))) return;
		this.connecting = true;
		try {
			this.local = await capture({ audio: media.audio(), video: withVideo ? media.video() : false });
			media.refresh();
		} catch (e) {
			this.connecting = false;
			app.toast('error', mediaError(e, 'microphone'));
			return;
		}
		try {
			// Personas differ per community, and the user may look at another
			// community during the call, so ask for this one's id.
			this.me = (await app.call<{ myId: string }>('community', { conv })).myId;
		} catch (e) {
			this.local.getTracks().forEach((t) => t.stop());
			this.local = null;
			this.connecting = false;
			app.toast('error', `Could not join the call: ${e}`);
			return;
		}
		this.conv = conv;
		this.channel = channel;
		this.channelName = name;
		this.video = withVideo;
		if (withVideo) this.expanded = true;
		this.muted = false;
		this.screen = false;
		this.mode = 'mesh';
		this.servers = servers ?? { ice: [], sfu: [], hops: false };
		this.worker = new Worker(new URL('./sframe.worker.ts', import.meta.url), { type: 'module' });
		this.worker.onmessage = (ev) => {
			const d = ev.data;
			if (d?.type === 'stats') this.e2ee = { encrypted: d.encrypted, decrypted: d.decrypted, failed: d.failed, noKey: d.noKey };
		};
		this.e2ee = { encrypted: 0, decrypted: 0, failed: 0, noKey: 0 };
		this.timers.push(setInterval(() => this.pollStats(), 2000));
		await this.refreshKey();
		this.localMeter = this.watchSpeaking(this.local, () => this.me);
		await this.signal(null, { type: 'join', video: withVideo });
		this.timers.push(setInterval(() => this.tick(), HEARTBEAT_MS));
		this.connecting = false;
		// One person too many for a mesh, or no TURN relay to build a mesh
		// through: use a forwarder.
		if ((occupants >= MESH_LIMIT || !hasTurn) && this.mode === 'mesh') await this.startSfu();
	}

	async leave() {
		if (!this.conv) return;
		const conv = this.conv;
		const channel = this.channel!;
		this.signal(null, { type: 'leave' }).catch(() => {});
		for (const t of this.timers) clearInterval(t);
		this.timers = [];
		for (const p of this.peers) p.pc?.close();
		this.peers = [];
		this.closeSfu();
		this.sfu = null;
		this.mode = 'mesh';
		this.local?.getTracks().forEach((t) => t.stop());
		this.screenTrack?.stop();
		this.screenTrack = null;
		this.local = null;
		this.worker?.terminate();
		this.worker = null;
		this.audioCtx?.close().catch(() => {});
		this.audioCtx = null;
		this.see(conv, channel, this.me, '', true);
		this.conv = null;
		this.channel = null;
		this.expanded = false;
	}

	private async refreshKey() {
		if (!this.conv || !this.channel || !this.worker) return;
		try {
			const k = await app.call<CallKey>('call_key', { conv: this.conv, channel: this.channel });
			this.epoch = k.epoch;
			this.worker.postMessage({ type: 'key', epoch: k.epoch, key: k.key });
		} catch (e) {
			app.toast('error', `Call key: ${e}`);
		}
	}

	private async pollStats() {
		this.worker?.postMessage({ type: 'stats' });
		let sent = 0;
		if (this.sfuPc) {
			try {
				(await this.sfuPc.getStats()).forEach((s: any) => {
					if (s.type === 'outbound-rtp') sent += s.packetsSent ?? 0;
				});
			} catch {
				/* closed */
			}
			for (const p of this.peers) {
				let a = 0,
					v = 0,
					f = 0;
				for (const rc of this.receivers.get(p.id) ?? []) {
					try {
						(await rc.getStats()).forEach((s: any) => {
							if (s.type !== 'inbound-rtp') return;
							if (s.kind === 'audio') a += s.bytesReceived ?? 0;
							else {
								v += s.bytesReceived ?? 0;
								f += s.framesDecoded ?? 0;
							}
						});
					} catch {
						/* stopped */
					}
				}
				p.rxAudio = a;
				p.rxVideo = v;
				p.framesDecoded = f;
			}
		}
		for (const p of this.peers) {
			if (!p.pc) continue;
			try {
				const r = await p.pc.getStats();
				let a = 0,
					v = 0,
					f = 0;
				r.forEach((s: any) => {
					if (s.type === 'outbound-rtp') sent += s.packetsSent ?? 0;
					if (s.type !== 'inbound-rtp') return;
					if (s.kind === 'audio') a += s.bytesReceived ?? 0;
					else {
						v += s.bytesReceived ?? 0;
						f += s.framesDecoded ?? 0;
					}
				});
				p.rxAudio = a;
				p.rxVideo = v;
				p.framesDecoded = f;
			} catch {
				/* closed */
			}
		}
		// Fail closed: packets are leaving but the SFrame worker has encrypted
		// nothing, so the browser is bypassing the transform. Hang up.
		if (sent > 200 && this.e2ee.encrypted === 0 && this.active) {
			app.toast('error', 'Call ended: media was not being end-to-end encrypted.');
			await this.leave();
		}
	}

	private tick() {
		this.signal(null, { type: 'heartbeat' }).catch(() => {});
		const now = Date.now();
		for (const p of this.peers) {
			if (now - p.lastSeen > PEER_TIMEOUT_MS) this.dropPeer(p.id);
		}
	}

	private signal(to: string | null, signal: CallSignal) {
		return app.call('call_signal', { conv: this.conv, channel: this.channel, callId: this.channel, to, signal });
	}

	// ---- media controls ----------------------------------------------

	toggleMute() {
		this.muted = !this.muted;
		this.local?.getAudioTracks().forEach((t) => (t.enabled = !this.muted));
		this.broadcastState();
	}

	toggleDeafen() {
		this.deafened = !this.deafened;
		if (this.deafened && !this.muted) this.toggleMute();
		document.querySelectorAll<HTMLMediaElement>('audio[data-peer]').forEach((a) => (a.muted = this.deafened));
	}

	async toggleVideo() {
		if (!this.local) return;
		if (this.video) {
			this.local.getVideoTracks().forEach((t) => {
				t.stop();
				this.local!.removeTrack(t);
			});
			this.video = false;
			if (!this.screen) await this.setVideoTrack(null);
		} else {
			if (!(await this.ensure(['cam']))) return;
			try {
				const s = await capture({ video: media.video() });
				const t = s.getVideoTracks()[0];
				this.local.addTrack(t);
				this.video = true;
				// Video shows in the call view: open it, or the camera looks dead.
				this.expanded = true;
				if (!this.screen) await this.setVideoTrack(t);
			} catch (e) {
				app.toast('error', mediaError(e, 'camera'));
			}
		}
		this.local = new MediaStream(this.local.getTracks());
		this.broadcastState();
	}

	async toggleScreen() {
		if (this.screen) {
			this.screenTrack?.stop();
			this.screenTrack = null;
			this.screen = false;
			await this.setVideoTrack(this.local?.getVideoTracks()[0] ?? null);
		} else {
			if (!this.local) return;
			if (!navigator.mediaDevices?.getDisplayMedia) {
				app.toast('error', 'This WebView cannot capture the screen.');
				return;
			}
			try {
				const s = await navigator.mediaDevices.getDisplayMedia({ video: media.screen(), audio: false });
				const t = s.getVideoTracks()[0];
				t.contentHint = 'detail';
				t.onended = () => this.screen && this.toggleScreen();
				this.screenTrack = t;
				this.screen = true;
				this.expanded = true;
				await this.setVideoTrack(t);
			} catch (e) {
				// Closing the picker is not an error.
				const name = e instanceof DOMException ? e.name : '';
				if (name !== 'NotAllowedError' && name !== 'AbortError') app.toast('error', `Could not share the screen: ${e instanceof Error ? e.message : e}`);
				return;
			}
		}
		this.broadcastState();
	}

	get screenStream(): MediaStream | null {
		return this.screenTrack ? new MediaStream([this.screenTrack]) : null;
	}

	setVolume(id: string, v: number) {
		const p = this.peers.find((x) => x.id === id);
		if (p) p.volume = v;
	}

	/** Capture again from the microphone chosen in Settings (or with new processing), mid-call. */
	async switchInput() {
		if (!this.local) return;
		let t: MediaStreamTrack;
		try {
			t = (await capture({ audio: media.audio() })).getAudioTracks()[0];
		} catch (e) {
			app.toast('error', mediaError(e, 'microphone'));
			return;
		}
		if (!this.local) return t.stop();
		t.enabled = !this.muted;
		this.local.getAudioTracks().forEach((o) => {
			o.stop();
			this.local!.removeTrack(o);
		});
		this.local.addTrack(t);
		this.local = new MediaStream(this.local.getTracks());
		await this.setTrack('audio', t);
		if (this.localMeter) clearInterval(this.localMeter);
		this.localMeter = this.watchSpeaking(this.local, () => this.me);
	}

	/** Switch to the camera chosen in Settings, if the camera is on. */
	async switchCamera() {
		if (!this.local || !this.video) return;
		let t: MediaStreamTrack;
		try {
			t = (await capture({ video: media.video() })).getVideoTracks()[0];
		} catch (e) {
			app.toast('error', mediaError(e, 'camera'));
			return;
		}
		if (!this.local || !this.video) return t.stop();
		this.local.getVideoTracks().forEach((o) => {
			o.stop();
			this.local!.removeTrack(o);
		});
		this.local.addTrack(t);
		this.local = new MediaStream(this.local.getTracks());
		if (!this.screen) await this.setVideoTrack(t);
	}

	private async setTrack(kind: 'audio' | 'video', t: MediaStreamTrack | null) {
		const own = this.sfuPc?.getTransceivers().find((x) => x.direction === 'sendonly' && x.receiver.track.kind === kind);
		await own?.sender.replaceTrack(t);
		for (const p of this.peers) {
			const tr = p.pc?.getTransceivers().find((x) => x.receiver.track.kind === kind);
			await tr?.sender.replaceTrack(t);
		}
	}

	private async setVideoTrack(t: MediaStreamTrack | null) {
		return this.setTrack('video', t);
	}

	private broadcastState() {
		if (!this.active) return;
		this.signal(null, { type: 'state', muted: this.muted, video: this.video, screen: this.screen }).catch(() => {});
	}

	// ---- signaling ----------------------------------------------------

	private onSignal(e: CallEv) {
		const s = e.signal;
		// Not a presence signal: the mover need not be in the call.
		if (s.type === 'move') return void this.onMove(e, s.to);
		if (s.type === 'leave') this.see(e.conv, e.channel, e.from, e.fromName, true);
		else this.see(e.conv, e.channel, e.from, e.fromName);
		if (e.conv !== this.conv || e.channel !== this.channel) return;
		const myId = this.me;
		if (!myId || e.from === myId) return;

		if (s.type === 'leave') {
			this.dropPeer(e.from);
			return;
		}
		if (s.type === 'sfu') {
			// Two people may start the move at once: the smaller secret wins.
			if (this.mode === 'mesh' || (this.sfu && s.secret < this.sfu.secret)) this.enterSfu(s.relay, s.secret).catch((err) => console.warn('sfu', err));
		}
		let p = this.peers.find((x) => x.id === e.from);
		if (!p) {
			if (this.mode === 'mesh' && this.peers.length + 1 >= MESH_LIMIT) {
				// One too many for a mesh. Whoever has the smallest id moves the
				// call to a forwarder; the newcomer waits for that signal.
				if (s.type !== 'sfu' && [...this.peers.map((x) => x.id), e.from].every((id) => myId < id)) this.startSfu().catch(() => {});
				// With no forwarder to move to, the call stays full. Otherwise
				// keep what this person tells us; the move is about to happen.
				if (this.mode === 'mesh' && !this.servers.sfu.length) return;
			}
			p = this.addPeer(e.from, e.fromName);
			// Let a newcomer know we're here; they may need to offer to us.
			if (s.type === 'join') this.signal(e.from, { type: 'state', muted: this.muted, video: this.video, screen: this.screen }).catch(() => {});
			if (this.mode === 'mesh' && this.peers.length <= MESH_LIMIT - 1 && myId < e.from) this.offer(p).catch((err) => console.warn('offer', err));
			if (this.mode === 'sfu' && ![...this.labels.values()].includes(e.from)) this.loadLabels().catch(() => {});
		}
		if (this.mode === 'sfu' && this.sfu && s.type === 'join') this.signal(e.from, { type: 'sfu', ...this.sfu }).catch(() => {});
		p.lastSeen = Date.now();
		if (this.mode === 'sfu' && (s.type === 'offer' || s.type === 'answer' || s.type === 'ice')) return;
		switch (s.type) {
			case 'state':
				p.muted = s.muted;
				p.video = s.video;
				p.screen = s.screen;
				break;
			case 'join':
				p.video = s.video;
				break;
			case 'offer':
				this.answer(p, s.sdp).catch((err) => console.warn('answer', err));
				break;
			case 'answer':
				p.pc
					?.setRemoteDescription({ type: 'answer', sdp: s.sdp })
					.then(() => this.flushIce(p!))
					.catch((err) => console.warn('setRemote', err));
				break;
			case 'ice': {
				const c = JSON.parse(s.candidate) as RTCIceCandidateInit;
				if (p.pc?.remoteDescription) p.pc.addIceCandidate(c).catch(() => {});
				else this.pendingIce.set(p.id, [...(this.pendingIce.get(p.id) ?? []), c]);
				break;
			}
		}
	}

	private flushIce(p: Peer) {
		const list = this.pendingIce.get(p.id) ?? [];
		this.pendingIce.delete(p.id);
		for (const c of list) p.pc?.addIceCandidate(c).catch(() => {});
	}

	private addPeer(id: string, name: string): Peer {
		const p: Peer = $state({
			id,
			name,
			pc: null,
			stream: new MediaStream(),
			muted: false,
			video: false,
			screen: false,
			speaking: false,
			state: 'new',
			lastSeen: Date.now(),
			volume: 1,
			rxAudio: 0,
			rxVideo: 0,
			framesDecoded: 0
		});
		this.peers = [...this.peers, p];
		return p;
	}

	private dropPeer(id: string) {
		const p = this.peers.find((x) => x.id === id);
		p?.pc?.close();
		this.peers = this.peers.filter((x) => x.id !== id);
		this.pendingIce.delete(id);
		this.receivers.delete(id);
	}

	/**
	 * Member-to-member connections are relay-only, always: no local or public
	 * address of this device is gathered for them, let alone sent. (The core
	 * checks again and drops anything that is not a relayed candidate.)
	 *
	 * The connection to a forwarder is to the relay itself, which sees this
	 * device's address on the packets whatever is done here. It uses no ICE
	 * servers, and the core removes the local candidates from the offer.
	 */
	private rtcConfig(forwarder = false): RTCConfiguration & { encodedInsertableStreams?: boolean } {
		const s = app.profile?.settings;
		// STUN entries are left out: they only reveal this device's address.
		const mine = (this.servers.hops ? [] : (s?.iceServers ?? [])).filter(isTurn).map((u) => {
			// turn:user:pass@host:port
			const m = /^(turns?):([^:@]+):([^@]+)@(.+)$/.exec(u);
			return m ? { urls: `${m[1]}:${m[4]}`, username: m[2], credential: m[3] } : { urls: u };
		});
		const relayed = this.servers.ice.map((i) => ({ ...i, urls: i.urls.filter(isTurn) })).filter((i) => i.urls.length);
		const cfg: RTCConfiguration & { encodedInsertableStreams?: boolean } = {
			iceServers: forwarder ? [] : [...mine, ...relayed],
			iceTransportPolicy: forwarder ? 'all' : 'relay',
			bundlePolicy: 'max-bundle'
		};
		if (!supportsScript) cfg.encodedInsertableStreams = true;
		return cfg;
	}

	// ---- forwarder (SFU) mode ------------------------------------------

	/** Move the call to a forwarder on one of the community's relays. */
	private async startSfu() {
		const relay = [...this.servers.sfu].sort()[0];
		if (!relay || this.mode === 'sfu') return;
		const secret = Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, '0')).join('');
		await this.enterSfu(relay, secret);
	}

	private closeSfu() {
		this.sfuGen++;
		this.sfuPc?.close();
		this.sfuPc = null;
		this.receivers.clear();
	}

	private async loadLabels() {
		if (!this.conv || !this.sfu) return '';
		const l = await app.call<{ mine: string; labels: [string, string][] }>('sfu_labels', { conv: this.conv, secret: this.sfu.secret });
		this.labels = new Map(l.labels);
		return l.mine;
	}

	private async enterSfu(relay: string, secret: string) {
		if (!this.conv || this.sfu?.secret === secret) return;
		const conv = this.conv;
		for (const p of this.peers) {
			p.pc?.close();
			p.pc = null;
			p.stream = new MediaStream();
			p.state = 'new';
		}
		this.pendingIce.clear();
		this.closeSfu();
		const gen = this.sfuGen;
		this.mode = 'sfu';
		this.sfu = { relay, secret };
		this.signal(null, { type: 'sfu', relay, secret }).catch(() => {});
		this.broadcastState();
		try {
			await this.loadLabels();
			if (gen !== this.sfuGen) return;
			const pc = new RTCPeerConnection(this.rtcConfig(true));
			this.sfuPc = pc;
			// The forwarder offers other people's tracks over this channel.
			const dc = pc.createDataChannel('umbra');
			let chain: Promise<unknown> = Promise.resolve();
			dc.onmessage = (ev) => {
				chain = chain
					.then(async () => {
						const m = JSON.parse(ev.data);
						if (m?.type !== 'offer' || pc.signalingState === 'closed') return;
						// Through hops the forwarder is reached by a local tunnel.
						// Its own address, repeated in later offers, must not be
						// tried: that would be a direct connection.
						if (this.servers.hops) m.sdp = String(m.sdp).replace(/^a=candidate:.*\r?\n/gm, '');
						await pc.setRemoteDescription(m);
						await pc.setLocalDescription(await pc.createAnswer());
						dc.send(JSON.stringify(pc.localDescription));
					})
					.catch((err) => console.warn('sfu renegotiation', err));
			};
			pc.ontrack = (ev) => this.onSfuTrack(ev);
			pc.onconnectionstatechange = () => {
				if (pc !== this.sfuPc) return;
				for (const p of this.peers) p.state = pc.connectionState;
				if (pc.connectionState === 'failed') {
					// Start over on the same room.
					const again = this.sfu;
					this.sfu = null;
					if (again) setTimeout(() => this.active && this.mode === 'sfu' && !this.sfu && this.enterSfu(again.relay, again.secret).catch(() => {}), 2000);
				}
			};
			const audio = this.local?.getAudioTracks()[0] ?? null;
			const video = this.screenTrack ?? this.local?.getVideoTracks()[0] ?? null;
			const ta = pc.addTransceiver(audio ?? 'audio', { direction: 'sendonly', streams: this.local ? [this.local] : [] });
			const tv = pc.addTransceiver(video ?? 'video', { direction: 'sendonly' });
			// Encrypt before anything can be sent (see offer()).
			const myId = this.me;
			this.transform(ta.sender, { dir: 'send', sender: myId, kind: 'audio' });
			this.transform(tv.sender, { dir: 'send', sender: myId, kind: 'video' });
			this.preferVp8(tv);
			await pc.setLocalDescription(await pc.createOffer());
			// The offer goes over HTTP in one piece, so wait for candidates.
			if (pc.iceGatheringState !== 'complete') {
				await new Promise<void>((done) => {
					const t = setTimeout(done, 3000);
					pc.addEventListener('icegatheringstatechange', () => {
						if (pc.iceGatheringState === 'complete') {
							clearTimeout(t);
							done();
						}
					});
				});
			}
			if (gen !== this.sfuGen) return;
			const answer = await app.call<string>('sfu_join', { conv, relay, secret, offer: pc.localDescription!.sdp });
			if (gen !== this.sfuGen) return;
			await pc.setRemoteDescription({ type: 'answer', sdp: answer });
		} catch (e) {
			if (gen !== this.sfuGen) return;
			app.toast('error', `Could not reach the relay that forwards this call: ${e}`);
		}
	}

	private onSfuTrack(ev: RTCTrackEvent) {
		const member = this.labels.get(ev.streams[0]?.id ?? '');
		const kind = ev.track.kind as 'audio' | 'video';
		if (!member || member === this.me) {
			// Unknown sender: without a key to check it against, never play it.
			ev.transceiver.direction = 'inactive';
			return;
		}
		this.transform(ev.receiver, { dir: 'recv', sender: member, kind });
		this.receivers.set(member, [...(this.receivers.get(member) ?? []).filter((r) => r.track.kind !== kind), ev.receiver]);
		const name = (this.roster[`${this.conv}:${this.channel}`] ?? []).find((x) => x.id === member)?.name ?? app.community?.members.find((m) => m.id === member)?.name ?? 'member';
		const p = this.peers.find((x) => x.id === member) ?? this.addPeer(member, name);
		p.state = this.sfuPc?.connectionState ?? 'new';
		const tracks = p.stream.getTracks().filter((t) => t.kind !== kind);
		p.stream = new MediaStream([...tracks, ev.track]);
		if (kind === 'audio') this.watchSpeaking(p.stream, () => p.id);
	}

	private makePc(p: Peer): RTCPeerConnection {
		const pc = new RTCPeerConnection(this.rtcConfig());
		pc.onicecandidate = (ev) => {
			// Relayed candidates only (and the empty end-of-candidates mark).
			const c = ev.candidate;
			if (c && (c.candidate === '' || c.type === 'relay' || / typ relay( |$)/.test(c.candidate))) this.signal(p.id, { type: 'ice', candidate: JSON.stringify(c.toJSON()) }).catch(() => {});
		};
		pc.onconnectionstatechange = () => {
			p.state = pc.connectionState;
			if (pc.connectionState === 'failed') pc.restartIce();
		};
		pc.ontrack = (ev) => {
			this.attach(ev.transceiver, p.id);
			const tracks = p.stream.getTracks().filter((t) => t.kind !== ev.track.kind);
			p.stream = new MediaStream([...tracks, ev.track]);
			if (ev.track.kind === 'audio') this.watchSpeaking(p.stream, () => p.id);
		};
		p.pc = pc;
		return pc;
	}

	/** Install SFrame transforms on a transceiver's sender and receiver. */
	private attach(t: RTCRtpTransceiver, peerId: string) {
		const kind = (t.receiver.track?.kind ?? 'audio') as 'audio' | 'video';
		this.transform(t.sender, { dir: 'send', sender: this.me, kind });
		this.transform(t.receiver, { dir: 'recv', sender: peerId, kind });
	}

	/** Install the SFrame transform on one sender or receiver, once. */
	private transform(target: RTCRtpSender | RTCRtpReceiver, options: { dir: 'send' | 'recv'; sender: string; kind: 'audio' | 'video' }) {
		if (!this.worker || this.attached.has(target)) return;
		this.attached.add(target);
		if (supportsScript) {
			const T = (window as any).RTCRtpScriptTransform;
			(target as any).transform = new T(this.worker, options);
		} else {
			const s = (target as any).createEncodedStreams();
			this.worker.postMessage({ type: 'stream', options, readable: s.readable, writable: s.writable }, [s.readable, s.writable]);
		}
	}

	private preferVp8(t: RTCRtpTransceiver) {
		const caps = RTCRtpReceiver.getCapabilities?.('video');
		if (!caps || !t.setCodecPreferences) return;
		const vp8 = caps.codecs.filter((c) => /vp8/i.test(c.mimeType));
		const rest = caps.codecs.filter((c) => /rtx|red|ulpfec/i.test(c.mimeType));
		if (vp8.length) t.setCodecPreferences([...vp8, ...rest]);
	}

	private async offer(p: Peer) {
		const pc = this.makePc(p);
		const audio = this.local?.getAudioTracks()[0] ?? null;
		const video = this.screenTrack ?? this.local?.getVideoTracks()[0] ?? null;
		const ta = pc.addTransceiver(audio ?? 'audio', { direction: 'sendrecv', streams: this.local ? [this.local] : [] });
		const tv = pc.addTransceiver(video ?? 'video', { direction: 'sendrecv' });
		// Transforms must be installed before any replaceTrack(): in Chromium /
		// WebView2 a replaceTrack(null) on an untransformed sender silently
		// disables every encoded transform later set on the connection, so
		// media would flow unencrypted (and the peer would reject it).
		this.attach(ta, p.id);
		this.attach(tv, p.id);
		this.preferVp8(tv);
		const o = await pc.createOffer();
		await pc.setLocalDescription(o);
		await this.signal(p.id, { type: 'offer', sdp: pc.localDescription!.sdp });
	}

	private async answer(p: Peer, sdp: string) {
		const pc = p.pc ?? this.makePc(p);
		await pc.setRemoteDescription({ type: 'offer', sdp });
		for (const t of pc.getTransceivers()) {
			this.attach(t, p.id); // before replaceTrack (see offer); usually already done in ontrack
			t.direction = 'sendrecv';
			if (t.receiver.track.kind === 'audio') await t.sender.replaceTrack(this.local?.getAudioTracks()[0] ?? null);
			else {
				await t.sender.replaceTrack(this.screenTrack ?? this.local?.getVideoTracks()[0] ?? null);
				this.preferVp8(t);
			}
		}
		this.flushIce(p);
		const a = await pc.createAnswer();
		await pc.setLocalDescription(a);
		await this.signal(p.id, { type: 'answer', sdp: pc.localDescription!.sdp });
	}

	// ---- voice activity ----------------------------------------------

	private watchSpeaking(stream: MediaStream, who: () => string): ReturnType<typeof setInterval> | null {
		if (!stream.getAudioTracks().length) return null;
		this.audioCtx ??= new AudioContext();
		const ctx = this.audioCtx;
		const src = ctx.createMediaStreamSource(stream);
		const an = ctx.createAnalyser();
		an.fftSize = 512;
		src.connect(an);
		const buf = new Uint8Array(an.fftSize);
		const loop = setInterval(() => {
			if (!this.active) return clearInterval(loop);
			an.getByteTimeDomainData(buf);
			let sum = 0;
			for (const v of buf) sum += (v - 128) ** 2;
			const rms = Math.sqrt(sum / buf.length);
			const on = rms > 6;
			const id = who();
			if (id === this.me) this.speaking = on && !this.muted;
			else {
				const p = this.peers.find((x) => x.id === id);
				if (p && p.speaking !== on) p.speaking = on;
			}
		}, 120);
		this.timers.push(loop);
		return loop;
	}
}

export const call = new CallController();

// Isolation problems (can't start, can't keep up) are told like other call news.
media.notice = (m) => app.toast('info', m);
