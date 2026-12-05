// Voice and video devices, and how they are used. Device IDs only mean
// something on one machine, so these choices stay on this device.

import { isolate, preload, running, type Engine } from './voice/index.ts';

const KEY = 'umbra-media';

/**
 * How background noise is taken out of the microphone:
 * - off: not at all
 * - browser: the WebView's own noise suppression (steady noise only)
 * - light: RNNoise on this device, for any computer
 * - strong: DeepFilterNet 3 on this device, closest to commercial voice
 *   isolation; drops to light by itself when the computer can't keep up
 */
export type Isolation = 'off' | 'browser' | Engine;

export type ScreenQuality = '720p' | '1080p' | 'source';

interface Saved {
	input: string;
	output: string;
	camera: string;
	echo: boolean;
	isolation: Isolation;
	/** dB: the most the background is turned down (light and strong). 100: no limit. */
	reduction: number;
	agc: boolean;
	/** 0..1: how loud other people play, on top of each person's own volume. */
	outVolume: number;
	screenQuality: ScreenQuality;
	screenFps: number;
}

const DEFAULTS: Saved = {
	input: 'default',
	output: 'default',
	camera: 'default',
	echo: true,
	isolation: 'light',
	reduction: 100,
	agc: true,
	outVolume: 1,
	screenQuality: '1080p',
	screenFps: 30
};

function load(): Saved {
	try {
		const s = JSON.parse(localStorage.getItem(KEY) ?? '{}');
		// Before isolation, there was a noise suppression switch.
		if (s.isolation === undefined && s.noise === false) s.isolation = 'off';
		delete s.noise;
		return { ...DEFAULTS, ...s };
	} catch {
		return { ...DEFAULTS };
	}
}

class MediaPrefs {
	input = $state('default');
	output = $state('default');
	camera = $state('default');
	echo = $state(true);
	isolation = $state<Isolation>('light');
	reduction = $state(100);
	agc = $state(true);
	/** Told to the user when isolation can't run as chosen (set by the call code). */
	notice: (msg: string) => void = (m) => console.warn(m);
	outVolume = $state(1);
	screenQuality = $state<ScreenQuality>('1080p');
	screenFps = $state(30);
	/** Devices the system reports. Names stay empty until capture has been allowed once. */
	devices = $state.raw<MediaDeviceInfo[]>([]);

	constructor() {
		Object.assign(this, load());
		if (typeof navigator !== 'undefined' && navigator.mediaDevices) {
			navigator.mediaDevices.addEventListener?.('devicechange', () => this.refresh());
		}
	}

	save() {
		const s: Saved = {
			input: this.input,
			output: this.output,
			camera: this.camera,
			echo: this.echo,
			isolation: this.isolation,
			reduction: this.reduction,
			agc: this.agc,
			outVolume: this.outVolume,
			screenQuality: this.screenQuality,
			screenFps: this.screenFps
		};
		try {
			localStorage.setItem(KEY, JSON.stringify(s));
		} catch {
			/* storage unavailable: the choice lasts for this session */
		}
	}

	async refresh() {
		try {
			this.devices = (await navigator.mediaDevices?.enumerateDevices()) ?? [];
		} catch {
			this.devices = [];
		}
	}

	list(kind: MediaDeviceKind) {
		return this.devices.filter((d) => d.kind === kind && d.deviceId && d.deviceId !== 'communications');
	}

	/** Whether the system has told us device names (it does after capture was allowed once). */
	get named() {
		return this.devices.some((d) => !!d.label);
	}

	/** A chosen device that is no longer plugged in falls back to the default. */
	private pick(kind: MediaDeviceKind, id: string): string | undefined {
		if (!id || id === 'default') return undefined;
		return this.list(kind).some((d) => d.deviceId === id) || !this.devices.length ? id : undefined;
	}

	audio(): MediaTrackConstraints {
		const id = this.pick('audioinput', this.input);
		return {
			...(id ? { deviceId: { exact: id } } : {}),
			echoCancellation: this.echo,
			// Isolation on this device replaces the WebView's: both at once
			// make voices sound thin.
			noiseSuppression: this.isolation === 'browser',
			autoGainControl: this.agc
		};
	}

	/** Change how far the background is turned down, live. */
	setReduction(db: number) {
		this.reduction = db;
		for (const i of running()) i.setReduction(db);
	}

	/** Start loading the chosen engine, so a call doesn't wait for it. */
	warm() {
		if (this.isolation === 'light' || this.isolation === 'strong') preload(this.isolation);
	}

	video(): MediaTrackConstraints {
		const id = this.pick('videoinput', this.camera);
		return { ...(id ? { deviceId: { exact: id } } : {}), width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 30 } };
	}

	screen(): MediaTrackConstraints {
		const h = this.screenQuality === '720p' ? 720 : this.screenQuality === '1080p' ? 1080 : undefined;
		return { frameRate: { ideal: this.screenFps, max: this.screenFps }, ...(h ? { height: { ideal: h, max: h } } : {}) };
	}

	/** Where remote audio plays: undefined for the system default. */
	get sink(): string {
		return this.pick('audiooutput', this.output) ?? '';
	}
}

export const media = new MediaPrefs();

/**
 * Try `constraints`; if the chosen device is gone or busy, fall back to the
 * default one. The microphone comes with the chosen isolation on it.
 */
export async function capture(constraints: MediaStreamConstraints): Promise<MediaStream> {
	const s = await open(constraints);
	const mic = s.getAudioTracks()[0];
	const engine = media.isolation;
	if (!mic || (engine !== 'light' && engine !== 'strong')) return s;
	try {
		const iso = await isolate(mic, engine, media.reduction, () =>
			media.notice('This computer can’t keep up with strong voice isolation right now, so the call switched to light. Choose light in Voice settings to keep it that way.')
		);
		if (mic.readyState === 'ended') {
			iso.track.stop();
			return s;
		}
		return new MediaStream([iso.track, ...s.getVideoTracks()]);
	} catch (e) {
		console.warn('voice isolation unavailable:', e);
		// The WebView's own suppression is better than none.
		await mic.applyConstraints({ ...media.audio(), noiseSuppression: true }).catch(() => {});
		media.notice('Voice isolation could not start, so the standard noise suppression is used instead.');
		return s;
	}
}

async function open(constraints: MediaStreamConstraints): Promise<MediaStream> {
	try {
		return await navigator.mediaDevices.getUserMedia(constraints);
	} catch (e) {
		const name = e instanceof DOMException ? e.name : '';
		if (name !== 'OverconstrainedError' && name !== 'NotFoundError') throw e;
		const strip = (c: boolean | MediaTrackConstraints | undefined) => {
			if (!c || c === true) return c;
			const { deviceId: _d, ...rest } = c;
			return rest;
		};
		return navigator.mediaDevices.getUserMedia({ audio: strip(constraints.audio), video: strip(constraints.video) });
	}
}

/** Play an element through the chosen output device, where the WebView allows it. */
export function setSink(el: HTMLMediaElement, sink: string) {
	const e = el as HTMLMediaElement & { setSinkId?: (id: string) => Promise<void>; sinkId?: string };
	if (e.setSinkId && e.sinkId !== sink) e.setSinkId(sink).catch(() => {});
}
