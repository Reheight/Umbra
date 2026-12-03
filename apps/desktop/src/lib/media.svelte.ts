// Voice and video devices, and how they are used. Device IDs only mean
// something on one machine, so these choices stay on this device.

const KEY = 'umbra-media';

export type ScreenQuality = '720p' | '1080p' | 'source';

interface Saved {
	input: string;
	output: string;
	camera: string;
	echo: boolean;
	noise: boolean;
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
	noise: true,
	agc: true,
	outVolume: 1,
	screenQuality: '1080p',
	screenFps: 30
};

function load(): Saved {
	try {
		return { ...DEFAULTS, ...JSON.parse(localStorage.getItem(KEY) ?? '{}') };
	} catch {
		return { ...DEFAULTS };
	}
}

class MediaPrefs {
	input = $state('default');
	output = $state('default');
	camera = $state('default');
	echo = $state(true);
	noise = $state(true);
	agc = $state(true);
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
			noise: this.noise,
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
			noiseSuppression: this.noise,
			autoGainControl: this.agc
		};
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

/** Try `constraints`; if the chosen device is gone or busy, fall back to the default one. */
export async function capture(constraints: MediaStreamConstraints): Promise<MediaStream> {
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
