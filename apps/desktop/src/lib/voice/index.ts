// Voice isolation on this device: the microphone goes through an
// AudioWorklet running RNNoise (light) or DeepFilterNet 3 (strong), and calls
// send what comes out. Nothing leaves the device for this.
//
// The engines are built by scripts/build-voice.mjs into static/voice/.

import workletUrl from './worklet.js?url';

export type Engine = 'light' | 'strong';

/** A microphone track with isolation on it, and how to adjust it while it runs. */
export interface Isolated {
	track: MediaStreamTrack;
	/** The engine running now: 'strong' drops to 'light' when the device can't keep up. */
	readonly engine: Engine;
	/** Share of real time the engine takes on the audio thread, over the last second. */
	readonly load: number;
	setReduction(db: number): void;
}

const live = new Set<Isolated>();

/** Everything isolated now (a call, a mic test). */
export function running(): Iterable<Isolated> {
	return live;
}

const cache = new Map<string, Promise<ArrayBuffer>>();
function fetchOnce(path: string): Promise<ArrayBuffer> {
	let p = cache.get(path);
	if (!p) {
		p = fetch(path).then((r) => {
			if (!r.ok) throw new Error(`${path}: ${r.status}`);
			return r.arrayBuffer();
		});
		p.catch(() => cache.delete(path));
		cache.set(path, p);
	}
	return p;
}

const compiled = new Map<Engine, Promise<WebAssembly.Module>>();
function module(engine: Engine): Promise<WebAssembly.Module> {
	let p = compiled.get(engine);
	if (!p) {
		p = fetchOnce(`/voice/${engine}.wasm`).then((b) => WebAssembly.compile(b));
		p.catch(() => compiled.delete(engine));
		compiled.set(engine, p);
	}
	return p;
}

/** Load the engine ahead of use, so a call doesn't wait for it. */
export function preload(engine: Engine) {
	module(engine).catch(() => {});
	if (engine === 'strong') fetchOnce('/voice/deepfilternet3.bin').catch(() => {});
}

/** Over this share of real time for OVERLOAD_SECONDS, strong drops to light. */
const OVERLOAD = 0.6;
const OVERLOAD_SECONDS = 3;

/**
 * Run `track` through `engine`. The returned track ends the microphone and
 * the audio graph when stopped. Throws if the engine can't be loaded or
 * started: the caller keeps the plain microphone.
 */
export async function isolate(track: MediaStreamTrack, engine: Engine, reduction: number, onDowngrade?: () => void): Promise<Isolated> {
	const [mod, model] = await Promise.all([module(engine), engine === 'strong' ? fetchOnce('/voice/deepfilternet3.bin') : undefined]);
	// Both engines work at 48 kHz; the WebView resamples the microphone to it.
	const ctx = new AudioContext({ sampleRate: 48_000, latencyHint: 'interactive' });
	try {
		await ctx.audioWorklet.addModule(workletUrl);
		const src = ctx.createMediaStreamSource(new MediaStream([track]));
		const opts = (m: WebAssembly.Module | ArrayBuffer) =>
			new AudioWorkletNode(ctx, 'umbra-voice', {
				numberOfInputs: 1,
				numberOfOutputs: 1,
				outputChannelCount: [1],
				channelCount: 1,
				channelCountMode: 'explicit',
				processorOptions: { module: m, model, engine, reduction }
			});
		let node: AudioWorkletNode;
		try {
			node = opts(mod);
		} catch {
			// A WebView that can't hand a compiled module to the audio thread
			// gets the bytes, and compiles there.
			node = opts(await fetchOnce(`/voice/${engine}.wasm`));
		}
		const dest = ctx.createMediaStreamDestination();
		dest.channelCount = 1;
		src.connect(node).connect(dest);

		const out = dest.stream.getAudioTracks()[0];
		let over = 0;
		const state: Isolated = {
			track: out,
			engine,
			load: 0,
			setReduction: (db) => node.port.postMessage({ reduction: db })
		};
		const ready = new Promise<void>((resolve, reject) => {
			node.port.onmessage = (ev) => {
				const m = ev.data;
				if (m.ready) {
					(state as { engine: Engine }).engine = m.engine;
					resolve();
				} else if (m.failed) {
					reject(new Error(m.failed));
					console.warn('voice isolation stopped:', m.failed);
				} else if (typeof m.load === 'number') {
					(state as { load: number }).load = m.load;
					over = m.load > OVERLOAD ? over + 1 : 0;
					if (over >= OVERLOAD_SECONDS && state.engine === 'strong') {
						over = 0;
						node.port.postMessage({ engine: 'light' });
						onDowngrade?.();
					}
				}
			};
		});
		await ctx.resume().catch(() => {});
		await ready;

		const stop = out.stop.bind(out);
		const end = () => {
			live.delete(state);
			stop();
			track.stop();
			src.disconnect();
			node.disconnect();
			ctx.close().catch(() => {});
		};
		out.stop = end;
		track.addEventListener('ended', end);
		live.add(state);
		return state;
	} catch (e) {
		ctx.close().catch(() => {});
		throw e;
	}
}
