/// <reference lib="webworker" />
// SFrame-style end-to-end media encryption for WebRTC encoded transforms.
//
// The group key comes from the MLS exporter (label "umbra-sframe-v1", context
// = channel id), so it changes with every MLS epoch and inherits the X-Wing
// (post-quantum hybrid) key agreement. Each sender gets its own AES-256-GCM
// key: HKDF(group key, salt = epoch, info = "umbra-sframe-sender:" + id), so
// two senders can never reuse a nonce under the same key.
//
// Frame layout:  [clear prefix][ciphertext + 16-byte tag][trailer]
// Trailer (13 bytes): epoch (1) | salt (4) | counter (8, big-endian)
// IV = salt || counter. AAD = clear prefix || trailer.
// The clear prefix keeps codec headers readable so the RTP packetizer and
// keyframe detection still work (VP8: 10 bytes on keyframes, 3 otherwise;
// Opus: the 1-byte TOC).

type Dir = 'send' | 'recv';
interface Opts {
	dir: Dir;
	/** Member id of the frame's sender (ourselves when dir = send). */
	sender: string;
	kind: 'audio' | 'video';
}

interface EncodedFrame {
	data: ArrayBuffer;
	type?: 'key' | 'delta' | 'empty';
}

const TRAILER = 13;
const MAX_EPOCHS = 3;

/** epoch byte -> raw group key bytes */
const groups = new Map<number, Uint8Array>();
let current = -1;
/** `${epoch}:${sender}` -> AES key */
const keys = new Map<string, Promise<CryptoKey>>();
const enc = new TextEncoder();

const salt = crypto.getRandomValues(new Uint8Array(4));
let counter = BigInt(Math.floor(Math.random() * 2 ** 20));
const stats = { encrypted: 0, decrypted: 0, failed: 0, noKey: 0 };

function senderKey(epoch: number, sender: string): Promise<CryptoKey> | null {
	const id = `${epoch}:${sender}`;
	let k = keys.get(id);
	if (k) return k;
	const raw = groups.get(epoch);
	if (!raw) return null;
	k = crypto.subtle
		.importKey('raw', raw as BufferSource, 'HKDF', false, ['deriveKey'])
		.then((base) =>
			crypto.subtle.deriveKey(
				{ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array([epoch]), info: enc.encode('umbra-sframe-sender:' + sender) },
				base,
				{ name: 'AES-GCM', length: 256 },
				false,
				['encrypt', 'decrypt']
			)
		);
	keys.set(id, k);
	return k;
}

function setKey(epoch: number, key: Uint8Array) {
	const e = epoch & 0xff;
	groups.set(e, key);
	for (const k of keys.keys()) if (k.startsWith(e + ':')) keys.delete(k);
	current = e;
	// Keep a few old epochs so frames in flight during a rekey still decrypt.
	const order: number[] = [];
	for (let i = 0; i < 256 && order.length < MAX_EPOCHS; i++) {
		const x = (e - i + 256) & 0xff;
		if (groups.has(x)) order.push(x);
	}
	for (const x of [...groups.keys()]) {
		if (!order.includes(x)) {
			groups.delete(x);
			for (const k of keys.keys()) if (k.startsWith(x + ':')) keys.delete(k);
		}
	}
}

function prefixLen(kind: Opts['kind'], frame: EncodedFrame, data: Uint8Array): number {
	if (kind === 'audio') return Math.min(1, data.length);
	// VP8 payload descriptor: keyframes carry a 10-byte header, deltas 3.
	const key = frame.type ? frame.type === 'key' : (data[0] & 1) === 0;
	return Math.min(key ? 10 : 3, data.length);
}

async function encrypt(opts: Opts, frame: EncodedFrame, ctl: TransformStreamDefaultController<EncodedFrame>) {
	if (current < 0) {
		stats.noKey++;
		return; // drop: never send media in the clear
	}
	const key = senderKey(current, opts.sender);
	if (!key) return;
	const data = new Uint8Array(frame.data);
	const p = prefixLen(opts.kind, frame, data);
	const trailer = new Uint8Array(TRAILER);
	trailer[0] = current;
	trailer.set(salt, 1);
	counter++;
	new DataView(trailer.buffer).setBigUint64(5, counter);
	const iv = trailer.slice(1);
	const aad = new Uint8Array(p + TRAILER);
	aad.set(data.subarray(0, p));
	aad.set(trailer, p);
	const ct = new Uint8Array(
		await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, await key, data.subarray(p))
	);
	const out = new Uint8Array(p + ct.length + TRAILER);
	out.set(data.subarray(0, p));
	out.set(ct, p);
	out.set(trailer, p + ct.length);
	frame.data = out.buffer;
	stats.encrypted++;
	ctl.enqueue(frame);
}

async function decrypt(opts: Opts, frame: EncodedFrame, ctl: TransformStreamDefaultController<EncodedFrame>) {
	const data = new Uint8Array(frame.data);
	if (data.length < TRAILER + 17) {
		stats.failed++;
		return;
	}
	const trailer = data.subarray(data.length - TRAILER);
	const epoch = trailer[0];
	const key = senderKey(epoch, opts.sender);
	if (!key) {
		stats.noKey++;
		return;
	}
	const body = data.subarray(0, data.length - TRAILER);
	const p = prefixLen(opts.kind, frame, body);
	const aad = new Uint8Array(p + TRAILER);
	aad.set(body.subarray(0, p));
	aad.set(trailer, p);
	try {
		const pt = new Uint8Array(
			await crypto.subtle.decrypt({ name: 'AES-GCM', iv: trailer.slice(1), additionalData: aad }, await key, body.subarray(p))
		);
		const out = new Uint8Array(p + pt.length);
		out.set(body.subarray(0, p));
		out.set(pt, p);
		frame.data = out.buffer;
		stats.decrypted++;
		ctl.enqueue(frame);
	} catch {
		stats.failed++; // tampered, wrong key, or unencrypted: drop
	}
}

function pipe(opts: Opts, readable: ReadableStream<EncodedFrame>, writable: WritableStream<EncodedFrame>) {
	const f = opts.dir === 'send' ? encrypt : decrypt;
	readable
		.pipeThrough(new TransformStream<EncodedFrame, EncodedFrame>({ transform: (frame, ctl) => f(opts, frame, ctl) }))
		.pipeTo(writable)
		.catch(() => {});
}

// RTCRtpScriptTransform path (WebKit, Firefox, recent Chromium).
(self as any).onrtctransform = (ev: any) => {
	const t = ev.transformer;
	pipe(t.options as Opts, t.readable, t.writable);
};

self.onmessage = (ev: MessageEvent) => {
	const m = ev.data;
	if (m.type === 'key') {
		const bin = atob(m.key);
		const raw = new Uint8Array(bin.length);
		for (let i = 0; i < bin.length; i++) raw[i] = bin.charCodeAt(i);
		setKey(m.epoch, raw);
	} else if (m.type === 'stream') {
		// createEncodedStreams path (Chromium / WebView2).
		pipe(m.options, m.readable, m.writable);
	} else if (m.type === 'stats') {
		(self as any).postMessage({ type: 'stats', ...stats });
	}
};
