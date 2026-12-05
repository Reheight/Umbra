// @ts-nocheck: AudioWorkletGlobalScope is not in the DOM types this project checks against.
// Voice isolation, on the audio thread. Runs the umbra-voice WebAssembly
// module (apps/desktop/voice) on 10 ms frames of the microphone and outputs
// the cleaned audio 10 ms later. Plain JavaScript: it is loaded as is by
// audioWorklet.addModule, not bundled.
//
// processorOptions: { module: WebAssembly.Module, model?: ArrayBuffer,
//   engine: 'light' | 'strong', reduction: number (dB, 100 = no limit) }
// Messages in:  { reduction } | { engine }
// Messages out: { ready, engine } | { load } (share of real time spent, each
//   second) | { failed } (then it passes the microphone through untouched)

class Voice extends AudioWorkletProcessor {
	constructor(options) {
		super();
		const o = options.processorOptions;
		this.x = null;
		this.light = 0;
		this.strong = 0;
		this.engine = 0;
		this.inFill = 0;
		this.spent = 0;
		this.frames = 0;
		try {
			const mod = o.module instanceof WebAssembly.Module ? o.module : new WebAssembly.Module(o.module);
			this.x = new WebAssembly.Instance(mod, {}).exports;
			this.F = this.x.vx_frame();
			if (o.engine === 'strong' && o.model) {
				const bytes = new Uint8Array(o.model);
				const p = this.x.vx_alloc(bytes.length);
				new Uint8Array(this.x.memory.buffer, p, bytes.length).set(bytes);
				this.strong = this.x.vx_new_strong(p, bytes.length);
				this.x.vx_dealloc(p, bytes.length);
			}
			if (!this.strong) this.light = this.x.vx_new_light();
			this.engine = this.strong || this.light;
			this.reduction = o.reduction;
			this.x.vx_set_reduction(this.engine, o.reduction);
		} catch (e) {
			this.fail(e);
		}
		this.inBuf = new Float32Array(this.F || 480);
		// Output waits one frame, so a 128-sample block is always ready.
		this.ring = new Float32Array(4096);
		this.head = 0;
		this.avail = this.inBuf.length;
		this.port.onmessage = (ev) => this.message(ev.data);
		if (this.engine) this.port.postMessage({ ready: true, engine: this.strong ? 'strong' : 'light' });
		else if (!this.failed) this.fail('no engine');
	}

	fail(e) {
		this.failed = true;
		this.engine = 0;
		this.port.postMessage({ failed: String(e) });
	}

	message(m) {
		if (!this.x || this.failed) return;
		if (typeof m.reduction === 'number') {
			this.reduction = m.reduction;
			this.x.vx_set_reduction(this.engine, m.reduction);
		}
		if (m.engine === 'light' && this.engine !== this.light) {
			if (!this.light) this.light = this.x.vx_new_light();
			this.engine = this.light;
			this.x.vx_set_reduction(this.engine, this.reduction);
			if (this.strong) {
				this.x.vx_free(this.strong);
				this.strong = 0;
			}
			this.port.postMessage({ ready: true, engine: 'light' });
		}
	}

	frame() {
		const x = this.x;
		const F = this.inBuf.length;
		new Float32Array(x.memory.buffer, x.vx_input(this.engine), F).set(this.inBuf);
		const t0 = Date.now();
		x.vx_process(this.engine);
		this.spent += Date.now() - t0;
		const out = new Float32Array(x.memory.buffer, x.vx_output(this.engine), F);
		const n = this.ring.length;
		let w = (this.head + this.avail) % n;
		for (let i = 0; i < F; i++) {
			this.ring[w] = out[i];
			w = w + 1 === n ? 0 : w + 1;
		}
		this.avail += F;
		// Date.now() is coarse: report over a second of audio.
		if (++this.frames === 100) {
			this.port.postMessage({ load: this.spent / 1000 });
			this.frames = 0;
			this.spent = 0;
		}
	}

	process(inputs, outputs) {
		const input = inputs[0]?.[0];
		const output = outputs[0][0];
		if (!this.engine) {
			if (input) output.set(input);
			return true;
		}
		const F = this.inBuf.length;
		const block = input ?? new Float32Array(output.length);
		try {
			for (let i = 0; i < block.length; i++) {
				this.inBuf[this.inFill++] = block[i];
				if (this.inFill === F) {
					this.inFill = 0;
					this.frame();
				}
			}
		} catch (e) {
			// A trap leaves the module unusable: pass the microphone through.
			this.fail(e);
			if (input) output.set(input);
			return true;
		}
		const n = this.ring.length;
		for (let i = 0; i < output.length && this.avail > 0; i++) {
			output[i] = this.ring[this.head];
			this.head = this.head + 1 === n ? 0 : this.head + 1;
			this.avail--;
		}
		return true;
	}
}

registerProcessor('umbra-voice', Voice);
