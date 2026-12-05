<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { call } from '#lib/call.svelte.ts';
	import { capture, media, setSink, type Isolation, type ScreenQuality } from '#lib/media.svelte.ts';
	import { running } from '#lib/voice/index.ts';
	import Icon from './Icon.svelte';
	import Toggle from './Toggle.svelte';

	let micStream = $state<MediaStream | null>(null);
	let camStream = $state<MediaStream | null>(null);
	let level = $state(0);
	let err = $state('');
	let meterCtx: AudioContext | null = null;
	let meterLoop = 0;
	/** Play the mic test back, to hear what others would. */
	let hear = $state(false);
	let hearEl: HTMLAudioElement | null = null;
	/** The isolation engine running in the mic test, and its share of real time. */
	let engineNow = $state<'light' | 'strong' | null>(null);
	let load = $state(0);

	onMount(() => {
		media.refresh();
		media.warm();
	});
	onDestroy(() => {
		stopMic();
		stopCam();
	});

	const inputs = $derived(media.list('audioinput'));
	const outputs = $derived(media.list('audiooutput'));
	const cameras = $derived(media.list('videoinput'));
	const canPickOutput = typeof HTMLMediaElement !== 'undefined' && 'setSinkId' in HTMLMediaElement.prototype;

	function label(d: MediaDeviceInfo, i: number, what: string) {
		if (d.deviceId === 'default') return d.label ? `Default (${d.label.replace(/^Default - /, '')})` : 'System default';
		return d.label || `${what} ${i + 1}`;
	}

	function fail(e: unknown, what: string) {
		const name = e instanceof DOMException ? e.name : '';
		err = name === 'NotAllowedError' ? `Access to the ${what} was refused. Allow it in Windows Settings → Privacy & security.` : name === 'NotFoundError' ? `No ${what} found.` : `Could not use the ${what}: ${e instanceof Error ? e.message : e}`;
	}

	async function testMic() {
		if (micStream) return stopMic();
		err = '';
		if (!call.consent.mic) await call.setConsent('mic', true);
		try {
			micStream = await capture({ audio: media.audio() });
		} catch (e) {
			return fail(e, 'microphone');
		}
		await media.refresh();
		meterCtx = new AudioContext();
		const an = meterCtx.createAnalyser();
		an.fftSize = 1024;
		meterCtx.createMediaStreamSource(micStream).connect(an);
		const buf = new Float32Array(an.fftSize);
		if (hear) playBack(true);
		let frame = 0;
		const tick = () => {
			if (++frame % 15 === 0) {
				const iso = [...running()].find((i) => micStream?.getAudioTracks().includes(i.track));
				engineNow = iso?.engine ?? null;
				load = iso?.load ?? 0;
			}
			an.getFloatTimeDomainData(buf);
			let peak = 0;
			for (const v of buf) peak = Math.max(peak, Math.abs(v));
			level = Math.max(peak, level * 0.85);
			meterLoop = requestAnimationFrame(tick);
		};
		tick();
	}

	function playBack(on: boolean) {
		if (on && micStream) {
			hearEl ??= new Audio();
			hearEl.srcObject = micStream;
			hearEl.volume = media.outVolume;
			setSink(hearEl, media.sink);
			hearEl.play().catch(() => {});
		} else if (hearEl) {
			hearEl.pause();
			hearEl.srcObject = null;
		}
	}

	function setHear(on: boolean) {
		hear = on;
		playBack(on);
	}

	function stopMic() {
		cancelAnimationFrame(meterLoop);
		playBack(false);
		engineNow = null;
		load = 0;
		micStream?.getTracks().forEach((t) => t.stop());
		micStream = null;
		meterCtx?.close().catch(() => {});
		meterCtx = null;
		level = 0;
	}

	async function testCam() {
		if (camStream) return stopCam();
		err = '';
		if (!call.consent.cam) await call.setConsent('cam', true);
		try {
			camStream = await capture({ video: media.video() });
		} catch (e) {
			return fail(e, 'camera');
		}
		await media.refresh();
	}

	function stopCam() {
		camStream?.getTracks().forEach((t) => t.stop());
		camStream = null;
	}

	let playing = $state(false);
	async function testOutput() {
		if (playing) return;
		playing = true;
		const ctx = new AudioContext();
		const dest = ctx.createMediaStreamDestination();
		const gain = ctx.createGain();
		gain.connect(dest);
		const t0 = ctx.currentTime;
		[523.25, 659.25, 783.99].forEach((f, i) => {
			const o = ctx.createOscillator();
			o.frequency.value = f;
			o.connect(gain);
			o.start(t0 + i * 0.18);
			o.stop(t0 + i * 0.18 + 0.16);
		});
		gain.gain.value = 0.25;
		const el = new Audio();
		el.srcObject = dest.stream;
		el.volume = media.outVolume;
		setSink(el, media.sink);
		await el.play().catch(() => {});
		setTimeout(() => {
			el.srcObject = null;
			ctx.close().catch(() => {});
			playing = false;
		}, 800);
	}

	async function setInput(id: string) {
		media.input = id;
		media.save();
		if (micStream) {
			stopMic();
			await testMic();
		}
		if (call.active) await call.switchInput();
	}

	async function setProcessing(k: 'echo' | 'agc', on: boolean) {
		media[k] = on;
		media.save();
		await recapture();
	}

	async function setIsolation(v: Isolation) {
		if (media.isolation === v) return;
		media.isolation = v;
		media.save();
		media.warm();
		await recapture();
	}

	async function recapture() {
		if (micStream) {
			stopMic();
			await testMic();
		}
		if (call.active) await call.switchInput();
	}

	async function setCamera(id: string) {
		media.camera = id;
		media.save();
		if (camStream) {
			stopCam();
			await testCam();
		}
		if (call.active) await call.switchCamera();
	}

	function preview(node: HTMLVideoElement, s: MediaStream | null) {
		node.srcObject = s;
		return { update: (x: MediaStream | null) => (node.srcObject = x) };
	}

	const ISOLATION: [Isolation, string, string][] = [
		['off', 'Off', 'Your microphone as it is.'],
		['browser', 'Standard', 'Filters steady noise like fans and hum. Uses almost nothing.'],
		['light', 'Light', 'Removes most background noise, on this device. Fine for any computer.'],
		['strong', 'Strong', 'Removes almost everything but your voice: typing, dogs, traffic, music. Needs a recent computer; switches to Light by itself if this one can’t keep up.']
	];

	const reductionLabel = $derived(media.reduction >= 100 ? 'Full' : `Up to ${media.reduction} dB`);

	const QUALITY: [ScreenQuality, string][] = [
		['720p', '720p'],
		['1080p', '1080p'],
		['source', 'Source']
	];
</script>

<div data-testid="voice-settings">
	{#if !media.named}
		<div class="mb-4 flex items-start gap-3 rounded-lg bg-bg-0 p-3 text-sm text-muted">
			<Icon name="info" size={16} class="mt-0.5 shrink-0 text-accent" />
			<span>Windows only tells Umbra the names of your devices after a microphone or camera has been used once. Run a mic test below to see them.</span>
		</div>
	{/if}
	{#if err}<div class="mb-4 rounded-lg bg-danger/10 p-3 text-sm text-danger">{err}</div>{/if}

	<div class="mb-5 grid grid-cols-2 gap-4">
		<label class="block">
			<span class="label">Input device</span>
			<select class="input" data-testid="input-device" value={media.input} onchange={(e) => setInput(e.currentTarget.value)}>
				{#if !inputs.some((d) => d.deviceId === 'default')}<option value="default">System default</option>{/if}
				{#each inputs as d, i (d.deviceId)}<option value={d.deviceId}>{label(d, i, 'Microphone')}</option>{/each}
			</select>
		</label>
		<label class="block">
			<span class="label">Output device</span>
			<select class="input" data-testid="output-device" value={media.output} disabled={!canPickOutput} onchange={(e) => ((media.output = e.currentTarget.value), media.save())}>
				{#if !outputs.some((d) => d.deviceId === 'default')}<option value="default">System default</option>{/if}
				{#each outputs as d, i (d.deviceId)}<option value={d.deviceId}>{label(d, i, 'Speakers')}</option>{/each}
			</select>
		</label>
		<div>
			<span class="label">Mic test</span>
			<div class="flex items-center gap-3">
				<button class="btn {micStream ? 'btn-primary' : ''}" data-testid="mic-test" onclick={testMic}>{micStream ? 'Stop' : "Let's check"}</button>
				<div class="relative h-2.5 flex-1 overflow-hidden rounded-full bg-bg-0">
					<div class="absolute inset-y-0 left-0 rounded-full transition-[width] duration-75 {level > 0.9 ? 'bg-danger' : 'bg-ok'}" style="width: {Math.min(100, level * 140)}%"></div>
				</div>
			</div>
			<label class="mt-2 flex items-center gap-2 text-xs text-muted">
				<Toggle label="Hear yourself" checked={hear} onchange={setHear} />
				Hear yourself (use headphones)
			</label>
		</div>
		<div>
			<span class="label">Output volume · {Math.round(media.outVolume * 100)}%</span>
			<div class="flex items-center gap-3">
				<input type="range" class="flex-1 accent-[var(--color-accent)]" min="0" max="1" step="0.01" bind:value={media.outVolume} onchange={() => media.save()} />
				<button class="btn" onclick={testOutput} disabled={playing}><Icon name="volume" size={15} /> Test</button>
			</div>
		</div>
	</div>

	<div class="label">Background noise</div>
	<div class="mb-3 flex flex-col gap-2">
		<div class="flex gap-1" role="radiogroup" aria-label="Background noise">
			{#each ISOLATION as [v, t] (v)}
				<button class="btn flex-1 {media.isolation === v ? 'btn-primary' : ''}" role="radio" aria-checked={media.isolation === v} data-testid="isolation-{v}" onclick={() => setIsolation(v)}>{t}</button>
			{/each}
		</div>
		<p class="text-xs text-faint">{ISOLATION.find(([v]) => v === media.isolation)?.[2]} {media.isolation === 'light' || media.isolation === 'strong' ? 'Your voice never leaves this device for this.' : ''}</p>
		{#if media.isolation === 'light' || media.isolation === 'strong'}
			<div class="rounded-lg bg-bg-0 p-3 text-sm">
				<div class="flex items-center justify-between">
					<span class="font-semibold">Reduction</span>
					<span class="text-xs text-muted">{reductionLabel}</span>
				</div>
				<input
					type="range"
					class="mt-1 w-full accent-[var(--color-accent)]"
					aria-label="Reduction"
					min="6"
					max="51"
					step="1"
					value={media.reduction >= 100 ? 51 : Math.min(media.reduction, 50)}
					oninput={(e) => {
						// The last step is no limit at all.
						const v = +e.currentTarget.value;
						media.setReduction(v > 50 ? 100 : v);
					}}
					onchange={() => media.save()}
				/>
				<div class="text-xs text-faint">Lower leaves a little of the room in, which can sound more natural.</div>
			</div>
		{/if}
		{#if micStream && engineNow}
			<p class="text-xs text-muted" data-testid="isolation-load">
				Mic test: {engineNow === 'strong' ? 'Strong' : 'Light'} isolation, using {Math.max(1, Math.round(load * 100))}% of one processor core.
				{#if engineNow !== media.isolation}<span class="text-warn">This computer couldn’t keep up with Strong.</span>{/if}
			</p>
		{/if}
	</div>

	<div class="label">Voice processing</div>
	<div class="mb-5 flex flex-col gap-2">
		{#each [['echo', 'Echo cancellation', 'Stops others hearing themselves through your speakers.'], ['agc', 'Automatic gain control', 'Keeps your voice at an even volume.']] as [k, t, d] (k)}
			<div class="flex items-center gap-3 rounded-lg bg-bg-0 p-3 text-sm">
				<div class="min-w-0 flex-1">
					<div class="font-semibold">{t}</div>
					<div class="text-xs text-faint">{d}</div>
				</div>
				<Toggle label={t} checked={media[k as 'echo' | 'agc']} onchange={(v) => setProcessing(k as 'echo' | 'agc', v)} />
			</div>
		{/each}
	</div>

	<div class="label">Video</div>
	<div class="mb-5 grid grid-cols-2 gap-4">
		<div class="flex flex-col gap-3">
			<label class="block">
				<span class="label">Camera</span>
				<select class="input" data-testid="camera-device" value={media.camera} onchange={(e) => setCamera(e.currentTarget.value)}>
					{#if !cameras.some((d) => d.deviceId === 'default')}<option value="default">System default</option>{/if}
					{#each cameras as d, i (d.deviceId)}<option value={d.deviceId}>{label(d, i, 'Camera')}</option>{/each}
				</select>
			</label>
			<button class="btn self-start {camStream ? 'btn-primary' : ''}" data-testid="cam-test" onclick={testCam}>{camStream ? 'Stop preview' : 'Preview camera'}</button>
		</div>
		<div class="grid aspect-video place-items-center overflow-hidden rounded-lg bg-bg-0">
			{#if camStream}
				<video autoplay playsinline muted use:preview={camStream} class="h-full w-full -scale-x-100 object-cover"></video>
			{:else}
				<Icon name="videooff" size={28} class="text-faint" />
			{/if}
		</div>
	</div>

	<div class="label">Screen share</div>
	<div class="grid grid-cols-2 gap-4">
		<div>
			<span class="label">Resolution</span>
			<div class="flex gap-1">
				{#each QUALITY as [v, t] (v)}
					<button class="btn flex-1 {media.screenQuality === v ? 'btn-primary' : ''}" onclick={() => ((media.screenQuality = v), media.save())}>{t}</button>
				{/each}
			</div>
		</div>
		<div>
			<span class="label">Frame rate</span>
			<div class="flex gap-1">
				{#each [15, 30, 60] as f (f)}
					<button class="btn flex-1 {media.screenFps === f ? 'btn-primary' : ''}" onclick={() => ((media.screenFps = f), media.save())}>{f} fps</button>
				{/each}
			</div>
		</div>
	</div>
	<p class="mt-2 text-xs text-muted">Higher settings use more of your upload. These apply the next time you start sharing.</p>
</div>
