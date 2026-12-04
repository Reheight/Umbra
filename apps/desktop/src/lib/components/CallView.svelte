<script lang="ts">
	import { call } from '#lib/call.svelte.ts';
	import { app } from '#lib/state.svelte.ts';
	import Avatar from './Avatar.svelte';
	import Icon from './Icon.svelte';
	import Modal from './Modal.svelte';
	import { contextmenu } from '#lib/menu.svelte.ts';
	import { memberMenu } from '#lib/menus.ts';
	import { media as prefs, setSink } from '#lib/media.svelte.ts';

	function media(node: HTMLMediaElement, src: MediaStream | null) {
		node.srcObject = src;
		return {
			update(s: MediaStream | null) {
				if (node.srcObject !== s) node.srcObject = s;
			}
		};
	}

	/** Each person's own volume times the output volume from Settings, on the chosen output device. */
	function volume(node: HTMLAudioElement, o: { v: number; out: number; sink: string }) {
		const apply = (x: typeof o) => {
			node.volume = Math.max(0, Math.min(1, x.v * x.out));
			setSink(node, x.sink);
		};
		apply(o);
		return { update: apply };
	}

	const myId = $derived(app.community?.myId ?? '');
	const myName = $derived(app.community?.members.find((m) => m.id === myId)?.name ?? app.profile?.displayName ?? 'You');
	const tiles = $derived(1 + call.peers.length);
	/** Phones fit two tiles across at most, and scroll when there are more. */
	let narrow = $state(typeof matchMedia === 'function' && matchMedia('(max-width: 767px)').matches);
	const cols = $derived(tiles <= 1 ? 1 : tiles <= 4 || narrow ? 2 : 3);
	const localVideo = $derived(call.screen ? call.screenStream : call.video ? call.local : null);
</script>

<svelte:window onresize={() => (narrow = matchMedia('(max-width: 767px)').matches)} />

{#if call.permRequest}
	{@const kinds = call.permRequest.kinds}
	{@const what = kinds.length === 2 ? 'microphone and camera' : kinds[0] === 'mic' ? 'microphone' : 'camera'}
	<Modal title="Allow Umbra to use your {what}?" onclose={() => call.answerPermission(false)}>
		<div class="flex flex-col gap-3 text-sm" data-testid="media-permission">
			{#each kinds as k (k)}
				<div class="flex items-start gap-3 rounded-lg bg-bg-0 p-3">
					<Icon name={k === 'mic' ? 'mic' : 'video'} size={18} class="shrink-0 text-accent" />
					<div>
						<div class="font-semibold">{k === 'mic' ? 'Microphone' : 'Camera'}</div>
						<div class="text-muted">
							{k === 'mic' ? 'Used only while you are in a voice channel. Mute stops sending your voice.' : 'Used only while your camera is switched on in a call.'}
						</div>
					</div>
				</div>
			{/each}
			<p class="text-muted">
				Audio and video are encrypted on this device before they are sent, so only people in the call can hear or see you. Nothing is recorded. You can withdraw this in Settings → Privacy & network.
			</p>
			<p class="text-xs text-faint">Your system may show its own prompt the first time as well.</p>
		</div>
		{#snippet footer()}
			<button class="btn" onclick={() => call.answerPermission(false)}>Not now</button>
			<button class="btn btn-primary" onclick={() => call.answerPermission(true)}>Allow</button>
		{/snippet}
	</Modal>
{/if}

<!-- Remote audio always plays while in a call, expanded or not. -->
{#each call.peers as p (p.id)}
	<audio data-peer={p.id} autoplay use:media={p.stream} use:volume={{ v: p.volume, out: prefs.outVolume, sink: prefs.sink }} muted={call.deafened}></audio>
{/each}

{#if call.active && call.expanded}
	<div class="pop safe-pad fixed inset-0 z-40 flex flex-col bg-bg-0">
		<header class="flex h-[3.25rem] items-center gap-3 px-4">
			<Icon name="volume" size={18} class="text-faint" />
			<span class="font-semibold">{call.channelName}</span>
			<span class="chip text-secure" title="Every audio and video frame is encrypted end to end with keys from the MLS exporter. The key changes with each epoch.">
				<Icon name="shieldcheck" size={13} /> SFrame E2EE · epoch {call.epoch}
			</span>
			{#if call.mode === 'sfu'}
				<span class="chip" title="This call has more people than a direct mesh allows, so a relay passes the encrypted media along. The relay cannot decrypt it." data-testid="call-forwarded">
					<Icon name="users" size={13} /> Forwarded by relay
				</span>
			{/if}
			<span class="text-xs text-faint" data-testid="e2ee-stats" title="Media frames this device encrypted, decrypted, and rejected (failed authentication or unknown key)">
				{call.e2ee.encrypted} sent · {call.e2ee.decrypted} received · {call.e2ee.failed + call.e2ee.noKey} rejected
			</span>
			<div class="flex-1"></div>
			<button class="icon-btn" onclick={() => (call.expanded = false)} title="Minimize"><Icon name="x" /></button>
		</header>

		<div class="grid min-h-0 flex-1 gap-3 overflow-y-auto px-3 pb-3 max-md:gap-2 max-md:px-2" style="grid-template-columns:repeat({cols},minmax(0,1fr));grid-auto-rows:{narrow && tiles > 4 ? 'minmax(9rem,1fr)' : 'minmax(0,1fr)'}">
			<div class="relative grid place-items-center overflow-hidden rounded-2xl border border-line bg-bg-2 {call.speaking ? 'ring-2 ring-secure' : ''}">
				{#if localVideo}
					<video autoplay playsinline muted use:media={localVideo} class="h-full w-full object-cover {call.screen ? 'object-contain' : '-scale-x-100'}"></video>
				{:else}
					<Avatar id={myId} name={myName} size={88} />
				{/if}
				<span class="absolute bottom-2 left-2 flex items-center gap-1.5 rounded-lg bg-black/60 px-2 py-0.5 text-sm text-white">
					{#if call.muted}<Icon name="micoff" size={13} class="shrink-0 text-danger" />{/if}
					{myName} (you){call.screen ? ' · sharing screen' : ''}
				</span>
			</div>
			{#each call.peers as p (p.id)}
				<div class="group relative grid place-items-center overflow-hidden rounded-2xl border border-line bg-bg-2 {p.speaking ? 'ring-2 ring-secure' : ''}" role="listitem" use:contextmenu={() => memberMenu(p.id)}>
					{#if p.video || p.screen}
						<video autoplay playsinline muted use:media={p.stream} class="h-full w-full {p.screen ? 'object-contain' : 'object-cover'}"></video>
					{:else}
						<Avatar id={p.id} name={p.name} size={88} />
					{/if}
					<span class="absolute bottom-2 left-2 flex items-center gap-1.5 rounded-lg bg-black/60 px-2 py-0.5 text-sm text-white">
						{#if p.muted}<Icon name="micoff" size={13} class="shrink-0 text-danger" />{/if}
						{p.name}
						{#if p.state !== 'connected'}<span class="text-xs text-warn">{p.state}</span>{/if}
						<span class="text-[0.65rem] text-white/60" data-peer-stats={p.id}>{Math.round((p.rxAudio + p.rxVideo) / 1024)} KB in</span>
					</span>
					<label class="absolute right-2 bottom-2 hidden items-center gap-1 rounded-lg bg-black/60 px-2 py-1 text-white group-hover:flex">
						<Icon name="volume" size={13} />
						<input type="range" min="0" max="1" step="0.05" value={p.volume} oninput={(e) => call.setVolume(p.id, +e.currentTarget.value)} class="w-20 accent-secure" />
					</label>
				</div>
			{/each}
		</div>

		<footer class="mx-auto mb-4 flex items-center justify-center gap-2 rounded-full max-md:mb-2 max-md:gap-1.5 border border-line bg-bg-2 p-2 shadow-lg shadow-black/20">
			<button class="grid size-12 place-items-center rounded-full {call.muted ? 'bg-text text-bg-0' : 'bg-bg-3 hover:bg-bg-4'}" onclick={() => call.toggleMute()} title="Mute">
				<Icon name={call.muted ? 'micoff' : 'mic'} />
			</button>
			<button class="grid size-12 place-items-center rounded-full {call.video ? 'bg-text text-bg-0' : 'bg-bg-3 hover:bg-bg-4'}" onclick={() => call.toggleVideo()} title="Camera">
				<Icon name={call.video ? 'video' : 'videooff'} />
			</button>
			<button class="grid size-12 place-items-center rounded-full {call.screen ? 'bg-secure text-on-accent' : 'bg-bg-3 hover:bg-bg-4'}" onclick={() => call.toggleScreen()} title="Share screen">
				<Icon name="monitor" />
			</button>
			<button class="grid size-12 place-items-center rounded-full {call.deafened ? 'bg-text text-bg-0' : 'bg-bg-3 hover:bg-bg-4'}" onclick={() => call.toggleDeafen()} title="Deafen">
				<Icon name={call.deafened ? 'deafen' : 'headphones'} />
			</button>
			<button class="grid h-12 w-16 place-items-center rounded-full bg-danger text-white hover:brightness-110" onclick={() => call.leave()} title="Leave call">
				<Icon name="phoneoff" />
			</button>
		</footer>
	</div>
{/if}
