<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import type { Profile, Settings } from '#lib/types.ts';
	import { copy } from '#lib/util.ts';
	import Modal from './Modal.svelte';
	import Icon from './Icon.svelte';
	import Avatar from './Avatar.svelte';
	import SignInSettings from './SignInSettings.svelte';
	import LockSettings from './LockSettings.svelte';
	import NotifySettings from './NotifySettings.svelte';
	import BackupSettings from './BackupSettings.svelte';
	import { call, type MediaKind } from '#lib/call.svelte.ts';

	let { onclose }: { onclose: () => void } = $props();

	type Tab = 'identity' | 'network' | 'security' | 'notify' | 'backup' | 'about';
	let tab = $state<Tab>('identity');
	const p = $derived(app.profile);

	let name = $state(app.profile?.displayName ?? '');
	let s = $state<Settings>(structuredClone($state.snapshot(app.profile!.settings)));
	let relays = $state(s.relays.join('\n'));
	let ice = $state(s.iceServers.join('\n'));
	let boot = $state(s.p2pBootstrap.join('\n'));

	const lines = (t: string) =>
		t
			.split(/\s+/)
			.map((x) => x.trim())
			.filter(Boolean);

	async function saveName() {
		await app.try(() => app.call('set_display_name', { name: name.trim() }), 'Display name updated');
		app.profile = await app.call<Profile>('profile');
	}

	async function saveNetwork() {
		const settings: Settings = { ...s, relays: lines(relays), iceServers: lines(ice), p2pBootstrap: lines(boot), socks5: s.anonymity === 'high' ? s.socks5 || '127.0.0.1:9050' : s.socks5 || null };
		const ok = await app.try(async () => {
			await app.call('update_settings', { settings });
			return true;
		}, 'Network settings applied');
		if (ok) {
			app.profile = await app.call<Profile>('profile');
			await app.refreshStatus();
		}
	}
</script>

<Modal title="Settings" onclose={onclose} width={720}>
	<div class="flex min-h-[420px] gap-5">
		<nav class="flex w-40 shrink-0 flex-col gap-0.5">
			{#each [['identity', 'Identity', 'fingerprint'], ['network', 'Privacy & network', 'globe'], ['security', 'Sign-in & security', 'lock'], ['notify', 'Notifications', 'bell'], ['backup', 'Backup', 'download'], ['about', 'Cryptography', 'shieldcheck']] as [id, label, icon] (id)}
				<button class="flex items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-sm {tab === id ? 'bg-bg-3 text-text' : 'text-muted hover:bg-bg-3/60 hover:text-text'}" onclick={() => (tab = id as Tab)}>
					<Icon name={icon} size={15} />{label}
				</button>
			{/each}
			<div class="flex-1"></div>
			<button class="flex items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-sm text-danger hover:bg-danger/10" onclick={() => app.lock().then(onclose)}>
				<Icon name="lock" size={15} /> Lock
			</button>
		</nav>

		<div class="max-h-[70vh] min-w-0 flex-1 overflow-y-auto pr-1">
			{#if tab === 'identity' && p}
				<div class="mb-5 flex items-center gap-4">
					<Avatar id={p.homeId} name={p.displayName} size={56} />
					<div>
						<div class="text-lg font-bold">{p.displayName}</div>
						<div class="font-mono text-xs text-secure">{p.fingerprint}</div>
					</div>
				</div>
				<label class="label" for="dn">Display name (default for new communities)</label>
				<div class="mb-5 flex gap-2">
					<input id="dn" class="input" bind:value={name} maxlength="32" />
					<button class="btn" disabled={!name.trim() || name === p.displayName} onclick={saveName}>Save</button>
				</div>
				<div class="label">Contact card</div>
				<p class="mb-2 text-xs text-muted">Share this so people can request a private conversation. It holds only your public keys and an inbox address.</p>
				<div class="flex gap-2">
					<input class="input font-mono text-xs" readonly value={p.card} onfocus={(e) => e.currentTarget.select()} />
					<button class="btn" onclick={() => copy(p.card).then(() => app.toast('info', 'Contact card copied'))}><Icon name="copy" size={15} /></button>
				</div>
				<label class="mt-5 flex cursor-pointer items-start gap-2 text-sm">
					<input type="checkbox" class="mt-0.5 size-4 accent-[#8b7cf6]" bind:checked={s.linkedPersonas} onchange={saveNetwork} />
					<span>
						Use one linked identity in every community
						<span class="block text-xs text-muted">Off by default: each community sees a different, unlinkable persona derived from your recovery phrase.</span>
					</span>
				</label>
			{:else if tab === 'network'}
				<div class="label">Microphone and camera</div>
				<div class="mb-4 flex flex-col gap-2">
					{#each [['mic', 'Microphone', 'mic', 'Voice channels'], ['cam', 'Camera', 'video', 'Video in calls']] as [k, title, icon, use] (k)}
						{@const on = call.consent[k as MediaKind]}
						<div class="flex items-center gap-3 rounded-lg bg-bg-0 p-3 text-sm">
							<Icon name={icon} size={17} class={on ? 'text-secure' : 'text-faint'} />
							<div class="min-w-0 flex-1">
								<div class="font-semibold">{title}</div>
								<div class="text-xs text-faint">{use} · {on ? 'Allowed' : 'Umbra will ask before using it'}</div>
							</div>
							<button class="btn btn-ghost {on ? 'text-danger' : ''}" onclick={() => call.setConsent(k as MediaKind, !on)}>{on ? 'Withdraw' : 'Allow'}</button>
						</div>
					{/each}
				</div>
				<span class="label">Anonymity level</span>
				<div class="mb-4 grid grid-cols-2 gap-2">
					{#each [['standard', 'Standard', 'Relays and direct P2P (mDNS, DHT, hole punching). Peers can see your IP.'], ['high', 'High', 'All relay traffic through Tor. P2P off. Calls only through TURN relays.']] as [v, t, d] (v)}
						<label class="cursor-pointer rounded-lg border p-3 text-sm transition {s.anonymity === v ? 'border-accent bg-accent/10' : 'border-line hover:border-bg-4'}">
							<input type="radio" class="sr-only" bind:group={s.anonymity} value={v} />
							<div class="font-semibold">{t}</div>
							<div class="text-xs text-muted">{d}</div>
						</label>
					{/each}
				</div>
				<label class="label" for="socks">SOCKS5 proxy (Tor)</label>
				<input id="socks" class="input mb-4 font-mono text-sm" bind:value={s.socks5} placeholder="127.0.0.1:9050" />
				<div class="grid grid-cols-2 gap-3">
					<label class="block"
						><span class="label">Default relays</span>
						<textarea class="input h-24 resize-none font-mono text-xs" bind:value={relays}></textarea>
					</label>
					<label class="block"
						><span class="label">ICE / TURN servers</span>
						<textarea class="input h-24 resize-none font-mono text-xs" bind:value={ice} placeholder="turn:user:pass@host:3478"></textarea>
					</label>
				</div>
				<label class="mt-3 block"
					><span class="label">P2P bootstrap peers</span>
					<textarea class="input h-14 resize-none font-mono text-xs" bind:value={boot} placeholder="/ip4/…/tcp/…/p2p/…"></textarea>
				</label>
				<div class="mt-4 rounded-lg bg-bg-0 p-3 text-xs">
					<div class="label">Live status</div>
					{#each app.status.relays as [url, ok] (url)}
						<div class="flex items-center gap-2 py-0.5">
							<span class="size-2 rounded-full {ok ? 'bg-ok' : 'bg-danger'}"></span>
							<span class="flex-1 truncate font-mono">{url}</span>
							{#if app.relayErrors[url]}<span class="truncate text-danger">{app.relayErrors[url]}</span>{/if}
						</div>
					{:else}
						<div class="text-faint">No relays connected</div>
					{/each}
					<div class="mt-1 text-muted">{app.status.peers} P2P peer{app.status.peers === 1 ? '' : 's'}</div>
				</div>
				<div class="mt-4 flex justify-end"><button class="btn btn-primary" onclick={saveNetwork}>Apply</button></div>
			{:else if tab === 'security'}
				<LockSettings />
				<SignInSettings />
			{:else if tab === 'notify'}
				<NotifySettings />
			{:else if tab === 'backup'}
				<BackupSettings />
			{:else}
				<div class="flex flex-col gap-3 text-sm">
					{#each [['Group messaging', 'MLS (RFC 9420): MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519. Forward secrecy and post-compromise security through epochs.'], ['Key agreement', 'X-Wing hybrid KEM (ML-KEM-768 + X25519). Secure if either half holds.'], ['Identity signatures', 'Hybrid Ed25519 + ML-DSA-65. Both must verify. Every signature is domain-separated.'], ['Metadata', 'Rotating daily mailbox IDs, sealed outer envelopes, padded size buckets, optional Tor.'], ['Media', 'WebRTC with SFrame-style AES-256-GCM per frame. Keys come from the MLS exporter, so they rotate with each epoch.'], ['At rest', 'XChaCha20-Poly1305 per value, bound to its table and row, under an Argon2id-wrapped data key.'], ['Governance', 'Signed, hash-linked op DAG. Every client replays it in the same order and gets the same state.']] as [t, d] (t)}
						<div class="rounded-lg bg-bg-0 p-3">
							<div class="font-semibold">{t}</div>
							<div class="text-muted">{d}</div>
						</div>
					{/each}
				</div>
			{/if}
		</div>
	</div>
</Modal>
