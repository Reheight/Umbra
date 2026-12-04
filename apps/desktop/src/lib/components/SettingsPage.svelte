<script lang="ts">
	import { app } from '#lib/state.svelte.ts';
	import Toggle from './Toggle.svelte';
	import RelaySettings from './RelaySettings.svelte';
	import StorageSettings from './StorageSettings.svelte';
	import UpdateSettings from './UpdateSettings.svelte';
	import type { Profile, Settings } from '#lib/types.ts';
	import { copy } from '#lib/util.ts';
	import Icon from './Icon.svelte';
	import Avatar from './Avatar.svelte';
	import SignInSettings from './SignInSettings.svelte';
	import LockSettings from './LockSettings.svelte';
	import NotifySettings from './NotifySettings.svelte';
	import BackupSettings from './BackupSettings.svelte';
	import AppearanceSettings from './AppearanceSettings.svelte';
	import DevicesSettings from './DevicesSettings.svelte';
	import HopSettings from './HopSettings.svelte';
	import Unavailable from './Unavailable.svelte';
	import VoiceSettings from './VoiceSettings.svelte';
	import { call, type MediaKind } from '#lib/call.svelte.ts';

	let { onclose }: { onclose: () => void } = $props();

	type Tab = 'identity' | 'look' | 'notify' | 'voice' | 'network' | 'security' | 'devices' | 'backup' | 'storage' | 'updates' | 'about' | 'keys' | 'advanced' | 'relay';
	let tab = $state<Tab>('identity');
	/** Phones show the section list or one section, with a back button. */
	let showNav = $state(true);
	// label, icon, one-line description shown in the page header
	const TABS: Record<Tab, [string, string, string]> = {
		identity: ['Identity', 'fingerprint', 'Your name, fingerprint and contact card'],
		look: ['Appearance', 'smile', 'Theme and density on this device'],
		notify: ['Notifications', 'bell', 'What reaches the desktop, and how much it says'],
		voice: ['Voice & video', 'headphones', 'Microphone, speakers, camera and screen share'],
		network: ['Privacy & network', 'globe', 'Hops, relays, proxy and media permissions'],
		security: ['Sign-in & security', 'lock', 'Auto-lock and the ways to unlock this profile'],
		devices: ['Devices', 'monitor', 'The devices linked to this identity'],
		backup: ['Backup', 'download', 'An encrypted copy of this device'],
		storage: ['Storage', 'clock', 'What this profile takes on this device'],
		updates: ['Updates', 'download', 'New versions of Umbra'],
		about: ['Cryptography', 'shieldcheck', 'What protects your messages'],
		keys: ['Keyboard shortcuts', 'key', 'Get around without the mouse'],
		relay: ['Relay', 'server', 'Host a relay from this computer'],
		advanced: ['Advanced', 'settings', 'Developer mode and members you blocked']
	};
	// The web edition can't host a relay, and it updates itself on reload.
	const GROUPS: [string, Tab[]][] = $derived(
		(
			[
				['You', ['identity', 'look', 'notify', 'voice']],
				['Privacy and safety', ['network', 'security', 'devices', 'backup', 'storage']],
				['Hosting', app.caps.hostRelay ? ['relay'] : []],
				['Reference', app.caps.updater ? ['updates', 'about', 'keys', 'advanced'] : ['about', 'keys', 'advanced']]
			] as [string, Tab[]][]
		).filter(([, ids]) => ids.length)
	);
	const SHORTCUTS: [string[], string][] = [
		[['Ctrl', 'K'], 'Quick switcher: jump to a channel, community or action'],
		[['Ctrl', ','], 'Open or close settings'],
		[['Ctrl', 'L'], 'Lock Umbra (not during a call)'],
		[['Alt', '↑ / ↓'], 'Previous or next text channel'],
		[['Alt', 'Shift', '↑ / ↓'], 'Previous or next unread channel'],
		[['Ctrl', 'Alt', '↑ / ↓'], 'Previous or next community'],
		[['Esc'], 'Mark the channel as read (when nothing else is open)'],
		[['Shift', 'Esc'], 'Mark the whole community as read'],
		[['↑'], 'Edit your last message (empty composer)'],
		[['Shift', 'F10'], 'Open the menu for the focused item (or right-click)'],
		[['Ctrl', '/'], 'Show these shortcuts anywhere'],
		[['Ctrl', 'Shift', 'M'], 'Mute or unmute in a call'],
		[['Enter'], 'Send message'],
		[['Shift', 'Enter'], 'New line in a message'],
		[['Esc'], 'Close a dialog or menu, cancel a reply or an edit']
	];
	const p = $derived(app.profile);

	let name = $state(app.profile?.displayName ?? '');
	let s = $state<Settings>(structuredClone($state.snapshot(app.profile!.settings)));
	let relays = $state(s.relays.join('\n'));
	let ice = $state(s.iceServers.join('\n'));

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
		const settings: Settings = { ...s, relays: lines(relays), iceServers: lines(ice), p2pBootstrap: [], socks5: s.socks5?.trim() || (s.anonymity === 'high' ? 'socks5h://127.0.0.1:9050' : null) };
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

<svelte:window onkeydown={(e) => e.key === 'Escape' && !app.switcher && onclose()} />

<div class="pop safe-pad fixed inset-0 z-40 flex bg-bg-0" role="dialog" aria-modal="true" aria-label="Settings" data-testid="settings-page">
	<nav class="flex w-64 shrink-0 flex-col gap-0.5 overflow-y-auto px-3 py-3 {showNav ? 'max-md:w-auto max-md:flex-1' : 'max-md:hidden'}" aria-label="Settings sections">
		<div class="mb-1 flex h-11 items-center gap-1.5">
			<button class="icon-btn" onclick={onclose} aria-label="Back to conversations" title="Back (Esc)"><Icon name="chevron" size={18} class="rotate-90" /></button>
			<h1 class="text-[1.02rem] font-semibold tracking-tight">Settings</h1>
		</div>
		{#each GROUPS as [group, ids] (group)}
			<div class="eyebrow px-2.5 pt-3 pb-1">{group}</div>
			{#each ids as id (id)}
				{@const [label, icon] = TABS[id]}
				<button class="flex items-center gap-2.5 rounded-lg px-2.5 py-1.5 text-left {tab === id ? 'bg-bg-3 text-text' : 'text-muted hover:bg-bg-3/70 hover:text-text'}" aria-current={tab === id ? 'page' : undefined} onclick={() => ((tab = id), (showNav = false))}>
					<Icon name={icon} size={17} class="shrink-0 opacity-70" />{label}
				</button>
			{/each}
		{/each}
		<div class="min-h-4 flex-1"></div>
		<button class="flex items-center gap-2.5 rounded-lg px-2.5 py-1.5 text-left text-danger hover:bg-danger/10" onclick={() => app.lock().then(onclose)}>
			<Icon name="lock" size={17} /> Lock Umbra
		</button>
	</nav>

	<div class="sheet my-2 mr-2 flex min-w-0 flex-1 flex-col max-md:m-0 max-md:rounded-none {showNav ? 'max-md:hidden' : ''}">
		<header class="bar max-md:px-3">
			<button class="icon-btn -ml-2 shrink-0 md:hidden" onclick={() => (showNav = true)} aria-label="Back to sections" title="Back"><Icon name="chevron" size={18} class="rotate-90" /></button>
			<h2 class="min-w-0 max-md:flex-1 max-md:truncate font-semibold tracking-tight">{TABS[tab][0]}</h2>
			<div class="mx-2 h-5 w-px bg-line max-md:hidden"></div>
			<p class="min-w-0 flex-1 truncate text-sm text-muted max-md:hidden">{TABS[tab][2]}</p>
			<button class="icon-btn" onclick={onclose} aria-label="Close settings" title="Close (Esc)"><Icon name="x" /></button>
		</header>
		<div class="min-h-0 flex-1 overflow-y-auto">
			<div class="mx-auto w-full max-w-2xl px-6 py-6 max-md:px-4">
				{#if tab === 'look'}
					<AppearanceSettings />
				{:else if tab === 'identity' && p}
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
						<input type="checkbox" class="mt-0.5 size-4 accent-accent" bind:checked={s.linkedPersonas} onchange={saveNetwork} />
						<span>
							Use one linked identity in every community
							<span class="block text-xs text-muted">Off by default: each community sees a different, unlinkable persona derived from your recovery phrase.</span>
						</span>
					</label>
				{:else if tab === 'network'}
					{#if app.caps.hops}
						<HopSettings />
					{:else}
						<Unavailable title="Hops and proxies aren't available in the browser">A browser page can't open the direct connections that onion hops and SOCKS5 proxies need, so the relays you use see your IP address (other members still don't). For stronger anonymity, use the desktop app or open this site in Tor Browser.</Unavailable>
					{/if}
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
					{#if app.caps.socks5}
					<span class="label">Anonymity level</span>
					<div class="mb-4 grid grid-cols-2 gap-2">
						{#each [['standard', 'Standard', 'Everything goes through relays, by way of the hops set above. Other members never see your IP address.'], ['high', 'High', 'All relay traffic goes through your proxy (Tor) instead of hops. Without a working proxy Umbra stays offline.']] as [v, t, d] (v)}
							<label class="cursor-pointer rounded-lg border p-3 text-sm transition {s.anonymity === v ? 'border-accent bg-accent/10' : 'border-line hover:border-bg-4'}">
								<input type="radio" class="sr-only" bind:group={s.anonymity} value={v} />
								<div class="font-semibold">{t}</div>
								<div class="text-xs text-muted">{d}</div>
							</label>
						{/each}
					</div>
					<label class="label" for="socks">SOCKS5 proxy (Tor or your own)</label>
					<input id="socks" class="input font-mono text-sm" bind:value={s.socks5} placeholder="socks5h://127.0.0.1:9050" />
					<p class="mt-1 mb-4 text-xs text-muted">Optional in Standard, required in High. A proxy set here replaces hops. If it is set and cannot be reached, Umbra does not connect at all. A system-wide VPN needs no setting here. Call media does not pass through a proxy: the relay carrying a call sees your IP address, other callers do not.</p>
					{/if}
					<div class="grid grid-cols-2 gap-3">
						<label class="block"
							><span class="label">Default relays</span>
							<textarea class="input h-24 resize-none font-mono text-xs" bind:value={relays}></textarea>
						</label>
						<label class="block"
							><span class="label">Extra TURN servers</span>
							<textarea class="input h-24 resize-none font-mono text-xs" bind:value={ice} placeholder="turn:user:pass@host:3478"></textarea>
						</label>
					</div>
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
					</div>
					<div class="mt-4 flex justify-end"><button class="btn btn-primary" onclick={saveNetwork}>Apply</button></div>
				{:else if tab === 'security'}
					<LockSettings />
					<SignInSettings />
				{:else if tab === 'voice'}
					<VoiceSettings />
				{:else if tab === 'notify'}
					<NotifySettings />
				{:else if tab === 'devices'}
					<DevicesSettings />
				{:else if tab === 'backup'}
					<BackupSettings />
				{:else if tab === 'storage'}
					<StorageSettings />
				{:else if tab === 'updates'}
					<UpdateSettings />
				{:else if tab === 'relay'}
					<RelaySettings />
				{:else if tab === 'advanced' && p}
					<div class="flex flex-col gap-4 text-sm">
						<div class="flex items-center gap-4 rounded-xl border border-line p-4">
							<div class="flex-1">
								<div class="font-medium">Developer mode</div>
								<p class="mt-0.5 text-xs text-muted">Adds “Copy ID” to right-click menus for messages, members, channels and communities.</p>
							</div>
							<Toggle label="Developer mode" checked={p.prefs.devMode} onchange={(v) => app.patchPrefs({ devMode: v })} />
						</div>
						<div class="flex items-center gap-4 rounded-xl border border-line p-4">
							<div class="flex-1">
								<div class="font-medium">Community emojis in direct messages</div>
								<p class="mt-0.5 text-xs text-muted">
									Offer your communities' custom emojis in DMs. Their pictures are sent to the DM, so the other person may tell which communities you are in. Off by default; you are asked before the first use in each DM.
								</p>
							</div>
							<Toggle label="Community emojis in direct messages" checked={p.prefs.shareEmojisInDms} onchange={(v) => app.patchPrefs({ shareEmojisInDms: v })} />
						</div>
						<div class="rounded-xl border border-line p-4">
							<div class="font-medium">Blocked members</div>
							<p class="mt-0.5 text-xs text-muted">Their messages are collapsed, and they can't notify you, call you in a direct message or send you requests. They are not told. Block or unblock from the right-click menu on a member or a conversation.</p>
							{#if p.prefs.blocked.length}
								<ul class="mt-3 divide-y divide-line rounded-lg border border-line">
									{#each p.prefs.blocked as b (b)}
										{@const [conv, member] = b.split(':')}
										{@const where = app.list.convs.find((x) => x.id === conv)}
										<li class="flex items-center gap-3 px-3 py-2">
											<span class="min-w-0 flex-1 truncate">
												<span class="font-mono text-xs">{member.slice(0, 12)}…</span>
												<span class="text-faint">{conv === 'dm' ? 'from a message request' : where?.isDm ? `· ${where.name}` : `in ${where?.name ?? 'a conversation you left'}`}</span>
											</span>
											<button class="btn py-1 text-xs" onclick={() => app.patchPrefs({ blocked: p.prefs.blocked.filter((x) => x !== b) })}>Unblock</button>
										</li>
									{/each}
								</ul>
							{:else}
								<p class="mt-3 text-xs text-faint">Nobody is blocked.</p>
							{/if}
						</div>
					</div>
				{:else if tab === 'keys'}
					<div class="flex flex-col divide-y divide-line rounded-xl border border-line text-sm" data-testid="shortcuts">
						{#each SHORTCUTS as [keys, what] (what)}
							<div class="flex items-center gap-3 px-4 py-2.5">
								<span class="flex-1">{what}</span>
								<span class="flex gap-1">{#each keys as k (k)}<span class="kbd">{k}</span>{/each}</span>
							</div>
						{/each}
					</div>
				{:else}
					<div class="flex flex-col gap-3 text-sm">
						{#each [['Group messaging', 'MLS (RFC 9420): MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519. Forward secrecy and post-compromise security through epochs.'], ['Key agreement', 'X-Wing hybrid KEM (ML-KEM-768 + X25519). Secure if either half holds.'], ['Identity signatures', 'Hybrid Ed25519 + ML-DSA-65. Both must verify. Every signature is domain-separated.'], ['Metadata', 'Rotating daily mailbox IDs, sealed outer envelopes, padded size buckets, optional Tor.'], ['Media', 'WebRTC with SFrame-style AES-256-GCM per frame. Keys come from the MLS exporter, so they rotate with each epoch.'], ['At rest', 'XChaCha20-Poly1305 per value, bound to its table and row, under an Argon2id-wrapped data key.'], ['Roles and moderation', 'Signed, hash-linked op DAG. Every client replays it in the same order and gets the same state.']] as [t, d] (t)}
							<div class="rounded-lg bg-bg-0 p-3">
								<div class="font-semibold">{t}</div>
								<div class="text-muted">{d}</div>
							</div>
						{/each}
					</div>
				{/if}
			</div>
		</div>
	</div>
</div>
