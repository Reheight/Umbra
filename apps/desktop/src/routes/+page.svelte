<script lang="ts">
	import { onMount } from 'svelte';
	import { app } from '#lib/state.svelte.ts';
	import { call } from '#lib/call.svelte.ts';
	import { look } from '#lib/theme.svelte.ts';
	import Onboarding from '#lib/components/Onboarding.svelte';
	import ServerRail from '#lib/components/ServerRail.svelte';
	import ChannelSidebar from '#lib/components/ChannelSidebar.svelte';
	import ChatView from '#lib/components/ChatView.svelte';
	import FriendsView from '#lib/components/FriendsView.svelte';
	import Modals from '#lib/components/Modals.svelte';
	import Toasts from '#lib/components/Toasts.svelte';
	import CallView from '#lib/components/CallView.svelte';
	import Icon from '#lib/components/Icon.svelte';
	import Logo from '#lib/components/Logo.svelte';
	import QuickSwitcher from '#lib/components/QuickSwitcher.svelte';
	import ContextMenu from '#lib/components/ContextMenu.svelte';
	import Overlays from '#lib/components/Overlays.svelte';
	import { menu } from '#lib/menu.svelte.ts';

	onMount(() => {
		look.init();
		app.init();
		const bye = () => call.leave();
		window.addEventListener('beforeunload', bye);
		return () => window.removeEventListener('beforeunload', bye);
	});

	function keys(e: KeyboardEvent) {
		if (app.phase !== 'ready') return;
		const mod = e.ctrlKey || e.metaKey;
		if (mod && !e.shiftKey && !e.altKey) {
			const k = e.key.toLowerCase();
			if (k === 'k') {
				e.preventDefault();
				app.switcher = !app.switcher;
				return;
			}
			if (k === ',') {
				e.preventDefault();
				app.switcher = false;
				app.modal = app.modal === 'settings' ? null : 'settings';
				return;
			}
			if (k === 'l' && !call.active) {
				e.preventDefault();
				app.lock();
				return;
			}
		}
		if (mod && !e.altKey && e.key === '/') {
			e.preventDefault();
			app.shortcuts = !app.shortcuts;
			return;
		}
		const vertical = e.key === 'ArrowUp' || e.key === 'ArrowDown';
		const d = e.key === 'ArrowUp' ? -1 : 1;
		// Ctrl+Alt+Up/Down: communities.
		if (vertical && mod && e.altKey) {
			e.preventDefault();
			app.stepCommunity(d);
			return;
		}
		// Alt+Up/Down: text channels; with Shift, only unread ones.
		if (vertical && e.altKey && !mod && app.community) {
			e.preventDefault();
			app.stepChannel(d, e.shiftKey);
			return;
		}
		// Esc marks the channel read, Shift+Esc the whole community, when nothing else wants Escape.
		if (e.key === 'Escape' && !app.modal && !app.switcher && !menu.open && !app.lightbox && !app.shortcuts && !e.defaultPrevented && app.activeConv) {
			if (e.shiftKey) app.markRead(app.activeConv);
			else if (app.activeChannel) app.markRead(app.activeConv, app.activeChannel);
		}
		if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === 'm' && call.active) {
			e.preventDefault();
			call.toggleMute();
		}
	}

	// While in a call the shell must not lock on idle or session lock.
	$effect(() => {
		const busy = call.active;
		if (app.phase === 'ready') app.call('set_busy', { busy }).catch(() => {});
	});

	/** Links in messages: `umbra://` links jump inside the app, web links open in the system browser after a warning. */
	function links(e: MouseEvent) {
		const a = (e.target as HTMLElement | null)?.closest?.('a[href]') as HTMLAnchorElement | null;
		if (!a || e.defaultPrevented) return;
		const href = a.getAttribute('href') ?? '';
		if (href.startsWith('#') || a.hasAttribute('download') || href.startsWith('blob:')) return;
		e.preventDefault();
		if (href.startsWith('umbra://')) {
			app.openLink(href).then((ok) => {
				if (!ok) app.toast('warn', 'That Umbra link is not valid.');
			});
			return;
		}
		if (!/^https?:\/\//i.test(href)) return;
		app.confirm(
			'Open this link?',
			`${href}\n\nIt opens in your web browser, outside Umbra. The site sees your IP address unless your browser uses Tor or a VPN.`,
			() => app.call('open_url', { url: href }).then(() => {}),
			false
		);
	}

	const relayOk = $derived(app.status.relays.some(([, ok]) => ok));
</script>

<svelte:window onkeydown={keys} onclick={links} />
<svelte:head><title>{app.community && !app.conv?.isDm ? `${app.community.name} · Umbra` : 'Umbra'}</title></svelte:head>

{#if app.phase === 'loading'}
	<div class="grid h-full place-items-center bg-bg-0" role="status" aria-label="Starting Umbra">
		<div class="flex flex-col items-center gap-4">
			<Logo size={44} class="animate-pulse" />
			<p class="text-sm text-faint">Opening your encrypted store…</p>
		</div>
	</div>
{:else if app.phase === 'onboarding' || app.phase === 'locked'}
	{#key app.phase}<Onboarding />{/key}
{:else}
	<div class="flex h-full flex-col bg-bg-0">
		{#if app.demo || !relayOk}
			<div class="flex min-h-6 shrink-0 items-center justify-center gap-2 px-2 py-0.5 text-center text-xs font-medium {app.demo ? 'bg-accent/20 text-accent-2' : 'bg-warn/15 text-warn'}">
				<Icon name={app.demo ? 'info' : 'alert'} size={12} />
				{app.demo ? 'Demo mode: simulated data in your browser, no encryption or networking' : 'Not connected to any relay. Messages will queue and send when a relay is reachable.'}
			</div>
		{/if}
		<div class="flex min-h-0 flex-1">
			<!-- Phones show the list or the conversation, wider screens both. -->
			<div class="flex min-w-0 max-md:flex-1 {app.mobileNav ? '' : 'max-md:hidden'}">
				<ServerRail />
				<ChannelSidebar />
			</div>
			<div class="sheet my-2 mr-2 flex min-w-0 flex-1 max-md:m-0 max-md:rounded-none {app.mobileNav ? 'max-md:hidden' : ''}">
				{#if app.friendsOpen || !app.activeConv}<FriendsView />{:else}<ChatView />{/if}
			</div>
		</div>
	</div>
	<CallView />
	<Modals />
	{#if app.switcher}<QuickSwitcher />{/if}
	<Overlays />
	<ContextMenu />
{/if}
<Toasts />
