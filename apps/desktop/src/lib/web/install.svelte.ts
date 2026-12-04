// Installing the web edition as an app (Add to Home Screen, or the browser's
// Install button). Umbra has no App Store app: on iPhone, iPad and Android
// the installed web edition is the app, so the UI explains why it helps and
// how to do it on the device in hand.

/** What the browser offers for installing. */
export type Platform =
	| 'ios' // iPhone and iPad: Share, then Add to Home Screen (Safari; other iOS browsers since 16.4)
	| 'android' // Android: the browser's Install prompt or menu
	| 'mac-safari' // Safari on a Mac: File, then Add to Dock
	| 'desktop' // other desktop browsers: the Install button in the address bar, where there is one
	| 'unknown';

interface InstallPromptEvent extends Event {
	prompt(): Promise<void>;
	userChoice: Promise<{ outcome: 'accepted' | 'dismissed' }>;
}

const DISMISSED = 'umbra-install-dismissed';
/** How long "Not now" hides the suggestion. */
const QUIET_DAYS = 30;

function detect(): Platform {
	if (typeof navigator === 'undefined') return 'unknown';
	const ua = navigator.userAgent;
	// iPadOS reports itself as a Mac; touch gives it away.
	if (/iPad|iPhone|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)) return 'ios';
	if (/Android/.test(ua)) return 'android';
	if (/Macintosh/.test(ua) && /Safari\//.test(ua) && !/Chrome|Chromium|Edg|Firefox/.test(ua)) return 'mac-safari';
	if (/Windows|Macintosh|Linux|CrOS/.test(ua)) return 'desktop';
	return 'unknown';
}

function standalone(): boolean {
	if (typeof window === 'undefined') return false;
	return (
		matchMedia('(display-mode: standalone)').matches ||
		matchMedia('(display-mode: window-controls-overlay)').matches ||
		(navigator as Navigator & { standalone?: boolean }).standalone === true
	);
}

function dismissedRecently(): boolean {
	try {
		const at = Number(localStorage.getItem(DISMISSED) ?? 0);
		return Date.now() - at < QUIET_DAYS * 86_400_000;
	} catch {
		return false;
	}
}

export const install = $state({
	platform: detect(),
	/** Running as an installed app already. */
	installed: standalone(),
	/** The browser handed us its install prompt (Chromium): we can show a button. */
	canPrompt: false,
	/** "Not now" was chosen in the last QUIET_DAYS days. */
	dismissed: dismissedRecently(),
	/** The browser promised not to evict this site's data. */
	persisted: null as boolean | null,
	/** Bytes this site uses, and may use, on this device. */
	usage: null as { used: number; quota: number } | null
});

let deferred: InstallPromptEvent | null = null;

if (typeof window !== 'undefined') {
	// Chromium fires this once, early: keep it for the Install button.
	window.addEventListener('beforeinstallprompt', (e) => {
		e.preventDefault();
		deferred = e as InstallPromptEvent;
		install.canPrompt = true;
	});
	window.addEventListener('appinstalled', () => {
		install.installed = true;
		install.canPrompt = false;
		deferred = null;
		void keepData();
	});
	matchMedia('(display-mode: standalone)').addEventListener('change', (e) => (install.installed = e.matches || standalone()));
	void refreshStorage();
}

/** Show the browser's own install dialog (Chromium). Resolves to whether it was installed. */
export async function promptInstall(): Promise<boolean> {
	if (!deferred) return false;
	const e = deferred;
	deferred = null;
	install.canPrompt = false;
	await e.prompt();
	const { outcome } = await e.userChoice;
	return outcome === 'accepted';
}

export function dismissInstall() {
	install.dismissed = true;
	try {
		localStorage.setItem(DISMISSED, String(Date.now()));
	} catch {
		/* storage blocked: it stays hidden until the next visit */
	}
}

/** Ask the browser to keep this site's data even when space runs low. */
export async function keepData(): Promise<boolean> {
	try {
		const ok = (await navigator.storage?.persist?.()) ?? false;
		await refreshStorage();
		return ok;
	} catch {
		return false;
	}
}

export async function refreshStorage() {
	try {
		install.persisted = (await navigator.storage?.persisted?.()) ?? null;
		const est = await navigator.storage?.estimate?.();
		if (est?.quota) install.usage = { used: est.usage ?? 0, quota: est.quota };
	} catch {
		/* not offered: leave as unknown */
	}
}

/** Why installing helps, in the order it matters to most people. */
export function benefits(platform: Platform): [icon: string, title: string, text: string][] {
	const list: [string, string, string][] = [
		[
			'shield',
			'Your profile stays put',
			platform === 'ios' || platform === 'mac-safari'
				? 'Safari can delete what a website stores after 7 days without a visit. That would erase your profile from this device. Apps on your Home Screen keep their data.'
				: 'Browsers can clear what a website stores when space runs low. Installed apps are kept, so your profile is not removed behind your back.'
		],
		['monitor', 'A real app window', 'Its own icon, full screen without browser bars, and its own place in the app switcher.'],
		['bell', 'Unread count and notifications', platform === 'ios' ? 'A badge on the icon. On iPhone and iPad, only Home Screen apps can show notifications (iOS 16.4 or later).' : 'A badge on the icon, and notifications like any other app.'],
		['download', 'Opens instantly, even offline', 'The app is kept on the device, so it starts at once. Messages still need a connection.'],
		['check', 'No App Store, nothing to update', 'It is the same app, with the same encryption. New versions arrive the next time you open it.']
	];
	return list;
}
