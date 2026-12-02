// Appearance is a device preference with nothing secret in it, so it lives in
// localStorage and applies before unlock (the lock screen is themed too).

export type Theme = 'dark' | 'light' | 'system';
export type Density = 'compact' | 'cozy' | 'roomy';

const THEMES: Theme[] = ['dark', 'light', 'system'];
const DENSITIES: Density[] = ['compact', 'cozy', 'roomy'];

function read<T extends string>(key: string, allowed: T[], fallback: T): T {
	try {
		const v = localStorage.getItem(key) as T | null;
		return v && allowed.includes(v) ? v : fallback;
	} catch {
		return fallback;
	}
}

class Look {
	theme = $state<Theme>('dark');
	density = $state<Density>('cozy');
	private media: MediaQueryList | null = null;

	init() {
		this.theme = read('umbra-theme', THEMES, 'dark');
		this.density = read('umbra-density', DENSITIES, 'cozy');
		this.media = window.matchMedia('(prefers-color-scheme: light)');
		this.media.addEventListener('change', () => this.apply());
		this.apply();
	}

	get resolved(): 'dark' | 'light' {
		if (this.theme !== 'system') return this.theme;
		return this.media?.matches ? 'light' : 'dark';
	}

	setTheme(t: Theme) {
		this.theme = t;
		this.save('umbra-theme', t);
	}

	setDensity(d: Density) {
		this.density = d;
		this.save('umbra-density', d);
	}

	private save(key: string, value: string) {
		try {
			localStorage.setItem(key, value);
		} catch {
			// Private mode or a full quota: the choice still applies for this run.
		}
		this.apply();
	}

	private apply() {
		const root = document.documentElement;
		root.dataset.theme = this.resolved;
		root.dataset.density = this.density;
	}
}

export const look = new Look();
