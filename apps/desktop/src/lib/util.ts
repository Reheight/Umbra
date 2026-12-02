export function hashHue(s: string): number {
	let h = 2166136261;
	for (let i = 0; i < s.length; i++) {
		h ^= s.charCodeAt(i);
		h = Math.imul(h, 16777619);
	}
	return Math.abs(h) % 360;
}

export function avatarColor(id: string): string {
	return `oklch(0.62 0.13 ${hashHue(id)})`;
}

export function initials(name: string): string {
	const parts = name.trim().split(/\s+/).filter(Boolean);
	if (parts.length === 0) return '?';
	if (parts.length === 1) return [...parts[0]].slice(0, 2).join('').toUpperCase();
	return ([...parts[0]][0] + [...parts[1]][0]).toUpperCase();
}

export function hexColor(c: number | null | undefined): string | undefined {
	if (c == null) return undefined;
	return '#' + c.toString(16).padStart(6, '0');
}

/**
 * A member- or role-chosen colour used as text. Pale picks are unreadable on a
 * light surface, so the theme decides how much of the colour to keep.
 */
export function inkColor(c: number | null | undefined): string | undefined {
	const hex = hexColor(c);
	return hex && `color-mix(in oklab, ${hex} var(--name-keep, 100%), var(--color-text))`;
}

const timeFmt = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' });
const dateFmt = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
const fullFmt = new Intl.DateTimeFormat(undefined, { dateStyle: 'full', timeStyle: 'short' });

export function fmtTime(ts: number): string {
	return timeFmt.format(ts);
}

export function fmtFull(ts: number): string {
	return fullFmt.format(ts);
}

export function fmtDay(ts: number): string {
	const d = new Date(ts);
	const today = new Date();
	const y = new Date();
	y.setDate(today.getDate() - 1);
	if (d.toDateString() === today.toDateString()) return 'Today';
	if (d.toDateString() === y.toDateString()) return 'Yesterday';
	return dateFmt.format(ts);
}

export function fmtStamp(ts: number): string {
	const d = new Date(ts);
	const today = new Date();
	if (d.toDateString() === today.toDateString()) return `Today at ${fmtTime(ts)}`;
	return `${dateFmt.format(ts)} ${fmtTime(ts)}`;
}

export function fmtRelative(ts: number, now = Date.now()): string {
	const s = Math.round((ts - now) / 1000);
	const abs = Math.abs(s);
	const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' });
	if (abs < 60) return rtf.format(s, 'second');
	if (abs < 3600) return rtf.format(Math.round(s / 60), 'minute');
	if (abs < 86400) return rtf.format(Math.round(s / 3600), 'hour');
	return rtf.format(Math.round(s / 86400), 'day');
}

export function fmtBytes(n: number): string {
	if (n < 1024) return `${n} B`;
	if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
	return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function sameDay(a: number, b: number): boolean {
	return new Date(a).toDateString() === new Date(b).toDateString();
}

export function randomHex(bytes: number): string {
	const a = new Uint8Array(bytes);
	crypto.getRandomValues(a);
	return [...a].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function copy(text: string): Promise<boolean> {
	try {
		await navigator.clipboard.writeText(text);
		return true;
	} catch {
		return false;
	}
}

export function shortFp(fp: string): string {
	return fp.split('-').slice(0, 3).join('-');
}
