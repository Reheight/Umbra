// One tab at a time. The profile's database can only be open in one place:
// a second tab waits, and can ask the first to hand over.

const LOCK = 'umbra-profile';
const CHANNEL = 'umbra-tabs';

export const tabs = $state({
	/** Another tab has Umbra open; this one is waiting for it. */
	waiting: false,
	/** This tab handed Umbra over to another one and stopped. */
	movedAway: false
});

let release: (() => void) | null = null;
let onHandOver: (() => Promise<void> | void) | null = null;
const bc = typeof BroadcastChannel === 'undefined' ? null : new BroadcastChannel(CHANNEL);

function hold(): Promise<void> {
	return new Promise((r) => (release = r));
}

/** Wait until this tab may open the profile. */
export async function acquire(handOver: () => Promise<void> | void): Promise<void> {
	onHandOver = handOver;
	if (!('locks' in navigator)) return; // very old browsers: no guard
	const got = await new Promise<boolean>((res) => {
		navigator.locks.request(LOCK, { ifAvailable: true }, (lock) => {
			if (!lock) {
				res(false);
				return;
			}
			res(true);
			return hold();
		});
	});
	if (!got) {
		tabs.waiting = true;
		await new Promise<void>((res) => {
			navigator.locks.request(LOCK, () => {
				res();
				return hold();
			});
		});
		tabs.waiting = false;
	}
	if (bc) {
		bc.onmessage = async (e) => {
			if (e.data !== 'take-over' || tabs.movedAway) return;
			tabs.movedAway = true;
			await onHandOver?.();
			release?.();
		};
	}
}

/** Ask the tab that has Umbra open to close it so this one can. */
export function takeOver() {
	bc?.postMessage('take-over');
}
