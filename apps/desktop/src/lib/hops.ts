import type { Prefs } from './types';

/** What a hop count means, in one line. */
export function hopHint(n: number): string {
	if (n === 0) return 'Off. Relays see your IP address.';
	if (n === 1) return 'One member carries your connection. That member sees both your IP address and which relay you use.';
	if (n === 2) return 'Two members. No single one sees both your IP address and your relay. Faster than three.';
	if (n === 3) return 'Three members, as Tor does. The usual balance of protection and speed.';
	if (n <= 5) return 'More than three adds delay and little protection.';
	return 'Very slow: every hop is somebody’s home connection. Little is gained over three.';
}

export const RELAY_OFF_WARNING =
	'This makes the network weaker for everyone, and makes your own traffic easier to single out. Turn it off only if relaying puts you at risk.';

export const ZERO_HOPS_WARNING =
	'With hops off, this device connects to relays directly. Every relay you use sees your IP address and when you are online. Other members still do not. Use a VPN or a proxy if you need to hide it.';

export const ZERO_CALL_HOPS_WARNING =
	'With call hops off, call audio and video go straight to the relay carrying the call. That relay sees your IP address, when you are in a call and for how long. Other callers still do not.';

/** What a call hop count means, in one line. */
export function callHopHint(n: number): string {
	if (n === 0) return 'Off. The relay carrying a call sees your IP address.';
	if (n === 1) return 'One member carries your call. Least delay; that member sees both your IP address and the relay.';
	if (n === 2) return 'Two members. No single one sees both your IP address and the relay. Expect a little delay.';
	if (n === 3) return 'Three members. Noticeable delay in conversation.';
	return 'Calls will lag and may break up: every hop adds delay.';
}

export const HOP_DEFAULTS: Pick<Prefs, 'hops' | 'callHops' | 'relayForOthers' | 'nodePort'> = { hops: 3, callHops: 2, relayForOthers: true, nodePort: 7711 };
