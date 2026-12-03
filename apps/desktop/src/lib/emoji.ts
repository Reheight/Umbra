// A compact emoji set for reactions and the composer picker, with search
// words. Recent and frequent picks are kept in localStorage on this device.

export interface EmojiGroup {
	name: string;
	items: [string, string][];
}

export const EMOJI: EmojiGroup[] = [
	{
		name: 'People',
		items: [
			['😀', 'grin smile happy'], ['😃', 'smile happy'], ['😄', 'laugh smile'], ['😁', 'beam grin'], ['😆', 'laugh squint'],
			['😅', 'sweat smile'], ['🤣', 'rofl rolling laugh'], ['😂', 'joy tears laugh'], ['🙂', 'slight smile'], ['🙃', 'upside down'],
			['😉', 'wink'], ['😊', 'blush smile'], ['😇', 'halo innocent'], ['🥰', 'love hearts'], ['😍', 'heart eyes love'],
			['🤩', 'star struck'], ['😘', 'kiss'], ['😋', 'yum tongue'], ['😛', 'tongue'], ['😜', 'wink tongue'],
			['🤪', 'zany crazy'], ['🤔', 'thinking hmm'], ['🤨', 'raised eyebrow'], ['😐', 'neutral'], ['😑', 'expressionless'],
			['😶', 'no mouth silent'], ['🙄', 'eye roll'], ['😏', 'smirk'], ['😬', 'grimace'], ['😌', 'relieved'],
			['😔', 'pensive sad'], ['😪', 'sleepy'], ['😴', 'sleep zzz'], ['😷', 'mask sick'], ['🤒', 'thermometer sick'],
			['🤯', 'mind blown exploding'], ['🥳', 'party celebrate'], ['😎', 'cool sunglasses'], ['🤓', 'nerd'], ['🧐', 'monocle'],
			['😕', 'confused'], ['😟', 'worried'], ['😮', 'open mouth wow'], ['😲', 'astonished'], ['😳', 'flushed'],
			['🥺', 'pleading puppy'], ['😢', 'cry sad tear'], ['😭', 'sob crying'], ['😱', 'scream fear'], ['😤', 'triumph huff'],
			['😡', 'angry rage'], ['🤬', 'cursing swearing'], ['💀', 'skull dead'], ['👻', 'ghost'], ['🤖', 'robot'],
			['👋', 'wave hello bye'], ['👌', 'ok'], ['✌️', 'peace victory'], ['🤞', 'fingers crossed luck'], ['🤙', 'call me shaka'],
			['👍', 'thumbs up yes like'], ['👎', 'thumbs down no dislike'], ['👏', 'clap applause'], ['🙌', 'raised hands hooray'], ['🙏', 'pray thanks please'],
			['🤝', 'handshake deal'], ['💪', 'muscle strong'], ['👀', 'eyes look'], ['🫡', 'salute'], ['🤷', 'shrug']
		]
	},
	{
		name: 'Nature',
		items: [
			['🐶', 'dog'], ['🐱', 'cat'], ['🦊', 'fox'], ['🐻', 'bear'], ['🐼', 'panda'], ['🐸', 'frog'], ['🐧', 'penguin'], ['🦉', 'owl'],
			['🐢', 'turtle'], ['🐍', 'snake'], ['🐙', 'octopus'], ['🦀', 'crab rust'], ['🐝', 'bee'], ['🦋', 'butterfly'], ['🌸', 'blossom flower'],
			['🌹', 'rose'], ['🌻', 'sunflower'], ['🌲', 'tree evergreen'], ['🍀', 'clover luck'], ['🌙', 'moon night'], ['⭐', 'star'],
			['☀️', 'sun'], ['⛅', 'cloud sun'], ['🌧️', 'rain'], ['⚡', 'lightning zap'], ['❄️', 'snow cold'], ['🔥', 'fire lit hot'],
			['🌊', 'wave ocean'], ['🌈', 'rainbow']
		]
	},
	{
		name: 'Food',
		items: [
			['🍎', 'apple'], ['🍊', 'orange'], ['🍋', 'lemon'], ['🍌', 'banana'], ['🍉', 'watermelon'], ['🍇', 'grapes'], ['🍓', 'strawberry'],
			['🥑', 'avocado'], ['🌶️', 'pepper hot'], ['🍕', 'pizza'], ['🍔', 'burger'], ['🍟', 'fries'], ['🌮', 'taco'], ['🍣', 'sushi'],
			['🍜', 'ramen noodles'], ['🍩', 'donut'], ['🍪', 'cookie'], ['🎂', 'cake birthday'], ['🍿', 'popcorn'], ['☕', 'coffee'],
			['🍵', 'tea'], ['🍺', 'beer'], ['🍷', 'wine'], ['🥤', 'drink soda']
		]
	},
	{
		name: 'Activities',
		items: [
			['⚽', 'soccer football'], ['🏀', 'basketball'], ['🎮', 'game controller'], ['🕹️', 'joystick arcade'], ['🎲', 'dice'], ['♟️', 'chess'],
			['🎯', 'target bullseye'], ['🎸', 'guitar'], ['🎧', 'headphones music'], ['🎤', 'microphone sing'], ['🎨', 'art palette'],
			['🎬', 'movie film'], ['🏆', 'trophy win'], ['🥇', 'gold medal first'], ['🎉', 'tada party'], ['🎊', 'confetti'], ['🎁', 'gift present']
		]
	},
	{
		name: 'Objects',
		items: [
			['💻', 'laptop computer'], ['🖥️', 'desktop computer'], ['📱', 'phone'], ['⌨️', 'keyboard'], ['🔐', 'locked key secure'], ['🔒', 'lock'],
			['🔑', 'key'], ['🛡️', 'shield'], ['🧅', 'onion tor'], ['💡', 'idea bulb'], ['📌', 'pin pushpin'], ['📎', 'paperclip'], ['📝', 'memo note'],
			['📚', 'books'], ['📦', 'package box'], ['🔔', 'bell'], ['🔕', 'bell off mute'], ['⏰', 'alarm clock'], ['⌛', 'hourglass'],
			['🚀', 'rocket ship launch'], ['🛠️', 'tools'], ['⚙️', 'gear settings'], ['🧪', 'test tube'], ['💾', 'floppy save'], ['📡', 'satellite antenna']
		]
	},
	{
		name: 'Symbols',
		items: [
			['❤️', 'heart love red'], ['🧡', 'orange heart'], ['💛', 'yellow heart'], ['💚', 'green heart'], ['💙', 'blue heart'], ['💜', 'purple heart'],
			['🖤', 'black heart'], ['💔', 'broken heart'], ['💯', 'hundred 100'], ['✅', 'check done yes'], ['❌', 'cross x no'], ['⚠️', 'warning'],
			['❓', 'question'], ['❗', 'exclamation'], ['➕', 'plus'], ['➖', 'minus'], ['🆗', 'ok button'], ['🆕', 'new'], ['🔴', 'red circle'],
			['🟢', 'green circle'], ['🔵', 'blue circle'], ['✨', 'sparkles'], ['💤', 'zzz sleep'], ['♻️', 'recycle'], ['🏳️‍🌈', 'pride rainbow flag']
		]
	}
];

const KEY = 'umbra-emoji-use';

/** Use counts with a last-used time, most used first. */
function load(): Record<string, [number, number]> {
	try {
		return JSON.parse(localStorage.getItem(KEY) ?? '{}');
	} catch {
		return {};
	}
}

export function frequentEmoji(n = 16): string[] {
	const now = Date.now();
	// Older uses count for less (half every two weeks).
	return Object.entries(load())
		.map(([e, [count, last]]) => [e, count * Math.pow(0.5, (now - last) / 1_209_600_000)] as const)
		.sort((a, b) => b[1] - a[1])
		.slice(0, n)
		.map(([e]) => e);
}

export function useEmoji(e: string) {
	const u = load();
	const [count] = u[e] ?? [0, 0];
	u[e] = [count + 1, Date.now()];
	// Keep the table small.
	const keep = Object.entries(u).sort((a, b) => b[1][1] - a[1][1]).slice(0, 64);
	localStorage.setItem(KEY, JSON.stringify(Object.fromEntries(keep)));
}

/** Frequent picks first, then defaults, for a quick-reaction row. */
export function quickReactions(n = 6, ok: (e: string) => boolean = () => true): string[] {
	const out = frequentEmoji(n * 4).filter(ok).slice(0, n);
	for (const e of ['👍', '❤️', '😂', '🎉', '👀', '🔥']) if (out.length < n && !out.includes(e)) out.push(e);
	return out;
}
