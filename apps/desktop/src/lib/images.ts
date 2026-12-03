// Small images for the ledger: community icons and custom emojis.

/** Base64 of raw bytes. */
export function toBase64(bytes: Uint8Array): string {
	let bin = '';
	for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
	return btoa(bin);
}

/**
 * Draw an image into a `size` px square as WebP, under `maxBytes`.
 * `crop` fills the square (icons); otherwise the whole image fits inside it
 * on a transparent background (emojis).
 */
export async function squareWebp(file: Blob, size: number, maxBytes: number, crop: boolean): Promise<Uint8Array> {
	const bmp = await createImageBitmap(file);
	const cv = document.createElement('canvas');
	cv.width = cv.height = size;
	const g = cv.getContext('2d')!;
	if (crop) {
		const s = Math.min(bmp.width, bmp.height);
		g.drawImage(bmp, (bmp.width - s) / 2, (bmp.height - s) / 2, s, s, 0, 0, size, size);
	} else {
		const k = size / Math.max(bmp.width, bmp.height);
		const w = Math.round(bmp.width * k);
		const h = Math.round(bmp.height * k);
		g.drawImage(bmp, (size - w) / 2, (size - h) / 2, w, h);
	}
	bmp.close();
	let blob: Blob | null = null;
	for (const q of [0.9, 0.75, 0.6, 0.4]) {
		blob = await new Promise<Blob | null>((r) => cv.toBlob(r, 'image/webp', q));
		if (blob && blob.size <= maxBytes) break;
	}
	if (!blob || blob.size > maxBytes) throw new Error('That image is too large even after shrinking.');
	return new Uint8Array(await blob.arrayBuffer());
}

const isGif = (b: Uint8Array) => b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x38;
const isWebp = (b: Uint8Array) => b.length > 12 && String.fromCharCode(...b.subarray(0, 4)) === 'RIFF' && String.fromCharCode(...b.subarray(8, 12)) === 'WEBP';

/** Whether a GIF or WebP has more than one frame. */
export function isAnimated(b: Uint8Array): boolean {
	if (isGif(b)) {
		// Count graphic control extensions (one per frame).
		let n = 0;
		for (let i = 0; i + 2 < b.length; i++) if (b[i] === 0x21 && b[i + 1] === 0xf9 && b[i + 2] === 0x04 && ++n > 1) return true;
		return false;
	}
	if (isWebp(b)) {
		// VP8X header with the animation flag.
		return String.fromCharCode(...b.subarray(12, 16)) === 'VP8X' && (b[20] & 0x02) !== 0;
	}
	return false;
}

export const EMOJI_MAX_STATIC = 64 * 1024;
export const EMOJI_MAX_ANIMATED = 128 * 1024;

/**
 * An image file as a custom emoji: animated GIFs and WebPs are kept as they
 * are (they must already be small); anything else becomes a 128 px WebP.
 */
export async function emojiImage(file: File): Promise<{ image: string; animated: boolean }> {
	const bytes = new Uint8Array(await file.arrayBuffer());
	if (isAnimated(bytes)) {
		if (bytes.length > EMOJI_MAX_ANIMATED) throw new Error(`Animated emojis can be up to 128 KB; this one is ${Math.ceil(bytes.length / 1024)} KB. Try a smaller or shorter GIF.`);
		return { image: toBase64(bytes), animated: true };
	}
	return { image: toBase64(await squareWebp(file, 128, 60_000, false)), animated: false };
}

/** A file name as an emoji name: letters, digits and _, 2 to 32 long. */
export function emojiName(file: string): string {
	const n = file
		.replace(/\.[^.]*$/, '')
		.replace(/[^A-Za-z0-9_]+/g, '_')
		.replace(/^_+|_+$/g, '')
		.slice(0, 32);
	return n.length >= 2 ? n : 'emoji_' + n;
}
