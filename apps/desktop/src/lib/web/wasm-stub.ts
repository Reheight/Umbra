// Stands in for the engine's WebAssembly module outside the web build
// (`vite build --mode web`), which is the only one that loads it.

export default async function init(): Promise<void> {
	throw new Error('the web engine is only in the web build (npm run build:web)');
}

export class WebEngine {
	constructor() {
		throw new Error('the web engine is only in the web build (npm run build:web)');
	}
}
