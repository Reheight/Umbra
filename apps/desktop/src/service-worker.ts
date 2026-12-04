/// <reference types="@sveltejs/kit" />
/// <reference no-default-lib="true"/>
/// <reference lib="esnext" />
/// <reference lib="webworker" />

// The web edition's service worker. It keeps the app itself (the page, its
// scripts and styles, the engine's WebAssembly, the icons) on the device, so
// Umbra opens without a network and loads at once. Only the web build
// registers it (src/lib/web/backend.ts); the desktop app never does.
//
// It never touches the relay API (/v1/...) or anything that is not a plain
// GET for this site: messages always go to the network, and nothing private
// is ever in this cache. Your profile lives in the browser's storage, not here.

import { version } from '$app/env';
import { assets, immutable } from '$app/manifest';

const sw = self as unknown as ServiceWorkerGlobalScope;
const CACHE = `umbra-app-${version}`;
// The page itself: every route of the app is this one file.
const SHELL = '/';
// Build output and the static files, as absolute paths.
const abs = (p: string) => '/' + p.replace(/^\/+/, '');
const ASSETS = new Set([...immutable.map((f) => abs(f.path)), ...assets.map((f) => abs(f.path)), SHELL]);

sw.addEventListener('install', (event) => {
	event.waitUntil(caches.open(CACHE).then((c) => c.addAll([...ASSETS])));
});

sw.addEventListener('activate', (event) => {
	// A new version only takes over once no tab runs the old one (it waits
	// in the meantime), so an open tab never loses the files it was built with.
	event.waitUntil(
		caches.keys().then((keys) => Promise.all(keys.filter((k) => k.startsWith('umbra-app-') && k !== CACHE).map((k) => caches.delete(k))))
	);
});

sw.addEventListener('fetch', (event) => {
	const req = event.request;
	if (req.method !== 'GET') return;
	const url = new URL(req.url);
	if (url.origin !== sw.location.origin || url.pathname.startsWith('/v1/')) return;

	if (req.mode === 'navigate') {
		// The page: the network first, so a new version shows up on reload;
		// the cached copy when offline.
		event.respondWith(
			fetch(req).catch(async () => (await caches.match(SHELL, { cacheName: CACHE })) ?? Response.error())
		);
		return;
	}
	if (ASSETS.has(url.pathname)) {
		// Build files are named by their content: the cached copy is right.
		event.respondWith(caches.match(req, { cacheName: CACHE }).then((hit) => hit ?? fetch(req)));
	}
});
