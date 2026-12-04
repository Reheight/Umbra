// Set the theme before first paint so a light-theme user never sees a dark
// flash. A file, not an inline script, so the web edition's Content Security
// Policy can refuse every inline script.
try {
	var t = localStorage.getItem('umbra-theme') || 'dark';
	if (t === 'system') t = matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
	document.documentElement.dataset.theme = t === 'light' ? 'light' : 'dark';
	document.documentElement.dataset.density = localStorage.getItem('umbra-density') || 'cozy';
} catch (e) {}
