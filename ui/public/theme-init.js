// Stamp the theme before first paint so the page never flashes the
// wrong palette. The app keeps this attribute in sync afterwards.
// An external file (not inline) so the CSP can say `script-src 'self'`.
(function () {
  try {
    var saved = localStorage.getItem('clouduler-theme');
    var dark =
      saved === 'dark' ||
      ((!saved || saved === 'system') && window.matchMedia('(prefers-color-scheme: dark)').matches);
    document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
    document
      .querySelector('meta[name="theme-color"]')
      .setAttribute('content', dark ? '#150f1f' : '#fff4df');
  } catch (e) {
    document.documentElement.setAttribute('data-theme', 'dark');
  }
})();
