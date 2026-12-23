// Runs before the first paint, so the page never flashes the wrong theme.
(() => {
  const theme = localStorage.getItem('hpm.theme');
  if (theme === 'light' || theme === 'dark') document.documentElement.dataset.theme = theme;
  const language = localStorage.getItem('hpm.language') || (navigator.language || '').slice(0, 2);
  document.documentElement.lang = language === 'ru' ? 'ru' : 'en';
})();
