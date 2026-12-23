// Navigation
document.querySelectorAll('.sidebar-nav a').forEach(link => {
  link.addEventListener('click', e => {
    e.preventDefault();
    navigate(link.dataset.page);
  });
});

let renderQueue = Promise.resolve();

function navigate(page) {
  if (!state.user) return;
  state.currentPage = page;
  document.querySelectorAll('.sidebar-nav a').forEach(a => a.classList.toggle('active', a.dataset.page === page));
  const requestedPage = page;
  renderQueue = renderQueue
    .catch(() => {})
    .then(() => {
      if (state.currentPage === requestedPage) return renderPage(requestedPage);
    });
}

async function renderPage(page) {
  const titles = { dashboard: 'Dashboard', frontends: 'Frontends', passthrough: 'TLS Passthrough', backends: 'Backends', certificates: 'SSL Certificates', config: 'Configuration', settings: 'Settings', account: 'My account' };
  document.getElementById('page-title').textContent = titles[page] || page;
  document.getElementById('header-actions').innerHTML = '';

  try {
    switch (page) {
      case 'dashboard': await renderDashboard(); break;
      case 'frontends': await renderFrontends(); break;
      case 'passthrough': await renderPassthrough(); break;
      case 'backends': await renderBackends(); break;
      case 'certificates': await renderCertificates(); break;
      case 'config': await renderConfig(); break;
      case 'settings': await renderSettings(); break;
      case 'account': await renderAccount(); break;
    }
  } catch (err) {
    if (!err.authentication) toast(err.message, 'error');
  }
}
