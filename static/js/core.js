const API = '/api';

const state = {
  backends: [],
  frontends: [],
  passthrough: [],
  certificates: [],
  certificateSets: [],
  status: {},
  settings: {},
  user: null,
  currentPage: 'dashboard',
};

// Utils
function csrfToken() {
  const row = document.cookie.split('; ').find(item => item.startsWith('hpm_csrf='));
  return row ? decodeURIComponent(row.split('=').slice(1).join('=')) : '';
}

async function api(path, opts = {}) {
  const method = (opts.method || 'GET').toUpperCase();
  const headers = { 'Content-Type': 'application/json', ...opts.headers };
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method)) {
    const token = csrfToken();
    if (token) headers['X-CSRF-Token'] = token;
  }
  const resp = await fetch(API + path, {
    headers,
    ...opts,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    if (resp.status === 401 && path !== '/auth/login') {
      showLogin();
      const error = new Error('Authentication required');
      error.authentication = true;
      throw error;
    }
    const detail = data.detail;
    const message = typeof detail === 'string'
      ? detail
      : (detail?.message || JSON.stringify(detail || data));
    const error = new Error(message);
    error.detail = detail;
    throw error;
  }
  return data;
}

function toast(msg, type = 'success') {
  const el = document.createElement('div');
  el.className = `toast toast-${type}`;
  el.textContent = msg;
  document.getElementById('toasts').appendChild(el);
  setTimeout(() => el.remove(), 4000);
}

function escapeHtml(str) {
  return String(str ?? '').replace(/[&<>"']/g, char => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[char]);
}
