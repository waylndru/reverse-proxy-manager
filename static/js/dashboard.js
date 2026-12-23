// Dashboard
async function renderDashboard() {
  const [status, backends, frontends, certs] = await Promise.all([
    api('/status'), api('/backends'), api('/frontends'), api('/certificates'),
  ]);
  state.status = status;
  state.backends = backends;
  state.frontends = frontends;
  state.certificates = certs;

  const serverCount = backends.reduce((sum, b) => sum + b.servers.length, 0);

  const actionsHtml = `<div class="btn-group">
    ${status.running
      ? '<button class="btn btn-danger btn-sm" onclick="controlHaproxy(\'stop\')">Stop</button><button class="btn btn-warning btn-sm" onclick="controlHaproxy(\'reload\')">Reload</button><button class="btn btn-outline btn-sm" onclick="controlHaproxy(\'restart\')">Restart</button>'
      : '<button class="btn btn-success btn-sm" onclick="controlHaproxy(\'start\')">Start</button>'
    }
  </div>`;
  document.getElementById('header-actions').innerHTML = actionsHtml;

  document.getElementById('page-content').innerHTML = `
    <div class="status-bar">
      <div class="status-card"><div class="label">Status</div><div class="value ${status.running ? 'running' : 'stopped'}">${status.running ? 'Running' : 'Stopped'}</div></div>
      <div class="status-card"><div class="label">PID</div><div class="value">${status.pid || '—'}</div></div>
      <div class="status-card"><div class="label">Frontends</div><div class="value">${frontends.length}</div></div>
      <div class="status-card"><div class="label">Backends</div><div class="value">${backends.length}</div></div>
      <div class="status-card"><div class="label">Servers</div><div class="value">${serverCount}</div></div>
      <div class="status-card"><div class="label">Certificates</div><div class="value">${certs.length}</div></div>
    </div>
    <div class="status-bar">
      <div class="status-card"><div class="label">Version</div><div class="value" style="font-size:14px">${escapeHtml(status.version || '—')}</div></div>
      <div class="status-card"><div class="label">Config Valid</div><div class="value ${status.config_valid ? 'running' : 'stopped'}">${status.config_valid ? 'Yes' : 'No'}</div></div>
      <div class="status-card"><div class="label">Active Since</div><div class="value" style="font-size:14px">${escapeHtml(status.uptime || '—')}</div></div>
    </div>
    <div class="section-title" style="margin-top:24px"><h2>Quick Actions</h2></div>
    <div class="btn-group">
      <button class="btn btn-primary" onclick="applyAndReload()">Apply Config & Reload</button>
      <button class="btn btn-outline" onclick="navigate('config')">View Config</button>
      <button class="btn btn-outline" onclick="navigate('frontends')">Manage Frontends</button>
      <button class="btn btn-outline" onclick="navigate('backends')">Manage Backends</button>
    </div>
  `;
}

async function controlHaproxy(action) {
  try {
    await api(`/haproxy/${action}`, { method: 'POST' });
    toast(`HAProxy ${action} successful`);
    setTimeout(() => renderPage('dashboard'), 500);
  } catch (err) { toast(err.message, 'error'); }
}

async function applyAndReload() {
  try {
    await api('/config/apply-and-reload', { method: 'POST' });
    toast('Config applied and HAProxy reloaded');
    setTimeout(() => renderPage('dashboard'), 500);
  } catch (err) { toast(err.message, 'error'); }
}
