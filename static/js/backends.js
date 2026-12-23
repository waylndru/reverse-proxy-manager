// Backends
async function renderBackends() {
  state.backends = await api('/backends');

  document.getElementById('header-actions').innerHTML = `<div class="btn-group">
    <button class="btn btn-danger" onclick="bulkDelete('backends')">Delete selected</button>
    <button class="btn btn-primary" onclick="showBackendModal()">+ Add Backend</button>
  </div>`;

  if (!state.backends.length) {
    document.getElementById('page-content').innerHTML = '<div class="empty-state"><h3>No backends yet</h3><p>Add your first backend server group</p></div>';
    return;
  }

  let html = '<div class="table-wrap"><table><thead><tr><th><input type="checkbox" onchange="toggleAllRows(\'backend-select\', this.checked)"></th><th>Name</th><th>Mode</th><th>Balance</th><th>Servers</th><th>Status</th><th>Actions</th></tr></thead><tbody>';
  for (const be of state.backends) {
    const activeServers = be.servers.filter(s => s.enabled).length;
    html += `<tr>
      <td><input type="checkbox" class="backend-select" value="${be.id}"></td>
      <td><strong>${escapeHtml(be.name)}</strong></td>
      <td><span class="badge badge-blue">${escapeHtml(be.mode)}</span></td>
      <td>${escapeHtml(be.balance)}</td>
      <td>${activeServers}/${be.servers.length}</td>
      <td>${be.enabled ? '<span class="badge badge-green">Active</span>' : '<span class="badge badge-red">Disabled</span>'}</td>
      <td class="action-cell"><div class="btn-group">
        <button class="btn btn-outline btn-sm" onclick="cloneBackend(${be.id})">Clone</button>
        <button class="btn btn-outline btn-sm" onclick="showBackendModal(${be.id})">Edit</button>
        <button class="btn btn-danger btn-sm" onclick="deleteBackend(${be.id})">Delete</button>
      </div>
      </td>
    </tr>`;
  }
  html += '</tbody></table></div>';
  document.getElementById('page-content').innerHTML = html;
}

function showBackendModal(editId = null) {
  const be = editId ? state.backends.find(b => b.id === editId) : null;
  const title = be ? 'Edit Backend' : 'Add Backend';
  const servers = be ? be.servers : [];

  const overlay = document.createElement('div');
  overlay.className = 'modal-overlay';
  overlay.innerHTML = `<div class="modal">
    <div class="modal-header"><h2>${title}</h2><button class="modal-close" onclick="this.closest('.modal-overlay').remove()">&times;</button></div>
    <div class="modal-body">
      <div class="form-row">
        <div class="form-group"><label>Name</label><input id="be-name" value="${be ? escapeHtml(be.name) : ''}" placeholder="my-backend"></div>
        <div class="form-group"><label>Mode</label><select id="be-mode"><option value="http" ${be?.mode === 'http' ? 'selected' : ''}>HTTP</option><option value="tcp" ${be?.mode === 'tcp' ? 'selected' : ''}>TCP</option></select></div>
      </div>
      <div class="form-row">
        <div class="form-group"><label>Balance</label><select id="be-balance">
          ${['roundrobin','leastconn','source','uri','first','random'].map(b => `<option value="${b}" ${be?.balance === b ? 'selected' : ''}>${b}</option>`).join('')}
        </select></div>
        <div class="form-group"><label>Health Check Interval</label><input id="be-hc-interval" value="${be ? escapeHtml(be.health_check_interval) : '5s'}"></div>
      </div>
      <div class="form-row">
        <div class="form-group"><label>Health Check URI (HTTP)</label><input id="be-hc-uri" value="${be ? escapeHtml(be.health_check_uri) : '/'}"></div>
        <div class="form-group" style="padding-top:22px">
          <div class="form-check"><input type="checkbox" id="be-hc" ${be?.health_check !== false ? 'checked' : ''}><label for="be-hc">Health Check</label></div>
          <div class="form-check"><input type="checkbox" id="be-ssl" ${be?.ssl_to_backend ? 'checked' : ''}><label for="be-ssl">SSL to Backend</label></div>
          <div class="form-check"><input type="checkbox" id="be-ssl-verify" ${!be || be.ssl_verify ? 'checked' : ''}><label for="be-ssl-verify">Verify backend certificate</label></div>
          <div class="form-check"><input type="checkbox" id="be-sticky" ${be?.sticky_sessions ? 'checked' : ''}><label for="be-sticky">Sticky Sessions</label></div>
          <div class="form-check"><input type="checkbox" id="be-enabled" ${be?.enabled !== false ? 'checked' : ''}><label for="be-enabled">Enabled</label></div>
        </div>
      </div>
      <div class="form-group"><label>TLS server name (SNI and certificate name; required when servers are IP addresses)</label><input id="be-ssl-name" value="${be ? escapeHtml(be.ssl_server_name) : ''}" placeholder="app.example.com"></div>
      <div class="form-group"><label>Extra Config (one per line)</label><textarea id="be-extra">${be ? escapeHtml(be.extra_config) : ''}</textarea></div>
      <div class="sub-section">
        <h4>Servers <button class="btn btn-outline btn-sm" style="float:right" onclick="addServerRow()">+ Add Server</button></h4>
        <div id="servers-list">${servers.map((s, i) => serverRowHtml(s, i)).join('')}</div>
      </div>
    </div>
    <div class="modal-footer">
      <button class="btn btn-outline" onclick="this.closest('.modal-overlay').remove()">Cancel</button>
      <button class="btn btn-primary" onclick="saveBackend(${editId})">Save</button>
    </div>
  </div>`;
  document.body.appendChild(overlay);
}

let serverCounter = 100;
function serverRowHtml(srv, idx) {
  const id = idx !== undefined ? idx : serverCounter++;
  return `<div class="server-row" data-srv="${id}" data-maxconn="${srv?.max_connections || 0}">
    <input placeholder="Name" value="${srv ? escapeHtml(srv.name) : ''}" class="srv-name" style="max-width:120px">
    <input placeholder="Address" value="${srv ? escapeHtml(srv.address) : ''}" class="srv-addr">
    <input placeholder="Port" type="number" value="${srv ? srv.port : ''}" class="srv-port" style="max-width:80px">
    <input placeholder="Weight" type="number" value="${srv ? srv.weight : 100}" class="srv-weight" style="max-width:70px">
    <label style="font-size:12px;white-space:nowrap"><input type="checkbox" class="srv-check" ${srv?.check !== false ? 'checked' : ''}> Check</label>
    <label style="font-size:12px;white-space:nowrap"><input type="checkbox" class="srv-ssl" ${srv?.ssl ? 'checked' : ''}> SSL</label>
    <label style="font-size:12px;white-space:nowrap"><input type="checkbox" class="srv-enabled" ${srv?.enabled !== false ? 'checked' : ''}> On</label>
    <button class="btn btn-danger btn-sm" onclick="this.closest('.server-row').remove()">×</button>
  </div>`;
}

function addServerRow() {
  document.getElementById('servers-list').insertAdjacentHTML('beforeend', serverRowHtml(null));
}

function collectServers() {
  const rows = document.querySelectorAll('.server-row');
  const servers = [];
  rows.forEach(row => {
    const name = row.querySelector('.srv-name').value.trim();
    const addr = row.querySelector('.srv-addr').value.trim();
    const port = parseInt(row.querySelector('.srv-port').value);
    if (!name || !addr || !port) return;
    servers.push({
      name, address: addr, port,
      weight: Number.isNaN(parseInt(row.querySelector('.srv-weight').value)) ? 100 : parseInt(row.querySelector('.srv-weight').value),
      max_connections: parseInt(row.dataset.maxconn) || 0,
      check: row.querySelector('.srv-check').checked,
      ssl: row.querySelector('.srv-ssl').checked,
      enabled: row.querySelector('.srv-enabled').checked,
    });
  });
  return servers;
}

async function saveBackend(editId) {
  const data = {
    name: document.getElementById('be-name').value.trim(),
    mode: document.getElementById('be-mode').value,
    balance: document.getElementById('be-balance').value,
    health_check: document.getElementById('be-hc').checked,
    health_check_interval: document.getElementById('be-hc-interval').value,
    health_check_uri: document.getElementById('be-hc-uri').value,
    ssl_to_backend: document.getElementById('be-ssl').checked,
    ssl_verify: document.getElementById('be-ssl-verify').checked,
    ssl_server_name: document.getElementById('be-ssl-name').value.trim(),
    sticky_sessions: document.getElementById('be-sticky').checked,
    enabled: document.getElementById('be-enabled').checked,
    extra_config: document.getElementById('be-extra').value,
    servers: collectServers(),
  };
  if (!data.name) { toast('Name required', 'error'); return; }
  try {
    if (editId) await api(`/backends/${editId}`, { method: 'PUT', body: data });
    else await api('/backends', { method: 'POST', body: data });
    document.querySelector('.modal-overlay')?.remove();
    toast(editId ? 'Backend updated' : 'Backend created');
    renderBackends();
  } catch (err) { toast(err.message, 'error'); }
}

async function deleteBackend(id) {
  if (!confirm('Delete this backend?')) return;
  try {
    await api(`/backends/${id}`, { method: 'DELETE' });
    toast('Backend deleted');
    renderBackends();
  } catch (err) { toast(err.message, 'error'); }
}

async function cloneBackend(id) {
  try {
    const clone = await api(`/backends/${id}/clone`, { method: 'POST' });
    toast(`Backend ${clone.name} cloned as disabled`, 'info');
    renderBackends();
  } catch (err) { toast(err.message, 'error'); }
}
