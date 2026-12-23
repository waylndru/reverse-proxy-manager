// TLS Passthrough
async function renderPassthrough() {
  const [routes, frontends] = await Promise.all([
    api('/passthrough'),
    api('/frontends'),
  ]);
  state.passthrough = routes;
  state.frontends = frontends;

  document.getElementById('header-actions').innerHTML =
    '<button class="btn btn-primary" onclick="showPassthroughModal()">+ Add Passthrough</button>';

  const help = `<div class="help-card">
    <strong>TLS Passthrough</strong> routes selected SNI domains to another server without
    decrypting TLS. All other domains continue through HAProxy SSL termination.
    Optional HTTP-01 forwarding sends only matching ACME challenges to the target.
    Saving never changes the running HAProxy configuration; use Apply in the Config tab.
  </div>`;

  if (!routes.length) {
    document.getElementById('page-content').innerHTML = help +
      '<div class="empty-state"><h3>No passthrough routes yet</h3><p>Add a server that must keep control of its own TLS certificates</p></div>';
    return;
  }

  let html = help + '<div class="table-wrap"><table><thead><tr><th>Name</th><th>Domains</th><th>TLS Listener</th><th>Destination</th><th>HTTP-01</th><th>Status</th><th>Actions</th></tr></thead><tbody>';
  for (const route of routes) {
    const frontend = frontends.find(item => item.id === route.frontend_id);
    const effectiveEnabled = route.enabled && frontend?.enabled;
    const acmeTarget = route.acme_address || route.target_address;
    html += `<tr>
      <td><strong>${escapeHtml(route.name)}</strong></td>
      <td><div class="domain-list">${route.domains.map(domain => `<span class="badge badge-blue">${escapeHtml(domain)}</span>`).join('')}</div></td>
      <td>${frontend ? `${escapeHtml(frontend.name)} (${escapeHtml(frontend.bind_address)}:${frontend.bind_port})` : '<span class="badge badge-red">Missing</span>'}</td>
      <td>${escapeHtml(route.target_address)}:${route.target_port}</td>
      <td>${route.forward_acme ? `<span class="badge badge-green">${escapeHtml(acmeTarget)}:${route.acme_port}</span>` : '<span class="badge badge-red">Off</span>'}</td>
      <td>${effectiveEnabled ? '<span class="badge badge-green">Active</span>' : `<span class="badge badge-red">${route.enabled ? 'Listener disabled' : 'Disabled'}</span>`}</td>
      <td class="action-cell"><div class="btn-group">
        <button class="btn ${route.enabled ? 'btn-warning' : 'btn-success'} btn-sm" onclick="setPassthroughEnabled(${route.id}, ${!route.enabled})">${route.enabled ? 'Disable' : 'Enable'}</button>
        <button class="btn btn-outline btn-sm" onclick="showPassthroughModal(${route.id})">Edit</button>
        <button class="btn btn-danger btn-sm" onclick="deletePassthrough(${route.id})">Delete</button>
      </div></td>
    </tr>`;
  }
  html += '</tbody></table></div>';
  document.getElementById('page-content').innerHTML = html;
}

function showPassthroughModal(editId = null) {
  const route = editId ? state.passthrough.find(item => item.id === editId) : null;
  const eligibleFrontends = state.frontends.filter(item => item.mode === 'http' && item.ssl_enabled);
  const frontendOptions = eligibleFrontends.map(frontend =>
    `<option value="${frontend.id}" ${route?.frontend_id === frontend.id ? 'selected' : ''}>${escapeHtml(frontend.name)} — ${escapeHtml(frontend.bind_address)}:${frontend.bind_port}${frontend.enabled ? '' : ' (disabled)'}</option>`
  ).join('');

  const overlay = document.createElement('div');
  overlay.className = 'modal-overlay';
  overlay.innerHTML = `<div class="modal">
    <div class="modal-header"><h2>${route ? 'Edit' : 'Add'} TLS Passthrough</h2><button class="modal-close" onclick="this.closest('.modal-overlay').remove()">×</button></div>
    <div class="modal-body">
      <div class="help-card">
        The selected frontend remains the public TLS listener. HAProxy will inspect SNI,
        pass listed domains through unchanged, and terminate all other TLS internally.
      </div>
      <div class="form-row">
        <div class="form-group"><label>Name</label><input id="pt-name" value="${escapeHtml(route?.name || '')}" placeholder="Home Exchange"></div>
        <div class="form-group"><label>Public TLS frontend</label><select id="pt-frontend">${frontendOptions}</select></div>
      </div>
      ${eligibleFrontends.length ? '' : '<div class="help-card"><strong>No eligible frontend.</strong> Create an HTTP frontend with SSL enabled first.</div>'}
      <div class="form-group"><label>SNI domains — one per line or comma-separated</label><textarea id="pt-domains" placeholder="mail.example.com&#10;autodiscover.example.com">${escapeHtml(route?.domains.join('\n') || '')}</textarea></div>
      <div class="form-row">
        <div class="form-group"><label>TLS target address</label><input id="pt-target" value="${escapeHtml(route?.target_address || '')}" placeholder="10.0.0.25"></div>
        <div class="form-group"><label>TLS target port</label><input id="pt-port" type="number" min="1" max="65535" value="${route?.target_port || 443}"></div>
      </div>
      <div class="form-check"><input type="checkbox" id="pt-health" ${route?.health_check !== false ? 'checked' : ''}><label for="pt-health">TCP health check</label></div>
      <div class="form-check"><input type="checkbox" id="pt-acme" ${route?.forward_acme ? 'checked' : ''} onchange="togglePassthroughAcmeFields()"><label for="pt-acme">Forward matching HTTP-01 ACME challenges</label></div>
      <div id="pt-acme-fields">
        <div class="form-row">
          <div class="form-group"><label>HTTP-01 target address (blank = TLS target)</label><input id="pt-acme-address" value="${escapeHtml(route?.acme_address || '')}" placeholder="Same as TLS target"></div>
          <div class="form-group"><label>HTTP-01 target port</label><input id="pt-acme-port" type="number" min="1" max="65535" value="${route?.acme_port || 80}"></div>
        </div>
      </div>
      <div class="form-check"><input type="checkbox" id="pt-enabled" ${route?.enabled !== false ? 'checked' : ''}><label for="pt-enabled">Enabled in generated configuration</label></div>
    </div>
    <div class="modal-footer">
      <button class="btn btn-outline" onclick="this.closest('.modal-overlay').remove()">Cancel</button>
      <button class="btn btn-primary" ${eligibleFrontends.length ? '' : 'disabled'} onclick="savePassthrough(${editId || 'null'})">Save without applying</button>
    </div>
  </div>`;
  document.body.appendChild(overlay);
  togglePassthroughAcmeFields();
}

function togglePassthroughAcmeFields() {
  const enabled = document.getElementById('pt-acme')?.checked;
  const fields = document.getElementById('pt-acme-fields');
  if (fields) fields.style.display = enabled ? 'block' : 'none';
}

async function savePassthrough(editId) {
  const domains = document.getElementById('pt-domains').value
    .split(/[\n,]+/)
    .map(item => item.trim())
    .filter(Boolean);
  const data = {
    name: document.getElementById('pt-name').value.trim(),
    frontend_id: parseInt(document.getElementById('pt-frontend').value),
    domains,
    target_address: document.getElementById('pt-target').value.trim(),
    target_port: parseInt(document.getElementById('pt-port').value),
    health_check: document.getElementById('pt-health').checked,
    forward_acme: document.getElementById('pt-acme').checked,
    acme_address: document.getElementById('pt-acme-address').value.trim() || null,
    acme_port: parseInt(document.getElementById('pt-acme-port').value) || 80,
    enabled: document.getElementById('pt-enabled').checked,
  };
  if (!data.name || !data.frontend_id || !data.domains.length || !data.target_address || !data.target_port) {
    toast('Name, frontend, domains and TLS destination are required', 'error');
    return;
  }
  try {
    if (editId) await api(`/passthrough/${editId}`, { method: 'PUT', body: data });
    else await api('/passthrough', { method: 'POST', body: data });
    document.querySelector('.modal-overlay')?.remove();
    toast(`Passthrough ${data.name} saved. Apply the config manually when ready.`, 'info');
    renderPassthrough();
  } catch (err) { toast(err.message, 'error'); }
}

async function setPassthroughEnabled(id, enabled) {
  const route = state.passthrough.find(item => item.id === id);
  if (!route) return;
  const action = enabled ? 'enable' : 'disable';
  if (!confirm(`${action[0].toUpperCase() + action.slice(1)} passthrough "${route.name}"?\n\nThis only saves the change. HAProxy will not be updated until you use Apply in the Config tab.`)) return;
  try {
    await api(`/passthrough/${id}/enabled`, { method: 'PATCH', body: { enabled } });
    toast(`Passthrough ${route.name} ${enabled ? 'enabled' : 'disabled'} in the manager. Apply manually when ready.`, 'info');
    renderPassthrough();
  } catch (err) { toast(err.message, 'error'); }
}

async function deletePassthrough(id) {
  const route = state.passthrough.find(item => item.id === id);
  if (!route || !confirm(`Delete passthrough "${route.name}"?\n\nThe running HAProxy config will remain unchanged until manual Apply.`)) return;
  try {
    await api(`/passthrough/${id}`, { method: 'DELETE' });
    toast('Passthrough deleted in the manager. Apply manually when ready.', 'info');
    renderPassthrough();
  } catch (err) { toast(err.message, 'error'); }
}

function toggleAllRows(className, checked) {
  document.querySelectorAll(`.${className}`).forEach(input => { input.checked = checked; });
}

function selectedRowIds(kind) {
  const className = kind === 'frontends' ? 'frontend-select' : 'backend-select';
  return Array.from(document.querySelectorAll(`.${className}:checked`))
    .map(input => parseInt(input.value))
    .filter(Number.isInteger);
}

async function bulkDelete(kind) {
  const ids = selectedRowIds(kind);
  if (!ids.length) {
    toast('Select at least one item first', 'error');
    return;
  }

  try {
    const preview = await api(`/bulk-delete/${kind}/preview`, {
      method: 'POST',
      body: { ids },
    });
    const singular = kind === 'frontends' ? 'frontend' : 'backend';
    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay';
    const itemList = preview.items
      .map(item => `<li><strong>${escapeHtml(item.name)}</strong> <span style="color:var(--text2)">#${item.id}</span></li>`)
      .join('');

    let blockerHtml = '';
    if (preview.blockers?.length) {
      blockerHtml = `<div style="padding:12px;background:rgba(255,92,92,0.1);border:1px solid var(--red);border-radius:var(--radius);color:var(--red);margin-top:14px">
        <strong>Deletion blocked:</strong>
        <ul style="margin:8px 0 0 20px">
          ${preview.blockers.map(blocker => {
            const references = [
              ...(blocker.default_for || []).map(name => `default for ${name}`),
              ...(blocker.used_by_rules_in || []).map(name => `routing rule in ${name}`),
            ];
            return `<li>${escapeHtml(blocker.name)} — ${escapeHtml(references.join(', '))}</li>`;
          }).join('')}
        </ul>
      </div>`;
    }

    const confirmationHtml = preview.deletable ? `
      <div style="padding:12px;background:rgba(255,184,76,0.1);border:1px solid var(--orange);border-radius:var(--radius);margin-top:14px">
        This action cannot be undone. Type <code>${escapeHtml(preview.confirmation_phrase)}</code> exactly:
      </div>
      <div class="form-group" style="margin-top:12px">
        <input id="bulk-confirmation" autocomplete="off" placeholder="${escapeHtml(preview.confirmation_phrase)}">
      </div>` : '';

    overlay.innerHTML = `<div class="modal">
      <div class="modal-header">
        <h2>Delete ${preview.items.length} ${escapeHtml(singular)}${preview.items.length === 1 ? '' : 's'}?</h2>
        <button class="modal-close">&times;</button>
      </div>
      <div class="modal-body">
        <p>Review the exact objects selected for deletion:</p>
        <ul style="margin:10px 0 0 20px">${itemList}</ul>
        ${blockerHtml}
        ${confirmationHtml}
      </div>
      <div class="modal-footer">
        <button class="btn btn-outline" id="bulk-cancel">Cancel</button>
        ${preview.deletable ? '<button class="btn btn-danger" id="bulk-confirm" disabled>Delete permanently</button>' : ''}
      </div>
    </div>`;
    document.body.appendChild(overlay);

    const close = () => overlay.remove();
    overlay.querySelector('.modal-close').addEventListener('click', close);
    overlay.querySelector('#bulk-cancel').addEventListener('click', close);

    if (preview.deletable) {
      const confirmationInput = overlay.querySelector('#bulk-confirmation');
      const confirmButton = overlay.querySelector('#bulk-confirm');
      confirmationInput.addEventListener('input', () => {
        confirmButton.disabled = confirmationInput.value !== preview.confirmation_phrase;
      });
      confirmButton.addEventListener('click', async () => {
        confirmButton.disabled = true;
        try {
          const result = await api(`/bulk-delete/${kind}/confirm`, {
            method: 'POST',
            body: {
              token: preview.token,
              confirmation: confirmationInput.value,
            },
          });
          close();
          toast(`Deleted ${result.deleted.length} ${kind}`);
          if (kind === 'frontends') renderFrontends();
          else renderBackends();
        } catch (err) {
          confirmButton.disabled = false;
          toast(err.message, 'error');
        }
      });
      confirmationInput.focus();
    }
  } catch (err) {
    toast(err.message, 'error');
  }
}
