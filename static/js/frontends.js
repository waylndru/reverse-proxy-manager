// Frontends
async function renderFrontends() {
  const [frontends, backends, certs, certificateSets] = await Promise.all([
    api('/frontends'), api('/backends'), api('/certificates'),
    api('/certificate-sets'),
  ]);
  state.frontends = frontends;
  state.backends = backends;
  state.certificates = certs;
  state.certificateSets = certificateSets;

  document.getElementById('header-actions').innerHTML = `<div class="btn-group">
    <button class="btn btn-danger" onclick="bulkDelete('frontends')">Delete selected</button>
    <button class="btn btn-primary" onclick="showFrontendModal()">+ Add Frontend</button>
  </div>`;

  if (!frontends.length) {
    document.getElementById('page-content').innerHTML = '<div class="empty-state"><h3>No frontends yet</h3><p>Add your first frontend listener</p></div>';
    return;
  }

  let html = '<div class="table-wrap"><table><thead><tr><th><input type="checkbox" onchange="toggleAllRows(\'frontend-select\', this.checked)"></th><th>Name</th><th>Bind</th><th>Mode</th><th>SSL</th><th>Rules</th><th>Default Backend</th><th>Status</th><th>Actions</th></tr></thead><tbody>';
  for (const fe of frontends) {
    const defBe = state.backends.find(b => b.id === fe.default_backend_id);
    const sslLabel = fe.ssl_enabled
      ? (fe.ssl_crt_list
        ? `<span class="badge badge-green">Set (${fe.ssl_certificate_ids?.length || 0})</span>`
        : '<span class="badge badge-green">Single</span>')
      : '<span class="badge badge-red">No</span>';
    html += `<tr>
      <td><input type="checkbox" class="frontend-select" value="${fe.id}"></td>
      <td><strong>${escapeHtml(fe.name)}</strong></td>
      <td>${escapeHtml(fe.bind_address)}:${fe.bind_port}</td>
      <td><span class="badge badge-blue">${escapeHtml(fe.mode)}</span></td>
      <td>${sslLabel}</td>
      <td>${fe.routing_rules.length}</td>
      <td>${defBe ? escapeHtml(defBe.name) : '—'}</td>
      <td>${fe.enabled ? '<span class="badge badge-green">Active</span>' : '<span class="badge badge-red">Disabled</span>'}</td>
      <td class="action-cell"><div class="btn-group">
        <button class="btn ${fe.enabled ? 'btn-warning' : 'btn-success'} btn-sm" onclick="setFrontendEnabled(${fe.id}, ${!fe.enabled})">${fe.enabled ? 'Disable' : 'Enable'}</button>
        <button class="btn btn-outline btn-sm" onclick="cloneFrontend(${fe.id})">Clone</button>
        <button class="btn btn-outline btn-sm" onclick="showFrontendModal(${fe.id})">Edit</button>
        <button class="btn btn-danger btn-sm" onclick="deleteFrontend(${fe.id})">Delete</button>
      </div>
      </td>
    </tr>`;
  }
  html += '</tbody></table></div>';
  document.getElementById('page-content').innerHTML = html;
}

function showFrontendModal(editId = null) {
  const fe = editId ? state.frontends.find(f => f.id === editId) : null;
  const title = fe ? 'Edit Frontend' : 'Add Frontend';

  const backendOpts = state.backends.map(b => `<option value="${b.id}" ${fe?.default_backend_id === b.id ? 'selected' : ''}>${escapeHtml(b.name)}</option>`).join('');
  const certOpts = state.certificates.map(c => `<option value="${c.id}" ${fe?.ssl_cert_id === c.id ? 'selected' : ''}>${escapeHtml(c.domain)} (${c.cert_type})</option>`).join('');
  const certificateSetOpts = state.certificateSets.map(item =>
    `<option value="${item.id}" ${fe?.ssl_certificate_set_id === item.id ? 'selected' : ''}>${escapeHtml(item.name)} (${item.certificate_ids.length})</option>`
  ).join('');
  const rules = fe ? fe.routing_rules : [];

  const overlay = document.createElement('div');
  overlay.className = 'modal-overlay';
  overlay.innerHTML = `<div class="modal">
    <div class="modal-header"><h2>${title}</h2><button class="modal-close" onclick="this.closest('.modal-overlay').remove()">&times;</button></div>
    <div class="modal-body">
      <div class="form-row">
        <div class="form-group"><label>Name</label><input id="fe-name" value="${fe ? escapeHtml(fe.name) : ''}" placeholder="ft_https"></div>
        <div class="form-group"><label>Mode</label><select id="fe-mode"><option value="http" ${fe?.mode === 'http' ? 'selected' : ''}>HTTP</option><option value="tcp" ${fe?.mode === 'tcp' ? 'selected' : ''}>TCP</option></select></div>
      </div>
      <div class="form-row-3">
        <div class="form-group"><label>Bind Address</label><input id="fe-bind" value="${fe ? escapeHtml(fe.bind_address) : '*'}"></div>
        <div class="form-group"><label>Bind Port</label><input id="fe-port" type="number" value="${fe ? fe.bind_port : ''}"></div>
        <div class="form-group"><label>Max Connections</label><input id="fe-maxconn" type="number" value="${fe ? fe.maxconn : 10000}"></div>
      </div>
      <div id="fe-bind-warning" style="display:none;padding:10px 12px;margin:-4px 0 14px;border-radius:var(--radius);font-size:13px"></div>
      <div class="form-row">
        <div class="form-group"><label>Default Backend</label><select id="fe-def-be"><option value="">— none —</option>${backendOpts}</select></div>
        <div class="form-group"><label>Certificate Mode</label><select id="fe-cert-mode">
          <option value="single" ${!fe?.ssl_crt_list ? 'selected' : ''}>Single certificate</option>
          <option value="set" ${fe?.ssl_crt_list ? 'selected' : ''}>Certificate set (SNI)</option>
        </select></div>
      </div>
      <div id="fe-single-certificate" class="form-group"><label>SSL Certificate</label><select id="fe-cert"><option value="">— none —</option>${certOpts}</select></div>
      <div id="fe-certificate-set" class="sub-section">
        <h4>Named Certificate Set</h4>
        <div class="help-card"><strong>How it works:</strong> the named set owns certificate membership and its default certificate. It can be reused by multiple frontends. HAProxy selects by SNI and real CN/SAN names. Changes become live only after manual Apply.</div>
        <div class="form-group"><label>Certificate Set</label><select id="fe-named-cert-set"><option value="">— select set —</option>${certificateSetOpts}</select></div>
        ${state.certificateSets.length ? '' : '<div class="empty-state" style="padding:20px">Create a named set from SSL Certificates first.</div>'}
        <div class="form-check" style="margin-top:12px"><input type="checkbox" id="fe-strict-sni" ${fe?.ssl_strict_sni ? 'checked' : ''}><label for="fe-strict-sni">Reject unknown SNI instead of serving the default certificate</label></div>
        <div id="fe-certificate-set-summary" class="certificate-set-summary warning">Select a certificate set.</div>
      </div>
      <div class="form-group">
        <div class="form-check"><input type="checkbox" id="fe-ssl" ${fe?.ssl_enabled ? 'checked' : ''}><label for="fe-ssl">SSL Enabled</label></div>
        <div class="form-check"><input type="checkbox" id="fe-redirect" ${fe?.http_to_https ? 'checked' : ''}><label for="fe-redirect">Redirect HTTP → HTTPS (plain HTTP listeners only)</label></div>
        <div class="form-check"><input type="checkbox" id="fe-enabled" ${fe?.enabled !== false ? 'checked' : ''}><label for="fe-enabled">Enabled</label></div>
      </div>
      <div class="form-group"><label>Extra Config (one per line)</label><textarea id="fe-extra">${fe ? escapeHtml(fe.extra_config) : ''}</textarea></div>
      <div class="sub-section">
        <h4>Routing Rules <button class="btn btn-outline btn-sm" style="float:right" onclick="addRuleRow()">+ Add Rule</button></h4>
        <div id="rules-list">${rules.map((r, i) => ruleRowHtml(r, i)).join('')}</div>
        <div style="margin-top:8px;font-size:12px;color:var(--text2)">
          Types: <strong>sni</strong> — match by SNI (TCP mode), <strong>host</strong> — by Host header, <strong>path</strong> — exact path, <strong>path_prefix</strong> — path prefix
        </div>
      </div>
    </div>
    <div class="modal-footer">
      <button class="btn btn-outline" onclick="this.closest('.modal-overlay').remove()">Cancel</button>
      <button class="btn btn-primary" id="fe-save" onclick="saveFrontend(${editId})">Save</button>
    </div>
  </div>`;
  document.body.appendChild(overlay);
  setupFrontendBindWarning(editId);
  setupFrontendCertificateSet();
}

function bindAddressesOverlap(left, right) {
  const wildcards = new Set(['*', '0.0.0.0', '::', '[::]']);
  left = String(left || '').trim().toLowerCase();
  right = String(right || '').trim().toLowerCase();
  return left === right || wildcards.has(left) || wildcards.has(right);
}

function certificateDnsNames(certificate) {
  return [...new Set([
    certificate.domain,
    ...(certificate.san_domains || '').split(','),
  ].map(value => value.trim().toLowerCase().replace(/\.$/, '')).filter(Boolean))];
}

function certificateNameMatches(pattern, hostname) {
  pattern = pattern.toLowerCase().replace(/\.$/, '');
  hostname = hostname.toLowerCase().replace(/\.$/, '').split(':', 1)[0];
  if (!pattern.startsWith('*.')) return pattern === hostname;
  const suffix = pattern.slice(2);
  if (!hostname.endsWith(`.${suffix}`)) return false;
  const prefix = hostname.slice(0, -(suffix.length + 1));
  return Boolean(prefix) && !prefix.includes('.');
}

function certificatePatternsOverlap(left, right) {
  if (!left.startsWith('*.') && !right.startsWith('*.')) return left === right;
  if (left.startsWith('*.') && right.startsWith('*.')) return left === right;
  return left.startsWith('*.')
    ? certificateNameMatches(left, right)
    : certificateNameMatches(right, left);
}

function updateFrontendCertificateSet() {
  const mode = document.getElementById('fe-cert-mode').value;
  document.getElementById('fe-single-certificate').style.display = mode === 'single' ? 'block' : 'none';
  document.getElementById('fe-certificate-set').style.display = mode === 'set' ? 'block' : 'none';
  if (mode !== 'set') return;

  const summary = document.getElementById('fe-certificate-set-summary');
  const selectedSetId = Number(document.getElementById('fe-named-cert-set').value);
  const selectedSet = state.certificateSets.find(item => item.id === selectedSetId);
  if (!selectedSet) {
    summary.className = 'certificate-set-summary error';
    summary.textContent = 'Select a named certificate set.';
    return;
  }
  const selected = selectedSet.certificate_ids
    .map(id => state.certificates.find(cert => cert.id === id))
    .filter(Boolean);

  const uncovered = collectRules()
    .filter(rule => rule.rule_type === 'host')
    .map(rule => rule.match_value)
    .filter(hostname => !selected.some(cert =>
      certificateDnsNames(cert).some(pattern => certificateNameMatches(pattern, hostname))
    ));
  if (uncovered.length) {
    summary.className = 'certificate-set-summary error';
    summary.textContent = `No selected certificate covers Host rule(s): ${[...new Set(uncovered)].join(', ')}.`;
    return;
  }

  const defaultCert = selected.find(
    cert => cert.id === selectedSet.default_certificate_id
  );
  summary.className = 'certificate-set-summary ok';
  summary.textContent = `${selectedSet.name}: ${selected.length} certificate(s). Default: ${defaultCert?.domain || 'unknown'}. HAProxy will use this set only after Apply.`;
}

function setupFrontendCertificateSet() {
  const modal = document.querySelector('.modal-overlay .modal');
  const mode = document.getElementById('fe-cert-mode');
  mode.addEventListener('change', updateFrontendCertificateSet);
  document.getElementById('fe-named-cert-set').addEventListener(
    'change',
    updateFrontendCertificateSet,
  );
  modal.addEventListener('change', event => {
    if (
      event.target.classList.contains('rule-type')
    ) updateFrontendCertificateSet();
  });
  modal.addEventListener('input', event => {
    if (event.target.classList.contains('rule-match')) updateFrontendCertificateSet();
  });
  updateFrontendCertificateSet();
}

function setupFrontendBindWarning(editId) {
  const addressInput = document.getElementById('fe-bind');
  const portInput = document.getElementById('fe-port');
  const enabledInput = document.getElementById('fe-enabled');
  const warning = document.getElementById('fe-bind-warning');
  const saveButton = document.getElementById('fe-save');

  const update = () => {
    const address = addressInput.value.trim();
    const port = parseInt(portInput.value);
    const conflict = state.frontends.find(frontend =>
      frontend.id !== editId &&
      frontend.enabled &&
      frontend.bind_port === port &&
      bindAddressesOverlap(frontend.bind_address, address)
    );
    if (enabledInput.checked && conflict) {
      warning.style.display = 'block';
      warning.style.background = 'rgba(255,92,92,0.1)';
      warning.style.border = '1px solid var(--red)';
      warning.style.color = 'var(--red)';
      warning.textContent = `Port conflict: ${address}:${port} is already used by frontend "${conflict.name}" (${conflict.bind_address}:${conflict.bind_port}).`;
      saveButton.disabled = true;
      saveButton.title = 'Resolve the bind conflict before saving';
    } else if (!enabledInput.checked && conflict) {
      warning.style.display = 'block';
      warning.style.background = 'rgba(255,184,76,0.1)';
      warning.style.border = '1px solid var(--orange)';
      warning.style.color = 'var(--orange)';
      warning.textContent = `This disabled frontend duplicates "${conflict.name}". It cannot be enabled until the bind is changed.`;
      saveButton.disabled = false;
      saveButton.title = '';
    } else {
      warning.style.display = 'none';
      warning.textContent = '';
      saveButton.disabled = false;
      saveButton.title = '';
    }
  };

  addressInput.addEventListener('input', update);
  portInput.addEventListener('input', update);
  enabledInput.addEventListener('change', update);
  update();
}

let ruleCounter = 200;
function ruleRowHtml(rule, idx) {
  const id = idx !== undefined ? idx : ruleCounter++;
  const beOpts = state.backends.map(b => `<option value="${b.id}" ${rule?.backend_id === b.id ? 'selected' : ''}>${escapeHtml(b.name)}</option>`).join('');
  return `<div class="rule-row" data-rule="${id}">
    <select class="rule-type">
      <option value="sni" ${rule?.rule_type === 'sni' ? 'selected' : ''}>SNI</option>
      <option value="host" ${rule?.rule_type === 'host' ? 'selected' : ''}>Host</option>
      <option value="path" ${rule?.rule_type === 'path' ? 'selected' : ''}>Path</option>
      <option value="path_prefix" ${rule?.rule_type === 'path_prefix' ? 'selected' : ''}>Path Prefix</option>
    </select>
    <input class="rule-match" placeholder="mail.example.com" value="${rule ? escapeHtml(rule.match_value) : ''}">
    <select class="rule-backend"><option value="">— select backend —</option>${beOpts}</select>
    <button class="btn btn-danger btn-sm" onclick="this.closest('.rule-row').remove()">×</button>
  </div>`;
}

function addRuleRow() {
  document.getElementById('rules-list').insertAdjacentHTML('beforeend', ruleRowHtml(null));
}

function collectRules() {
  const rows = document.querySelectorAll('.rule-row');
  const rules = [];
  let priority = 0;
  rows.forEach(row => {
    const backendId = parseInt(row.querySelector('.rule-backend').value);
    const matchVal = row.querySelector('.rule-match').value.trim();
    if (!backendId || !matchVal) return;
    rules.push({
      rule_type: row.querySelector('.rule-type').value,
      match_value: matchVal,
      backend_id: backendId,
      priority: priority++,
    });
  });
  return rules;
}

async function saveFrontend(editId) {
  const certificateMode = document.getElementById('fe-cert-mode').value;
  const certVal = document.getElementById('fe-cert').value;
  const defBeVal = document.getElementById('fe-def-be').value;
  const certificateSetVal = document.getElementById('fe-named-cert-set').value;
  if (certificateMode === 'set') {
    updateFrontendCertificateSet();
    const summary = document.getElementById('fe-certificate-set-summary');
    if (summary.classList.contains('error')) {
      toast(summary.textContent, 'error');
      return;
    }
  }
  const data = {
    name: document.getElementById('fe-name').value.trim(),
    mode: document.getElementById('fe-mode').value,
    bind_address: document.getElementById('fe-bind').value.trim(),
    bind_port: parseInt(document.getElementById('fe-port').value),
    maxconn: parseInt(document.getElementById('fe-maxconn').value) || 10000,
    ssl_enabled: document.getElementById('fe-ssl').checked,
    ssl_cert_id: certificateMode === 'single' && certVal ? parseInt(certVal) : null,
    ssl_crt_list: certificateMode === 'set',
    ssl_certificate_set_id: certificateMode === 'set' && certificateSetVal
      ? parseInt(certificateSetVal)
      : null,
    ssl_certificate_ids: [],
    ssl_default_certificate_id: null,
    ssl_strict_sni: certificateMode === 'set' && document.getElementById('fe-strict-sni').checked,
    http_to_https: document.getElementById('fe-redirect').checked,
    default_backend_id: defBeVal ? parseInt(defBeVal) : null,
    enabled: document.getElementById('fe-enabled').checked,
    extra_config: document.getElementById('fe-extra').value,
    routing_rules: collectRules(),
  };
  if (!data.name) { toast('Name required', 'error'); return; }
  if (!data.bind_port) { toast('Port required', 'error'); return; }
  try {
    if (editId) await api(`/frontends/${editId}`, { method: 'PUT', body: data });
    else await api('/frontends', { method: 'POST', body: data });
    document.querySelector('.modal-overlay')?.remove();
    toast(editId ? 'Frontend updated' : 'Frontend created');
    renderFrontends();
  } catch (err) { toast(err.message, 'error'); }
}

async function deleteFrontend(id) {
  if (!confirm('Delete this frontend?')) return;
  try {
    await api(`/frontends/${id}`, { method: 'DELETE' });
    toast('Frontend deleted');
    renderFrontends();
  } catch (err) { toast(err.message, 'error'); }
}

async function cloneFrontend(id) {
  try {
    const clone = await api(`/frontends/${id}/clone`, { method: 'POST' });
    toast(`Frontend ${clone.name} cloned as disabled. Change its bind before enabling.`, 'info');
    renderFrontends();
  } catch (err) { toast(err.message, 'error'); }
}

async function setFrontendEnabled(id, enabled) {
  const frontend = state.frontends.find(item => item.id === id);
  if (!frontend) return;
  const action = enabled ? 'enable' : 'disable';
  if (!confirm(`${action[0].toUpperCase() + action.slice(1)} frontend "${frontend.name}"?\n\nThis only saves the change. HAProxy will not be updated until you use Apply in the Config tab.`)) return;
  try {
    await api(`/frontends/${id}/enabled`, { method: 'PATCH', body: { enabled } });
    toast(`Frontend ${frontend.name} ${enabled ? 'enabled' : 'disabled'} in the manager. Apply the config manually when ready.`, 'info');
    renderFrontends();
  } catch (err) { toast(err.message, 'error'); }
}
