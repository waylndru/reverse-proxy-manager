// Certificates
async function renderCertificates() {
  state.certificates = await api('/certificates');

  document.getElementById('header-actions').innerHTML = `<div class="btn-group">
    <button class="btn btn-outline" onclick="showDnsProvidersModal()">DNS Providers</button>
    <button class="btn btn-outline" onclick="showCertificateSetsModal()">Certificate Sets</button>
    <button class="btn btn-primary" onclick="showCertModal('self-signed')">+ Self-Signed</button>
    <button class="btn btn-success" onclick="showCertModal('letsencrypt')">+ Let's Encrypt</button>
    <button class="btn btn-outline" onclick="showUploadCertModal()">Upload</button>
    <button class="btn btn-warning" onclick="renewAllCerts()">Renew All</button>
  </div>`;

  if (!state.certificates.length) {
    document.getElementById('page-content').innerHTML = '<div class="empty-state"><h3>No certificates</h3><p>Create or upload SSL certificates</p></div>';
    return;
  }

  let html = '<div class="table-wrap"><table><thead><tr><th>Domain</th><th>Type</th><th>Challenge</th><th>SAN</th><th>Expires</th><th>Actions</th></tr></thead><tbody>';
  for (const c of state.certificates) {
    const expires = c.expires_at ? new Date(c.expires_at).toLocaleDateString() : '—';
    const isExpired = c.expires_at && new Date(c.expires_at) < new Date();
    const typeMap = { 'self-signed': 'badge-orange', 'letsencrypt': 'badge-green', 'upload': 'badge-blue' };
    html += `<tr>
      <td><strong>${escapeHtml(c.domain)}</strong></td>
      <td><span class="badge ${typeMap[c.cert_type] || 'badge-blue'}">${escapeHtml(c.cert_type)}</span></td>
      <td>${c.challenge_type ? `<span class="badge badge-blue">${escapeHtml(c.challenge_type)}</span>` : '—'}</td>
      <td>${c.san_domains ? escapeHtml(c.san_domains) : '—'}</td>
      <td><span class="${isExpired ? 'badge badge-red' : ''}">${expires}</span></td>
      <td><button class="btn btn-danger btn-sm" onclick="deleteCert(${c.id})">Delete</button></td>
    </tr>`;
  }
  html += '</tbody></table></div>';
  document.getElementById('page-content').innerHTML = html;
}

async function showCertificateSetsModal(editId = null) {
  const [sets, certificates] = await Promise.all([
    api('/certificate-sets'),
    api('/certificates'),
  ]);
  state.certificateSets = sets;
  state.certificates = certificates;
  const editing = editId ? sets.find(item => item.id === editId) : null;
  const selectedIds = new Set(editing?.certificate_ids || []);
  const setRows = sets.length ? sets.map(item => `
    <tr>
      <td><strong>${escapeHtml(item.name)}</strong><br><span style="font-size:11px;color:var(--text2)">${escapeHtml(item.description || '')}</span></td>
      <td>${item.certificate_ids.length}</td>
      <td>${item.frontend_names.length ? escapeHtml(item.frontend_names.join(', ')) : '—'}</td>
      <td><div class="btn-group">
        <button class="btn btn-outline btn-sm" onclick="this.closest('.modal-overlay').remove();showCertificateSetsModal(${item.id})">Edit</button>
        <button class="btn btn-danger btn-sm" onclick="deleteCertificateSet(${item.id})">Delete</button>
      </div></td>
    </tr>`).join('') : '<tr><td colspan="4">No named certificate sets yet.</td></tr>';
  const certificateRows = certificates.map(certificate => {
    const names = certificateDnsNames(certificate);
    return `<label class="certificate-set-item">
      <input type="checkbox" class="cs-set-cert" value="${certificate.id}" ${selectedIds.has(certificate.id) ? 'checked' : ''}>
      <input type="radio" name="cs-default-cert" class="cs-default-cert" value="${certificate.id}" ${editing?.default_certificate_id === certificate.id ? 'checked' : ''} title="Default certificate">
      <span><span class="cert-title">${escapeHtml(certificate.domain)}</span> <span class="badge badge-blue">${escapeHtml(certificate.cert_type)}</span>
      <span class="cert-names">Covers: ${escapeHtml(names.join(', '))}</span></span>
    </label>`;
  }).join('');
  const impact = editing?.frontend_names?.length
    ? `<div class="help-card"><strong>Shared set:</strong> changes will affect ${escapeHtml(editing.frontend_names.join(', '))} after the next manual Apply.</div>`
    : '';
  const overlay = document.createElement('div');
  overlay.className = 'modal-overlay';
  overlay.innerHTML = `<div class="modal" style="width:860px">
    <div class="modal-header"><h2>Certificate Sets</h2><button class="modal-close" onclick="this.closest('.modal-overlay').remove()">&times;</button></div>
    <div class="modal-body">
      <div class="help-card">Named sets can be reused by multiple frontends. Saving a set only updates the manager database. The running HAProxy configuration changes exclusively through manual Apply.</div>
      <div class="table-wrap"><table><thead><tr><th>Name</th><th>Certificates</th><th>Used by</th><th>Actions</th></tr></thead><tbody>${setRows}</tbody></table></div>
      <div class="sub-section">
        <h4>${editing ? 'Edit' : 'Create'} Certificate Set</h4>
        ${impact}
        <div class="form-row">
          <div class="form-group"><label>Name</label><input id="cs-name" value="${escapeHtml(editing?.name || '')}" placeholder="Public services"></div>
          <div class="form-group"><label>Description</label><input id="cs-description" value="${escapeHtml(editing?.description || '')}" placeholder="Certificates served on public HTTPS"></div>
        </div>
        <div class="help-card">Checkbox selects a certificate. Radio marks the default returned to clients without SNI or with unknown SNI when strict-sni is disabled.</div>
        <div class="certificate-set-list">${certificateRows || '<div class="empty-state">Create certificates first.</div>'}</div>
        <div id="cs-summary" class="certificate-set-summary warning">Select at least one certificate.</div>
      </div>
    </div>
    <div class="modal-footer">
      ${editing ? '<button class="btn btn-outline" onclick="this.closest(\'.modal-overlay\').remove();showCertificateSetsModal()">Cancel edit</button>' : ''}
      <button class="btn btn-outline" onclick="this.closest('.modal-overlay').remove()">Close</button>
      <button class="btn btn-primary" onclick="saveCertificateSet(${editing?.id || 'null'})">${editing ? 'Save changes' : 'Create set'}</button>
    </div>
  </div>`;
  document.body.appendChild(overlay);
  overlay.addEventListener('change', event => {
    if (event.target.classList.contains('cs-default-cert')) {
      const checkbox = overlay.querySelector(`.cs-set-cert[value="${event.target.value}"]`);
      if (checkbox) checkbox.checked = true;
    }
    if (
      event.target.classList.contains('cs-set-cert')
      || event.target.classList.contains('cs-default-cert')
    ) updateCertificateSetEditorSummary();
  });
  updateCertificateSetEditorSummary();
}

function selectedCertificateSetEditorCertificates() {
  return [...document.querySelectorAll('.cs-set-cert:checked')]
    .map(input => state.certificates.find(item => item.id === Number(input.value)))
    .filter(Boolean);
}

function updateCertificateSetEditorSummary() {
  const summary = document.getElementById('cs-summary');
  if (!summary) return;
  const selected = selectedCertificateSetEditorCertificates();
  const selectedIds = new Set(selected.map(item => item.id));
  const selectedDefault = document.querySelector('.cs-default-cert:checked');
  if (selectedDefault && !selectedIds.has(Number(selectedDefault.value))) {
    selectedDefault.checked = false;
  }
  if (!document.querySelector('.cs-default-cert:checked') && selected.length) {
    const replacement = document.querySelector(`.cs-default-cert[value="${selected[0].id}"]`);
    if (replacement) replacement.checked = true;
  }
  if (!selected.length) {
    summary.className = 'certificate-set-summary error';
    summary.textContent = 'Select at least one certificate.';
    return;
  }
  for (let index = 0; index < selected.length; index++) {
    for (let otherIndex = index + 1; otherIndex < selected.length; otherIndex++) {
      const left = certificateDnsNames(selected[index]);
      const right = certificateDnsNames(selected[otherIndex]);
      const overlap = left.find(leftName =>
        right.some(rightName => certificatePatternsOverlap(leftName, rightName))
      );
      if (overlap) {
        summary.className = 'certificate-set-summary error';
        summary.textContent = `Conflict: "${selected[index].domain}" and "${selected[otherIndex].domain}" overlap for ${overlap}.`;
        return;
      }
    }
  }
  const defaultId = Number(document.querySelector('.cs-default-cert:checked')?.value);
  const defaultCertificate = selected.find(item => item.id === defaultId);
  summary.className = 'certificate-set-summary ok';
  summary.textContent = `${selected.length} certificate(s). Default: ${defaultCertificate?.domain || selected[0].domain}.`;
}

async function saveCertificateSet(editId) {
  updateCertificateSetEditorSummary();
  const summary = document.getElementById('cs-summary');
  if (summary.classList.contains('error')) {
    toast(summary.textContent, 'error');
    return;
  }
  const certificates = selectedCertificateSetEditorCertificates();
  const data = {
    name: document.getElementById('cs-name').value.trim(),
    description: document.getElementById('cs-description').value.trim(),
    certificate_ids: certificates.map(item => item.id),
    default_certificate_id: Number(document.querySelector('.cs-default-cert:checked')?.value),
  };
  if (!data.name) {
    toast('Certificate set name required', 'error');
    return;
  }
  try {
    if (editId) {
      await api(`/certificate-sets/${editId}`, { method: 'PUT', body: data });
    } else {
      await api('/certificate-sets', { method: 'POST', body: data });
    }
    document.querySelector('.modal-overlay')?.remove();
    toast(`Certificate set ${editId ? 'updated' : 'created'}. Apply manually when ready.`, 'info');
    showCertificateSetsModal();
  } catch (err) {
    toast(err.message, 'error');
  }
}

async function deleteCertificateSet(id) {
  const item = state.certificateSets.find(set => set.id === id);
  if (!item) return;
  const consumers = item.frontend_names?.length
    ? `\n\nUsed by: ${item.frontend_names.join(', ')}`
    : '';
  if (!confirm(`Delete certificate set "${item.name}"?${consumers}\n\nThe running HAProxy configuration remains unchanged until manual Apply.`)) return;
  try {
    await api(`/certificate-sets/${id}`, { method: 'DELETE' });
    document.querySelector('.modal-overlay')?.remove();
    toast('Certificate set deleted in the manager. Apply manually when ready.', 'info');
    showCertificateSetsModal();
  } catch (err) {
    toast(err.message, 'error');
  }
}

async function showCertModal(certType) {
  const title = certType === 'letsencrypt' ? "Let's Encrypt Certificate" : 'Self-Signed Certificate';
  const providers = certType === 'letsencrypt' ? await api('/dns-providers') : [];
  const providerOptions = providers.map(p =>
    `<option value="${p.id}">${escapeHtml(p.name)} — ${escapeHtml(p.zones.join(', '))}</option>`
  ).join('');
  const overlay = document.createElement('div');
  overlay.className = 'modal-overlay';
  overlay.innerHTML = `<div class="modal">
    <div class="modal-header"><h2>${title}</h2><button class="modal-close" onclick="this.closest('.modal-overlay').remove()">&times;</button></div>
    <div class="modal-body">
      <div class="form-group"><label>Domain</label><input id="cert-domain" placeholder="example.com"></div>
      <div class="form-group"><label>SAN Domains (comma-separated)</label><input id="cert-san" placeholder="www.example.com, mail.example.com"></div>
      ${certType === 'letsencrypt' ? `<div class="form-group"><label>Email for Let's Encrypt</label><input id="cert-email" placeholder="admin@example.com"></div>
        <div class="form-group"><label>Validation method</label><select id="cert-challenge" onchange="updateCertChallengeUI()">
          <option value="http-01">HTTP-01 (existing webroot flow)</option>
          <option value="dns-01">DNS-01 via Cloudflare</option>
        </select></div>
        <div id="cert-http-help" class="help-card"><strong>HTTP-01 / Webroot</strong> — HAProxy останется работать. ACME-челлендж пройдёт через HAProxy автоматически (/.well-known/acme-challenge/ роутится на встроенный сервер). Убедитесь, что HTTP frontend на порту 80 создан и конфиг применён до выпуска сертификата.</div>
        <div id="cert-dns-options" style="display:none">
          <div class="form-check"><input type="checkbox" id="cert-wildcard" onchange="setCertWildcard()"><label for="cert-wildcard">Include wildcard for the primary domain</label></div>
          <div class="form-group"><label>Cloudflare connection</label><select id="cert-provider" onchange="invalidateDnsPreflight()"><option value="">Select a verified connection</option>${providerOptions}</select></div>
          <div class="form-group"><label>DNS propagation wait</label><select id="cert-propagation" onchange="invalidateDnsPreflight()"><option value="30">30 seconds (recommended)</option><option value="60">60 seconds</option><option value="120">120 seconds</option></select></div>
          <div class="help-card"><strong>DNS-01 checklist</strong><ol>
            <li>Port 80 and A/AAAA records are not required for issuance.</li>
            <li>Cloudflare orange/gray proxy status does not affect the TXT challenge.</li>
            <li>A wildcard such as <code>*.example.com</code> does not cover <code>example.com</code>; this wizard includes the apex as the primary domain.</li>
            <li>“Check DNS” verifies zone access and detects conflicting <code>_acme-challenge</code> CNAME records before Certbot runs.</li>
          </ol></div>
          ${providers.length ? '' : '<div class="check-result error">Create and verify a Cloudflare connection in DNS Providers first.</div>'}
          <button type="button" class="btn btn-outline" onclick="preflightCertificate()">Check DNS</button>
          <div id="cert-preflight-result"></div>
        </div>
        <div class="help-card"><strong>Automatic renewal is always enabled</strong> for Let's Encrypt certificates. Creating a certificate does not attach it to a frontend and does not apply HAProxy configuration.</div>
        <div id="certificate-progress" class="certificate-progress">
          <div id="certificate-progress-stage" class="progress-stage">Preparing certificate request</div>
          <div class="progress-track"><div id="certificate-progress-fill" class="progress-fill running"></div></div>
          <div class="progress-meta"><span id="certificate-progress-percent">0%</span><span id="certificate-progress-time">Elapsed: 0s</span></div>
          <div id="certificate-progress-detail" class="progress-detail">Please keep this window open.</div>
        </div>` : ''}
    </div>
    <div class="modal-footer">
      <button id="cert-cancel-button" class="btn btn-outline" onclick="this.closest('.modal-overlay').remove()">Cancel</button>
      <button id="cert-create-button" class="btn btn-primary" onclick="createCert('${certType}')">Create</button>
    </div>
  </div>`;
  document.body.appendChild(overlay);
  if (certType === 'letsencrypt') {
    document.getElementById('cert-domain').addEventListener('input', invalidateDnsPreflight);
    document.getElementById('cert-san').addEventListener('input', invalidateDnsPreflight);
  }
}

function updateCertChallengeUI() {
  const dns = document.getElementById('cert-challenge')?.value === 'dns-01';
  document.getElementById('cert-http-help').style.display = dns ? 'none' : 'block';
  document.getElementById('cert-dns-options').style.display = dns ? 'block' : 'none';
  invalidateDnsPreflight();
}

function setCertWildcard() {
  const domain = document.getElementById('cert-domain').value.trim().toLowerCase().replace(/\.$/, '');
  const sanInput = document.getElementById('cert-san');
  let sans = sanInput.value.split(',').map(v => v.trim()).filter(Boolean);
  sans = sans.filter(v => !v.startsWith('*.'));
  if (document.getElementById('cert-wildcard').checked && domain) sans.unshift(`*.${domain}`);
  sanInput.value = [...new Set(sans)].join(', ');
  invalidateDnsPreflight();
}

function invalidateDnsPreflight() {
  const result = document.getElementById('cert-preflight-result');
  if (result) result.innerHTML = '';
  const button = document.getElementById('cert-create-button');
  if (button) button.dataset.dnsReady = 'false';
}

function collectCertDomains() {
  const primary = document.getElementById('cert-domain').value.trim();
  const sans = document.getElementById('cert-san').value.split(',').map(v => v.trim()).filter(Boolean);
  return [...new Set([primary, ...sans].filter(Boolean))];
}

async function preflightCertificate() {
  const providerId = document.getElementById('cert-provider').value;
  const resultBox = document.getElementById('cert-preflight-result');
  if (!providerId) { toast('Select a Cloudflare connection', 'error'); return; }
  const domains = collectCertDomains();
  if (!domains.length) { toast('Domain required', 'error'); return; }
  resultBox.innerHTML = '<div class="check-result">Checking Cloudflare DNS…</div>';
  try {
    const result = await api(`/dns-providers/${providerId}/preflight`, { method: 'POST', body: { domains } });
    resultBox.innerHTML = `<div class="check-result ok">Ready. ${result.checks.length} DNS challenge name(s) checked. Certbot will create and remove TXT records automatically.</div>`;
    document.getElementById('cert-create-button').dataset.dnsReady = 'true';
  } catch (err) {
    resultBox.innerHTML = `<div class="check-result error">${escapeHtml(err.message)}</div>`;
    document.getElementById('cert-create-button').dataset.dnsReady = 'false';
  }
}

function showUploadCertModal() {
  const overlay = document.createElement('div');
  overlay.className = 'modal-overlay';
  overlay.innerHTML = `<div class="modal">
    <div class="modal-header"><h2>Upload Certificate</h2><button class="modal-close" onclick="this.closest('.modal-overlay').remove()">&times;</button></div>
    <div class="modal-body">
      <div class="form-group"><label>Domain</label><input id="upload-domain" placeholder="example.com"></div>
      <div class="form-group"><label>Certificate (PEM)</label><textarea id="upload-cert" placeholder="-----BEGIN CERTIFICATE-----"></textarea></div>
      <div class="form-group"><label>Private Key (PEM)</label><textarea id="upload-key" placeholder="-----BEGIN PRIVATE KEY-----"></textarea></div>
    </div>
    <div class="modal-footer">
      <button class="btn btn-outline" onclick="this.closest('.modal-overlay').remove()">Cancel</button>
      <button class="btn btn-primary" onclick="uploadCert()">Upload</button>
    </div>
  </div>`;
  document.body.appendChild(overlay);
}

async function createCert(certType) {
  const challenge = certType === 'letsencrypt' ? document.getElementById('cert-challenge').value : 'http-01';
  const data = {
    domain: document.getElementById('cert-domain').value.trim(),
    san_domains: document.getElementById('cert-san').value.trim(),
    cert_type: certType,
    auto_renew: certType === 'letsencrypt',
    email: certType === 'letsencrypt' ? (document.getElementById('cert-email')?.value.trim() || '') : '',
    challenge_type: challenge,
    dns_provider_id: challenge === 'dns-01' ? Number(document.getElementById('cert-provider').value) : null,
    propagation_seconds: challenge === 'dns-01' ? Number(document.getElementById('cert-propagation').value) : 30,
  };
  if (!data.domain) { toast('Domain required', 'error'); return; }
  if (challenge === 'dns-01' && document.getElementById('cert-create-button').dataset.dnsReady !== 'true') {
    toast('Run Check DNS successfully before creating the certificate', 'error'); return;
  }
  if (certType === 'letsencrypt') {
    await startCertificateJob(data);
    return;
  }
  try {
    await api('/certificates', { method: 'POST', body: data });
    document.querySelector('.modal-overlay')?.remove();
    toast('Certificate created');
    renderCertificates();
  } catch (err) { toast(err.message, 'error'); }
}

function updateCertificateProgress(job, startedAt) {
  const panel = document.getElementById('certificate-progress');
  const fill = document.getElementById('certificate-progress-fill');
  panel.classList.add('visible');
  fill.style.width = `${Math.max(2, Math.min(100, job.progress || 0))}%`;
  fill.classList.toggle('running', !['completed', 'failed'].includes(job.status));
  document.getElementById('certificate-progress-percent').textContent = `${job.progress || 0}%`;
  document.getElementById('certificate-progress-stage').textContent = job.stage;
  document.getElementById('certificate-progress-detail').textContent = job.detail || '';
  const seconds = Math.max(0, Math.round((Date.now() - startedAt) / 1000));
  document.getElementById('certificate-progress-time').textContent = `Elapsed: ${seconds}s`;
}

async function startCertificateJob(data) {
  const createButton = document.getElementById('cert-create-button');
  const closeButton = document.querySelector('.modal-overlay .modal-close');
  const cancelButton = document.getElementById('cert-cancel-button');
  createButton.disabled = true;
  createButton.textContent = 'Issuing…';
  if (closeButton) closeButton.style.display = 'none';
  if (cancelButton) cancelButton.disabled = true;
  const startedAt = Date.now();
  updateCertificateProgress({
    status: 'queued',
    stage: 'Sending request to the server',
    detail: 'Please keep this window open.',
    progress: 2,
  }, startedAt);
  try {
    const started = await api('/certificates/jobs', { method: 'POST', body: data });
    while (true) {
      const job = await api(`/certificates/jobs/${started.job_id}`);
      updateCertificateProgress(job, startedAt);
      if (job.status === 'completed') {
        toast('Certificate issued successfully');
        await new Promise(resolve => setTimeout(resolve, 800));
        document.querySelector('.modal-overlay')?.remove();
        renderCertificates();
        return;
      }
      if (job.status === 'failed') {
        createButton.disabled = false;
        createButton.textContent = 'Try again';
        if (closeButton) closeButton.style.display = '';
        if (cancelButton) cancelButton.disabled = false;
        toast(job.detail || 'Certificate issuance failed', 'error');
        return;
      }
      await new Promise(resolve => setTimeout(resolve, 1000));
    }
  } catch (err) {
    updateCertificateProgress({
      status: 'failed',
      stage: 'Could not track certificate issuance',
      detail: err.message,
      progress: 100,
    }, startedAt);
    createButton.disabled = false;
    createButton.textContent = 'Try again';
    if (closeButton) closeButton.style.display = '';
    if (cancelButton) cancelButton.disabled = false;
    toast(err.message, 'error');
  }
}

async function showDnsProvidersModal() {
  const providers = await api('/dns-providers');
  const rows = providers.length ? providers.map(p => `<tr>
    <td><strong>${escapeHtml(p.name)}</strong><br><span style="font-size:11px;color:var(--text2)">${escapeHtml(p.token_fingerprint)}</span></td>
    <td>${escapeHtml(p.zones.join(', '))}</td>
    <td>${p.verified_at ? new Date(p.verified_at).toLocaleString() : '—'}</td>
    <td><div class="btn-group"><button class="btn btn-outline btn-sm" onclick='prepareDnsProviderRotation(${JSON.stringify(p)})'>Rotate token</button><button class="btn btn-danger btn-sm" onclick="deleteDnsProvider(${p.id})">Delete</button></div></td>
  </tr>`).join('') : '<tr><td colspan="4">No DNS connections yet.</td></tr>';
  const overlay = document.createElement('div');
  overlay.className = 'modal-overlay';
  overlay.innerHTML = `<div class="modal" style="width:780px">
    <div class="modal-header"><h2>DNS Providers</h2><button class="modal-close" onclick="this.closest('.modal-overlay').remove()">&times;</button></div>
    <div class="modal-body">
      <div class="help-card"><strong>Cloudflare setup</strong><ol>
        <li>Open <a href="https://dash.cloudflare.com/profile/api-tokens" target="_blank" rel="noopener">Cloudflare API Tokens</a> and choose <strong>Create Token</strong>.</li>
        <li>Use the <strong>Edit zone DNS</strong> template.</li>
        <li>Under Zone Resources choose <strong>Include → Specific zone</strong> and select only the zone(s) needed here.</li>
        <li>Copy the token once. HAProxy Manager verifies it by creating and deleting a harmless temporary TXT record.</li>
      </ol>The token is never stored in the database or returned to the browser. Its root-only credentials file uses mode 0600.</div>
      <div class="table-wrap"><table><thead><tr><th>Name</th><th>Zones</th><th>Verified</th><th>Actions</th></tr></thead><tbody>${rows}</tbody></table></div>
      <div class="sub-section">
        <h4 id="dns-provider-form-title">Add Cloudflare connection</h4>
        <input type="hidden" id="dns-provider-id">
        <div class="form-row">
          <div class="form-group"><label>Connection name</label><input id="dns-provider-name" placeholder="cloudflare-home"></div>
          <div class="form-group"><label>Zone names (comma-separated)</label><input id="dns-provider-zones" placeholder="example.com"></div>
        </div>
        <div class="form-group"><label>Cloudflare API Token</label><input type="password" id="dns-provider-token" autocomplete="new-password" placeholder="Paste token"></div>
        <div class="btn-group"><button class="btn btn-primary" onclick="saveDnsProvider()">Verify and save</button><button id="dns-provider-cancel" class="btn btn-outline" style="display:none" onclick="resetDnsProviderForm()">Cancel rotation</button></div>
      </div>
    </div>
  </div>`;
  document.body.appendChild(overlay);
}

function prepareDnsProviderRotation(provider) {
  document.getElementById('dns-provider-id').value = provider.id;
  document.getElementById('dns-provider-name').value = provider.name;
  document.getElementById('dns-provider-name').disabled = true;
  document.getElementById('dns-provider-zones').value = provider.zones.join(', ');
  document.getElementById('dns-provider-token').value = '';
  document.getElementById('dns-provider-form-title').textContent = `Rotate token: ${provider.name}`;
  document.getElementById('dns-provider-cancel').style.display = '';
  document.getElementById('dns-provider-token').focus();
}

function resetDnsProviderForm() {
  document.getElementById('dns-provider-id').value = '';
  document.getElementById('dns-provider-name').value = '';
  document.getElementById('dns-provider-name').disabled = false;
  document.getElementById('dns-provider-zones').value = '';
  document.getElementById('dns-provider-token').value = '';
  document.getElementById('dns-provider-form-title').textContent = 'Add Cloudflare connection';
  document.getElementById('dns-provider-cancel').style.display = 'none';
}

async function saveDnsProvider() {
  const id = document.getElementById('dns-provider-id').value;
  const zones = document.getElementById('dns-provider-zones').value.split(',').map(v => v.trim()).filter(Boolean);
  const api_token = document.getElementById('dns-provider-token').value.trim();
  const name = document.getElementById('dns-provider-name').value.trim();
  if (!zones.length || !api_token || (!id && !name)) { toast('Name, zone and API token are required', 'error'); return; }
  try {
    if (id) await api(`/dns-providers/${id}/token`, { method: 'PUT', body: { zones, api_token } });
    else await api('/dns-providers', { method: 'POST', body: { name, zones, api_token } });
    document.querySelector('.modal-overlay')?.remove();
    toast(id ? 'Cloudflare token rotated and verified' : 'Cloudflare connection verified');
    showDnsProvidersModal();
  } catch (err) { toast(err.message, 'error'); }
}

async function deleteDnsProvider(id) {
  if (!confirm('Delete this DNS connection? Certificates using it will prevent deletion.')) return;
  try {
    await api(`/dns-providers/${id}`, { method: 'DELETE' });
    document.querySelector('.modal-overlay')?.remove();
    toast('DNS connection deleted');
    showDnsProvidersModal();
  } catch (err) { toast(err.message, 'error'); }
}

async function uploadCert() {
  const data = {
    domain: document.getElementById('upload-domain').value.trim(),
    cert_pem: document.getElementById('upload-cert').value,
    key_pem: document.getElementById('upload-key').value,
  };
  if (!data.domain || !data.cert_pem || !data.key_pem) { toast('All fields required', 'error'); return; }
  try {
    await api('/certificates/upload', { method: 'POST', body: data });
    document.querySelector('.modal-overlay')?.remove();
    toast('Certificate uploaded');
    renderCertificates();
  } catch (err) { toast(err.message, 'error'); }
}

async function deleteCert(id) {
  if (!confirm('Delete this certificate?')) return;
  try {
    await api(`/certificates/${id}`, { method: 'DELETE' });
    toast('Certificate deleted');
    renderCertificates();
  } catch (err) { toast(err.message, 'error'); }
}

async function renewAllCerts() {
  try {
    toast('Renewing certificates...', 'info');
    const result = await api('/certificates/renew', { method: 'POST' });
    toast(result.message);
  } catch (err) { toast(err.message, 'error'); }
}
