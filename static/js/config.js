// Config
async function renderConfig() {
  const [configData, backups] = await Promise.all([
    api('/config/generate'), api('/backups'),
  ]);

  document.getElementById('header-actions').innerHTML = `<div class="btn-group">
    <button class="btn btn-outline" onclick="showImportModal()">Import Config</button>
    <button class="btn btn-outline" onclick="validateConfig()">Validate</button>
    <button class="btn btn-warning" onclick="applyConfig()">Apply</button>
    <button class="btn btn-primary" onclick="applyAndReload()">Apply & Reload</button>
  </div>`;

  let backupHtml = '';
  if (backups.length) {
    backupHtml = `<div style="margin-top:24px"><div class="section-title"><h2>Backups</h2></div>
    <div class="table-wrap"><table><thead><tr><th>File</th><th>Date</th><th>Size</th><th>Contents</th><th>Actions</th></tr></thead><tbody>`;
    for (const b of backups) {
      const kind = b.has_state
        ? '<span class="badge badge-blue">state + config</span>'
        : '<span class="badge" style="background:rgba(255,170,0,0.15);color:#ffaa00">config only</span>';
      backupHtml += `<tr><td>${escapeHtml(b.filename)}</td><td>${new Date(b.created).toLocaleString()}</td><td>${(b.size / 1024).toFixed(1)} KB</td><td>${kind}</td>
        <td><button class="btn btn-outline btn-sm" onclick="restoreBackup('${escapeHtml(b.filename)}')">Restore</button></td></tr>`;
    }
    backupHtml += '</tbody></table></div></div>';
  }

  document.getElementById('page-content').innerHTML = `
    <div id="validation-result"></div>
    <div class="section-title"><h2>Generated Configuration</h2></div>
    <div class="config-view" id="config-text">${escapeHtml(configData.config)}</div>
    ${backupHtml}
  `;
}

async function validateConfig() {
  try {
    const result = await api('/config/validate', { method: 'POST' });
    const el = document.getElementById('validation-result');
    if (result.valid) {
      el.innerHTML = '<div style="padding:12px;background:rgba(76,206,138,0.1);border:1px solid var(--green);border-radius:var(--radius);margin-bottom:16px;color:var(--green)">Config is valid</div>';
    } else {
      el.innerHTML = `<div style="padding:12px;background:rgba(255,92,92,0.1);border:1px solid var(--red);border-radius:var(--radius);margin-bottom:16px;color:var(--red)">Validation failed:<br><pre style="margin-top:8px;font-size:12px;white-space:pre-wrap">${escapeHtml(result.message)}</pre></div>`;
    }
  } catch (err) { toast(err.message, 'error'); }
}

async function applyConfig() {
  try {
    await api('/config/apply', { method: 'POST' });
    toast('Config applied');
  } catch (err) { toast(err.message, 'error'); }
}

async function restoreBackup(filename) {
  if (!confirm(`Restore desired state and config from ${filename}?`)) return;
  try {
    const result = await api(`/backups/${encodeURIComponent(filename)}/restore`, { method: 'POST' });
    toast(result.message || 'Backup restored');
    renderConfig();
    return;
  } catch (err) {
    if (err.detail && err.detail.code === 'config_only_restore') {
      if (!confirm('This backup has no desired-state snapshot. Restoring it replaces only the live config file; the next Apply will overwrite it. Continue with config-only restore?')) return;
      try {
        const result = await api(`/backups/${encodeURIComponent(filename)}/restore?allow_config_only=true`, { method: 'POST' });
        toast(result.message || 'Config restored', 'warning');
        renderConfig();
      } catch (inner) { toast(inner.message, 'error'); }
      return;
    }
    toast(err.message, 'error');
  }
}
