// Import
function showImportModal() {
  const overlay = document.createElement('div');
  overlay.className = 'modal-overlay';
  overlay.innerHTML = `<div class="modal" style="width:760px">
    <div class="modal-header"><h2>Import HAProxy Configuration</h2><button class="modal-close" onclick="this.closest('.modal-overlay').remove()">&times;</button></div>
    <div class="modal-body">
      <div class="btn-group" style="margin-bottom:16px">
        <button class="btn btn-outline" onclick="loadCurrentConfig()">Load from /etc/haproxy/haproxy.cfg</button>
        <label class="btn btn-outline" style="cursor:pointer">
          Upload file
          <input type="file" accept=".cfg,.conf,.txt" style="display:none" onchange="loadConfigFile(this)">
        </label>
      </div>
      <div class="form-group">
        <label>HAProxy Configuration</label>
        <textarea id="import-config" style="min-height:300px;font-family:monospace;font-size:12px" placeholder="Paste haproxy.cfg contents here..."></textarea>
      </div>
      <div class="form-check">
        <input type="checkbox" id="import-clear" checked>
        <label for="import-clear">Clear existing frontends/backends before import</label>
      </div>
      <div id="import-preview" style="margin-top:16px"></div>
    </div>
    <div class="modal-footer">
      <button class="btn btn-outline" onclick="previewImport()">Preview</button>
      <button class="btn btn-outline" onclick="this.closest('.modal-overlay').remove()">Cancel</button>
      <button class="btn btn-primary" onclick="executeImport()">Import</button>
    </div>
  </div>`;
  document.body.appendChild(overlay);
}

async function loadCurrentConfig() {
  try {
    const data = await api('/import/current');
    document.getElementById('import-config').value = data.config;
    toast('Current config loaded', 'info');
  } catch (err) { toast(err.message, 'error'); }
}

function loadConfigFile(input) {
  const file = input.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = (e) => {
    document.getElementById('import-config').value = e.target.result;
    toast(`File ${file.name} loaded`, 'info');
  };
  reader.readAsText(file);
}

function importWarningsHtml(warnings) {
  if (!warnings.length) return '';
  return '<div class="certificate-set-summary warning"><strong>Check before applying:</strong><ul style="margin:4px 0 0 20px">'
    + warnings.map(item => `<li>${escapeHtml(item)}</li>`).join('') + '</ul></div>';
}

async function previewImport() {
  const config = document.getElementById('import-config').value.trim();
  if (!config) { toast('Paste a config first', 'error'); return; }
  try {
    const parsed = await api('/import/parse', { method: 'POST', body: { config } });
    let html = '<div class="sub-section"><h4>Parse Result</h4>';
    html += `<p style="margin-bottom:8px"><strong>${parsed.frontends.length}</strong> frontends, <strong>${parsed.backends.length}</strong> backends found</p>`;

    if (parsed.backends.length) {
      html += '<div style="margin-bottom:12px"><strong>Backends:</strong><ul style="margin:4px 0 0 20px;color:var(--text2);font-size:13px">';
      for (const be of parsed.backends) {
        html += '<li>' + escapeHtml(be.name) + ' (' + escapeHtml(be.mode) + ', ' + be.servers.length + ' servers)</li>';
      }
      html += '</ul></div>';
    }
    if (parsed.frontends.length) {
      html += '<div><strong>Frontends:</strong><ul style="margin:4px 0 0 20px;color:var(--text2);font-size:13px">';
      for (const fe of parsed.frontends) {
        const rules = fe.routing_rules ? fe.routing_rules.length : 0;
        html += '<li>' + escapeHtml(fe.name) + ' (' + escapeHtml(fe.mode) + ', :' + fe.bind_port + ', ' + rules + ' rules)</li>';
      }
      html += '</ul></div>';
    }
    html += importWarningsHtml(parsed.warnings) + '</div>';
    document.getElementById('import-preview').innerHTML = html;
  } catch (err) { toast(err.message, 'error'); }
}

async function executeImport() {
  const config = document.getElementById('import-config').value.trim();
  if (!config) { toast('Paste a config first', 'error'); return; }
  const clearExisting = document.getElementById('import-clear').checked;
  if (clearExisting && !confirm('This will delete all existing frontends and backends. Continue?')) return;
  try {
    const result = await api('/import/apply', { method: 'POST', body: { config, clear_existing: clearExisting } });
    toast(result.message);
    if (result.warnings.length) {
      // Keep the dialog open: these need the user's attention before Apply.
      document.getElementById('import-preview').innerHTML = '<div class="sub-section"><h4>'
        + escapeHtml(result.message) + '</h4>' + importWarningsHtml(result.warnings) + '</div>';
    } else {
      document.querySelector('.modal-overlay')?.remove();
    }
    renderConfig();
  } catch (err) { toast(err.message, 'error'); }
}
