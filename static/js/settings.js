// Settings
async function renderSettings() {
  state.settings = await api('/settings');

  document.getElementById('header-actions').innerHTML = '';

  const s = state.settings;
  document.getElementById('page-content').innerHTML = `
    <div class="table-wrap" style="padding:24px">
      <h3 style="margin-bottom:16px">Global Settings</h3>
      <div class="form-row">
        <div class="form-group"><label>Max Connections</label><input id="set-maxconn" value="${escapeHtml(s.global_maxconn || '50000')}"></div>
        <div class="form-group"><label>Timeout Connect</label><input id="set-tc" value="${escapeHtml(s.timeout_connect || '5s')}"></div>
      </div>
      <div class="form-row">
        <div class="form-group"><label>Timeout Client</label><input id="set-tcl" value="${escapeHtml(s.timeout_client || '50s')}"></div>
        <div class="form-group"><label>Timeout Server</label><input id="set-ts" value="${escapeHtml(s.timeout_server || '50s')}"></div>
      </div>
      <div class="form-row">
        <div class="form-group"><label>Timeout Tunnel</label><input id="set-tt" value="${escapeHtml(s.timeout_tunnel || '1h')}"></div>
        <div class="form-group"></div>
      </div>

      <h3 style="margin:24px 0 16px">Stats Page</h3>
      <div class="form-check"><input type="checkbox" id="set-stats" ${s.stats_enabled !== 'false' ? 'checked' : ''}><label for="set-stats">Enable Stats</label></div>
      <div class="form-row" style="margin-top:12px">
        <div class="form-group"><label>Stats Port</label><input id="set-sp" value="${escapeHtml(s.stats_port || '8404')}"></div>
        <div class="form-group"><label>Stats User</label><input id="set-su" value="${escapeHtml(s.stats_user || 'admin')}"></div>
      </div>
      <div class="form-row">
        <div class="form-group"><label>Stats Password</label><input id="set-spw" type="password" value="" placeholder="${s.stats_pass_set ? 'Leave blank to keep current password' : 'Set a password'}"></div>
        <div class="form-group"></div>
      </div>

      <h3 style="margin:24px 0 16px">Storage & Backups</h3>
      <div class="form-row">
        <div class="form-group"><label>Configuration backups to keep</label><input id="set-backup-limit" type="number" min="5" max="500" value="${escapeHtml(s.config_backup_limit || '50')}"><small>Old backups are pruned after Apply or when these settings are saved.</small></div>
        <div class="form-group"><label>Current storage</label><div class="help-card">${s.storage?.config_backup_count || 0} config backup(s), ${((s.storage?.config_backup_bytes || 0) / 1024).toFixed(1)} KB<br>${s.storage?.crt_list_count || 0} versioned crt-list file(s), ${((s.storage?.crt_list_bytes || 0) / 1024).toFixed(1)} KB</div></div>
      </div>

      <h3 style="margin:24px 0 16px">Extra Config</h3>
      <div class="form-group"><label>Global Section (extra lines)</label><textarea id="set-ge">${escapeHtml(s.global_extra || '')}</textarea></div>
      <div class="form-group"><label>Defaults Section (extra lines)</label><textarea id="set-de">${escapeHtml(s.defaults_extra || '')}</textarea></div>

      <div style="margin-top:20px">
        <button class="btn btn-primary" onclick="saveSettings()">Save Settings</button>
      </div>
    </div>
  `;
}

async function saveSettings() {
  const data = {
    global_maxconn: document.getElementById('set-maxconn').value,
    timeout_connect: document.getElementById('set-tc').value,
    timeout_client: document.getElementById('set-tcl').value,
    timeout_server: document.getElementById('set-ts').value,
    timeout_tunnel: document.getElementById('set-tt').value,
    stats_enabled: document.getElementById('set-stats').checked ? 'true' : 'false',
    stats_port: document.getElementById('set-sp').value,
    stats_user: document.getElementById('set-su').value,
    config_backup_limit: Number(document.getElementById('set-backup-limit').value),
    global_extra: document.getElementById('set-ge').value,
    defaults_extra: document.getElementById('set-de').value,
  };
  const newStatsPassword = document.getElementById('set-spw').value;
  if (newStatsPassword) data.stats_pass = newStatsPassword;
  try {
    await api('/settings', { method: 'PUT', body: data });
    toast('Settings saved');
  } catch (err) { toast(err.message, 'error'); }
}
