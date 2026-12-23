// Authentication and account
function showLogin(message = '') {
  state.user = null;
  document.getElementById('app-shell').hidden = true;
  document.getElementById('login-screen').hidden = false;
  document.getElementById('user-dropdown').hidden = true;
  const error = document.getElementById('login-error');
  error.textContent = message;
  error.hidden = !message;
  document.getElementById('login-password').value = '';
  setTimeout(() => document.getElementById('login-username').focus(), 0);
}

function showApplication() {
  document.getElementById('login-screen').hidden = true;
  document.getElementById('app-shell').hidden = false;
  renderUserMenu();
}

function renderUserMenu() {
  if (!state.user) return;
  const name = state.user.display_name || state.user.username;
  const initial = Array.from(name.trim())[0]?.toUpperCase() || 'U';
  document.getElementById('user-avatar').textContent = initial;
  document.getElementById('user-button-name').textContent = name;
  document.getElementById('user-summary-name').textContent = name;
  document.getElementById('user-summary-role').textContent = state.user.role;
}

function toggleUserMenu(event) {
  event.stopPropagation();
  const dropdown = document.getElementById('user-dropdown');
  dropdown.hidden = !dropdown.hidden;
}

document.addEventListener('click', event => {
  const menu = document.getElementById('user-menu');
  if (menu && !menu.contains(event.target)) {
    document.getElementById('user-dropdown').hidden = true;
  }
});

function openAccount(section = '') {
  document.getElementById('user-dropdown').hidden = true;
  navigate('account');
  if (section) {
    renderQueue.then(() => document.getElementById(`account-${section}`)?.scrollIntoView({ behavior: 'smooth' }));
  }
}

async function logout() {
  try {
    await api('/auth/logout', { method: 'POST' });
  } catch (err) {
    if (!err.authentication) toast(err.message, 'error');
  } finally {
    showLogin();
  }
}

function formatDate(value) {
  if (!value) return 'Never';
  const date = new Date(value.endsWith?.('Z') ? value : `${value}Z`);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

async function renderAccount() {
  const sessions = await api('/account/sessions');
  const user = state.user;
  document.getElementById('header-actions').innerHTML = '';
  document.getElementById('page-content').innerHTML = `
    <div class="account-grid">
      <section class="account-card">
        <h3>Profile</h3>
        <div class="account-meta">
          Username: <strong>${escapeHtml(user.username)}</strong><br>
          Role: <strong>${escapeHtml(user.role)}</strong><br>
          Last login: <strong>${escapeHtml(formatDate(user.last_login_at))}</strong>
        </div>
        <div class="form-group">
          <label for="account-display-name">Display name</label>
          <input id="account-display-name" value="${escapeHtml(user.display_name)}" maxlength="100">
        </div>
        <button class="btn btn-primary" onclick="saveProfile()">Save profile</button>
      </section>

      <section class="account-card" id="account-security">
        <h3>Change password</h3>
        <div class="form-group">
          <label for="account-current-password">Current password</label>
          <input id="account-current-password" type="password" autocomplete="current-password" maxlength="128">
        </div>
        <div class="form-group">
          <label for="account-new-password">New password</label>
          <input id="account-new-password" type="password" autocomplete="new-password" maxlength="128">
        </div>
        <div class="form-group">
          <label for="account-confirm-password">Confirm new password</label>
          <input id="account-confirm-password" type="password" autocomplete="new-password" maxlength="128">
        </div>
        <div class="password-rules">
          At least 10 characters, no spaces, with uppercase, lowercase, digit and special character.
        </div>
        <div class="form-check">
          <input type="checkbox" id="account-revoke-sessions" checked>
          <label for="account-revoke-sessions">End all other active sessions</label>
        </div>
        <button class="btn btn-primary" style="margin-top:8px" onclick="changeAccountPassword()">Change password</button>
      </section>

      <section class="account-card account-card-wide" id="account-sessions">
        <div class="section-title"><h2>Active sessions</h2></div>
        ${sessions.length ? `
          <div class="table-wrap">
            <table>
              <thead><tr><th>Address</th><th>Client</th><th>Last seen</th><th>Expires</th><th></th></tr></thead>
              <tbody>${sessions.map(session => `
                <tr>
                  <td>${escapeHtml(session.ip_address || 'Unknown')} ${session.current ? '<span class="badge badge-blue">Current</span>' : ''}</td>
                  <td title="${escapeHtml(session.user_agent)}">${escapeHtml((session.user_agent || 'Unknown').slice(0, 70))}</td>
                  <td>${escapeHtml(formatDate(session.last_seen_at))}</td>
                  <td>${escapeHtml(formatDate(session.expires_at))}</td>
                  <td><button class="btn btn-danger btn-sm" onclick="revokeAccountSession(${session.id}, ${session.current})">${session.current ? 'Sign out' : 'Revoke'}</button></td>
                </tr>
              `).join('')}</tbody>
            </table>
          </div>
        ` : '<div class="empty-state"><h3>No active sessions</h3></div>'}
      </section>
    </div>
  `;
}

async function saveProfile() {
  try {
    state.user = await api('/account/profile', {
      method: 'PUT',
      body: { display_name: document.getElementById('account-display-name').value },
    });
    renderUserMenu();
    toast('Profile updated');
  } catch (err) { if (!err.authentication) toast(err.message, 'error'); }
}

async function changeAccountPassword() {
  const currentPassword = document.getElementById('account-current-password').value;
  const newPassword = document.getElementById('account-new-password').value;
  const confirmation = document.getElementById('account-confirm-password').value;
  if (newPassword !== confirmation) {
    toast('New passwords do not match', 'error');
    return;
  }
  try {
    const result = await api('/account/password', {
      method: 'PUT',
      body: {
        current_password: currentPassword,
        new_password: newPassword,
        revoke_other_sessions: document.getElementById('account-revoke-sessions').checked,
      },
    });
    state.user = result.user;
    renderUserMenu();
    toast('Password changed');
    await renderAccount();
  } catch (err) { if (!err.authentication) toast(err.message, 'error'); }
}

async function revokeAccountSession(sessionId, current) {
  if (!confirm(current ? 'Sign out this session?' : 'Revoke this session?')) return;
  try {
    await api(`/account/sessions/${sessionId}`, { method: 'DELETE' });
    if (current) {
      showLogin();
    } else {
      toast('Session revoked');
      await renderAccount();
    }
  } catch (err) { if (!err.authentication) toast(err.message, 'error'); }
}

document.getElementById('login-form').addEventListener('submit', async event => {
  event.preventDefault();
  const button = document.getElementById('login-submit');
  const error = document.getElementById('login-error');
  error.hidden = true;
  button.disabled = true;
  try {
    const result = await api('/auth/login', {
      method: 'POST',
      body: {
        username: document.getElementById('login-username').value,
        password: document.getElementById('login-password').value,
      },
    });
    state.user = result.user;
    showApplication();
    navigate(state.currentPage || 'dashboard');
  } catch (err) {
    error.textContent = err.message;
    error.hidden = false;
    document.getElementById('login-password').value = '';
    document.getElementById('login-password').focus();
  } finally {
    button.disabled = false;
  }
});

async function initializeAuth() {
  try {
    const authState = await api('/auth/state');
    if (!authState.configured) {
      showLogin('Authentication is not configured. Access is disabled.');
      return;
    }
    state.user = await api('/auth/me');
    showApplication();
    navigate('dashboard');
  } catch (err) {
    if (!err.authentication) showLogin('Unable to initialize authentication.');
  }
}
