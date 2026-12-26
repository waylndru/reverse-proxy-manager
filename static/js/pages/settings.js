import { html, useState, useEffect, Lamp, Action, Field, Text, Num, Area, Switch, Segmented, Note, useLoad, confirmAction, Failed, Form, Submit, Copy } from '../ui.js';
import { SOURCE, node, t, store, update, api, attempt, refresh, language, dateTime, duration, number } from '../core.js';
import { setTheme, signOut } from '../app.js';
import { Copies } from './copies.js';
import { Engines } from './engines.js';
import { MovingIn } from './moving.js';
import { SecondFactor } from './second-factor.js';

const SECTIONS = [['server', 'Web server'], ['notifications', 'Notifications'], ['copies', 'Copies'], ['import', 'Moving in'], ['account', 'Account'], ['look', 'Appearance'], ['updates', 'Updates']];

// Accounts are of the manager that was opened, and a copy holds more than one server may give another.
const OWN = ['account', 'copies'];

function Server() {
  const settings = useLoad(() => api('/settings'), []);
  const status = useLoad(() => api('/status'), []);
  const info = useLoad(() => api('/live/info'), []);
  const [form, setForm] = useState(null);
  useEffect(() => { if (settings.data) { const { stats_pass_set, storage, ...rest } = settings.data; setForm({ config_backup_limit: '50', global_extra: '', defaults_extra: '', ...rest, stats_pass: '' }); } }, [settings.data]);
  const change = patch => setForm(value => ({ ...value, ...patch }));
  const control = async (action, question) => {
    if (question && !await confirmAction(question)) return;
    await attempt(() => api(`/server/${action}`, 'POST'), t('Done')); status.reload(); info.reload();
  };
  const save = async () => {
    const { stats_pass, stats_enabled, global_maxconn, stats_port, config_backup_limit, ...rest } = form;
    const known = ['timeout_connect', 'timeout_client', 'timeout_server', 'timeout_tunnel', 'stats_user', 'global_extra', 'defaults_extra'];
    const body = { ...Object.fromEntries(known.map(key => [key, rest[key]])), stats_enabled: stats_enabled === true || stats_enabled === 'true', global_maxconn: Number(global_maxconn), stats_port: Number(stats_port), config_backup_limit: Number(config_backup_limit), ...(stats_pass ? { stats_pass } : {}) };
    if (await attempt(() => api('/settings', 'PUT', body), t('Saved. Apply the changes to put them to work.'))) { settings.reload(); await refresh(); }
  };
  const running = status.data?.running;
  const native = store.live?.engine === 'haproxy' || !store.live;
  const data = info.data || {};
  const statsOn = form && (form.stats_enabled === true || form.stats_enabled === 'true');
  return html`<${Engines} /><section class="plate"><h2><${Lamp} state=${running ? 'ok' : status.data ? 'bad' : 'idle'} />${running === false ? t('{engine} is stopped') : t('{engine} is running')}</h2>
      <dl class="facts"><div><dt>${t('Version')}</dt><dd>${(data.version || status.data?.version || '–').split('-')[0]}</dd></div><div><dt>${t('Since the last reload')}</dt><dd>${data.uptime != null ? duration(data.uptime) : '–'}</dd></div>
        <div><dt>${t('Connections')}</dt><dd>${data.connections == null ? '–' : data.max_connections ? `${number(data.connections)} / ${number(data.max_connections)}` : number(data.connections)}</dd></div>${data.idle_percent != null && html`<div><dt>${t('Load')}</dt><dd>${100 - data.idle_percent}%</dd></div>`}</dl>
      <div class="actions">${running === false ? html`<${Action} kind="primary" onClick=${() => control('start')}>${t('Start')}<//>` : html`<${Action} onClick=${() => control('reload')} title=${t('Rereads the configuration without dropping connections')}>${t('Reload')}<//>
        <${Action} onClick=${() => control('restart', { title: t('Restart {engine}?'), text: t('All current connections will be dropped.'), action: t('Restart') })}>${t('Restart')}<//><${Action} kind="danger" onClick=${() => control('stop', { title: t('Stop {engine}?'), text: t('All sites will stop opening until you start it again.'), action: t('Stop') })}>${t('Stop')}<//>`}</div></section>
    <${Failed} load=${settings} />${form && html`<${Form} class="plate stack" onSubmit=${save}><h2>${t('Limits and timeouts')}</h2>
      <div class="form-grid"><${Field} label=${t('Connection limit')}><${Num} min="1" value=${form.global_maxconn} onInput=${global_maxconn => change({ global_maxconn })} required /><//>
        ${[['timeout_connect', 'Connecting to a server'], ['timeout_client', 'Silence from a visitor'], ['timeout_server', 'Silence from a server'], ['timeout_tunnel', 'Silence in WebSocket and TCP']].map(([key, name]) => html`<${Field} key=${key} label=${t(name)}><${Text} class="mono" value=${form[key]} onInput=${value => change({ [key]: value })} required /><//>`)}
        <${Field} label=${t('Earlier configurations to keep')}><${Num} min="5" max="500" value=${form.config_backup_limit} onInput=${config_backup_limit => change({ config_backup_limit })} required /><//></div>
      ${native && html`<h2>${t('HAProxy statistics page')}</h2><${Switch} checked=${statsOn} onChange=${stats_enabled => change({ stats_enabled })} label=${t('Open the built-in page')} hint=${t('Not needed for this interface')} />
      ${statsOn && html`<div class="form-grid"><${Field} label=${t('Port')}><${Num} min="1" max="65535" value=${form.stats_port} onInput=${stats_port => change({ stats_port })} /><//><${Field} label=${t('User name')}><${Text} value=${form.stats_user} onInput=${stats_user => change({ stats_user })} /><//>
        <${Field} label=${t('Password')}><${Text} type="password" autocomplete="new-password" placeholder=${t('Password is set')} value=${form.stats_pass} onInput=${stats_pass => change({ stats_pass })} /><//></div>`}
      <h2>${t('Extra HAProxy directives')}</h2><${Field} wide label="global"><${Area} class="mono" rows="3" value=${form.global_extra} onInput=${global_extra => change({ global_extra })} /><//><${Field} wide label="defaults"><${Area} class="mono" rows="3" value=${form.defaults_extra} onInput=${defaults_extra => change({ defaults_extra })} /><//>`}
      <footer class="form-foot"><${Submit}>${t('Save')}<//></footer><//>`}`;
}

function Notifications() {
  const load = useLoad(() => api('/notifications'), []);
  const { data } = load;
  const [form, setForm] = useState(null);
  useEffect(() => { if (data) setForm({ telegram_token: '', telegram_chat: data.telegram_chat, webhook: data.webhook, bot: data.bot, weekly: data.weekly, set: data.telegram_token_set }); }, [data]);
  if (!form) return html`<${Failed} load=${load} />`;
  const save = () => api('/notifications', 'PUT', { telegram_chat: form.telegram_chat, webhook: form.webhook, bot: form.bot, weekly: form.weekly, language, ...(form.telegram_token ? { telegram_token: form.telegram_token } : !form.set ? { telegram_token: '' } : {}) });
  return html`<${Form} class="plate stack" onSubmit=${() => attempt(save, t('Saved'))}><h2>${t('Where to report problems')}</h2><p>${t('You will hear when a server or a site stops and returns, when {engine} itself stops, when a certificate is about to expire, when a change is undone, when a copy could not be sent and when a new version is out.')}</p>
    <div class="form-grid"><${Field} label=${t('Telegram bot token')} hint=${t('Create a bot with @BotFather')}><${Text} type="password" autocomplete="off" placeholder=${form.set ? t('Token is set') : '123456:ABC…'} value=${form.telegram_token} onInput=${telegram_token => setForm({ ...form, telegram_token })} /><//>
      <${Field} label=${t('Telegram chat ID')}><${Text} class="mono" value=${form.telegram_chat} onInput=${telegram_chat => setForm({ ...form, telegram_chat })} /><//></div>
    ${form.set && html`<${Switch} checked=${false} onChange=${() => setForm({ ...form, set: false, telegram_token: '' })} label=${t('Forget the saved token')} />`}
    <${Switch} checked=${form.bot} onChange=${bot => setForm({ ...form, bot })} label=${t('Let the bot take commands')} hint=${t('Only from the chat above: state of the services, closing one for maintenance, blocked clients, keeping or undoing a new configuration.')} />
    <${Switch} checked=${form.weekly} onChange=${weekly => setForm({ ...form, weekly })} label=${t('Tell about the past week on Mondays')} />
    <${Field} label=${t('Webhook')} hint=${t('Every event is sent here as JSON')}><${Text} class="mono" value=${form.webhook} onInput=${webhook => setForm({ ...form, webhook })} placeholder="https://" /><//>
    <footer class="form-foot"><${Action} onClick=${async () => { if (await attempt(save)) await attempt(() => api('/notifications/test', 'POST'), t('Test message sent')); }}>${t('Save and send a test')}<//><${Submit}>${t('Save')}<//></footer><//>`;
}

function Import() {
  const [text, setText] = useState('');
  const [preview, setPreview] = useState(null);
  const [clear, setClear] = useState(false);
  const [done, setDone] = useState(null);
  const load = async () => { const result = await attempt(() => api('/import/current')); if (result) { setText(result.config); setPreview(null); } };
  const parse = async () => { const result = await attempt(() => api('/import/parse', 'POST', { config: text })); if (result) setPreview(result); };
  const run = async () => {
    if (clear && !await confirmAction({ title: t('Replace everything saved here?'), text: t('Current services and entry points will be deleted. {engine} keeps working as before until you apply the changes.'), action: t('Replace') })) return;
    const result = await attempt(() => api('/import/apply', 'POST', { config: text, clear_existing: clear }), t('Imported'));
    if (result) { setDone(result); setPreview(null); await refresh(); }
  };
  return html`<${MovingIn} /><section class="plate stack"><h2>${t('From a file of HAProxy')}</h2><p>${t('Paste haproxy.cfg or take the one from this server. What has no field here goes to extra directives, nothing is lost silently.')}</p>
    <div class="actions"><${Action} onClick=${load}>${t('Take from this server')}<//><label class="button">${t('Choose a file')}<input type="file" hidden accept=".cfg,.conf,.txt" onChange=${async event => {
        const [file] = event.target.files;
        event.target.value = ''; // so that the same file can be chosen again
        if (file) { setText(await file.text()); setPreview(null); }
      }} /></label></div>
    <${Field} wide label="haproxy.cfg"><${Area} class="mono" rows="12" value=${text} onInput=${value => { setText(value); setPreview(null); }} /><//>
    ${done && html`<${Note}><b>${t('Entry points: {f}, services: {b}', { f: done.imported_frontends, b: done.imported_backends })}</b>${done.warnings.length > 0 && html`<ul>${done.warnings.map(item => html`<li>${item}</li>`)}</ul>`}<//>`}
    ${preview && html`<${Note} kind=${preview.warnings.length ? 'warn' : 'info'}><b>${t('Entry points: {f}, services: {b}', { f: preview.frontends.length, b: preview.backends.length })}</b><p>${[...preview.frontends, ...preview.backends].map(item => item.name).join(', ')}</p>${preview.warnings.length > 0 && html`<ul>${preview.warnings.map(item => html`<li>${item}</li>`)}</ul>`}<//>
      <${Switch} checked=${clear} onChange=${setClear} label=${t('Replace everything saved here')} />`}
    <footer class="form-foot">${preview ? html`<${Action} kind="primary" onClick=${run}>${t('Import')}<//>` : html`<${Action} kind="primary" disabled=${!text.trim()} onClick=${parse}>${t('Look what is inside')}<//>`}</footer></section>`;
}

function Account() {
  const sessions = useLoad(() => api('/account/sessions'), []);
  const [name, setName] = useState(store.user.display_name);
  const [form, setForm] = useState({ current_password: '', new_password: '', revoke_other_sessions: true });
  const changePassword = async () => { const result = await attempt(() => api('/account/password', 'PUT', form), t('Password changed')); if (result) { update({ user: result.user }); setForm({ current_password: '', new_password: '', revoke_other_sessions: true }); sessions.reload(); } };
  const rename = async () => { const user = await attempt(() => api('/account/profile', 'PUT', { display_name: name }), t('Saved')); if (user) update({ user }); };
  return html`<${Form} class="plate stack" onSubmit=${rename}><h2>${store.user.username}</h2>
      <${Field} label=${t('Your name')}><${Text} value=${name} onInput=${setName} required /><//><footer class="form-foot"><${Action} onClick=${signOut}>${t('Sign out')}<//><${Submit}>${t('Save')}<//></footer><//>
    <${Form} class="plate stack" onSubmit=${changePassword}><h2>${t('Password')}</h2><div class="form-grid"><${Field} label=${t('Current password')}><${Text} type="password" autocomplete="current-password" value=${form.current_password} onInput=${current_password => setForm({ ...form, current_password })} required /><//>
      <${Field} label=${t('New password')} hint=${t('From 10 characters, with upper and lower case letters, a digit and a symbol')}><${Text} type="password" autocomplete="new-password" minlength="10" value=${form.new_password} onInput=${new_password => setForm({ ...form, new_password })} required /><//></div>
      <${Switch} checked=${form.revoke_other_sessions} onChange=${revoke_other_sessions => setForm({ ...form, revoke_other_sessions })} label=${t('Sign out on other devices')} /><footer class="form-foot"><${Submit}>${t('Change password')}<//></footer><//>
    <${SecondFactor} />
    <section class="plate"><h2>${t('Where you are signed in')}</h2><table class="table"><tbody>${(sessions.data || []).map(item => html`<tr key=${item.id}><td><b>${item.ip_address}</b><span class="cell-sub">${item.user_agent}</span></td><td>${item.current ? t('this device') : dateTime(item.last_seen_at)}</td>
      <td class="actions">${!item.current && html`<${Action} onClick=${async () => { await attempt(() => api(`/account/sessions/${item.id}`, 'DELETE')); sessions.reload(); }}>${t('Sign out')}<//>`}</td></tr>`)}</tbody></table></section>`;
}

function Look() {
  const [theme, choose] = useState(localStorage.getItem('rpm.theme') || 'auto');
  return html`<section class="plate stack"><h2>${t('Appearance')}</h2><${Field} group label=${t('Theme')}><${Segmented} label=${t('Theme')} value=${theme} onChange=${value => { choose(value); setTheme(value); }} options=${[['auto', t('As in the system')], ['light', t('Day')], ['dark', t('Night')]]} /><//>
    <${Field} group label="Language / Язык"><${Segmented} label="Language" value=${language} onChange=${value => { localStorage.setItem('rpm.language', value); location.reload(); }} options=${[['ru', 'Русский'], ['en', 'English']]} /><//></section>`;
}

function Updates() {
  const { release } = store;
  if (!release) return null;
  const { installed, latest, available, checked, notes, command, watch } = release;
  const change = async (path, method, body) => { const result = await attempt(() => api(path, method, body)); if (result) update({ release: result }); };
  return html`<section class="plate stack"><h2><${Lamp} state=${available ? 'warn' : checked ? 'ok' : 'idle'} />${available ? t('Version {version} is out', { version: latest }) : checked ? t('You have the newest version') : t('Not checked yet')}</h2>
    <dl class="facts"><div><dt>${t('Installed')}</dt><dd>${installed}</dd></div>${latest && html`<div><dt>${t('Newest')}</dt><dd>${latest}</dd></div>`}</dl>
    ${available && html`<p><a href=${notes} target="_blank" rel="noreferrer">${t('What is new')}</a></p><p>${t('Run this on the server. Your sites keep working, only the manager is away for a few seconds.')}</p>
      <div class="copy-line"><pre>${command}</pre><${Copy} text=${command} /></div>`}
    <${Switch} checked=${watch} onChange=${value => change('/release', 'PUT', { watch: value })} label=${t('Look for new versions by itself')} hint=${t('Twice a day. A new one is announced here and in the channels under Notifications. Nothing is installed without you.')} />
    <footer class="form-foot"><span class="muted">${checked ? t('Checked {date}', { date: dateTime(checked) }) : ''}</span><${Action} onClick=${() => change('/release/check', 'POST')}>${t('Check now')}<//></footer></section>`;
}

export function Settings({ target }) {
  const current = SECTIONS.some(([id]) => id === target && !(node && OWN.includes(id))) ? target : 'server';
  const Part = { server: Server, notifications: Notifications, copies: Copies, import: Import, account: Account, look: Look, updates: Updates }[current];
  return html`<header class="page-head"><h1>${t('Settings')}</h1></header><nav class="tabs" aria-label=${t('Settings')}>${SECTIONS.filter(([id]) => !node || !OWN.includes(id)).map(([id, name]) => html`<a key=${id} href="#/settings/${id}" aria-current=${id === current ? 'page' : undefined}>${t(name)}</a>`)}</nav><div class="stack narrow"><${Part} /><p class="muted">Reverse Proxy Manager, AGPL-3.0. <a href=${SOURCE} target="_blank" rel="noreferrer">${t('Source code')}</a></p></div>`;
}
