import { html, useState, useEffect, Lamp, Action, Button, Switch, Select, Field, Note, useLoad, confirmAction } from '../ui.js';
import { t, engineName, store, api, attempt, refresh, refreshReview, dateTime, bytes, toast, lineStyle } from '../core.js';
import { EventList } from './overview.js';
import { NoteList, conflictText } from './engines.js';

const FIELDS = {
  name: 'Name', mode: 'Kind', balance: 'How to share the load', health_check: 'Check with an HTTP request', health_check_interval: 'Check every', health_check_uri: 'Page to request', ssl_to_backend: 'The servers expect HTTPS', ssl_verify: 'Verify their certificate', ssl_server_name: 'Name in the certificate', sticky_sessions: 'Keep a visitor on one server', udp_timeout: 'Forget a silent client after, seconds', http3: 'HTTP/3 as well', rdp: 'Computers told apart by name (RDP)',
  enabled: 'Switched on', extra_config: 'Extra HAProxy directives', extra_nginx: 'Own nginx directives', extra_caddy: 'Own Caddy directives', forward_headers: 'Tell the application the visitor address', security_headers: 'Add browser security headers', compression: 'Compress text responses', maintenance: 'Closed for maintenance', maintenance_message: 'What visitors read meanwhile', rate_limit: 'Requests per minute from one address',
  allow_networks: 'Only these networks may enter', auth_users: 'Password at the door', bind_address: 'Listen on address', bind_port: 'Port', ssl_enabled: 'Encrypted (TLS)', ssl_cert_id: 'Certificate', certificate_set_id: 'Certificate set', ssl_strict_sni: 'Refuse unknown host names', http_to_https: 'Send everyone to HTTPS', default_backend_id: 'Everything else goes to', maxconn: 'Connection limit', rules: 'Rules',
  default_certificate_id: 'Default certificate', title: 'Name for people', sso: 'Only after signing in', sso_users: 'Who may enter', sso_open_paths: 'Open without signing in', status_page: 'Show on the public status page', domains: 'Host names', target_address: 'Server address', target_port: 'Port', entry: 'Entry point', forward_acme: 'Let it issue Let’s Encrypt certificates itself', acme_address: 'Address for challenges', acme_port: 'Port for challenges', ssl_crt_list: 'Several certificates', value: 'Value', certificates: 'Certificates',
};
const KINDS = { service: 'Service', entry: 'Entry point', passthrough: 'Passed through', certificate_set: 'Certificate set', setting: 'Setting' };
const ACTIONS = { added: 'new', removed: 'deleted', changed: 'changed' };

function show(value) {
  if (value === true || value === 1) return value === true ? t('yes') : '1';
  if (value === false) return t('no');
  if (value == null || value === '') return t('nothing');
  if (Array.isArray(value)) return value.length ? value.join('\n') : t('nothing');
  if (typeof value === 'object') return [value.address && `${value.address}:${value.port}`, value.weight !== 100 && value.weight != null && `${t('Weight')} ${value.weight}`, value.max_connections > 0 && `${t('Connection limit')} ${value.max_connections}`, value.check === 0 && t('Not checked'), value.ssl === 1 && 'HTTPS', value.enabled === 0 && t('Switched off')].filter(Boolean).join(', ');
  return String(value);
}
const flags = new Set(['health_check', 'ssl_to_backend', 'ssl_verify', 'sticky_sessions', 'enabled', 'forward_headers', 'security_headers', 'compression', 'maintenance', 'ssl_enabled', 'ssl_strict_sni', 'http_to_https', 'http3', 'rdp', 'forward_acme', 'ssl_crt_list', 'sso', 'status_page']);

const SETTINGS = {
  engine: 'Web server',  portal_host: 'Address of the sign-in page', portal_domain: 'Sign-in works inside the domain', status_host: 'Address of the status page', mcp_host: 'Address for assistants',
  global_maxconn: 'Connection limit', timeout_connect: 'Connecting to a server', timeout_client: 'Silence from a visitor', timeout_server: 'Silence from a server', timeout_tunnel: 'Silence in WebSocket and TCP',
  stats_enabled: 'HAProxy statistics page', stats_port: 'Statistics port', stats_user: 'Statistics user', stats_pass: 'Statistics password', global_extra: 'Extra directives in global', defaults_extra: 'Extra directives in defaults',
};
/** For lists show only the lines that differ, or everything when just the order changed. */
function narrow({ before, after }) {
  if (!Array.isArray(before) || !Array.isArray(after)) return [before, after];
  const tidy = line => String(line).replace(/^(host|path_prefix|path|sni) /, '');
  const gone = before.filter(line => !after.includes(line)), added = after.filter(line => !before.includes(line));
  return (gone.length || added.length ? [gone, added] : [before, after]).map(lines => lines.map(tidy));
}
function Item({ item }) {
  return html`<li class="change ${item.action}"><header>${item.kind === 'service' ? html`<span class="line-tag" style=${lineStyle(store.backends.find(backend => backend.name === item.name))}>${item.name}</span>` : html`<b>${item.kind === 'setting' ? t(SETTINGS[item.name] || item.name) : item.name}</b>`}<span class="muted">${t(KINDS[item.kind])}</span><em>${t(ACTIONS[item.action])}</em></header>
    ${item.fields.map(field => { const name = field.field.startsWith('server ') ? t('Server {name}', { name: field.field.slice(7) }) : t(FIELDS[field.field] || field.field); const cast = value => (item.name === 'engine' ? engineName(value || 'haproxy') : item.kind === 'setting' && /^(true|false)$/.test(value) ? show(value === 'true') : flags.has(field.field) ? show(Boolean(value)) : show(value)); const [before, after] = narrow(field); return html`<div class="change-field"><span>${name}</span><del>${cast(before)}</del><ins>${cast(after)}</ins></div>`; })}</li>`;
}
function Diff({ text }) {
  const lines = text.split('\n').slice(2);
  return html`<pre class="diff">${lines.map(line => html`<span class=${line.startsWith('@@') ? 'hunk' : line[0] === '+' ? 'add' : line[0] === '-' ? 'del' : ''}>${line.startsWith('@@') ? ' ' : line || ' '}</span>`)}</pre>`;
}
const DNS = {
  created: 'record created, leads to {points_to}', deleted: 'record deleted', points_here: 'the record is right',
  points_elsewhere: 'the record leads to another address, {points_to}, and was not changed', failed: 'not updated: {reason}',
};
const dnsText = item => t(DNS[item.result], item);
function Sites({ result }) {
  if (!result.sites.length) return null;
  const mark = answer => (answer.status ? answer.status : t('no answer'));
  return html`<table class="table"><thead><tr><th></th><th>${t('Site')}</th><th class="num">${t('Before')}</th><th class="num">${t('After')}</th></tr></thead><tbody>${result.sites.map(site => html`<tr key=${site.site}><td><${Lamp} state=${site.broken ? 'bad' : site.after.status > 0 && site.after.status < 500 ? 'ok' : 'idle'} /></td><td class="mono">${site.site.replace(/:(443|80)$/, '')}</td><td class="num">${mark(site.before)}</td><td class="num">${mark(site.after)}</td></tr>`)}</tbody></table>`;
}

export function Changes() {
  const { changes } = store;
  const [confirmSeconds, setConfirmSeconds] = useState(localStorage.getItem('rpm.confirm') || '120');
  const [checkSites, setCheckSites] = useState(true);
  const [raw, setRaw] = useState(false);
  const [takeOver, setTakeOver] = useState(false);
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const backups = useLoad(() => api('/backups'), []);
  useEffect(() => { refreshReview().catch(() => {}); }, []);
  const apply = async () => {
    setBusy(true); setResult(null);
    localStorage.setItem('rpm.confirm', confirmSeconds);
    const answer = await attempt(() => api('/changes/apply', 'POST', { confirm_seconds: Number(confirmSeconds), check_sites: checkSites, take_over: takeOver }));
    setBusy(false);
    if (answer) { setResult(answer); if (!answer.rolled_back) toast(t('{engine} is running the new configuration')); }
    await refresh(); backups.reload();
  };
  const discard = async () => { if (await confirmAction({ title: t('Discard all changes?'), text: t('The saved configuration returns to what {engine} is running now. Issued certificates stay.'), action: t('Discard changes') }) && await attempt(() => api('/changes/discard', 'POST'), t('Changes discarded'))) await refresh(); };
  const restore = async backup => {
    if (!await confirmAction({ title: t('Return to {date}?', { date: dateTime(backup.created) }), text: backup.has_state ? t('Services, entry points and settings return to that moment and are applied at once.') : t('This copy holds only the configuration file. Your saved configuration stays as it is, and the next apply will overwrite the file again.'), action: t('Restore'), kind: 'primary' })) return;
    await attempt(() => api(`/backups/${backup.filename}/restore${backup.has_state ? '' : '?allow_config_only=true'}`, 'POST'), t('Restored')); await refresh(); backups.reload();
  };
  if (!changes) return null;
  return html`<header class="page-head"><h1>${changes.pending ? t('Waiting for confirmation') : changes.dirty ? t('Changes to apply') : t('Everything is applied')}</h1><p class="muted">${changes.dirty ? t('{engine} does not know about this yet.') : t('{engine} is running exactly what is saved here.')}</p></header>
    ${changes.error && html`<${Note} kind="bad">${changes.error}<//>`}
    ${result?.rolled_back && html`<section class="plate"><${Note} kind="bad"><b>${t('The previous configuration was put back')}</b><br />${t('These sites stopped answering: {names}. Your changes are still saved, so you can correct them.', { names: result.broken.map(name => name.replace(/:(443|80)$/, '')).join(', ') })}<//><${Sites} result=${result} /></section>`}
    ${result && !result.rolled_back && html`<section class="plate"><h2>${t('Applied')}</h2><${Sites} result=${result} />${result.dns.length > 0 && html`<h3>DNS</h3><ul>${result.dns.map(item => html`<li key=${item.name}><span class="mono">${item.name}</span>: ${dnsText(item)}</li>`)}</ul>`}</section>`}
    ${changes.dirty && html`<div class="columns"><section class="plate">
        ${changes.items && !raw && (changes.items.length ? html`<ul class="changes">${changes.items.map(item => html`<${Item} key=${item.kind + item.name} item=${item} />`)}</ul>` : html`<p>${t('Nothing was edited. The manager itself was updated and now writes the configuration differently.')}</p>`)}
        ${!changes.items && !raw && html`<p>${t('The running file was not created from a known state, so only the text can be compared.')}</p>`}
        ${(raw || !changes.items?.length) && changes.diff && html`<${Diff} text=${changes.diff} />`}
        ${changes.items?.length > 0 && html`<button type="button" class="link" onClick=${() => setRaw(!raw)}>${raw ? t('Show as a list') : t('Show the configuration file')}</button>`}</section>
      <section class="plate apply">${changes.engine && html`<h2>${t('{old} hands over to {name}', { old: engineName(changes.engine.from), name: engineName(changes.engine.to) })}</h2><${NoteList} notes=${changes.engine.notes} />`}
        ${changes.conflicts?.map(conflict => html`<${Note} kind=${conflict.can_stop ? 'warn' : 'bad'}>${conflictText(conflict)}<//>`)}
        ${changes.conflicts?.some(conflict => conflict.can_stop) && html`<${Switch} checked=${takeOver} onChange=${setTakeOver} label=${t('Stop {names} and take the ports', { names: [...new Set(changes.conflicts.filter(conflict => conflict.can_stop).map(conflict => conflict.unit))].join(', ') })} hint=${t('It will not start with the machine any more. Its files stay.')} />`}
        <${Switch} checked=${checkSites} onChange=${setCheckSites} label=${t('Check every site before and after')} hint=${t('If one stops answering, the previous configuration returns by itself')} />
        <${Field} label=${t('Return the previous configuration unless I confirm')} hint=${t('Saves you if the change cuts off your own access')}><${Select} value=${confirmSeconds} onChange=${setConfirmSeconds} options=${[['0', t('no confirmation')], ['60', t('within 1 minute')], ['120', t('within 2 minutes')], ['300', t('within 5 minutes')]]} /><//>
        <${Button} kind="primary big" busy=${busy} disabled=${Boolean(changes.pending || changes.error)} onClick=${apply}>${busy ? t('Applying and checking…') : t('Apply')}<//>
        ${changes.known && html`<${Action} kind="danger" disabled=${busy} onClick=${discard}>${t('Discard changes')}<//>`}</section></div>`}
    <div class="columns even"><section class="plate"><h2>${t('Earlier configurations')}</h2>${backups.data?.length ? html`<ul class="address-list backups">${backups.data.slice(0, 12).map(backup => html`<li key=${backup.filename}><span>${dateTime(backup.created)}</span><span class="muted">${backup.engine && backup.engine !== (store.live?.engine || 'haproxy') ? engineName(backup.engine) : ''} ${backup.has_state ? '' : t('file only')} ${bytes(backup.size)}</span><${Action} disabled=${Boolean(changes.pending)} onClick=${() => restore(backup)}>${t('Restore')}<//></li>`)}</ul>` : html`<p class="muted">${t('A copy is saved every time you apply.')}</p>`}</section>
      <section class="plate"><h2>${t('Journal')}</h2><${EventList} events=${store.events} limit=${14} /></section></div>`;
}
