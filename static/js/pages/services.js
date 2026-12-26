import { html, useState, useEffect, useRef, Icon, Button, Action, Field, Text, Num, Area, Select, Switch, Segmented, Note, Empty, useLoad, confirmAction, Form, Submit, useEdits } from '../ui.js';
import { t, tn, store, api, attempt, amend, refresh, find, byPriority, number, speed, milliseconds, duration, serviceState, stateName, addressesOf, ruleLabel, toast, lineStyle, titleOf } from '../core.js';
import { AvailabilityBars } from '../charts.js';
import { stateTone, kindOf } from '../map.js';
import { Discovery } from './discovery.js';
import { Containers, Unpublished, programOf, whereIs, isLost } from './containers.js';
import { History } from './overview.js';

const PROTECTION = {
  forward_headers: true, security_headers: false, compression: false, maintenance: false, maintenance_message: '',
  rate_limit: 0, allow_networks: '', auth_users: [], title: '', sso: false, sso_users: '', sso_open_paths: '', status_page: false,
};
export const newBackend = () => ({
  name: '', mode: 'http', balance: 'roundrobin', health_check: true, health_check_interval: '5s', health_check_uri: '/',
  ssl_to_backend: false, ssl_verify: true, ssl_server_name: '', sticky_sessions: false, udp_timeout: 60, enabled: true, extra_config: '', extra_nginx: '', extra_caddy: '',
  ...PROTECTION, servers: [{ name: 'main', address: '', port: 80, weight: 100, max_connections: 0, check: true, ssl: false, enabled: true, container: '' }],
});
const LOCAL = '10.0.0.0/8 172.16.0.0/12 192.168.0.0/16';

function People({ value, change, users }) {
  const names = value ? value.split(' ') : [];
  const toggle = name => change((names.includes(name) ? names.filter(item => item !== name) : [...names, name]).join(' '));
  return html`<div class="choices"><label><input type="checkbox" checked=${!names.length} onChange=${() => change('')} /> ${t('Everyone who has signed in')}</label>
    ${users.map(user => html`<label key=${user.id}><input type="checkbox" checked=${names.includes(user.username)} onChange=${() => toggle(user.username)} /> ${user.display_name}</label>`)}</div>`;
}
function ProtectionFields({ value, change, http = true }) {
  const users = value.auth_users;
  const setUser = (index, patch) => change({ auth_users: users.map((user, position) => (position === index ? { ...user, ...patch } : user)) });
  const portal = store.portal;
  return html`<div class="stack">
    ${http && html`<fieldset><legend>${t('Sign-in page')}</legend>
      <${Switch} checked=${value.sso} disabled=${!portal?.host && !value.sso} onChange=${sso => change({ sso })} label=${t('Only after signing in')}
        hint=${portal?.host ? t('Visitors sign in once at {host} and then open every service they are allowed to.', { host: portal.host }) : html`${t('The sign-in page has no address yet.')} <a href="#/people">${t('Set it up')}</a>`} />
      ${value.sso && html`<div class="form-grid"><div class="field"><span class="field-label">${t('Who may enter')}</span><${People} value=${value.sso_users} change=${sso_users => change({ sso_users })} users=${portal?.users || []} /></div>
        <${Field} label=${t('Open without signing in')} hint=${t('Paths for programs and phones that cannot sign in, separated with spaces. Everything that begins like this is open: /api also opens /api-docs')}><${Text} class="mono" value=${value.sso_open_paths} onInput=${sso_open_paths => change({ sso_open_paths })} placeholder="/api/ /webhook" /><//></div>`}</fieldset>`}
    <${Field} label=${t('Only these networks may enter')} hint=${html`${http ? t('Everyone else gets error 403. Leave empty to let everyone in.') : t('Everyone else is refused. Leave empty to let everyone in.')} <button type="button" class="link" onClick=${() => change({ allow_networks: LOCAL })}>${t('Local networks only')}</button>`}>
      <${Text} class="mono" value=${value.allow_networks} onInput=${allow_networks => change({ allow_networks })} placeholder="192.168.0.0/16 203.0.113.7" /><//>
    ${http && html`<fieldset><legend>${t('Password at the door')}</legend><p class="field-hint">${t('The browser asks for it before the application is reached.')}</p>
      ${users.map((user, index) => html`<div class="user-row" key=${index}><${Text} aria-label=${t('User name')} placeholder=${t('User name')} value=${user.username} onInput=${username => setUser(index, { username })} />
        <${Text} type="password" autocomplete="new-password" aria-label=${t('Password')} placeholder=${user.saved ? t('Password is set') : t('Password')} value=${user.password || ''} onInput=${password => setUser(index, { password })} />
        <button type="button" class="icon-button" aria-label=${t('Remove')} onClick=${() => change({ auth_users: users.filter((_, position) => position !== index) })}><${Icon} name="trash" /></button></div>`)}
      <${Button} icon="plus" onClick=${() => change({ auth_users: [...users, { username: '', password: '' }] })}>${t('Add a user')}<//></fieldset>
    <${Field} label=${t('Requests per minute from one address')} hint=${t('More than that gets error 429. Zero means no limit.')}><${Num} min="0" value=${value.rate_limit} onInput=${rate_limit => change({ rate_limit })} /><//>
    <${Switch} checked=${value.forward_headers} onChange=${forward_headers => change({ forward_headers })} label=${t('Tell the application the visitor address')} hint="X-Forwarded-For, X-Forwarded-Proto, X-Real-IP" />
    <${Switch} checked=${value.security_headers} onChange=${security_headers => change({ security_headers })} label=${t('Add browser security headers')} hint=${t('HSTS for a year, protection from embedding and type guessing')} />
    <${Switch} checked=${value.compression} onChange=${compression => change({ compression })} label=${t('Compress text responses')} />`}</div>`;
}
const cleanProtection = value => ({ ...value, rate_limit: value.rate_limit || 0, auth_users: value.auth_users.map(({ username, password }) => (password ? { username, password } : { username })) });

const CHECKS = {
  L7OK: 'The page answers', L4OK: 'The port is open', L6OK: 'TLS answers', L4CON: 'Connection refused', L7STS: 'Answers with an error',
  L4TOUT: 'No answer in time', L6TOUT: 'No answer in time', L7TOUT: 'No answer in time', L6RSP: 'TLS error', L7RSP: 'Answers something odd', INI: 'First check is running',
};
/** The first free name, because servers may have been removed from the middle. */
const freeName = servers => { for (let number = servers.length + 1; ; number += 1) if (!servers.some(server => server.name === `server${number}`)) return `server${number}`; };
export function BackendForm({ value, change }) {
  const setServer = (index, patch) => change({ servers: value.servers.map((server, position) => (position === index ? { ...server, ...patch } : server)) });
  const http = value.mode === 'http';
  const udp = value.mode === 'udp';
  const own = store.live?.engine === 'haproxy' ? udp && 'nginx' : store.live?.engine;
  const tls = value.ssl_to_backend || value.servers.some(server => server.ssl);
  return html`<div class="stack">
    <div class="form-grid"><${Field} label=${t('Name')} hint=${t('Latin letters, digits, dot, dash')}><${Text} value=${value.name} onInput=${name => change({ name })} required pattern="[A-Za-z0-9_.\\-]+" /><//>
      <${Field} label=${t('Name for people')} hint=${t('On the map, the sign-in page and the status page')}><${Text} value=${value.title} onInput=${title => change({ title })} maxlength="80" placeholder=${value.name} /><//>
      <${Field} label=${t('Kind')}><${Select} value=${value.mode} onChange=${mode => change({ mode })} options=${[['http', t('Website or API (HTTP)')], ['tcp', t('Any other protocol (TCP)')], ['udp', t('Packets without connections (UDP)')]]} /><//></div>
    <fieldset><legend>${t('Servers')}</legend>
      ${value.servers.map((server, index) => html`<div class="server-row" key=${index}>
        <${Field} label=${t('Name')}><${Text} value=${server.name} onInput=${name => setServer(index, { name })} required /><//>
        <${Field} label=${t('Address')}><${Text} class="mono" value=${server.address} onInput=${address => setServer(index, { address })} placeholder="10.0.0.5" readonly=${Boolean(server.container)} required /><//>
        <${Field} label=${t('Port')}><${Num} min="1" max="65535" value=${server.port} onInput=${port => setServer(index, { port })} readonly=${Boolean(server.container)} required /><//>
        <${Field} label=${t('Weight')}><${Num} min="0" max="256" value=${server.weight} onInput=${weight => setServer(index, { weight })} required /><//>
        <${Field} label=${t('Connection limit')}><${Num} min="0" value=${server.max_connections} onInput=${max_connections => setServer(index, { max_connections })} required /><//>
        <div class="server-flags"><${Switch} checked=${server.enabled} onChange=${enabled => setServer(index, { enabled })} label=${t('In use')} />
          <${Switch} checked=${server.check} onChange=${check => setServer(index, { check })} label=${t('Checked')} />
          <button type="button" class="icon-button" aria-label=${t('Remove server {name}', { name: server.name })} onClick=${() => change({ servers: value.servers.filter((_, position) => position !== index) })}><${Icon} name="trash" /></button></div>
        ${server.container && html`<p class="field-hint server-container">${isLost(server) ? t('Container {name} does not run, and another one has its address. It comes back by itself.', { name: programOf(server.container) }) : t('The address follows the container {name}.', { name: programOf(server.container) })} <button type="button" class="link" onClick=${() => setServer(index, { container: '' })}>${t('Enter it by hand')}</button></p>`}</div>`)}
      <${Button} icon="plus" onClick=${() => change({ servers: [...value.servers, { ...newBackend().servers[0], name: freeName(value.servers), ssl: value.servers.at(-1)?.ssl || false, port: value.servers.at(-1)?.port || 80 }] })}>${t('Add a server')}<//></fieldset>
    ${value.servers.length > 1 && html`<div class="form-grid"><${Field} label=${t('How to share the load')}><${Select} value=${value.balance} onChange=${balance => change({ balance })} options=${[
        ['roundrobin', t('In turn')], ['leastconn', t('To the least busy')], ['source', t('By visitor address')], ['uri', t('By page address')], ['first', t('Fill the first one, then the next')], ['random', t('Randomly')]]} /><//>
      ${http && html`<${Switch} checked=${value.sticky_sessions} onChange=${sticky_sessions => change({ sticky_sessions })} label=${t('Keep a visitor on one server')} />`}</div>`}
    <div class="form-grid">${http && html`<${Switch} checked=${value.health_check} onChange=${health_check => change({ health_check })} label=${t('Check with an HTTP request')} hint=${t('Otherwise only the connection is checked')} />
      ${value.health_check && html`<${Field} label=${t('Page to request')}><${Text} class="mono" value=${value.health_check_uri} onInput=${health_check_uri => change({ health_check_uri })} /><//>`}`}
      <${Field} label=${t('Check every')}><${Text} class="mono" value=${value.health_check_interval} onInput=${health_check_interval => change({ health_check_interval })} /><//>
      ${udp && html`<${Field} label=${t('Forget a silent client after, seconds')} hint=${store.live?.engine === 'caddy' ? t('Caddy always waits 30 seconds') : t('Short for DNS, longer for VPN and games')}><${Num} min="1" max="86400" value=${value.udp_timeout} onInput=${udp_timeout => change({ udp_timeout })} required /><//>`}</div>
    ${udp && html`<p class="field-hint">${t('A check notices only a closed port or a missing machine: most UDP programs do not answer strangers.')}</p>`}
    ${!udp && html`<div class="form-grid"><${Switch} checked=${tls} onChange=${ssl_to_backend => change({ ssl_to_backend, servers: value.servers.map(server => ({ ...server, ssl: ssl_to_backend && server.ssl })) })} label=${t('The servers expect HTTPS')} />
      ${tls && html`<${Switch} checked=${value.ssl_verify} onChange=${ssl_verify => change({ ssl_verify })} label=${t('Verify their certificate')} hint=${t('Turn off for self-signed certificates')} />
        ${value.ssl_verify && html`<${Field} label=${t('Name in the certificate')} hint=${t('Required when servers are IP addresses')}><${Text} class="mono" value=${value.ssl_server_name} onInput=${ssl_server_name => change({ ssl_server_name })} placeholder="app.example.com" /><//>`}`}</div>
    <${Field} wide label=${t('Extra HAProxy directives')} hint=${t('Added to this backend section as they are; nginx and Caddy get a translation')}><${Area} class="mono" rows="4" value=${value.extra_config} onInput=${extra_config => change({ extra_config })} /><//>`}
    ${own && html`<${Field} wide label=${t('Own directives for {name}', { name: own === 'nginx' ? 'nginx' : 'Caddy' })} hint=${udp ? t('Added to this service as they are') : t('Added to this service; when filled, they replace the translation of the HAProxy directives')}><${Area} class="mono" rows="4" value=${value[`extra_${own}`]} onInput=${text => change({ [`extra_${own}`]: text })} /><//>`}
    ${http && html`<${Switch} checked=${value.status_page} onChange=${status_page => change({ status_page })} label=${t('Show on the public status page')} />`}
    <${Switch} checked=${value.enabled} onChange=${enabled => change({ enabled })} label=${t('Service is switched on')} /></div>`;
}

const editable = backend => {
  const { id, created_at, ...rest } = backend;
  return { ...rest, auth_users: backend.auth_users.map(user => ({ ...user, saved: true })), servers: backend.servers.map(({ id: _id, backend_id, ...server }) => server) };
};
const payload = value => cleanProtection(value);
/** Saves these fields alone; `patch` may be a function of what is saved now. */
export const saveBackend = (id, patch) => amend('/backends', id, saved => {
  const value = editable(saved);
  return payload({ ...value, ...(typeof patch === 'function' ? patch(value) : patch) });
});

/** A file that the Remote Desktop programs of Windows, macOS, iOS and Android open. */
function saveConnection(host, port) {
  const link = document.createElement('a');
  const lines = [`full address:s:${host}${port === 3389 ? '' : `:${port}`}`, 'prompt for credentials:i:1', 'authentication level:i:2', 'redirectclipboard:i:1'];
  link.href = URL.createObjectURL(new Blob([`${lines.join('\r\n')}\r\n`], { type: 'application/x-rdp' }));
  link.download = `${host}.rdp`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

function Addresses({ backend }) {
  const { data: sites, reload } = useLoad(() => api('/sites'), []);
  useEffect(() => { const timer = setInterval(reload, 30000); return () => clearInterval(timer); }, []);
  const entries = store.frontends.filter(frontend => frontend.mode === backend.mode && frontend.mode !== 'udp');
  const [form, setForm] = useState({ frontend_id: (entries.find(item => item.rdp) || entries.find(item => item.ssl_enabled) || entries[0])?.id, host: '', path: '' });
  const list = addressesOf(backend);
  const add = async () => {
    const path = form.path.trim() && form.path.trim() !== '/' ? form.path.trim() : '';
    const host = form.host.trim().toLowerCase();
    const rule = backend.mode === 'tcp' ? { rule_type: 'sni', match_value: host } : path ? { rule_type: 'path_prefix', match_value: path, match_host: host } : { rule_type: 'host', match_value: host };
    if (await attempt(() => api('/routes', 'POST', { frontend_id: Number(form.frontend_id), backend_id: backend.id, ...rule }), t('Address added'))) { setForm({ ...form, host: '', path: '' }); await refresh(); }
  };
  const remove = async rule => { if (await attempt(() => api(`/routes/${rule.id}`, 'DELETE'), t('Address removed'))) await refresh(); };
  return html`<section><h2>${t('Addresses')}</h2>
    ${list.length ? html`<ul class="stops">${list.map(({ frontend, rule }) => {
      const scheme = frontend.mode !== 'http' ? frontend.mode : frontend.ssl_enabled ? 'https' : 'http';
      const usual = frontend.bind_port === (scheme === 'https' ? 443 : 80) ? '' : `:${frontend.bind_port}`;
      const name = rule && frontend.mode === 'http' && (rule.match_host || (rule.rule_type === 'host' && rule.match_value));
      const url = name && !name.includes('*') ? `${scheme}://${name}${usual}${rule.rule_type === 'host' ? '' : rule.match_value}` : '';
      const site = rule && sites?.find(item => item.host === (rule.match_host || rule.match_value) && item.backend === backend.name && item.port === frontend.bind_port);
      return html`<li key=${rule?.id || `d${frontend.id}`} class=${site && !site.ok ? 'bad' : ''}><div>${url ? html`<a class="stop-title" href=${url} target="_blank" rel="noopener noreferrer">${ruleLabel(rule)}</a>` : html`<b class="stop-title">${rule ? ruleLabel(rule) : t('everything else')}</b>`}
          <small>${t('through')} <a href="#/entries/${frontend.id}">${frontend.name}, ${kindOf(frontend)} ${frontend.bind_port}</a></small></div>
        <span class="stop-state">${site ? (site.ok ? t('opens in {time}', { time: milliseconds(site.ms) }) : html`<b class="bad-text">${site.status > 0 ? t('error {code}', { code: site.status }) : t('does not open')}</b>`) : rule && frontend.rdp ? html`<button type="button" class="link" onClick=${() => saveConnection(rule.match_value, frontend.bind_port)} title=${t('Opens the connection in the Remote Desktop program')}>${t('Download {name}', { name: '.rdp' })}</button>` : ''}</span>
        ${rule ? html`<button type="button" class="icon-button" aria-label=${t('Remove address {name}', { name: ruleLabel(rule) })} onClick=${() => remove(rule)}><${Icon} name="close" /></button>` : html`<span></span>`}</li>`; })}</ul>` : html`<p class="muted">${t('Nothing leads to this service yet.')}</p>`}
    ${entries.length > 0 && html`<${Form} class="address-form" onSubmit=${add}>
      <${Text} class="mono" aria-label=${t('Host name')} placeholder=${find(entries, form.frontend_id)?.rdp ? 'pc.example.com' : 'app.example.com'} value=${form.host} onInput=${host => setForm({ ...form, host })} required />
      ${backend.mode === 'http' && html`<${Text} class="mono" aria-label=${t('Path')} placeholder=${t('/path, if needed')} value=${form.path} onInput=${path => setForm({ ...form, path })} />`}
      <${Select} aria-label=${t('Entry point')} value=${form.frontend_id} onChange=${frontend_id => setForm({ ...form, frontend_id })} options=${entries.map(item => [item.id, `${item.name} :${item.bind_port}`])} />
      <${Submit} kind="">${t('Add address')}<//><//>`}</section>`;
}

function Servers({ backend }) {
  const states = store.live?.proxies[backend.name]?.servers || {};
  const setState = async (server, state) => { await attempt(() => api('/runtime/server', 'POST', { backend: backend.name, server, state })); };
  return html`<section><h2>${t('Servers')}</h2><p class="field-hint">${t('Draining and stopping act at once and last until {engine} is reloaded.')}</p><ul class="stops servers">
    ${backend.servers.map(server => {
      const state = states[server.name];
      const mode = !state ? '' : state.status.startsWith('MAINT') ? 'maint' : state.status.startsWith('DRAIN') ? 'drain' : 'ready';
      const tone = mode === 'maint' || mode === 'drain' ? 'warn' : state?.up === false ? 'bad' : '';
      return html`<li key=${server.id} class=${tone}><div><b class="stop-title">${whereIs(server)}</b><small>${server.container ? t('container {name}', { name: programOf(server.container) }) : server.name}, ${!server.enabled ? t('Switched off') : !state ? t('Not applied yet') : mode === 'maint' ? t('Stopped by hand') : mode === 'drain' ? t('Finishing old visitors') : html`<span class=${tone === 'bad' ? 'bad-text' : ''} title=${state.check}>${(backend.mode === 'udp' && state.check_code === 'L4OK' ? t('The port is not closed') : CHECKS[state.check_code] ? t(CHECKS[state.check_code]) : state.check || t('Not checked')).toLowerCase()} ${t('for {time}', { time: duration(state.since) })}</span>`}</small></div>
        <span class="stop-state">${state && mode === 'ready' && state.up !== false ? html`${number(backend.mode === 'http' ? state.rps : state.cps)}${t('/s')}${backend.mode === 'http' && html`<small>${milliseconds(state.latency)}</small>`}` : ''}</span>
        <span class="actions">${state && (mode === 'ready' ? html`<${Action} onClick=${() => setState(server.name, 'drain')} title=${t('No new visitors, current ones finish')}>${t('Drain')}<//><${Action} onClick=${() => setState(server.name, 'maint')}>${t('Stop')}<//>`
        : html`<${Action} onClick=${() => setState(server.name, 'ready')}>${t('Return to work')}<//>`)}</span></li>`; })}</ul>
    </section>`;
}

function Detail({ backend, availability }) {
  const [tab, setTab] = useState('state');
  const { edits, form, touched, change, reset, settle } = useEdits(editable(backend));
  const save = async patch => {
    if (await attempt(() => saveBackend(backend.id, patch), t('Saved. Apply the changes to put them to work.'))) { await refresh(); settle(patch); }
  };
  // Saves this alone; what is being edited in the forms stays there.
  const closeOrOpen = async () => {
    const patch = { maintenance: !backend.maintenance };
    if (await attempt(() => saveBackend(backend.id, patch), t('Saved. Apply the changes to put them to work.'))) { await refresh(); settle({ maintenance: edits.maintenance }); }
  };
  const clone = async () => { const copy = await attempt(() => api(`/backends/${backend.id}/clone`, 'POST'), t('Copy created, it is switched off')); if (copy) { await refresh(); location.hash = `#/services/${copy.id}`; } };
  const remove = async () => {
    const addresses = addressesOf(backend);
    if (addresses.some(item => !item.rule)) { toast(t('An entry point sends everything else here. Change that first.'), 'bad'); return; }
    if (!await confirmAction({ title: t('Delete {name}?', { name: backend.name }), text: addresses.length ? tn('Its {n} address will be deleted too. {engine} keeps serving it until you apply the changes.|Its {n} addresses will be deleted too. {engine} keeps serving it until you apply the changes.', addresses.length) : t('{engine} keeps serving it until you apply the changes.'), action: t('Delete') })) return;
    if (await attempt(async () => { for (const { rule } of addresses) await api(`/routes/${rule.id}`, 'DELETE'); await api(`/backends/${backend.id}`, 'DELETE'); }, t('Deleted'))) location.hash = '#/services';
    await refresh();
  };
  const state = serviceState(backend);
  const stats = store.live?.proxies[backend.name]?.backend;
  const trouble = store.live?.trouble?.[backend.name];
  const web = backend.mode === 'http';
  const guards = [web && backend.sso && t('by sign-in'), web && backend.auth_users.length && t('by password'), backend.allow_networks && t('by network'), web && backend.rate_limit && t('by request rate')].filter(Boolean);
  const words = trouble?.kind === 'slow' ? t('Answers in {now}, usually in {before}', { now: milliseconds(trouble.ms), before: milliseconds(trouble.usual) })
    : trouble ? trouble.status > 0 ? t('Visitors get error {code}', { code: trouble.status }) : t('Visitors get no answer') : '';
  const first = addressesOf(backend).find(item => item.rule);
  return html`<article class="station" style=${lineStyle(backend)}><header class="station-sign"><div><h1>${titleOf(backend)}</h1>
      <p>${first ? ruleLabel(first.rule) : t('no address')}</p></div>
      <div class="station-state"><b class=${stateTone(state)}>${stateName(state)}</b><span>${words || (guards.length ? t('Protected {how}', { how: guards.join(', ') }) : t('Open to everyone'))}</span></div></header>
    <div class="station-bar">
    <${Segmented} label=${t('Section')} value=${tab} onChange=${setTab} options=${[['state', t('State')], ['settings', t('Settings')], ['protection', t('Access')]]} />
      <div class="actions">${backend.mode === 'http' && html`<${Action} onClick=${closeOrOpen}>${backend.maintenance ? t('Open for visitors') : t('Close for maintenance')}<//>`}
        <${Action} onClick=${clone}>${t('Copy')}<//><${Action} kind="danger" onClick=${remove}>${t('Delete')}<//></div></div>
    ${tab === 'state' ? html`<div class="columns even"><div class="plate track"><${Addresses} backend=${backend} /><${Servers} backend=${backend} /></div>
      <div class="stack">${stats && html`<dl class="facts plate"><div><dt>${t('Now')}</dt><dd>${number(backend.mode === 'http' ? stats.rps : stats.cps)}${t('/s')}</dd></div><div><dt>${t('To visitors')}</dt><dd>${speed(stats.out)}</dd></div><div><dt>${backend.mode === 'http' ? t('Response') : t('Average session')}</dt><dd>${milliseconds(stats.latency)}</dd></div><div><dt>${t('Connections')}</dt><dd>${number(stats.sessions)}</dd></div></dl>`}
        <${History} proxy=${backend.name} />
        ${availability && html`<section class="plate"><h2>${t('Availability, 30 days')}</h2><${AvailabilityBars} days=${availability} /></section>`}
        ${backend.mode === 'http' && html`<p><a href="#/requests?backend=${encodeURIComponent(backend.name)}">${t('Requests to this service')}</a></p>`}</div></div>`
    : html`<${Form} class="plate" onSubmit=${() => save(edits)}>
      ${tab === 'settings' ? html`<${BackendForm} value=${form} change=${change} />` : html`<${ProtectionFields} value=${form} change=${change} http=${backend.mode === 'http'} />
        ${backend.mode === 'http' && html`<div class="stack apart"><${Switch} checked=${form.maintenance} onChange=${maintenance => change({ maintenance })} label=${t('Closed for maintenance')} />
          <${Field} wide label=${t('What visitors read meanwhile')}><${Area} rows="2" maxlength="300" value=${form.maintenance_message} onInput=${maintenance_message => change({ maintenance_message })} placeholder="Maintenance in progress. Please come back in a few minutes." /><//></div>`}`}
      <footer class="form-foot">${touched && html`<${Button} onClick=${reset}>${t('Reset')}<//>`}<${Submit} disabled=${!touched}>${t('Save')}<//></footer><//>`}</article>`;
}

function Publish({ wanted }) {
  const entries = store.frontends.filter(item => item.mode === 'http' && item.enabled);
  const preferred = entries.find(item => item.ssl_enabled) || entries[0];
  const [form, setForm] = useState({ target: '', hostname: '', path: '', name: '', container: '', frontend_id: preferred?.id, ...PROTECTION, ssl_verify: false, health_check: true });
  const [probe, setProbe] = useState(null);
  const change = patch => setForm(value => ({ ...value, ...patch }));
  const asked = useRef({});
  const check = () => {
    const target = form.target.trim();
    if (!target) return target;
    if (asked.current.target === target) return asked.current.answer;
    setProbe('busy');
    // Answers may come late: only the one for the address that is still there counts.
    const current = () => asked.current.target === target;
    const answer = api('/services/probe', 'POST', { target }).then(result => {
      const full = result.status && !/^https?:/.test(target) ? `${result.scheme}://${target}` : target;
      if (current()) { setProbe(result); asked.current.target = full; change({ target: full }); }
      return full;
    }, error => { if (current()) setProbe({ error: error.message }); return target; });
    asked.current = { target, answer };
    return answer;
  };
  const [record, setRecord] = useState(null);
  useEffect(() => {
    const name = form.hostname.trim();
    setRecord(null);
    if (!/^[^.\s]+(\.[^.\s]+)+$/.test(name)) return undefined;
    let current = true;
    const timer = setTimeout(() => api(`/dns/names?name=${encodeURIComponent(name)}`).then(([found]) => current && setRecord(found), () => {}), 700);
    return () => { current = false; clearTimeout(timer); };
  }, [form.hostname]);
  const recordText = { points_here: t('The DNS record is right'), points_elsewhere: t('The DNS record leads to {address}', { address: record?.points_to?.join(', ') }),
    missing: record?.will_be_created ? t('The DNS record will be created when you apply') : t('There is no DNS record yet') }[record?.state] || '';
  const publish = async () => {
    // Without a scheme the answer decides between HTTP and HTTPS, so wait for it.
    const target = await check();
    const result = await attempt(() => api('/services/publish', 'POST', { ...cleanProtection(form), target, frontend_id: Number(form.frontend_id) }), t('Saved. Apply the changes to put them to work.'));
    if (!result) return;
    if (!result.certificate_covered) toast(t('No certificate covers {host} yet', { host: form.hostname }), 'bad');
    await refresh();
    location.hash = `#/services/${result.id}`;
  };
  if (!entries.length) return html`<${Empty} title=${t('There is no entry point for websites yet')}><p>${t('An entry point is the port visitors connect to, usually 80 and 443.')}</p><a class="button primary" href="#/entries/new">${t('Create an entry point')}</a><//>`;
  const domain = commonDomain();
  const pick = found => {
    const slug = (found.title || found.server || '').toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').split('-').slice(0, 2).join('-');
    const target = `${found.scheme}://${found.address}:${found.port}`;
    // It is known to answer. An answer that is still on its way for another address no longer counts.
    asked.current = { target, answer: Promise.resolve(target) };
    change({ target, container: found.container || '', name: slug, title: (found.title || '').slice(0, 80), hostname: slug && domain ? `${slug}.${domain}` : form.hostname });
    setProbe({ scheme: found.scheme, status: found.status });
    document.getElementById('publish-host')?.focus();
  };
  return html`<header class="page-head"><h1>${t('Publish a service')}</h1><p>${t('Give an application on your network a public address.')}</p></header><div class="columns even publish">
    <${Form} class="stack plate" onSubmit=${publish}>
      <${Field} label=${t('Where the application runs')} hint=${probe && probe !== 'busy' && !probe.error ? html`<span class="ok-text">${probe.ms == null ? t('Answers over {scheme} with code {status}', { scheme: probe.scheme.toUpperCase(), status: probe.status }) : t('Answers over {scheme} with code {status} in {time}', { scheme: probe.scheme.toUpperCase(), status: probe.status, time: milliseconds(probe.ms) })}</span>` : probe === 'busy' ? t('Checking…') : ''}
        error=${probe?.error && t('No answer: {error}. You can still publish it.', { error: probe.error })}>
        <${Text} class="mono" value=${form.target} onInput=${target => { asked.current = {}; change({ target, container: '' }); setProbe(null); }} onBlur=${check} placeholder="10.0.0.5:8080" required /><//>
      ${form.container && html`<p class="follows">${t('Container {name}. When its address changes, the manager follows by itself.', { name: programOf(form.container) })}</p>`}
      <div class="form-grid"><${Field} label=${t('Public address')} hint=${recordText}><${Text} id="publish-host" class="mono" value=${form.hostname} onInput=${hostname => change({ hostname })} placeholder="app.example.com" required /><//>
        <${Field} label=${t('Path')} hint=${t('Only if the site shares the address with others')}><${Text} class="mono" value=${form.path} onInput=${path => change({ path })} placeholder="/" /><//>
        <${Field} label=${t('Entry point')}><${Select} value=${form.frontend_id} onChange=${frontend_id => change({ frontend_id })} options=${entries.map(item => [item.id, `${item.name} :${item.bind_port}`])} /><//>
        <${Field} label=${t('Service name')} hint=${t('Taken from the address when empty')}><${Text} value=${form.name} onInput=${name => change({ name })} placeholder=${form.hostname.split('.')[0]} /><//></div>
      <details><summary>${t('Access')}</summary><${ProtectionFields} value=${form} change=${change} /></details>
      <footer class="form-foot"><a class="button" href="#/services">${t('Cancel')}</a><${Submit}>${t('Publish')}<//></footer><//>
    <div class="stack"><${Containers} onPick=${pick} wanted=${wanted} domain=${domain} /><${Discovery} onPick=${pick} /></div></div>`;
}
/** The domain most of the published services share. */
function commonDomain() {
  const counts = {};
  store.frontends.flatMap(item => item.routing_rules).forEach(rule => { const name = (rule.rule_type === 'host' ? rule.match_value : rule.match_host || '').split('.').slice(1).join('.'); if (name.includes('.')) counts[name] = (counts[name] || 0) + 1; });
  return Object.entries(counts).sort((a, b) => b[1] - a[1])[0]?.[0] || '';
}

const USUAL = [['WireGuard', 'udp', 51820, 180], ['OpenVPN', 'udp', 1194, 180], ['DNS', 'both', 53, 5], ['Minecraft', 'tcp', 25565], ['Minecraft Bedrock', 'udp', 19132, 60]];

/** A port for programs that are not websites: one step instead of a service and an entry point. */
function OpenPort() {
  const [form, setForm] = useState({ name: '', protocol: 'udp', port: '', address: '', target_port: '', udp_timeout: 60, allow_networks: '' });
  const change = patch => setForm(value => ({ ...value, ...patch }));
  const pick = ([name, protocol, port, udp_timeout = 60]) => { change({ name: name.toLowerCase().replace(' ', '-'), protocol, port, target_port: port, udp_timeout }); document.getElementById('port-address')?.focus(); };
  const create = async () => {
    const result = await attempt(() => api('/services/port', 'POST', { ...form, target_port: form.target_port || form.port }), t('Saved. Apply the changes to put them to work.'));
    if (result) { await refresh(); location.hash = `#/services/${result.id}`; }
  };
  const packets = form.protocol !== 'tcp';
  return html`<header class="page-head"><h1>${t('Open a port')}</h1><p>${t('For programs that are not websites: VPN, DNS, games, remote desktops.')}</p></header>
    <${Form} class="stack plate narrow" onSubmit=${create}>
      <p class="examples">${USUAL.map(item => html`<button type="button" class="link" key=${item[0]} onClick=${() => pick(item)}>${item[0]}</button>`)}<a href="#/services/rdp">${t('Remote desktop (RDP)')}</a></p>
      <div class="field"><span class="field-label">${t('Protocol')}</span><${Segmented} label=${t('Protocol')} value=${form.protocol} onChange=${protocol => change({ protocol })} options=${[['udp', 'UDP'], ['tcp', 'TCP'], ['both', t('Both')]]} /></div>
      <div class="form-grid"><${Field} label=${t('Port for visitors')}><${Num} min="1" max="65535" value=${form.port} onInput=${port => change({ port })} placeholder="51820" required /><//>
        <${Field} label=${t('Name')} hint=${t('Latin letters, digits, dot, dash')}><${Text} value=${form.name} onInput=${name => change({ name })} placeholder="wireguard" required pattern="[A-Za-z0-9_.\\-]+" /><//></div>
      <div class="form-grid"><${Field} label=${t('Where the program runs')}><${Text} id="port-address" class="mono" value=${form.address} onInput=${address => change({ address })} placeholder="10.0.0.5" required /><//>
        <${Field} label=${t('Its port')} hint=${t('The same one when empty')}><${Num} min="1" max="65535" value=${form.target_port} onInput=${target_port => change({ target_port })} placeholder=${form.port || '51820'} /><//></div>
      <${Field} label=${t('Only these networks may enter')} hint=${html`${t('Everyone else is refused. Leave empty to let everyone in.')} <button type="button" class="link" onClick=${() => change({ allow_networks: LOCAL })}>${t('Local networks only')}</button>`}><${Text} class="mono" value=${form.allow_networks} onInput=${allow_networks => change({ allow_networks })} placeholder="192.168.0.0/16 203.0.113.7" /><//>
      ${packets && store.live?.engine === 'haproxy' && html`<${Note} kind=${store.live.udp ? 'info' : 'warn'}>${store.live.udp ? t('HAProxy cannot carry UDP. The manager runs nginx next to it for these ports.') : html`${t('HAProxy cannot carry UDP. Install nginx, and the manager will run it next to HAProxy for these ports.')} <a href="#/settings">${t('Open the settings')}</a>`}<//>`}
      ${packets && html`<p class="field-hint">${t('The program behind sees the address of this server instead of the visitor.')}</p>`}
      <footer class="form-foot"><a class="button" href="#/services">${t('Cancel')}</a><${Submit}>${t('Create')}<//></footer><//>`;
}

/** Computers share one port: the name entered in the Remote Desktop program picks one. */
function RemoteDesktop() {
  const entry = store.frontends.filter(item => item.rdp && item.enabled).sort((a, b) => a.bind_port - b.bind_port)[0];
  const [form, setForm] = useState({ hostname: '', address: '', target_port: 3389, port: entry?.bind_port || 3389, allow_networks: '' });
  const change = patch => setForm(value => ({ ...value, ...patch }));
  const computers = entry ? byPriority(entry.routing_rules) : [];
  const ordinary = !entry && store.frontends.find(item => item.enabled && item.mode === 'tcp' && item.bind_port === Number(form.port));
  const before = ordinary && find(store.backends, ordinary.default_backend_id);
  const create = async () => {
    const result = await attempt(() => api('/services/rdp', 'POST', { ...form, convert: Boolean(ordinary) }), t('Saved. Apply the changes to put them to work.'));
    if (result) { await refresh(); location.hash = `#/services/${result.id}`; }
  };
  return html`<header class="page-head"><h1>${t('Remote desktop')}</h1><p>${t('Any number of Windows computers behind one port. The name you enter in the Remote Desktop program decides which one opens.')}</p></header>
    <${Form} class="stack plate narrow" onSubmit=${create}>
      ${computers.length > 0 && html`<p class="muted">${t('Already behind port {port}:', { port: entry.bind_port })} ${computers.map((rule, index) => html`${index ? ', ' : ''}<a class="mono" href="#/services/${rule.backend_id}">${rule.match_value}</a>`)}</p>`}
      <${Field} label=${t('Name for connecting')} hint=${t('It has to lead to this server in DNS')}><${Text} class="mono" value=${form.hostname} onInput=${hostname => change({ hostname })} placeholder="pc.example.com" autofocus required /><//>
      <div class="form-grid"><${Field} label=${t('Address of the computer')} hint=${t('On your network')}><${Text} class="mono" value=${form.address} onInput=${address => change({ address })} placeholder="192.168.1.20" required /><//>
        <${Field} label=${t('Port of the computer')}><${Num} min="1" max="65535" value=${form.target_port} onInput=${target_port => change({ target_port })} required /><//></div>
      <${Field} label=${t('Only these networks may enter')} hint=${html`${t('Passwords of open remote desktops are guessed day and night, so it is wise to name your networks.')} <button type="button" class="link" onClick=${() => change({ allow_networks: LOCAL })}>${t('Local networks only')}</button>`}><${Text} class="mono" value=${form.allow_networks} onInput=${allow_networks => change({ allow_networks })} placeholder="192.168.0.0/16 203.0.113.7" /><//>
      ${!entry && html`<${Field} label=${t('Port for visitors')} hint=${t('Another one than 3389 is added to the name when connecting: pc.example.com:3390')}><${Num} min="1" max="65535" value=${form.port} onInput=${port => change({ port })} required /><//>`}
      ${ordinary && html`<${Note}>${t('Port {port} is already in use by {name}. It will start to choose by name.', { port: ordinary.bind_port, name: ordinary.name })} ${before && t('Whoever connects without a name gets to {name} as before.', { name: titleOf(before) })}<//>`}
      <p class="field-hint">${t('The connection is passed on without decrypting: signing in (NLA), the certificate and the password stay between the visitor and the computer.')}</p>
      <footer class="form-foot"><a class="button" href="#/services">${t('Cancel')}</a><${Submit}>${t('Add')}<//></footer><//>`;
}

function CreateManually() {
  const [form, setForm] = useState(newBackend);
  const create = async () => { const result = await attempt(() => api('/backends', 'POST', payload(form)), t('Saved. Apply the changes to put them to work.')); if (result) { await refresh(); location.hash = `#/services/${result.id}`; } };
  return html`<header class="page-head"><h1>${t('New service')}</h1></header><${Form} class="plate" onSubmit=${create}>
    <${BackendForm} value=${form} change=${patch => setForm(value => ({ ...value, ...patch }))} /><footer class="form-foot"><a class="button" href="#/services">${t('Cancel')}</a><${Submit}>${t('Create')}<//></footer><//>`;
}

export function Services({ target, query }) {
  const { data: availability } = useLoad(() => api('/metrics/availability?days=30'), []);
  const portal = useLoad(() => api('/portal'), []);
  store.portal = portal.data;
  const back = html`<a class="back" href="#/services">${t('All services')}</a>`;
  if (target === 'new') return html`${back}<${Publish} wanted=${query?.get('container')} />`;
  if (target === 'port') return html`${back}<${OpenPort} />`;
  if (target === 'rdp') return html`${back}<${RemoteDesktop} />`;
  if (target === 'manual') return html`${back}<${CreateManually} />`;
  const selected = target && find(store.backends, target);
  if (selected) return html`${back}<${Detail} key=${selected.id} backend=${selected} availability=${availability?.[selected.name]} />`;
  return html`<${Fleet} availability=${availability} />`;
}

function Fleet({ availability }) {
  const [filter, setFilter] = useState('');
  const rank = { down: 0, failing: 0, partial: 1, slow: 1, maintenance: 2 };
  const list = store.backends.filter(backend => `${backend.name} ${backend.title} ${addressesOf(backend).map(item => item.rule && ruleLabel(item.rule)).join(' ')} ${backend.servers.map(server => server.address).join(' ')}`.toLowerCase().includes(filter.toLowerCase()))
    .sort((a, b) => (rank[serviceState(a)] ?? 3) - (rank[serviceState(b)] ?? 3) || titleOf(a).localeCompare(titleOf(b)));
  return html`<header class="page-head"><h1>${t('Services')}</h1><div class="actions">${store.backends.length > 6 && html`<${Text} type="search" aria-label=${t('Find a service')} placeholder=${t('Find a service')} value=${filter} onInput=${setFilter} />`}
      <a class="button" href="#/services/port">${t('Open a port')}</a><a class="button" href="#/services/manual">${t('Create without an address')}</a><a class="button primary" href="#/services/new"><${Icon} name="plus" />${t('Publish a service')}</a></div></header>
    <${Unpublished} />
    ${!store.backends.length ? html`<${Empty} title=${t('No services yet')}><p>${t('Publish the first one: you need its address on your network and a host name.')}</p><//>` : html`<ul class="fleet">
    ${list.map(backend => { const stats = store.live?.proxies[backend.name]?.backend; const state = serviceState(backend); const list = addressesOf(backend).map(item => (item.rule ? ruleLabel(item.rule) : t('everything else'))); return html`<li key=${backend.id} style=${lineStyle(backend)} class=${state}><a href="#/services/${backend.id}">
      <span class="fleet-name"><b>${titleOf(backend)}</b></span><span class="fleet-where">${list[0] || t('no address')}${list.length > 1 ? ` +${list.length - 1}` : ''}<small>${backend.servers.map(whereIs).slice(0, 2).join(', ')}</small></span>
      <span class="fleet-state ${stateTone(state)}">${stateName(state)}</span><span class="num">${stats ? `${number(backend.mode === 'http' ? stats.rps : stats.cps)}${t('/s')}` : '–'}</span><span class="num">${stats && backend.mode === 'http' ? milliseconds(stats.latency) : '–'}</span>
      ${availability?.[backend.name] ? html`<${AvailabilityBars} days=${availability[backend.name]} />` : html`<span class="muted">${t('no data')}</span>`}</a></li>`; })}</ul>`}`;
}
