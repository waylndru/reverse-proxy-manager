import { html, useState, useEffect, Lamp, Icon, Button, Action, Field, Text, Num, Area, Select, Switch, Segmented, Note, Empty, useLoad, confirmAction, Dialog } from '../ui.js';
import { t, tn, store, api, attempt, refresh, find, number, speed, milliseconds, duration, serviceState, lampOf, stateName, addressesOf, ruleLabel, toast } from '../core.js';
import { AvailabilityBars } from '../charts.js';
import { History } from './overview.js';

const PROTECTION = {
  forward_headers: true, security_headers: false, compression: false, maintenance: false, maintenance_message: '',
  rate_limit: 0, allow_networks: '', auth_users: [],
};
export const newBackend = () => ({
  name: '', mode: 'http', balance: 'roundrobin', health_check: true, health_check_interval: '5s', health_check_uri: '/',
  ssl_to_backend: false, ssl_verify: true, ssl_server_name: '', sticky_sessions: false, enabled: true, extra_config: '',
  ...PROTECTION, servers: [{ name: 'main', address: '', port: 80, weight: 100, max_connections: 0, check: true, ssl: false, enabled: true }],
});
const LOCAL = '10.0.0.0/8 172.16.0.0/12 192.168.0.0/16';

function ProtectionFields({ value, change, http = true }) {
  const users = value.auth_users;
  const setUser = (index, patch) => change({ auth_users: users.map((user, position) => (position === index ? { ...user, ...patch } : user)) });
  return html`<div class="stack">
    <${Field} label=${t('Only these networks may enter')} hint=${html`${t('Everyone else gets error 403. Leave empty to let everyone in.')} <button type="button" class="link" onClick=${() => change({ allow_networks: LOCAL })}>${t('Local networks only')}</button>`}>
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
export function BackendForm({ value, change }) {
  const setServer = (index, patch) => change({ servers: value.servers.map((server, position) => (position === index ? { ...server, ...patch } : server)) });
  const http = value.mode === 'http';
  const tls = value.ssl_to_backend || value.servers.some(server => server.ssl);
  return html`<div class="stack">
    <div class="form-grid"><${Field} label=${t('Name')} hint=${t('Latin letters, digits, dot, dash')}><${Text} value=${value.name} onInput=${name => change({ name })} required pattern="[A-Za-z0-9_.\\-]+" /><//>
      <${Field} label=${t('Kind')}><${Select} value=${value.mode} onChange=${mode => change({ mode })} options=${[['http', t('Website or API (HTTP)')], ['tcp', t('Any other protocol (TCP)')]]} /><//></div>
    <fieldset><legend>${t('Servers')}</legend>
      ${value.servers.map((server, index) => html`<div class="server-row" key=${index}>
        <${Field} label=${t('Name')}><${Text} value=${server.name} onInput=${name => setServer(index, { name })} required /><//>
        <${Field} label=${t('Address')}><${Text} class="mono" value=${server.address} onInput=${address => setServer(index, { address })} placeholder="10.0.0.5" required /><//>
        <${Field} label=${t('Port')}><${Num} min="1" max="65535" value=${server.port} onInput=${port => setServer(index, { port })} required /><//>
        <${Field} label=${t('Weight')}><${Num} min="0" max="256" value=${server.weight} onInput=${weight => setServer(index, { weight })} required /><//>
        <${Field} label=${t('Connection limit')}><${Num} min="0" value=${server.max_connections} onInput=${max_connections => setServer(index, { max_connections })} required /><//>
        <div class="server-flags"><${Switch} checked=${server.enabled} onChange=${enabled => setServer(index, { enabled })} label=${t('In use')} />
          <${Switch} checked=${server.check} onChange=${check => setServer(index, { check })} label=${t('Checked')} />
          <button type="button" class="icon-button" aria-label=${t('Remove server {name}', { name: server.name })} onClick=${() => change({ servers: value.servers.filter((_, position) => position !== index) })}><${Icon} name="trash" /></button></div></div>`)}
      <${Button} icon="plus" onClick=${() => change({ servers: [...value.servers, { ...newBackend().servers[0], name: `server${value.servers.length + 1}`, port: value.servers.at(-1)?.port || 80 }] })}>${t('Add a server')}<//></fieldset>
    ${value.servers.length > 1 && html`<div class="form-grid"><${Field} label=${t('How to share the load')}><${Select} value=${value.balance} onChange=${balance => change({ balance })} options=${[
        ['roundrobin', t('In turn')], ['leastconn', t('To the least busy')], ['source', t('By visitor address')], ['uri', t('By page address')], ['first', t('Fill the first one, then the next')], ['random', t('Randomly')]]} /><//>
      ${http && html`<${Switch} checked=${value.sticky_sessions} onChange=${sticky_sessions => change({ sticky_sessions })} label=${t('Keep a visitor on one server')} />`}</div>`}
    <div class="form-grid">${http && html`<${Switch} checked=${value.health_check} onChange=${health_check => change({ health_check })} label=${t('Check with an HTTP request')} hint=${t('Otherwise only the connection is checked')} />
      ${value.health_check && html`<${Field} label=${t('Page to request')}><${Text} class="mono" value=${value.health_check_uri} onInput=${health_check_uri => change({ health_check_uri })} /><//>`}`}
      <${Field} label=${t('Check every')}><${Text} class="mono" value=${value.health_check_interval} onInput=${health_check_interval => change({ health_check_interval })} /><//></div>
    <div class="form-grid"><${Switch} checked=${value.ssl_to_backend} onChange=${ssl_to_backend => change({ ssl_to_backend })} label=${t('The servers expect HTTPS')} />
      ${tls && html`<${Switch} checked=${value.ssl_verify} onChange=${ssl_verify => change({ ssl_verify })} label=${t('Verify their certificate')} hint=${t('Turn off for self-signed certificates')} />
        ${value.ssl_verify && html`<${Field} label=${t('Name in the certificate')} hint=${t('Required when servers are IP addresses')}><${Text} class="mono" value=${value.ssl_server_name} onInput=${ssl_server_name => change({ ssl_server_name })} placeholder="app.example.com" /><//>`}`}</div>
    <${Field} wide label=${t('Extra HAProxy directives')} hint=${t('Added to this backend section as they are')}><${Area} class="mono" rows="4" value=${value.extra_config} onInput=${extra_config => change({ extra_config })} /><//>
    <${Switch} checked=${value.enabled} onChange=${enabled => change({ enabled })} label=${t('Service is switched on')} /></div>`;
}

const editable = backend => {
  const { id, created_at, ...rest } = backend;
  return { ...rest, auth_users: backend.auth_users.map(user => ({ ...user, saved: true })), servers: backend.servers.map(({ id: _id, backend_id, ...server }) => server) };
};
const payload = value => cleanProtection(value);

function Addresses({ backend }) {
  const entries = store.frontends.filter(frontend => (frontend.mode === 'http') === (backend.mode === 'http'));
  const [form, setForm] = useState({ frontend_id: (entries.find(item => item.ssl_enabled) || entries[0])?.id, host: '', path: '' });
  const list = addressesOf(backend);
  const add = async () => {
    const path = form.path.trim() && form.path.trim() !== '/' ? form.path.trim() : '';
    const host = form.host.trim().toLowerCase();
    const rule = backend.mode === 'tcp' ? { rule_type: 'sni', match_value: host } : path ? { rule_type: 'path_prefix', match_value: path, match_host: host } : { rule_type: 'host', match_value: host };
    if (await attempt(() => api('/routes', 'POST', { frontend_id: Number(form.frontend_id), backend_id: backend.id, ...rule }), t('Address added'))) { setForm({ ...form, host: '', path: '' }); await refresh(); }
  };
  const remove = async rule => { if (await attempt(() => api(`/routes/${rule.id}`, 'DELETE'), t('Address removed'))) await refresh(); };
  return html`<section><h2>${t('Addresses')}</h2>
    ${list.length ? html`<ul class="address-list">${list.map(({ frontend, rule }) => { const scheme = frontend.mode === 'tcp' ? 'tcp' : frontend.ssl_enabled ? 'https' : 'http'; const url = rule && rule.rule_type === 'host' ? `${scheme}://${rule.match_value}` : ''; return html`<li key=${rule?.id || `d${frontend.id}`}>
        ${url && scheme !== 'tcp' ? html`<a href=${url} target="_blank" rel="noopener noreferrer">${ruleLabel(rule)} <${Icon} name="external" /></a>` : html`<b>${rule ? ruleLabel(rule) : t('everything else')}</b>`}
        <a class="muted" href="#/entries/${frontend.id}">${frontend.name} :${frontend.bind_port}</a>
        ${rule ? html`<button type="button" class="icon-button" aria-label=${t('Remove address {name}', { name: ruleLabel(rule) })} onClick=${() => remove(rule)}><${Icon} name="close" /></button>` : html`<span></span>`}</li>`; })}</ul>` : html`<p class="muted">${t('Nothing leads to this service yet.')}</p>`}
    ${entries.length > 0 && html`<form class="address-form" onSubmit=${event => { event.preventDefault(); add(); }}>
      <${Text} class="mono" aria-label=${t('Host name')} placeholder="app.example.com" value=${form.host} onInput=${host => setForm({ ...form, host })} required />
      ${backend.mode === 'http' && html`<${Text} class="mono" aria-label=${t('Path')} placeholder=${t('/path, if needed')} value=${form.path} onInput=${path => setForm({ ...form, path })} />`}
      <${Select} aria-label=${t('Entry point')} value=${form.frontend_id} onChange=${frontend_id => setForm({ ...form, frontend_id })} options=${entries.map(item => [item.id, `${item.name} :${item.bind_port}`])} />
      <button class="button" type="submit">${t('Add address')}</button></form>`}</section>`;
}

function Servers({ backend }) {
  const states = store.live?.proxies[backend.name]?.servers || {};
  const setState = async (server, state) => { await attempt(() => api('/runtime/server', 'POST', { backend: backend.name, server, state })); };
  return html`<section><h2>${t('Servers')}</h2><table class="table"><thead><tr><th></th><th>${t('Address')}</th><th class="num">${t('Requests')}</th><th class="num">${t('Response')}</th><th>${t('Check')}</th><th></th></tr></thead><tbody>
    ${backend.servers.map(server => { const state = states[server.name]; const mode = !state ? '' : state.status.startsWith('MAINT') ? 'maint' : state.status.startsWith('DRAIN') ? 'drain' : 'ready'; return html`<tr key=${server.id}>
      <td><${Lamp} state=${mode === 'maint' || mode === 'drain' ? 'warn' : state?.up === false ? 'bad' : state?.up ? 'ok' : 'idle'} /></td>
      <td><b>${server.name}</b><span class="mono cell-sub">${server.address}:${server.port}</span></td>
      <td class="num">${state ? `${number(backend.mode === 'http' ? state.rps : state.cps)}${t('/s')}` : '–'}</td><td class="num">${state ? milliseconds(state.latency) : '–'}</td>
      <td>${!server.enabled ? t('Switched off') : !state ? t('Not applied yet') : mode === 'maint' ? t('Stopped by hand') : mode === 'drain' ? t('Finishing old visitors') : html`<span title=${state.check}>${CHECKS[state.check_code] ? t(CHECKS[state.check_code]) : state.check || t('Not checked')}</span><span class="cell-sub">${t('for {time}', { time: duration(state.since) })}</span>`}</td>
      <td class="actions">${state && (mode === 'ready' ? html`<${Action} onClick=${() => setState(server.name, 'drain')} title=${t('No new visitors, current ones finish')}>${t('Drain')}<//><${Action} onClick=${() => setState(server.name, 'maint')}>${t('Stop')}<//>`
        : html`<${Action} onClick=${() => setState(server.name, 'ready')}>${t('Return to work')}<//>`)}</td></tr>`; })}</tbody></table>
    <p class="field-hint">${t('Draining and stopping act at once and last until HAProxy is reloaded.')}</p></section>`;
}

function Detail({ backend, availability }) {
  const [tab, setTab] = useState('state');
  const [form, setForm] = useState(() => editable(backend));
  const [touched, setTouched] = useState(false);
  useEffect(() => { if (!touched) setForm(editable(backend)); }, [backend]);
  const change = patch => { setTouched(true); setForm(value => ({ ...value, ...patch })); };
  const save = async values => {
    const result = await attempt(() => api(`/backends/${backend.id}`, 'PUT', payload(values)), t('Saved. Apply the changes to put them to work.'));
    if (result) { setTouched(false); setForm(editable(result)); await refresh(); }
  };
  const quick = patch => save({ ...editable(backend), ...patch });
  const clone = async () => { const copy = await attempt(() => api(`/backends/${backend.id}/clone`, 'POST'), t('Copy created, it is switched off')); if (copy) { await refresh(); location.hash = `#/services/${copy.id}`; } };
  const remove = async () => {
    const addresses = addressesOf(backend);
    if (addresses.some(item => !item.rule)) { toast(t('An entry point sends everything else here. Change that first.'), 'bad'); return; }
    if (!await confirmAction({ title: t('Delete {name}?', { name: backend.name }), text: addresses.length ? tn('Its {n} address will be deleted too. HAProxy keeps serving it until you apply the changes.|Its {n} addresses will be deleted too. HAProxy keeps serving it until you apply the changes.', addresses.length) : t('HAProxy keeps serving it until you apply the changes.'), action: t('Delete') })) return;
    if (await attempt(async () => { for (const { rule } of addresses) await api(`/routes/${rule.id}`, 'DELETE'); await api(`/backends/${backend.id}`, 'DELETE'); }, t('Deleted'))) location.hash = '#/services';
    await refresh();
  };
  const state = serviceState(backend);
  const stats = store.live?.proxies[backend.name]?.backend;
  const guards = [backend.allow_networks && t('by network'), backend.auth_users.length && t('by password'), backend.rate_limit && t('by request rate')].filter(Boolean);
  return html`<article class="detail"><header class="detail-head"><div><h1><${Lamp} state=${lampOf[state]} />${backend.name}</h1>
      <p class="muted">${stateName(state)}${guards.length ? `. ${t('Protected {how}', { how: guards.join(', ') })}` : ''}</p></div>
      <div class="actions">${backend.mode === 'http' && html`<${Action} onClick=${() => quick({ maintenance: !backend.maintenance })}>${backend.maintenance ? t('Open for visitors') : t('Close for maintenance')}<//>`}
        <${Action} onClick=${clone}>${t('Copy')}<//><${Action} kind="danger" onClick=${remove}>${t('Delete')}<//></div></header>
    <${Segmented} label=${t('Section')} value=${tab} onChange=${setTab} options=${[['state', t('State')], ['settings', t('Settings')], ['protection', t('Protection')]]} />
    ${tab === 'state' ? html`<div class="stack">
      ${stats && html`<dl class="facts"><div><dt>${t('Now')}</dt><dd>${number(backend.mode === 'http' ? stats.rps : stats.cps)}${t('/s')}</dd></div><div><dt>${t('To visitors')}</dt><dd>${speed(stats.out)}</dd></div><div><dt>${t('Response')}</dt><dd>${milliseconds(stats.latency)}</dd></div><div><dt>${t('Connections')}</dt><dd>${number(stats.sessions)}</dd></div></dl>`}
      <${Addresses} backend=${backend} /><${Servers} backend=${backend} />
      ${availability && html`<section><h2>${t('Availability, 30 days')}</h2><${AvailabilityBars} days=${availability} /></section>`}
      <${History} proxy=${backend.name} />
      ${backend.mode === 'http' && html`<p><a href="#/requests?backend=${encodeURIComponent(backend.name)}">${t('Requests to this service')}</a></p>`}</div>`
    : html`<form onSubmit=${async event => { event.preventDefault(); await save(form); }}>
      ${tab === 'settings' ? html`<${BackendForm} value=${form} change=${change} />` : html`<${ProtectionFields} value=${form} change=${change} http=${backend.mode === 'http'} />
        ${backend.mode === 'http' && html`<div class="stack apart"><${Switch} checked=${form.maintenance} onChange=${maintenance => change({ maintenance })} label=${t('Closed for maintenance')} />
          <${Field} wide label=${t('What visitors read meanwhile')}><${Area} rows="2" maxlength="300" value=${form.maintenance_message} onInput=${maintenance_message => change({ maintenance_message })} placeholder="Maintenance in progress. Please come back in a few minutes." /><//></div>`}`}
      <footer class="form-foot">${touched && html`<${Button} onClick=${() => { setTouched(false); setForm(editable(backend)); }}>${t('Reset')}<//>`}<button class="button primary" type="submit" disabled=${!touched}>${t('Save')}</button></footer></form>`}</article>`;
}

function Publish() {
  const entries = store.frontends.filter(item => item.mode === 'http' && item.enabled);
  const preferred = entries.find(item => item.ssl_enabled) || entries[0];
  const [form, setForm] = useState({ target: '', hostname: '', path: '', name: '', frontend_id: preferred?.id, ...PROTECTION, ssl_verify: false, health_check: true });
  const [probe, setProbe] = useState(null);
  const change = patch => setForm(value => ({ ...value, ...patch }));
  const check = async () => {
    if (!form.target.trim()) return;
    setProbe('busy');
    try {
      const result = await api('/services/probe', 'POST', { target: form.target });
      setProbe(result);
      if (result.status && !/^https?:/.test(form.target)) change({ target: `${result.scheme}://${form.target.trim()}` });
    } catch (error) { setProbe({ error: error.message }); }
  };
  const publish = async () => {
    const result = await attempt(() => api('/services/publish', 'POST', { ...cleanProtection(form), frontend_id: Number(form.frontend_id) }), t('Saved. Apply the changes to put them to work.'));
    if (!result) return;
    if (!result.certificate_covered) toast(t('No certificate covers {host} yet', { host: form.hostname }), 'bad');
    await refresh();
    location.hash = `#/services/${result.id}`;
  };
  if (!entries.length) return html`<${Empty} title=${t('There is no entry point for websites yet')}><p>${t('An entry point is the port visitors connect to, usually 80 and 443.')}</p><a class="button primary" href="#/entries/new">${t('Create an entry point')}</a><//>`;
  return html`<article class="detail"><header class="detail-head"><div><h1>${t('Publish a service')}</h1><p class="muted">${t('Give an application on your network a public address.')}</p></div></header>
    <form class="stack" onSubmit=${async event => { event.preventDefault(); await publish(); }}>
      <${Field} label=${t('Where the application runs')} hint=${probe && probe !== 'busy' && !probe.error ? html`<span class="ok-text">${t('Answers over {scheme} with code {status} in {time}', { scheme: probe.scheme.toUpperCase(), status: probe.status, time: milliseconds(probe.ms) })}</span>` : probe === 'busy' ? t('Checking…') : ''}
        error=${probe?.error && t('No answer: {error}. You can still publish it.', { error: probe.error })}>
        <${Text} class="mono" value=${form.target} onInput=${target => { change({ target }); setProbe(null); }} onBlur=${check} placeholder="10.0.0.5:8080" required /><//>
      <div class="form-grid"><${Field} label=${t('Public address')}><${Text} class="mono" value=${form.hostname} onInput=${hostname => change({ hostname })} placeholder="app.example.com" required /><//>
        <${Field} label=${t('Path')} hint=${t('Only if the site shares the address with others')}><${Text} class="mono" value=${form.path} onInput=${path => change({ path })} placeholder="/" /><//>
        <${Field} label=${t('Entry point')}><${Select} value=${form.frontend_id} onChange=${frontend_id => change({ frontend_id })} options=${entries.map(item => [item.id, `${item.name} :${item.bind_port}`])} /><//>
        <${Field} label=${t('Service name')} hint=${t('Taken from the address when empty')}><${Text} value=${form.name} onInput=${name => change({ name })} placeholder=${form.hostname.split('.')[0]} /><//></div>
      <details><summary>${t('Protection')}</summary><${ProtectionFields} value=${form} change=${change} /></details>
      <footer class="form-foot"><a class="button" href="#/services">${t('Cancel')}</a><button class="button primary" type="submit">${t('Publish')}</button></footer></form></article>`;
}

function CreateManually() {
  const [form, setForm] = useState(newBackend);
  const create = async () => { const result = await attempt(() => api('/backends', 'POST', payload(form)), t('Saved. Apply the changes to put them to work.')); if (result) { await refresh(); location.hash = `#/services/${result.id}`; } };
  return html`<article class="detail"><header class="detail-head"><h1>${t('New service')}</h1></header><form onSubmit=${async event => { event.preventDefault(); await create(); }}>
    <${BackendForm} value=${form} change=${patch => setForm(value => ({ ...value, ...patch }))} /><footer class="form-foot"><a class="button" href="#/services">${t('Cancel')}</a><button class="button primary" type="submit">${t('Create')}</button></footer></form></article>`;
}

export function Services({ target }) {
  const { data: availability } = useLoad(() => api('/metrics/availability?days=30'), []);
  const [filter, setFilter] = useState('');
  const rank = { down: 0, partial: 1, maintenance: 2 };
  const list = store.backends.filter(backend => `${backend.name} ${addressesOf(backend).map(item => item.rule && ruleLabel(item.rule)).join(' ')}`.toLowerCase().includes(filter.toLowerCase()))
    .sort((a, b) => (rank[serviceState(a)] ?? 3) - (rank[serviceState(b)] ?? 3) || a.name.localeCompare(b.name));
  const selected = target && !['new', 'manual'].includes(target) ? find(store.backends, target) : null;
  return html`<div class="split ${target ? 'has-target' : ''}"><aside><div class="aside-head"><a class="button primary" href="#/services/new"><${Icon} name="plus" />${t('Publish a service')}</a></div>
      ${store.backends.length > 6 && html`<${Text} type="search" aria-label=${t('Find a service')} placeholder=${t('Find a service')} value=${filter} onInput=${setFilter} />`}
      <ul class="picker">${list.map(backend => { const stats = store.live?.proxies[backend.name]?.backend; const state = serviceState(backend); const first = addressesOf(backend)[0]; return html`<li key=${backend.id}><a href="#/services/${backend.id}" aria-current=${selected?.id === backend.id ? 'true' : undefined}>
        <${Lamp} state=${lampOf[state]} label=${stateName(state)} /><span><b>${backend.name}</b><small>${first?.rule ? ruleLabel(first.rule) : first ? `:${first.frontend.bind_port}` : t('no address')}</small></span>
        <em>${state === 'down' ? t('down') : stats && (stats.rps || stats.cps) ? `${number(stats.rps || stats.cps)}${t('/s')}` : ''}</em></a></li>`; })}</ul>
      <a class="muted" href="#/services/manual">${t('Create without an address')}</a></aside>
    <div class="split-main"><a class="back" href="#/services">${t('All services')}</a>${target === 'new' ? html`<${Publish} />` : target === 'manual' ? html`<${CreateManually} />` : selected ? html`<${Detail} key=${selected.id} backend=${selected} availability=${availability?.[selected.name]} />`
      : html`<${Fleet} availability=${availability} />`}</div></div>`;
}

function Fleet({ availability }) {
  if (!store.backends.length) return html`<${Empty} title=${t('No services yet')}><p>${t('Publish the first one: you need its address on your network and a host name.')}</p><//>`;
  return html`<article class="detail"><header class="detail-head"><h1>${t('Services')}</h1></header><table class="table"><thead><tr><th></th><th>${t('Service')}</th><th class="num">${t('Now')}</th><th class="num">${t('Response')}</th><th>${t('Availability, 30 days')}</th></tr></thead><tbody>
    ${store.backends.map(backend => { const stats = store.live?.proxies[backend.name]?.backend; const state = serviceState(backend); return html`<tr key=${backend.id}><td><${Lamp} state=${lampOf[state]} label=${stateName(state)} /></td>
      <td><a href="#/services/${backend.id}"><b>${backend.name}</b></a><span class="cell-sub">${addressesOf(backend).map(item => (item.rule ? ruleLabel(item.rule) : `:${item.frontend.bind_port}`)).slice(0, 3).join(', ')}</span></td>
      <td class="num">${stats ? `${number(backend.mode === 'http' ? stats.rps : stats.cps)}${t('/s')}` : '–'}</td><td class="num">${stats && backend.mode === 'http' ? milliseconds(stats.latency) : '–'}</td>
      <td>${availability?.[backend.name] ? html`<${AvailabilityBars} days=${availability[backend.name]} />` : html`<span class="muted">${t('no data')}</span>`}</td></tr>`; })}</tbody></table></article>`;
}
