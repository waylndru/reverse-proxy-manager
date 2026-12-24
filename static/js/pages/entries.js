import { html, useState, useEffect, Lamp, Icon, Button, Action, Field, Text, Num, Area, Select, Switch, Empty, Note, Dialog, confirmAction } from '../ui.js';
import { t, tn, store, api, attempt, refresh, find, number, speed, byPriority, lineStyle, titleOf } from '../core.js';
import { History } from './overview.js';
import { kindOf } from '../map.js';

const blank = () => ({
  name: '', bind_address: '*', bind_port: 443, mode: 'http', ssl_enabled: true, ssl_cert_id: null, ssl_crt_list: false, ssl_certificate_set_id: null,
  ssl_certificate_ids: [], ssl_default_certificate_id: null, ssl_strict_sni: false, http_to_https: false, http3: true, rdp: false, default_backend_id: null, maxconn: 10000, enabled: true, extra_config: '', extra_nginx: '', extra_caddy: '', routing_rules: [],
});
const editable = ({ id, created_at, ...rest }) => ({ ...rest, routing_rules: byPriority(rest.routing_rules).map(({ id: _id, frontend_id, priority, ...rule }) => rule) });
const payload = value => ({
  ...value, ssl_cert_id: value.ssl_crt_list ? null : value.ssl_cert_id,
  // The answer lists the members of a set; only its number goes back.
  ...(value.ssl_certificate_set_id ? { ssl_certificate_ids: [], ssl_default_certificate_id: null } : {}), default_backend_id: value.default_backend_id ? Number(value.default_backend_id) : null,
  routing_rules: value.routing_rules.map((rule, index) => ({ ...rule, backend_id: Number(rule.backend_id), match_host: rule.rule_type.startsWith('path') ? rule.match_host || '' : '', priority: index * 10 })),
});

function Rules({ value, change }) {
  const [dragged, setDragged] = useState(null);
  const rules = value.routing_rules;
  const services = store.backends.filter(backend => backend.mode === value.mode).map(backend => [backend.id, titleOf(backend)]);
  const set = (index, patch) => change({ routing_rules: rules.map((rule, position) => (position === index ? { ...rule, ...patch } : rule)) });
  const move = (from, to) => { if (to < 0 || to >= rules.length) return; const next = [...rules]; next.splice(to, 0, ...next.splice(from, 1)); change({ routing_rules: next }); };
  const target = html`<${Field} label=${rules.length ? t('Everything else goes to') : value.mode === 'udp' ? t('All packets go to') : t('All visitors go to')}><${Select} value=${value.default_backend_id} onChange=${default_backend_id => change({ default_backend_id: default_backend_id || null })} options=${[['', value.mode === 'http' ? t('nowhere (error 503)') : t('nowhere')], ...services]} /><//>`;
  if (value.mode === 'udp') return html`<fieldset><legend>${t('Where to send packets')}</legend><p class="field-hint">${t('UDP packets carry no host name, so one port leads to one service.')}</p>${target}
    ${!services.length && html`<p class="muted">${t('There are no suitable services yet.')} <a href="#/services/port">${t('Open a port')}</a></p>`}</fieldset>`;
  const kinds = value.mode === 'tcp' ? [['sni', value.rdp ? t('Name') : t('Host name (SNI)')]] : [['host', t('Host name')], ['path_prefix', t('Path begins with')], ['path', t('Exact path')]];
  return html`<fieldset><legend>${t('Where to send visitors')}</legend><p class="field-hint">${value.rdp ? t('The name is the one entered in the Remote Desktop program. Whoever connects by IP address gives no name and gets the last line.') : t('Rules are read from top to bottom, the first match wins.')}</p>
    <ol class="rules">${rules.map((rule, index) => html`<li key=${index} class=${dragged === index ? 'dragged' : ''} style=${lineStyle(find(store.backends, rule.backend_id))} onDragOver=${event => { if (dragged != null) { event.preventDefault(); if (dragged !== index) { move(dragged, index); setDragged(index); } } }}>
      <span class="grip" draggable="true" onDragStart=${event => { event.dataTransfer.effectAllowed = 'move'; setDragged(index); }} onDragEnd=${() => setDragged(null)} aria-hidden="true">⠿</span>
      <${Select} aria-label=${t('Kind of rule')} value=${rule.rule_type} onChange=${rule_type => set(index, { rule_type })} options=${kinds} />
      <span class="rule-value">${rule.rule_type.startsWith('path') && html`<${Text} class="mono" aria-label=${t('Host name')} placeholder=${t('any host')} value=${rule.match_host} onInput=${match_host => set(index, { match_host })} />`}
        <${Text} class="mono" aria-label=${t('Value')} value=${rule.match_value} onInput=${match_value => set(index, { match_value })} placeholder=${rule.rule_type.startsWith('path') ? '/api' : value.rdp ? 'pc.example.com' : 'app.example.com'} required /></span>
      <i class="rule-line"></i><${Select} aria-label=${t('Service')} value=${rule.backend_id} onChange=${backend_id => set(index, { backend_id })} options=${services} />
      <span class="rule-buttons"><button type="button" class="icon-button" aria-label=${t('Move up')} disabled=${!index} onClick=${() => move(index, index - 1)}><${Icon} name="up" /></button>
      <button type="button" class="icon-button" aria-label=${t('Move down')} disabled=${index === rules.length - 1} onClick=${() => move(index, index + 1)}><${Icon} name="down" /></button>
      <button type="button" class="icon-button" aria-label=${t('Remove')} onClick=${() => change({ routing_rules: rules.filter((_, position) => position !== index) })}><${Icon} name="trash" /></button></span></li>`)}</ol>
    ${services.length ? html`<${Button} icon="plus" onClick=${() => change({ routing_rules: [...rules, { rule_type: kinds[0][0], match_value: '', match_host: '', backend_id: services[0][0] }] })}>${t('Add a rule')}<//>` : html`<p class="muted">${t('There are no suitable services yet.')}</p>`}
    ${value.rdp && html`<p class="muted"><a href="#/services/rdp">${t('Add a computer in one step')}</a></p>`}
    ${target}</fieldset>`;
}

function CertificateChoice({ value, change }) {
  const current = value.ssl_crt_list ? (value.ssl_certificate_set_id ? `s${value.ssl_certificate_set_id}` : 'inline') : value.ssl_cert_id ? `c${value.ssl_cert_id}` : '';
  const options = [['', t('Choose a certificate')], ...store.certificateSets.map(item => [`s${item.id}`, t('Set: {name}', { name: item.name })]), ...store.certificates.map(item => [`c${item.id}`, [item.domain, ...item.san_domains.split(',').filter(Boolean)].slice(0, 3).join(', ')])];
  if (current === 'inline') options.push(['inline', tn('{n} certificate|{n} certificates', value.ssl_certificate_ids.length)]);
  const choose = key => {
    if (key === 'inline') return;
    const id = Number(key.slice(1)) || null;
    change(key.startsWith('s') ? { ssl_crt_list: true, ssl_certificate_set_id: id, ssl_certificate_ids: [], ssl_default_certificate_id: null, ssl_cert_id: null } : { ssl_crt_list: false, ssl_certificate_set_id: null, ssl_certificate_ids: [], ssl_default_certificate_id: null, ssl_cert_id: id });
  };
  return html`<${Field} label=${t('Certificate')} hint=${html`<a href="#/certificates">${t('Issue or upload a certificate')}</a>`}><${Select} value=${current} onChange=${choose} options=${options} required /><//>
    ${value.ssl_crt_list && html`<${Switch} checked=${value.ssl_strict_sni} onChange=${ssl_strict_sni => change({ ssl_strict_sni })} label=${t('Refuse unknown host names')} hint=${t('Otherwise they get the default certificate')} />`}`;
}

function EntryForm({ value, change, fresh }) {
  const [tlsChosen, setTlsChosen] = useState(false);
  // Port 80 is for plain HTTP, unless somebody decides otherwise.
  const setPort = bind_port => change({ bind_port, ...(fresh && !tlsChosen && value.mode === 'http' ? { ssl_enabled: bind_port !== 80 } : {}) });
  const udp = value.mode === 'udp';
  const setKind = kind => {
    const mode = kind === 'rdp' ? 'tcp' : kind;
    // Rules by name mean the same for RDP and TCP, so they stay.
    change({ mode, rdp: kind === 'rdp', http_to_https: false, ...(kind === 'udp' || kind === 'rdp' ? { ssl_enabled: false } : {}), ...(mode === value.mode ? {} : { routing_rules: [], default_backend_id: null }) });
  };
  const own = store.live?.engine === 'haproxy' ? udp && 'nginx' : store.live?.engine;
  return html`<div class="stack"><div class="form-grid">
      <${Field} label=${t('Name')}><${Text} value=${value.name} onInput=${name => change({ name })} required pattern="[A-Za-z0-9_.\\-]+" /><//>
      <${Field} label=${t('Port')}><${Num} min="1" max="65535" value=${value.bind_port} onInput=${setPort} required /><//>
      <${Field} label=${t('Listen on address')} hint=${t('* means every address of the server')}><${Text} class="mono" value=${value.bind_address} onInput=${bind_address => change({ bind_address })} required /><//>
      <${Field} label=${t('Kind')}><${Select} value=${value.rdp ? 'rdp' : value.mode} onChange=${setKind} options=${[['http', t('Websites (HTTP)')], ['rdp', t('Remote desktops (RDP)')], ['tcp', t('Any other protocol (TCP)')], ['udp', t('Packets without connections (UDP)')]]} /><//></div>
    ${udp ? html`${store.live?.engine === 'haproxy' && html`<${Note} kind=${store.live.udp ? 'info' : 'warn'}>${store.live.udp ? t('HAProxy cannot carry UDP. The manager runs nginx next to it for these ports.') : html`${t('HAProxy cannot carry UDP. Install nginx, and the manager will run it next to HAProxy for these ports.')} <a href="#/settings">${t('Open the settings')}</a>`}<//>`}`
    : value.rdp ? html`<${Note}>${t('One port for any number of computers. The connection stays encrypted all the way, each computer keeps its own certificate and asks for its own password.')}<//>`
    : html`<div class="form-grid"><${Switch} checked=${value.ssl_enabled} onChange=${ssl_enabled => { setTlsChosen(true); change({ ssl_enabled, http_to_https: false }); }} label=${t('Encrypted (TLS)')} />
      ${value.ssl_enabled ? html`<${CertificateChoice} value=${value} change=${change} />` : value.mode === 'http' && html`<${Switch} checked=${value.http_to_https} onChange=${http_to_https => change({ http_to_https })} label=${t('Send everyone to HTTPS')} />`}
      ${value.mode === 'http' && value.ssl_enabled && html`<${Switch} checked=${value.http3} onChange=${http3 => change({ http3 })} label=${t('HTTP/3 as well')} hint=${store.live && !store.live.http3 ? t('This build of {engine} cannot do it, so the switch waits for one that can') : t('Faster on phones and poor networks. Port {port} over UDP must be open on your router too, otherwise browsers stay with HTTP/2.', { port: value.bind_port })} />`}</div>`}
    ${!value.http_to_https && html`<${Rules} value=${value} change=${change} />`}
    <details open=${Boolean(value.extra_config || value.extra_nginx || value.extra_caddy)}><summary>${t('Fine tuning')}</summary><div class="stack">${!udp && html`<${Field} label=${t('Connection limit')}><${Num} min="1" value=${value.maxconn} onInput=${maxconn => change({ maxconn })} required /><//>
      <${Field} wide label=${t('Extra HAProxy directives')} hint=${t('Added to this frontend section as they are, after the rules; nginx and Caddy get a translation')}><${Area} class="mono" rows="5" value=${value.extra_config} onInput=${extra_config => change({ extra_config })} /><//>`}
      ${own && html`<${Field} wide label=${t('Own directives for {name}', { name: own === 'nginx' ? 'nginx' : 'Caddy' })} hint=${udp ? t('Added to this entry point as they are') : t('Added to this entry point; when filled, they replace the translation of the HAProxy directives')}><${Area} class="mono" rows="4" value=${value[`extra_${own}`]} onInput=${text => change({ [`extra_${own}`]: text })} /><//>`}</div></details>
    <${Switch} checked=${value.enabled} onChange=${enabled => change({ enabled })} label=${t('Entry point is switched on')} /></div>`;
}

function PassthroughDialog({ frontend, route, onClose }) {
  const [form, setForm] = useState(() => (route ? { ...route, domains: route.domains.join(' ') } : { name: '', domains: '', target_address: '', target_port: 443, health_check: true, forward_acme: false, acme_address: '', acme_port: 80, enabled: true }));
  const change = patch => setForm(value => ({ ...value, ...patch }));
  const save = async () => {
    const { id, created_at, ...rest } = form;
    const body = { ...rest, frontend_id: frontend.id, domains: form.domains.split(/[\s,]+/).filter(Boolean), acme_address: form.acme_address || null };
    if (await attempt(() => api(`/passthrough${route ? `/${route.id}` : ''}`, route ? 'PUT' : 'POST', body), t('Saved. Apply the changes to put them to work.'))) { await refresh(); onClose(); }
  };
  return html`<${Dialog} title=${route ? route.name : t('Pass through without decrypting')} onClose=${onClose}><form class="stack" onSubmit=${event => { event.preventDefault(); save(); }}>
    <p>${t('Connections to these names go straight to the server, which keeps its own certificate. {engine} cannot see the requests inside.')}</p>
    <${Field} label=${t('Name')}><${Text} value=${form.name} onInput=${name => change({ name })} required pattern="[A-Za-z0-9_.\\-]+" /><//>
    <${Field} label=${t('Host names')} hint=${t('Separate with spaces')}><${Text} class="mono" value=${form.domains} onInput=${domains => change({ domains })} placeholder="mail.example.com" required /><//>
    <div class="form-grid"><${Field} label=${t('Server address')}><${Text} class="mono" value=${form.target_address} onInput=${target_address => change({ target_address })} required /><//>
      <${Field} label=${t('Port')}><${Num} min="1" max="65535" value=${form.target_port} onInput=${target_port => change({ target_port })} required /><//></div>
    <${Switch} checked=${form.health_check} onChange=${health_check => change({ health_check })} label=${t('Checked')} />
    <${Switch} checked=${form.forward_acme} onChange=${forward_acme => change({ forward_acme })} label=${t('Let it issue Let’s Encrypt certificates itself')} hint=${t('Forwards HTTP-01 challenges from port 80')} />
    ${form.forward_acme && html`<${Field} label=${t('Port for challenges')}><${Num} min="1" max="65535" value=${form.acme_port} onInput=${acme_port => change({ acme_port })} /><//>`}
    <${Switch} checked=${form.enabled} onChange=${enabled => change({ enabled })} label=${t('In use')} />
    <footer><${Button} onClick=${onClose}>${t('Cancel')}<//><button class="button primary" type="submit">${t('Save')}</button></footer></form><//>`;
}

function Passthrough({ frontend }) {
  const [editing, setEditing] = useState(null);
  const routes = store.passthrough.filter(route => route.frontend_id === frontend.id);
  const remove = async route => { if (await confirmAction({ title: t('Delete {name}?', { name: route.name }), text: t('{engine} keeps serving it until you apply the changes.'), action: t('Delete') }) && await attempt(() => api(`/passthrough/${route.id}`, 'DELETE'), t('Deleted'))) await refresh(); };
  return html`<section><h2>${t('Passed through without decrypting')}</h2>
    ${routes.length > 0 && html`<ul class="address-list">${routes.map(route => html`<li key=${route.id}><button type="button" class="link" onClick=${() => setEditing(route)}><${Icon} name="lock" /> ${route.domains.join(', ')}</button><span class="muted mono">${route.target_address}:${route.target_port}${route.enabled ? '' : ` ${t('(off)')}`}</span>
      <button type="button" class="icon-button" aria-label=${t('Delete')} onClick=${() => remove(route)}><${Icon} name="trash" /></button></li>`)}</ul>`}
    <${Button} icon="plus" onClick=${() => setEditing({})}>${t('Pass a host name through')}<//>
    ${editing && html`<${PassthroughDialog} frontend=${frontend} route=${editing.id ? editing : null} onClose=${() => setEditing(null)} />`}</section>`;
}

function Editor({ frontend }) {
  const [form, setForm] = useState(() => (frontend ? editable(frontend) : blank()));
  const [touched, setTouched] = useState(!frontend);
  useEffect(() => { if (!touched && frontend) setForm(editable(frontend)); }, [frontend]);
  const change = patch => { setTouched(true); setForm(value => ({ ...value, ...patch })); };
  const save = async () => {
    const result = await attempt(() => api(`/frontends${frontend ? `/${frontend.id}` : ''}`, frontend ? 'PUT' : 'POST', payload(form)), t('Saved. Apply the changes to put them to work.'));
    if (result) { setTouched(false); setForm(editable(result)); await refresh(); location.hash = `#/entries/${result.id}`; }
  };
  const remove = async () => { if (await confirmAction({ title: t('Delete {name}?', { name: frontend.name }), text: t('{engine} keeps serving it until you apply the changes.'), action: t('Delete') }) && await attempt(() => api(`/frontends/${frontend.id}`, 'DELETE'), t('Deleted'))) { location.hash = '#/entries'; await refresh(); } };
  const clone = async () => { const copy = await attempt(() => api(`/frontends/${frontend.id}/clone`, 'POST'), t('Copy created, it is switched off')); if (copy) { await refresh(); location.hash = `#/entries/${copy.id}`; } };
  const stats = frontend && (store.live?.proxies[`rpm_terminated_${frontend.id}`] || store.live?.proxies[frontend.name])?.frontend;
  return html`<header class="page-head"><div class="gate-title">${frontend && html`<span class="gate-chip ${frontend.enabled ? '' : 'off'}"><b>${frontend.bind_port}</b>${kindOf(frontend)}</span>`}<div><h1>${frontend ? frontend.name : t('New entry point')}</h1>${stats && html`<p>${number(frontend.mode === 'http' ? stats.rps : stats.cps)}${t('/s')}, ${speed(stats.out)}</p>`}</div></div>
      ${frontend && html`<div class="actions"><${Action} onClick=${clone}>${t('Copy')}<//><${Action} kind="danger" onClick=${remove}>${t('Delete')}<//></div>`}</header>
    <form class="plate" onSubmit=${async event => { event.preventDefault(); await save(); }}><${EntryForm} value=${form} change=${change} fresh=${!frontend} />
      <footer class="form-foot">${frontend && touched && html`<${Button} onClick=${() => { setTouched(false); setForm(editable(frontend)); }}>${t('Reset')}<//>`}<button class="button primary" type="submit" disabled=${!touched}>${frontend ? t('Save') : t('Create')}</button></footer></form>
    ${frontend && ((frontend.mode === 'http' && frontend.ssl_enabled) || store.passthrough.some(route => route.frontend_id === frontend.id)) && html`<div class="plate"><${Passthrough} frontend=${frontend} /></div>`}
    ${frontend && html`<${History} metrics=${frontend.mode === 'udp' ? ['traffic'] : ['req', 'errors', 'traffic']} proxy=${`in:${store.live?.proxies[`rpm_terminated_${frontend.id}`] ? `rpm_terminated_${frontend.id}` : frontend.name}`} />`}`;
}

export function Entries({ target }) {
  const list = [...store.frontends].sort((a, b) => a.bind_port - b.bind_port);
  const back = html`<a class="back" href="#/entries">${t('All entry points')}</a>`;
  if (target === 'new') return html`${back}<${Editor} key="new" />`;
  const selected = target && find(list, target);
  if (selected) return html`${back}<${Editor} key=${selected.id} frontend=${selected} />`;
  const leads = frontend => [...new Set([...byPriority(frontend.routing_rules).map(rule => rule.backend_id), frontend.default_backend_id].filter(Boolean))].map(id => find(store.backends, id)).filter(Boolean);
  return html`<header class="page-head"><div><h1>${t('Entry points')}</h1><p>${t('An entry point is a port visitors connect to. Its rules decide which service answers.')}</p></div><a class="button primary" href="#/entries/new"><${Icon} name="plus" />${t('New entry point')}</a></header>
    ${list.length ? html`<ul class="gates">${list.map(frontend => { const sealed = store.passthrough.filter(route => route.frontend_id === frontend.id); return html`<li key=${frontend.id}><a href="#/entries/${frontend.id}"><span class="gate-chip ${frontend.enabled ? '' : 'off'}"><b>${frontend.bind_port}</b>${kindOf(frontend)}</span>
      <div><b>${frontend.name}</b>${frontend.http3 && frontend.ssl_enabled && store.live?.http3 && html` <small class="muted">HTTP/3</small>`}${!frontend.enabled ? html`<p class="muted">${t('Switched off')}</p>` : leads(frontend).length || sealed.length ? html`<p class="line-tags">${leads(frontend).map(backend => html`<span class="line-tag" key=${backend.id} style=${lineStyle(backend)}>${titleOf(backend)}</span>`)}${sealed.map(route => html`<span class="line-tag" style=${lineStyle(null)}>${route.name}</span>`)}</p>`
        : html`<p class="muted">${frontend.http_to_https || /redirect scheme https/.test(frontend.extra_config) ? t('sends everyone to HTTPS') : t('leads nowhere')}</p>`}</div></a></li>`; })}</ul>`
      : html`<${Empty} title=${t('There are no entry points yet')}><a class="button primary" href="#/entries/new">${t('Create an entry point')}</a><//>`}`;
}
