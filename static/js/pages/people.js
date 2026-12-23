import { html, useState, useEffect, Icon, Button, Action, Field, Text, Switch, Dialog, Note, useLoad, confirmAction } from '../ui.js';
import { t, tn, store, api, attempt, refresh, dateTime, lineStyle, titleOf, addressesOf, toast } from '../core.js';
import { editable, payload } from './services.js';

function PersonDialog({ person, onClose }) {
  const [form, setForm] = useState({ username: person?.username || '', display_name: person?.display_name || '', password: '', is_active: person?.is_active ?? true });
  const save = async () => {
    const { username, ...rest } = form;
    const body = person ? { ...rest, password: rest.password } : { username, display_name: form.display_name, password: form.password };
    if (await attempt(() => api(`/portal/users${person ? `/${person.id}` : ''}`, person ? 'PUT' : 'POST', body), t('Saved'))) onClose();
  };
  return html`<${Dialog} title=${person ? person.display_name : t('New person')} onClose=${onClose}><form class="stack" onSubmit=${async event => { event.preventDefault(); await save(); }}>
    ${!person && html`<${Field} label=${t('User name')} hint=${t('Latin letters, digits, dot, dash')}><${Text} value=${form.username} onInput=${username => setForm({ ...form, username })} autocapitalize="none" required /><//>`}
    <${Field} label=${t('How to greet them')}><${Text} value=${form.display_name} onInput=${display_name => setForm({ ...form, display_name })} /><//>
    <${Field} label=${person ? t('New password') : t('Password')} hint=${person ? t('Leave empty to keep the current one') : t('From 10 characters, with upper and lower case letters, a digit and a symbol')}><${Text} type="password" autocomplete="new-password" value=${form.password} onInput=${password => setForm({ ...form, password })} required=${!person} /><//>
    ${person && html`<${Switch} checked=${form.is_active} onChange=${is_active => setForm({ ...form, is_active })} label=${t('May sign in')} />`}
    <footer><${Button} onClick=${onClose}>${t('Cancel')}<//><button class="button primary" type="submit">${t('Save')}</button></footer></form><//>`;
}

/** Who may open which service. An empty list of names means everyone who signed in. */
function Permissions({ users, ready, hasStatus }) {
  const services = store.backends.filter(backend => backend.mode === 'http');
  const save = async (backend, patch) => { if (await attempt(() => api(`/backends/${backend.id}`, 'PUT', payload({ ...editable(backend), ...patch })))) await refresh(); };
  const toggle = (backend, name) => {
    const everyone = users.map(user => user.username);
    const now = backend.sso_users ? backend.sso_users.split(' ') : everyone;
    const next = now.includes(name) ? now.filter(item => item !== name) : [...now, name];
    if (!next.length) { toast(t('At least one person must keep the access'), 'bad'); return; }
    save(backend, { sso_users: everyone.every(item => next.includes(item)) ? '' : next.join(' ') });
  };
  return html`<section class="plate"><h2>${t('Who may open what')}</h2><div class="scroll"><table class="table permissions"><thead><tr><th>${t('Service')}</th><th>${t('Only after signing in')}</th>${users.map(user => html`<th key=${user.id}>${user.display_name}</th>`)}<th>${t('On the status page')}</th></tr></thead>
    <tbody>${services.map(backend => { const allowed = backend.sso_users ? backend.sso_users.split(' ') : null; return html`<tr key=${backend.id} style=${lineStyle(backend)}><td><a class="line-tag" href="#/services/${backend.id}">${titleOf(backend)}</a></td>
      <td><${Switch} checked=${backend.sso} disabled=${!ready && !backend.sso} onChange=${sso => save(backend, { sso })} label=${html`<span class="sr">${t('Only after signing in')}</span>`} /></td>
      ${users.map(user => html`<td key=${user.id}><input type="checkbox" aria-label="${titleOf(backend)}: ${user.display_name}" disabled=${!backend.sso} checked=${backend.sso && (!allowed || allowed.includes(user.username))} onChange=${() => toggle(backend, user.username)} /></td>`)}
      <td><${Switch} checked=${backend.status_page} disabled=${!hasStatus && !backend.status_page} onChange=${status_page => save(backend, { status_page })} label=${html`<span class="sr">${t('On the status page')}</span>`} /></td></tr>`; })}</tbody></table></div></section>`;
}

export function People() {
  const { data, reload } = useLoad(() => api('/portal'), []);
  const [form, setForm] = useState(null);
  const [dialog, setDialog] = useState(null);
  useEffect(() => { if (data) setForm({ host: data.host, domain: data.domain, status_host: data.status_host }); }, [data?.host, data?.domain, data?.status_host]);
  if (!data || !form) return html`<header class="page-head"><h1>${t('People')}</h1></header>`;
  const save = async () => { if (await attempt(() => api('/portal', 'PUT', form), t('Saved. Apply the changes to put them to work.'))) { reload(); await refresh(); } };
  const remove = async person => { if (await confirmAction({ title: t('Delete {name}?', { name: person.display_name }), text: t('Their sign-ins end at once.'), action: t('Delete') }) && await attempt(() => api(`/portal/users/${person.id}`, 'DELETE'), t('Deleted'))) reload(); };
  const touched = ['host', 'domain', 'status_host'].some(key => form[key] !== data[key]);
  const close = () => { setDialog(null); reload(); };
  return html`<header class="page-head"><h1>${t('People')}</h1><p>${t('One sign-in opens all the services you allow. The services themselves need no changes.')}</p></header>
    <div class="columns even"><section class="plate"><div class="plate-head"><h2>${t('Who signs in')}</h2><${Button} icon="plus" onClick=${() => setDialog({})}>${t('Add a person')}<//></div>
        ${data.users.length ? html`<ul class="rows">${data.users.map(person => html`<li key=${person.id}><div><button type="button" class="link" onClick=${() => setDialog(person)}>${person.display_name}</button>
          <span>${person.username}${person.is_active ? '' : `, ${t('access is closed')}`}</span><small>${person.last_login_at ? t('last signed in {date}', { date: dateTime(person.last_login_at) }) : t('has not signed in yet')}</small></div>
          ${person.sessions > 0 && html`<${Action} onClick=${async () => { await attempt(() => api(`/portal/users/${person.id}/sign-out`, 'POST'), t('Signed out everywhere')); reload(); }} title=${tn('Signed in on {n} device|Signed in on {n} devices', person.sessions)}>${t('Sign out')}<//>`}
          <button type="button" class="icon-button" aria-label=${t('Delete {name}?', { name: person.display_name })} onClick=${() => remove(person)}><${Icon} name="trash" /></button></li>`)}</ul>` : html`<p class="muted">${t('Add those who will open your services.')}</p>`}</section>
      <form class="plate stack" onSubmit=${async event => { event.preventDefault(); await save(); }}><h2>${t('Public pages')}</h2>
        <${Field} label=${t('Address of the sign-in page')} hint=${t('Point this name at the server, it needs a certificate like any other site')}><${Text} value=${form.host} onInput=${host => setForm({ ...form, host })} placeholder="login.example.com" /><//>
        <${Field} label=${t('Sign-in works inside the domain')} hint=${t('Taken from the address when empty')}><${Text} value=${form.domain} onInput=${domain => setForm({ ...form, domain })} placeholder=${form.host.split('.').slice(1).join('.') || 'example.com'} /><//>
        <${Field} label=${t('Address of the status page')} hint=${t('Shows everyone what works. Leave empty if you do not need it.')}><${Text} value=${form.status_host} onInput=${status_host => setForm({ ...form, status_host })} placeholder="status.example.com" /><//>
        <footer class="form-foot"><span class="open-links">${data.host && html`<a href="https://${data.host}" target="_blank" rel="noopener noreferrer">${t('Open the sign-in page')}</a>`}${data.status_host && html`<a href="https://${data.status_host}" target="_blank" rel="noopener noreferrer">${t('Open the status page')}</a>`}</span><button class="button primary" type="submit" disabled=${!touched}>${t('Save')}</button></footer></form></div>
    ${!data.host && html`<${Note}>${t('Give the sign-in page an address first, then choose the services that ask for it.')}<//>`}
    <${Permissions} users=${data.users} ready=${Boolean(data.host)} hasStatus=${Boolean(data.status_host)} />
    ${dialog && html`<${PersonDialog} person=${dialog.id ? dialog : null} onClose=${close} />`}`;
}
