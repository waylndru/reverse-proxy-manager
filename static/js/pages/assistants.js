import { html, useState, useEffect, Icon, Button, Field, Text, Select, Switch, Segmented, Dialog, Note, Copy, useLoad, confirmAction, Failed, Form, Submit } from '../ui.js';
import { t, api, attempt, refresh, dateTime, dateOnly, node } from '../core.js';
import { describeEvent } from '../insights.js';

const LEVELS = () => [
  ['read', t('Look around'), t('Sees services, requests, events and certificates. Changes nothing.')],
  ['draft', t('Prepare changes'), t('Fills in changes like you do in the browser. They wait until you apply them.')],
  ['apply', t('Apply changes'), t('Also puts them to work and blocks visitors. If you do not press Keep it in time, the previous configuration returns.')],
];
const TOOLS = {
  overview: 'the state of everything', list_services: 'services and their settings', check_address: 'why an address does not open', search_requests: 'requests of visitors',
  traffic_summary: 'who comes and what for', list_events: 'what happened', list_certificates: 'certificates', list_blocked: 'blocked visitors', review_changes: 'changes that wait',
  probe_application: 'try an application in your network', publish_site: 'publish a web site', publish_port: 'open a port', publish_remote_desktop: 'add a remote desktop', add_address: 'add an address',
  remove_address: 'remove an address', change_service: 'change a service', delete_service: 'delete a service', change_entry_point: 'change an entry point', discard_changes: 'discard what is prepared',
  apply_changes: 'apply on trial', keep_changes: 'keep the changes, if you allow it', undo_changes: 'undo the trial', block_client: 'block a visitor', unblock_client: 'let a visitor in', set_server: 'pause a server',
  list_servers: 'other servers', list_containers: 'containers on this server', list_dns_records: 'DNS records', create_dns_record: 'create a DNS record', delete_dns_record: 'delete a DNS record',
};
const quote = text => `"${text}"`;

/** How to connect; the key is only known right after it was made. */
function Connect({ url, token, local }) {
  const [way, setWay] = useState(local ? 'code' : 'claude');
  const key = token || t('YOUR-KEY');
  const command = `claude mcp add --transport http reverse-proxy ${url} --header ${quote(`Authorization: Bearer ${key}`)}`;
  const config = JSON.stringify({ mcpServers: { 'reverse-proxy': { type: 'http', url, headers: { Authorization: `Bearer ${key}` } } } }, null, 2);
  return html`<div class="stack connect"><${Segmented} label=${t('Where to connect')} value=${way} onChange=${setWay} options=${[['claude', t('claude.ai and phone')], ['code', 'Claude Code'], ['other', t('Other programs')]]} />
    ${way === 'claude' && (local ? html`<${Note} kind="warn">${t('Claude comes from the internet, so it needs a public address. Enter it on this page and apply the changes.')}<//>` : html`<ol class="steps"><li>${t('On claude.ai open Settings, Connectors, and add a custom connector.')}</li>
      <li>${t('Paste the address:')} <span class="copy-line"><code>${url}</code><${Copy} text=${url} /></span></li><li>${t('For signing in choose an API key, paste the key and send it as Authorization: Bearer.')}</li><li>${t('It then works in the phone app as well.')}</li></ol>`)}
    ${way === 'code' && html`<div class="copy-line"><pre>${command}</pre><${Copy} text=${command} /></div>`}
    ${way === 'other' && html`<div class="copy-line"><pre>${config}</pre><${Copy} text=${config} /></div>`}
    ${local && way !== 'claude' && html`<p class="muted">${t('This manager has a certificate of its own, which programs do not trust by themselves. With a public address this is not a problem.')}</p>`}</div>`;
}

function KeyDialog({ url, local, onClose }) {
  const [form, setForm] = useState({ name: 'Claude', level: 'draft', days: '365' });
  const [made, setMade] = useState(null);
  const save = async () => { const result = await attempt(() => api('/assistants/keys', 'POST', { ...form, days: Number(form.days) })); if (result) setMade(result); };
  if (made) return html`<${Dialog} wide firm title=${t('The key is ready')} onClose=${onClose}><div class="stack"><p>${t('Copy it now: it is shown only once.')}</p>
    <div class="copy-line"><pre class="secret">${made.token}</pre><${Copy} text=${made.token} /></div><h3>${t('Connect')}</h3><${Connect} url=${url} token=${made.token} local=${local} />
    <footer><button type="button" class="button primary" onClick=${onClose}>${t('Done')}</button></footer></div><//>`;
  return html`<${Dialog} title=${t('New key')} onClose=${onClose}><${Form} class="stack" onSubmit=${save}>
    <${Field} label=${t('Name')} hint=${t('One key per program, so that each can be taken away')}><${Text} value=${form.name} onInput=${name => setForm({ ...form, name })} maxlength="80" required /><//>
    <fieldset class="levels"><legend class="field-label">${t('What it may do')}</legend>${LEVELS().map(([id, name, text]) => html`<label key=${id}><input type="radio" name="level" checked=${form.level === id} onChange=${() => setForm({ ...form, level: id })} /><span><b>${name}</b><small>${text}</small></span></label>`)}</fieldset>
    <${Field} label=${t('Valid')}><${Select} value=${form.days} onChange=${days => setForm({ ...form, days })} options=${[['30', t('for 30 days')], ['365', t('for a year')], ['0', t('until I delete it')]]} /><//>
    <footer><${Button} onClick=${onClose}>${t('Cancel')}<//><${Submit}>${t('Make a key')}<//></footer><//><//>`;
}

export function Assistants() {
  const load = useLoad(() => api('/assistants'), []);
  const { data, reload } = load;
  const [form, setForm] = useState(null);
  const [dialog, setDialog] = useState(false);
  useEffect(() => { if (data) setForm({ host: data.host, anywhere: data.anywhere }); }, [data?.host, data?.anywhere]);
  const head = html`<header class="page-head"><h1>${t('Assistants')}</h1><p>${t('Claude and other AI programs can look after this server with you. They see what you see here, and the last word stays yours.')}</p></header><${Failed} load=${load} />`;
  if (!data || !form) return head;
  const local = !data.host;
  const url = local ? `${location.origin}/mcp` : `https://${data.host}/mcp`;
  const names = Object.fromEntries(LEVELS().map(([id, name]) => [id, name]));
  const save = async () => {
    const moved = form.host.trim() !== data.host;
    if (await attempt(() => api('/assistants', 'PUT', { ...form, host: form.host.trim() }), moved ? t('Saved. Apply the changes to put them to work.') : t('Saved'))) { reload(); await refresh(); }
  };
  const letKeep = async allowed => { await attempt(() => api('/assistants/keep', 'PUT', { allowed }), t('Saved')); reload(); };
  const remove = async key => { if (await confirmAction({ title: t('Delete {name}?', { name: key.name }), text: t('The program that uses this key loses access at once.'), action: t('Delete') }) && await attempt(() => api(`/assistants/keys/${key.id}`, 'DELETE'), t('Deleted'))) reload(); };
  // Keys stay where they were made: one made here from outside would outlive the right to manage this server.
  if (node) return html`${head}
    <section class="plate stack"><p>${t('Assistants connect to your main manager and name this server when they mean it. Keys and the public address are set up there.')}</p>
      <${Switch} checked=${data.may_keep} onChange=${letKeep} label=${t('May keep changes without you')} hint=${t('Then a key that applies changes can also press Keep it. If the assistant is wrong, nothing returns by itself.')} /></section>
    <section class="plate"><h2>${t('What it did')}</h2>${data.actions.length ? html`<ul class="rows">${data.actions.map(event => html`<li key=${event.id}><div><b>${describeEvent(event)}</b><span>${event.subject}</span></div><span class="when">${dateTime(event.ts)}</span></li>`)}</ul>` : html`<p class="muted">${t('Everything an assistant prepares or applies appears here.')}</p>`}</section>`;
  return html`${head}
    <div class="columns even"><section class="plate"><div class="plate-head"><h2>${t('Keys')}</h2><${Button} icon="plus" onClick=${() => setDialog(true)}>${t('New key')}<//></div>
        ${data.keys.length ? html`<ul class="rows">${data.keys.map(key => html`<li key=${key.id}><div><b>${key.name}</b><span>${names[key.level]}, ${key.expired ? t('expired') : key.expires_at ? t('until {date}', { date: dateOnly(key.expires_at) }) : t('until I delete it')}</span>
          <small>${key.last_used_at ? t('last used {date} from {place}', { date: dateTime(key.last_used_at), place: key.from_cloud ? t('the cloud of Claude') : key.last_ip }) : t('not used yet')}${key.last_client && `, ${key.last_client}`}</small><small class="mono">${key.hint}</small></div>
          <button type="button" class="icon-button" aria-label=${t('Delete {name}?', { name: key.name })} onClick=${() => remove(key)}><${Icon} name="trash" /></button></li>`)}</ul>` : html`<p class="muted">${t('Make a key and give it to Claude: nobody gets in without one.')}</p>`}
        ${data.keys.some(key => key.level === 'apply') && html`<${Switch} checked=${data.may_keep} onChange=${letKeep} label=${t('May keep changes without you')} hint=${t('Then a key that applies changes can also press Keep it. If the assistant is wrong, nothing returns by itself.')} />`}</section>
      <${Form} class="plate stack" onSubmit=${save}><h2>${t('Public address')}</h2>
        <${Field} label=${t('Address for assistants')} hint=${t('Needed for Claude on the web and phone. Only the assistants’ door opens there, never this manager.')}><${Text} value=${form.host} onInput=${host => setForm({ ...form, host })} placeholder="mcp.example.com" /><//>
        <${Switch} checked=${form.anywhere} onChange=${anywhere => setForm({ ...form, anywhere })} label=${t('Let in from any network')} hint=${t('Otherwise only the cloud of Claude and your own network may knock. The key is always needed.')} />
        ${data.host && !data.entry && html`<${Note} kind="warn">${t('There is no entry point with HTTPS on port 443 yet.')}<//>`}
        ${data.host && data.entry && !data.covered && html`<${Note} kind="warn">${t('No certificate covers {host}', { host: data.host })}. <a href="#/certificates">${t('Certificates')}</a><//>`}
        <footer class="form-foot"><${Submit} disabled=${form.host.trim() === data.host && form.anywhere === data.anywhere}>${t('Save')}<//></footer><//></div>
    <div class="columns even"><section class="plate"><h2>${t('Connect')}</h2><${Connect} key=${url} url=${url} local=${local} /></section>
      <section class="plate"><h2>${t('What it did')}</h2>${data.actions.length ? html`<ul class="rows">${data.actions.map(event => html`<li key=${event.id}><div><b>${describeEvent(event)}</b><span>${event.subject}</span></div><span class="when">${dateTime(event.ts)}</span></li>`)}</ul>` : html`<p class="muted">${t('Everything an assistant prepares or applies appears here.')}</p>`}</section></div>
    <section class="plate"><h2>${t('What it can do')}</h2><div class="abilities">${LEVELS().map(([id, name]) => html`<div key=${id}><h3>${name}</h3><ul>${data.tools.filter(tool => tool.level === id).map(tool => html`<li key=${tool.name} title=${tool.name}>${t(TOOLS[tool.name] || tool.title)}</li>`)}</ul></div>`)}</div>
      <p class="muted">${t('It never sees passwords, private keys, DNS tokens or access keys. What it reads goes to the company behind the assistant, visitors’ addresses included.')}</p></section>
    ${dialog && html`<${KeyDialog} url=${url} local=${local} onClose=${() => { setDialog(false); reload(); }} />`}`;
}
