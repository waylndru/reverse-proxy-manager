// Other servers whose managers are used from here, and the managers that may use this one.
import { html, useState, useEffect, Icon, Lamp, Button, Action, Field, Text, Area, Dialog, Note, Copy, useLoad, confirmAction, Failed, Form, Submit } from '../ui.js';
import { t, tn, api, attempt, update, toast, dateTime, engineName, number, openNode, node } from '../core.js';

/** What is wrong there in a few words, the worst first. */
function stateOf(server) {
  const { ok, error, summary } = server;
  if (ok === false) return ['bad', t('No connection: {error}', { error })];
  if (!summary) return ['idle', t('Asking…')];
  if (!summary.engine_ok) return ['bad', t('{engine} is not answering', { engine: engineName(summary.engine) })];
  if (summary.down.length) return ['bad', t('Not working: {names}', { names: summary.down.slice(0, 4).join(', ') + (summary.down.length > 4 ? '…' : '') })];
  if (summary.pending) return ['warn', t('Waiting for confirmation')];
  if (summary.fresh) return ['idle', t('Nothing is published yet')];
  if (summary.dirty) return ['warn', t('Changes to apply')];
  return ['ok', t('Everything works')];
}

function Machine({ server, version, children }) {
  const [lamp, text] = stateOf(server);
  const { summary } = server;
  const facts = summary && [
    engineName(summary.engine), tn('{n} service|{n} services', summary.services),
    summary.requests != null && t('{n} requests per second', { n: number(summary.requests) }),
  ].filter(Boolean).join(', ');
  const old = summary && summary.version !== version;
  return html`<li class="machine"><${Lamp} state=${lamp} /><div class="machine-name"><b>${server.name}</b><small class="mono">${server.address || t('this server')}</small></div>
    <div class="machine-state"><span class=${lamp === 'bad' ? 'bad-text' : ''}>${text}</span>${facts && html`<small>${facts}</small>`}
      ${old && html`<small>${t('Version {there} there, {here} here. Update the older one, or some pages may not fit.', { there: summary.version, here: version })}</small>`}</div>
    <div class="actions">${children}</div></li>`;
}

function AddDialog({ command, onClose, onAdded }) {
  const [form, setForm] = useState({ code: '', name: '', address: '' });
  const join = async () => { const result = await attempt(() => api('/nodes', 'POST', form), t('The server is connected')); if (result) onAdded(result); };
  return html`<${Dialog} wide title=${t('Connect a server')} onClose=${onClose}><${Form} class="stack" onSubmit=${join}>
    <ol class="steps"><li>${t('Run this on the other server. It installs or updates the manager there and prints a code.')}<div class="copy-line"><pre>${command}</pre><${Copy} text=${command} /></div>
      <p class="field-hint">${t('If the manager is there already and up to date, its page Servers gives a code too.')}</p></li>
      <li>${t('Paste the code here. It works once and for an hour.')}<${Area} class="mono" rows="4" value=${form.code} onInput=${code => setForm({ ...form, code })} placeholder="rpm1.…" aria-label=${t('Code')} required /></li></ol>
    <div class="form-grid"><${Field} label=${t('Name')} hint=${t('Empty: the name of the machine')}><${Text} value=${form.name} onInput=${name => setForm({ ...form, name })} maxlength="80" /><//>
      <${Field} label=${t('Address')} hint=${t('Only if this server reaches it at another address than its own')}><${Text} class="mono" value=${form.address} onInput=${address => setForm({ ...form, address })} placeholder="203.0.113.7:8888" /><//></div>
    <footer><${Button} onClick=${onClose}>${t('Cancel')}<//><${Submit}>${t('Connect the server')}<//></footer><//><//>`;
}

function ChangeDialog({ server, onClose, onSaved }) {
  const [form, setForm] = useState({ name: server.name, address: `${server.address.includes(':') ? `[${server.address}]` : server.address}:${server.port}` });
  const save = async () => { const result = await attempt(() => api(`/nodes/${server.id}`, 'PUT', form), t('Saved')); if (result) onSaved(result); };
  return html`<${Dialog} title=${server.name} onClose=${onClose}><${Form} class="stack" onSubmit=${save}>
    <${Field} label=${t('Name')}><${Text} value=${form.name} onInput=${name => setForm({ ...form, name })} maxlength="80" required /><//>
    <${Field} label=${t('Address')}><${Text} class="mono" value=${form.address} onInput=${address => setForm({ ...form, address })} required /><//>
    <footer><${Button} onClick=${onClose}>${t('Cancel')}<//><${Submit}>${t('Save')}<//></footer><//><//>`;
}

export function Servers() {
  const load = useLoad(() => api('/nodes?own=true'), []);
  const { data, reload } = load;
  const [dialog, setDialog] = useState(null);
  const [code, setCode] = useState(null);
  useEffect(() => { const timer = setInterval(() => { if (!document.hidden) reload(); }, 10000); return () => clearInterval(timer); }, []);
  useEffect(() => { if (data) update({ nodes: data.nodes }); }, [data]);
  const head = html`<header class="page-head"><h1>${t('Servers')}</h1>${data && html`<div class="actions"><${Button} kind="primary" icon="plus" onClick=${() => setDialog('add')}>${t('Connect a server')}<//></div>`}</header><${Failed} load=${load} />`;
  if (!data) return head;
  const done = () => { setDialog(null); reload(); };
  const remove = async server => {
    if (!await confirmAction({ title: t('Disconnect {name}?', { name: server.name }), text: t('Its sites and its manager keep working. It only disappears from here.'), action: t('Disconnect') })) return;
    const result = await attempt(() => api(`/nodes/${server.id}`, 'DELETE'));
    if (!result) return;
    if (node?.id === server.id) { openNode(null); return; }
    toast(result.told ? t('Disconnected') : t('Disconnected here. It could not be told: delete this manager from the list there.'), result.told ? 'ok' : 'warn');
    reload();
  };
  const dismiss = async item => { if (await confirmAction({ title: t('Shut out {name}?', { name: item.name }), text: t('That manager can no longer see or change anything here. What it changed before stays: look through the services, people and blocked clients if you no longer trust it.'), action: t('Shut out') }) && await attempt(() => api(`/controllers/${item.id}`, 'DELETE'), t('Done'))) reload(); };
  const own = { name: data.own.name, ok: true, summary: data.own.summary };
  return html`${head}
    <section class="plate"><ul class="machines"><${Machine} server=${own} version=${data.version}>${node && html`<${Button} onClick=${() => openNode(null)}>${t('Open')}<//>`}<//>
      ${data.nodes.map(server => html`<${Machine} key=${server.id} server=${server} version=${data.version}>
        ${node?.id !== server.id && html`<${Button} onClick=${() => openNode(server)}>${t('Open')}<//>`}
        <button type="button" class="button" onClick=${() => setDialog(server)}>${t('Change')}</button>
        <button type="button" class="icon-button" aria-label=${t('Disconnect {name}?', { name: server.name })} title=${t('Disconnect')} onClick=${() => remove(server)}><${Icon} name="trash" /></button><//>`)}</ul>
      ${!data.nodes.length && html`<p class="muted">${t('Connect other servers and manage all of them here. Each one keeps working by itself, even when this one is off.')}</p>`}</section>
    <section class="plate stack"><h2>${t('Managers that may manage this server')}</h2>
      ${data.controllers.length ? html`<ul class="rows">${data.controllers.map(item => html`<li key=${item.id}><div><b>${item.name}</b><small>${item.last_used_at ? t('last used {date} from {place}', { date: dateTime(item.last_used_at), place: item.last_ip }) : t('not used yet')}</small></div>
        <button type="button" class="icon-button" aria-label=${t('Shut out {name}?', { name: item.name })} title=${t('Shut out')} onClick=${() => dismiss(item)}><${Icon} name="trash" /></button></li>`)}</ul>` : html`<p class="muted">${t('None. To manage this server from another manager, make a code here and paste it there.')}</p>`}
      ${code && html`<${Note}><b>${t('Paste it in the other manager under Servers. It works once, until {date}.', { date: dateTime(code.until) })}</b><div class="copy-line"><pre>${code.code}</pre><${Copy} text=${code.code} /></div>${t('Whoever has this code can do everything here that you can. Do not post it anywhere.')}<//>`}
      <footer class="form-foot"><${Action} onClick=${async () => { const result = await attempt(() => api('/controllers/code', 'POST')); if (result) setCode(result); }}>${t('Make a code')}<//></footer></section>
    ${dialog === 'add' ? html`<${AddDialog} command=${data.command} onClose=${() => setDialog(null)} onAdded=${done} />` : dialog && html`<${ChangeDialog} server=${dialog} onClose=${() => setDialog(null)} onSaved=${done} />`}`;
}
