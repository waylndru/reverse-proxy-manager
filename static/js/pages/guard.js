import { html, useState, useEffect, Action, Field, Text, Select, Switch, Note, useLoad, Failed, Form, Submit } from '../ui.js';
import { t, tn, api, attempt, amend, dateTime, number, clock } from '../core.js';
import { reasonOf } from '../insights.js';

const TIMES = () => [['3600', t('for an hour')], ['86400', t('for a day')], ['604800', t('for a week')], ['0', t('until I lift it')]];
export async function blockClient(address, seconds = 0, note = '') {
  return attempt(() => api('/guard/blocks', 'POST', { address, seconds: Number(seconds), note }), t('{name} is blocked', { name: address }));
}

export function Guard() {
  const load = useLoad(() => api('/guard'), []);
  const { data, reload } = load;
  const [form, setForm] = useState({ address: '', seconds: '0', note: '' });
  const [allow, setAllow] = useState(null);
  useEffect(() => { const timer = setInterval(reload, 10000); return () => clearInterval(timer); }, []);
  if (!data) return html`<header class="page-head"><h1>${t('Protection')}</h1></header><${Failed} load=${load} />`;
  const save = async patch => {
    if (!await attempt(() => amend('/guard', null, saved => ({ enabled: saved.enabled, allow: saved.allow, ...patch })), t('Saved'))) return;
    if ('allow' in patch) setAllow(value => (value === patch.allow ? null : value));
    reload();
  };
  const add = async () => { if (await blockClient(form.address.trim(), form.seconds, form.note)) { setForm({ address: '', seconds: '0', note: '' }); reload(); } };
  const lift = async address => { await attempt(() => api(`/guard/blocks/${encodeURIComponent(address)}`, 'DELETE'), t('{name} may come in again', { name: address })); reload(); };
  return html`<header class="page-head"><h1>${t('Protection')}</h1><p>${t('Programs that look for weak spots are turned away at the gate, before they reach any service.')}</p></header><${Failed} load=${load} />
    ${data.enforced === false && html`<${Note} kind="warn">${t('The list works after the configuration is applied once.')} <a href="#/changes">${t('Go to changes')}</a><//>`}
    <section class="guard-switch plate"><${Switch} checked=${data.enabled} onChange=${enabled => save({ enabled })} label=${t('Block scanners by itself')}
        hint=${t('For an hour the first time, for a day the second, then for a week. People who signed in here are never blocked.')} />
      <p class="turned"><b>${number(data.turned_away)}</b> ${t('requests turned away since {engine} started')}</p></section>
    <div class="columns"><section class="plate"><h2>${t('Closed for')}</h2>
        ${data.blocked.length ? html`<ul class="rows">${data.blocked.map(item => { const examples = item.detail.split('\n').filter(Boolean); return html`<li key=${item.address}><div><b class="address">${item.address}</b>
          <span>${reasonOf(item.reason)}${item.times > 1 ? `, ${tn('{n} time|{n} times', item.times)}` : ''}</span>${examples.length > 0 && html`<small class="mono">${examples.slice(0, 3).join('  ')}</small>`}</div>
          <span class="when">${item.until ? t('until {date}', { date: dateTime(item.until) }) : t('until I lift it')}</span><${Action} onClick=${() => lift(item.address)}>${t('Let in')}<//></li>`; })}</ul>`
          : html`<p class="muted">${t('Nobody is blocked now.')}</p>`}
        <${Form} class="inline-form" onSubmit=${add}><${Text} aria-label=${t('IP address')} placeholder="203.0.113.7" value=${form.address} onInput=${address => setForm({ ...form, address })} required />
          <${Select} aria-label=${t('For how long')} value=${form.seconds} onChange=${seconds => setForm({ ...form, seconds })} options=${TIMES()} />
          <${Text} aria-label=${t('Note')} placeholder=${t('Note')} value=${form.note} onInput=${note => setForm({ ...form, note })} /><${Submit} kind="">${t('Block')}<//><//></section>
      <div class="stack"><section class="plate"><h2>${t('Look suspicious')}</h2>
        ${data.suspects.length ? html`<ul class="rows">${data.suspects.map(item => html`<li key=${item.address}><div><a class="address" href="#/requests?q=${encodeURIComponent(item.address)}">${item.address}</a>
          <span>${t('{refused} of {requests} refused, last at {time}', { refused: item.refused, requests: item.requests, time: clock(item.last) })}</span><small class="mono">${item.example}</small></div>
          <${Action} onClick=${async () => { await blockClient(item.address, 86400); reload(); }}>${t('Block')}<//></li>`)}</ul>` : html`<p class="muted">${t('Nobody is trying anything odd.')}</p>`}</section>
      <${Form} class="plate stack" onSubmit=${() => save({ allow: allow ?? data.allow })}><h2>${t('Never block')}</h2>
        <${Field} label=${t('Addresses and networks')} hint=${t('Your own network is never blocked anyway. Separate with spaces.')}><${Text} value=${allow ?? data.allow} onInput=${setAllow} placeholder="203.0.113.0/24" /><//>
        <footer class="form-foot"><${Submit} kind="" disabled=${allow == null || allow === data.allow}>${t('Save')}<//></footer><//></div></div>`;
}
