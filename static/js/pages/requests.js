import { html, useState, useEffect, Button, Action, Text, Select, Segmented, useLoad, Empty, Failed } from '../ui.js';
import { t, tn, store, api, number, bytes, milliseconds, clock, lineStyle, titleOf } from '../core.js';
import { blockClient } from './guard.js';

const REASONS = {
  'not RDP': 'It was not a Remote Desktop program', 'closed by the client': 'The visitor hung up at once', 'closed early': 'The visitor hung up at once', 'no TLS greeting': 'The visitor did not encrypt the connection',
  'no rule for this name': 'No computer has this name', 'the client gave no name': 'The visitor connected by IP address, and there is no computer for that',
  'the web server does not take it': 'The web server did not pass it on', 'the computer does not answer': 'The computer did not answer', 'the client went silent': 'The visitor went silent',
  'the computer refused this kind of security': 'The computer refused this kind of sign-in', 'the computer uses another kind of security, try once more': 'The computers differ in the kind of sign-in; the next attempt works',
  'this network may not enter': 'This network may not enter', 'the client offers no security that is known here': 'The program of the visitor is too unusual',
};
const tone = status => (status >= 500 || status <= 0 ? 'bad' : status >= 400 ? 'warn' : status >= 300 ? 'idle' : 'ok');
const serviceOf = name => store.backends.find(backend => backend.name === name);
const serviceName = name => (name.startsWith('rpm_pt_tls_') ? store.passthrough.find(route => `rpm_pt_tls_${route.id}` === name)?.name || name : name === 'acme_challenge' ? 'Let’s Encrypt' : name === 'rpm_portal' ? t('Sign-in page') : serviceOf(name) ? titleOf(serviceOf(name)) : name.startsWith('rpm_') || store.frontends.some(item => item.name === name) ? '–' : name);
const matches = (entry, { q, status, backend }) => (!status || (entry.type === 'http' && (status === '0' ? entry.status <= 0 : String(entry.status)[0] === status[0])))
  && (!backend || entry.be === backend) && (!q || `${entry.ip} ${entry.host}${entry.path} ${entry.method} ${entry.be} ${entry.ua} ${entry.http ? `HTTP/${entry.http}` : entry.type}`.toLowerCase().includes(q.toLowerCase()));

function Bars({ rows, onPick, format = number }) {
  const top = Math.max(1, ...rows.map(row => row.value));
  if (!rows.length) return html`<p class="muted">${t('Nothing yet')}</p>`;
  return html`<ul class="ranks">${rows.map(row => html`<li key=${row.name}><button type="button" onClick=${() => onPick(row.filter ?? row.name)} title=${row.name}><i style=${{ width: `${(row.value / top) * 100}%` }}></i><span class="mono">${row.name}</span><b>${format(row.value)}</b></button></li>`)}</ul>`;
}

const asked = query => ({ q: query.get('q') || '', status: query.get('status') || '', backend: query.get('backend') || '' });
export function Requests({ query }) {
  const [filter, setFilter] = useState(() => asked(query));
  useEffect(() => setFilter(asked(query)), [query]);
  const [paused, setPaused] = useState(null);
  const [open, setOpen] = useState(null);
  const summary = useLoad(() => api('/requests/summary?seconds=3600'), []);
  useEffect(() => { const timer = setInterval(summary.reload, 10000); return () => clearInterval(timer); }, []);
  const older = useLoad(() => api(`/requests?limit=300&q=${encodeURIComponent(filter.q.slice(0, 200))}&status=${filter.status}&backend=${encodeURIComponent(filter.backend)}`), [filter.q, filter.status, filter.backend]);
  const known = new Set();
  const all = [...(paused || store.requests), ...(older.data || [])].filter(entry => !known.has(entry.id) && known.add(entry.id) && matches(entry, filter));
  const list = all.sort((a, b) => b.id - a.id).slice(0, 120);
  // The address no longer says what is shown, and the same link has to work again.
  const change = patch => { history.replaceState(null, '', '#/requests'); setFilter(value => ({ ...value, ...patch })); };
  const data = summary.data;
  return html`<header class="page-head"><h1>${t('Requests')}</h1><p>${!data ? '' : data.count >= 4999 ? t('The last {n}, since {time}', { n: number(data.count), time: clock(data.since) }) : tn('{n} request in the last hour|{n} requests in the last hour', data.count)}</p></header>
    ${store.live && !store.live.log && html`<div class="note info">${t('Requests appear here once the current configuration is applied to {engine}.')} <a href="#/changes">${t('Go to changes')}</a></div>`}
    <div class="filters"><${Text} type="search" aria-label=${t('Filter')} placeholder=${t('Address, client IP or program')} value=${filter.q} onInput=${q => change({ q })} />
      <${Segmented} label=${t('Result')} value=${filter.status} onChange=${status => change({ status })} options=${[['', t('All')], ['2xx', '2xx'], ['3xx', '3xx'], ['4xx', '4xx'], ['5xx', '5xx']]} />
      <${Select} aria-label=${t('Service')} value=${filter.backend} onChange=${backend => change({ backend })} options=${[['', t('All services')], ...store.backends.map(item => [item.name, titleOf(item)])]} />
      <${Button} icon=${paused ? 'play' : 'pause'} onClick=${() => setPaused(paused ? null : store.requests)}>${paused ? t('Continue') : t('Pause')}<//></div>
    <${Failed} load=${older} />
    <div class="columns requests-columns"><section class="plate flush log-frame">
      ${list.length ? html`<table class="table log"><thead><tr><th>${t('Time')}</th><th>${t('Code')}</th><th>${t('Address')}</th><th>${t('Service')}</th><th>${t('Client')}</th><th class="num">${t('Time taken')}</th><th class="num">${t('Size')}</th></tr></thead><tbody>
        ${list.map(entry => html`<tr key=${entry.id} class=${open === entry.id ? 'open' : ''} onClick=${() => setOpen(open === entry.id ? null : entry.id)}><td class="mono"><button type="button" class="row-button" aria-expanded=${open === entry.id}>${clock(entry.ts)}</button></td>
          <td><b class="code ${entry.type === 'rdp' && entry.term ? 'warn' : entry.type !== 'http' ? 'idle' : tone(entry.status)}">${entry.type !== 'http' ? entry.type.toUpperCase() : entry.status > 0 ? entry.status : '×'}</b></td>
          <td class="mono wrap">${entry.type === 'rdp' ? entry.host || t('no name') : entry.type === 'tcp' ? t('connection') : entry.type === 'udp' ? t('packets') : html`<span class="muted">${entry.method}</span> ${entry.host}${entry.path}`}</td>
          <td><span class="line-mark" style=${lineStyle(serviceOf(entry.be))}>${serviceName(entry.be)}</span></td><td class="mono">${entry.ip}</td><td class="num">${milliseconds(entry.ms)}</td><td class="num">${bytes(entry.bytes)}</td></tr>
          ${open === entry.id && html`<tr class="open more"><td colspan="7">${html`<dl class="request-detail">${entry.http && html`<dt>${t('Protocol')}</dt><dd>HTTP/${entry.http}</dd>`}<dt>${entry.type === 'rdp' ? t('User') : t('Program')}</dt><dd>${entry.ua || '–'}</dd><dt>${t('Server')}</dt><dd>${entry.srv === '<NOSRV>' ? t('none was available or needed') : entry.srv}</dd>${entry.type !== 'rdp' && html`<dt>${t('Waited for the server')}</dt><dd>${milliseconds(Math.max(0, entry.wait))}</dd>`}<dt>${t('How it ended')}</dt><dd>${entry.type !== 'rdp' ? entry.term : entry.term ? t(REASONS[entry.term] || entry.term) : t('The session was closed')}</dd></dl>
              <div class="actions"><${Button} onClick=${() => change({ q: entry.ip })}>${t('Everything from {ip}', { ip: entry.ip })}<//>
              <${Action} kind="danger" onClick=${() => blockClient(entry.ip, 86400)}>${t('Block for a day')}<//><${Action} kind="danger" onClick=${() => blockClient(entry.ip)}>${t('Block forever')}<//></div>`}</td></tr>`}`)}</tbody></table>`
      : html`<${Empty} title=${t('No requests match')}><p>${t('New ones will appear here by themselves.')}</p><//>`}</section>
    ${data && html`<div class="stack"><section class="plate"><h2>${t('Clients')}</h2><${Bars} rows=${data.clients.slice(0, 7).map(item => ({ name: item.ip, value: item.count }))} onPick=${q => change({ q })} /></section>
      <section class="plate"><h2>${t('Popular pages')}</h2><${Bars} rows=${data.paths.slice(0, 7).map(([name, value]) => ({ name, value }))} onPick=${q => change({ q })} /></section>
      <section class="plate"><h2>${t('Errors')}</h2><${Bars} rows=${data.errors.slice(0, 7).map(([name, value]) => ({ name, value, filter: name.slice(name.indexOf(' ') + 1) }))} onPick=${q => change({ q })} /></section>
      ${data.versions?.length > 0 && html`<section class="plate"><h2>${t('Protocol versions')}</h2><${Bars} rows=${data.versions.map(([name, value]) => ({ name, value }))} onPick=${q => change({ q })} /></section>`}</div>`}</div>`;
}
