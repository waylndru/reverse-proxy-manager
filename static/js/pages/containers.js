import { html, useState, useEffect, useRef, Icon, Switch, Copy, useLoad } from '../ui.js';
import { t, tn, api, attempt, store } from '../core.js';

/** "photos:2283" without the port. */
export const programOf = link => link.replace(/:\d+$/, '');
/** Where a server is, in words when its container is gone and the address belongs to another one. */
export const isLost = server => Boolean(server.container) && server.address === '127.0.0.1' && server.port === 1;
export const whereIs = server => (isLost(server) ? t('container {name} does not run', { name: programOf(server.container) }) : `${server.address}:${server.port}`);
/** Pages of a program that nobody has set up say nothing about what it is. */
const telling = title => title && !/^(welcome to nginx|index of|apache2|it works|untitled|document$|home$|login$|sign in$)/i.test(title);
const nameOf = (item, port) => (telling(port?.web?.title) && port.web.title) || (item.project && item.service ? `${item.project} / ${item.service}` : item.name);
/** The ports to offer: those with a web page, or all of them while nobody knows. */
const pagesOf = item => item.ports.filter(port => port.web);
const targetOf = (item, port) => ({ ...port.web, address: port.address.includes(':') ? `[${port.address}]` : port.address, port: port.host_port, title: (telling(port.web?.title) && port.web.title) || item.service || item.name, scheme: port.web?.scheme || 'http', container: `${item.name}:${port.port}` });

function useContainers() {
  const load = useLoad(() => api('/containers'), []);
  const { data, turn, reload } = load;
  // Soon while the applications are being asked, and now and then because containers come and go.
  useEffect(() => { if (!data?.available && turn) return undefined; const timer = setTimeout(reload, data?.looking ? 1200 : 8000); return () => clearTimeout(timer); }, [turn]);
  return load;
}

const REASONS = {
  changes: 'waits until you apply or discard your own changes', trial: 'waits until you keep or undo the change on trial',
  foreign: 'waits: the running configuration was not made by the manager, apply yours first',
};
function Wish({ wish, onAgain }) {
  const service = store.backends.find(backend => backend.servers.some(server => server.container && programOf(server.container) === wish.name));
  if (wish.state === 'published') return service ? html`<a href="#/services/${service.id}">${t('published by its labels')}</a>` : html`<span class="muted">${t('published by its labels')}</span>`;
  if (wish.state === 'off') return html`<span class="muted">${t('asks for {hosts}', { hosts: wish.hosts })}</span>`;
  if (wish.state === 'waiting') return html`<span class="muted">${wish.hosts} ${t(REASONS[wish.reason])}</span>`;
  if (wish.state === 'deleted') return html`<span class="muted">${t('You deleted its service.')} <button type="button" class="link" onClick=${onAgain}>${t('Publish again')}</button></span>`;
  if (wish.state === 'problem') return html`<span class="bad-text">${wish.hosts}: ${wish.reason} <button type="button" class="link" onClick=${onAgain}>${t('Try again')}</button></span>`;
  return html`<span class="muted">${t('publishing {hosts}…', { hosts: wish.hosts })}</span>`;
}

function Row({ item, port, onPick, onAgain }) {
  const published = port?.service;
  return html`<li class=${(published && item.wish?.state !== 'problem') || item.wish?.state === 'published' ? 'known' : ''}><div><b>${nameOf(item, port)}</b>
      <span class="mono">${item.name}${port ? `:${port.port}` : ''}${item.running ? '' : `, ${t('stopped')}`}</span>${item.wish && html`<${Wish} wish=${{ ...item.wish, name: item.name }} onAgain=${onAgain} />`}</div>
    ${published ? !item.wish && html`<a href="#/services/${published.id}">${t('already published')}</a>` : port && item.running && html`<button type="button" class="button" onClick=${() => onPick(targetOf(item, port))}>${t('Choose')}</button>`}</li>`;
}

/** What Docker runs on this server, next to the form for publishing. */
export function Containers({ onPick, wanted, domain }) {
  const { data, reload } = useContainers();
  const [automatic, setAutomatic] = useState(null);
  const picked = useRef(false);
  const list = data?.containers || [];
  useEffect(() => {
    if (!wanted || picked.current) return;
    for (const item of list) for (const port of item.ports) if (`${item.name}:${port.port}` === wanted && port.web) { picked.current = true; onPick(targetOf(item, port)); }
  }, [data]);
  if (!data?.available) return null;
  const turnOn = async value => { setAutomatic(value); if (!await attempt(() => api('/containers', 'PUT', { automatic: value }))) setAutomatic(null); reload(); };
  const again = group => async () => { if (await attempt(() => api('/containers/again', 'POST', { group }))) reload(); };
  const row = (item, port) => html`<${Row} key=${`${item.name}:${port?.port}`} item=${item} port=${port} onPick=${onPick} onAgain=${again(item.wish?.group)} />`;
  const sites = list.filter(item => item.running && (pagesOf(item).length || item.wish));
  const rest = list.filter(item => !sites.includes(item));
  const on = automatic ?? data.automatic;
  const example = `labels:\n  rpm.host: app.${domain || 'example.com'}`;
  return html`<section class="plate discovery containers"><h2>${t('Containers on this server')}</h2>
    <p class="muted">${t('Choose one, and the manager follows it when Docker gives it another address.')}</p>
    ${sites.length > 0 && html`<ul class="rows">${sites.flatMap(item => (pagesOf(item).length ? pagesOf(item).map(port => row(item, port)) : [row(item, item.ports[0])]))}</ul>`}
    ${data.looking && html`<p class="muted">${t('Asking the containers what they are…')}</p>`}
    ${!data.looking && !sites.length && html`<p class="muted">${list.length ? t('None of them answers with a web page.') : t('Docker runs no containers.')}</p>`}
    ${!data.looking && rest.length > 0 && html`<details><summary>${tn('{n} more without a web page|{n} more without a web page', rest.length)}</summary><ul class="rows">${rest.map(item => row(item, item.ports[0]))}</ul></details>`}
    <${Switch} checked=${on} onChange=${turnOn} label=${t('Publish by labels')} hint=${t('A container that names its address in a label is published by itself, without asking you.')} />
    ${on && html`<div class="copy-line"><pre>${example}</pre><${Copy} text=${example} /></div><p class="field-hint">${t('Add this to the service in the Compose file. The certificate has to cover the name.')} <a href="https://github.com/waylndru/reverse-proxy-manager/blob/main/docs/CONTAINERS.md" target="_blank" rel="noreferrer">${t('All labels')}</a></p>`}</section>`;
}

/** Above the list of services: containers with a web page that nobody can open from outside yet. */
export function Unpublished() {
  const { data, reload } = useContainers();
  const found = (data?.containers || []).filter(item => item.running && !item.hidden && !(item.wish && data.automatic))
    .flatMap(item => (item.ports.some(port => port.service) ? [] : pagesOf(item).slice(0, 1).map(port => ({ item, port }))));
  if (!found.length) return null;
  const hide = async name => { if (await attempt(() => api('/containers', 'PUT', { hide: name }))) reload(); };
  return html`<section class="unpublished" aria-label=${t('Containers without an address')}><p>${t('Containers without an address')}</p><ul>
    ${found.map(({ item, port }) => html`<li key=${item.name}><a href="#/services/new?container=${encodeURIComponent(`${item.name}:${port.port}`)}" title=${`${item.name}:${port.port}`}><${Icon} name="plus" /><span>${nameOf(item, port)}</span></a>
      <button type="button" class="icon-button" aria-label=${t('Do not suggest {name}', { name: item.name })} title=${t('Do not suggest {name}', { name: item.name })} onClick=${() => hide(item.name)}><${Icon} name="close" /></button></li>`)}</ul></section>`;
}
