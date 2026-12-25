import { html, useState, Lamp, Action, Button, Switch, Note, useLoad, confirmAction } from '../ui.js';
import { t, tn, store, api, attempt, refresh, applyChanges, engineName, toast } from '../core.js';

/** What does not come along the way it was. */
const TROUBLES = {
  files: 'files from the disk ({text}): the manager only passes requests on, so these need a program of their own',
  files_path: 'files from the disk under {text} are not served any more, the program behind gets these requests',
  program: '{text}: the manager speaks HTTP to programs, put a web server in front of this one',
  socket: 'listens on a file of the system ({text}) and not on a port', address: 'the address {text} is chosen for every request anew',
  inside: '{text} is a program inside the container that will be stopped', name: 'nobody knows where the name {text} leads',
  name_pattern: 'the name {text} is a pattern, add its addresses by hand', proxy_protocol: 'gets its visitors from another proxy in front',
  stream_tls: 'TLS over a plain port is not carried over', port: 'port {text} is already used here in another way',
  certificate: 'its certificate could not be read', entry_certificate: 'the certificates of the entry point here do not cover it',
  redirect: 'a redirect that depends on the request: {text}', path: 'the path {text} cannot be a rule', path_change: 'the change of the path {text}',
  sign_in: 'asks another program who may enter', words: 'unreadable text: {text}',
  password: 'has a password that cannot be read: it stays closed until you set one', client_certificate: 'asks for the certificate of the visitor: it stays closed until you open it',
  networks: 'lets in by rules that have no field here: it stays closed until you open it', condition: 'depends on {text}, this rule stays behind',
  pattern: 'the rule for {text} stays behind', rewrite: 'the change of the path {text} stays behind', header: 'the header {text} stays behind',
  handler: 'the part {text} stays behind', wildcard_path: 'the path {text} needs a name without an asterisk', answer: 'the page for {text} has no text any more',
};
const CLOSED = { sign_in: 'asked another program who may enter: it stays closed until you open it', condition: 'lets in by a rule that was not understood: it stays closed until you open it', path: 'the path {text} stays closed until you open it' };
const wordsOf = ({ kind, code, text }) => t((kind === 'closed' && CLOSED[code]) || TROUBLES[code] || code, { text });
const LAMPS = { ok: 'ok', changed: 'ok', closed: 'warn', lost: 'bad' };

export const programName = unit => (unit?.startsWith('container:') ? t('container {name}', { name: unit.slice(10) }) : unit);

/** One line for a site: the entry that only leads to HTTPS says nothing new. */
function linesOf(sites) {
  const secure = new Set(sites.filter(site => site.protocol === 'https').map(site => site.host));
  return sites.filter(site => !(site.to.join() === 'https' && secure.has(site.host)));
}
const usual = { http: 80, https: 443 };
const addressOf = site => `${site.host || (site.protocol === 'tcp' || site.protocol === 'udp' ? t('port') : t('any name'))}${usual[site.protocol] === site.port ? '' : `${site.host ? ':' : ' '}${site.port}`}${site.protocol === 'udp' ? '/udp' : ''}`;

function Site({ site }) {
  const troubles = site.troubles.filter(item => item.kind !== 'note');
  return html`<li class=${site.state}><${Lamp} state=${LAMPS[site.state]} /><b>${addressOf(site)}</b><span class="mono">${site.to.join(', ') || t('stays behind')}</span>
    ${troubles.length > 0 && html`<small>${troubles.map(wordsOf).join('; ')}</small>`}</li>`;
}

function Found({ server, onDone }) {
  const [agreed, setAgreed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const lines = linesOf(server.sites);
  const lost = lines.filter(site => site.state === 'lost'), closed = lines.filter(site => site.state === 'closed');
  const movable = lines.length - lost.length;
  const title = server.container ? t('{engine} in the container {name}', { engine: server.label, name: server.container }) : t('{engine} on this server', { engine: server.label });
  const move = async () => {
    setBusy(true);
    const answer = await attempt(() => api('/moving', 'POST', { id: server.id, agreed }));
    if (answer) {
      await refresh().catch(() => {});
      setResult(answer);
      if (!answer.surprises.length) location.hash = '#/changes';
      if (answer.alone && !answer.surprises.length) await applyChanges({ take_over: true });
      else toast(t('Everything is here now. Look at the changes and apply them.'));
    }
    setBusy(false);
    if (answer && !answer.surprises.length) onDone?.();
  };
  if (server.error) return html`<section class="plate stack"><h2>${title}</h2><p>${t('Its configuration could not be read. Paste it below, or publish its sites by hand.')}</p>${server.warnings.map(item => html`<p class="mono">${item}</p>`)}</section>`;
  if (result?.surprises.length) return html`<section class="plate stack moving"><h2>${title}</h2><${Note} kind="warn">${t('These could not come along after all:')}<//><ul class="moving-list">${result.surprises.map(site => html`<${Site} site=${site} />`)}</ul>
    <footer class="form-foot"><a class="button primary" href="#/changes">${t('Show the changes')}</a></footer></section>`;
  return html`<section class="plate stack moving"><header><h2>${title}</h2><p>${tn('{n} site can move here with its certificates and rules.|{n} sites can move here with their certificates and rules.', movable)}</p></header>
    <ul class="moving-list">${lines.map(site => html`<${Site} key=${`${site.host}:${site.port}:${site.protocol}`} site=${site} />`)}</ul>
    ${server.warnings.length > 0 && html`<details><summary>${t('Remarks')}</summary><ul>${server.warnings.map(item => html`<li>${item}</li>`)}</ul></details>`}
    <p class="muted">${server.container ? t('The container is stopped, not deleted. If a site does not open afterwards, it starts again by itself.') : t('The old server is stopped, not removed. If a site does not open afterwards, it starts again by itself.')}</p>
    ${movable > 0 && lost.length + closed.length > 0 && html`<${Switch} checked=${agreed} onChange=${setAgreed} label=${[lost.length && tn('{n} site stops working|{n} sites stop working', lost.length), closed.length && tn('{n} stays closed for now|{n} stay closed for now', closed.length)].filter(Boolean).join(', ')} hint=${t('That is fine, move the rest')} />`}
    ${movable > 0 && html`<footer class="form-foot"><${Button} kind="primary" busy=${busy} disabled=${lost.length + closed.length > 0 && !agreed} onClick=${move}>${busy ? t('Moving…') : tn('Move {n} site|Move {n} sites', movable)}<//></footer>`}</section>`;
}

/** Web servers that work on this machine without the manager. ``quiet`` says nothing when there are none. */
export function MovingIn({ quiet, children }) {
  const { data, error, reload } = useLoad(() => api('/moving'), []);
  const again = async () => { const fresh = await attempt(() => api('/moving?again=true')); if (fresh) reload(); };
  if (data?.servers.length) return html`<div class="stack">${data.servers.map(server => html`<${Found} key=${server.id} server=${server} onDone=${reload} />`)}</div>`;
  if (quiet) return data || error ? children : null;
  return html`<section class="plate stack"><h2>${t('Move from another web server')}</h2>
    <p>${error || (data ? t('No other nginx, Caddy or HAProxy works on this server, neither installed nor in a container on ports 80 and 443.') : t('Looking for web servers here…'))}</p>
    <div class="actions"><${Action} disabled=${!data && !error} onClick=${again}>${t('Look again')}<//></div></section>`;
}

/** After the first start: the server that was here has been read and only waits for one click. */
export function Arrived() {
  const item = store.insights.find(insight => insight.code === 'moved_in');
  if (!item || !store.changes?.dirty) return null;
  const { kind, sites, left } = item.data;
  const lost = left.filter(site => site.state === 'lost');
  const start = async () => {
    if (lost.length && !await confirmAction({ title: tn('{n} site stops working|{n} sites stop working', lost.length), text: lost.map(addressOf).join(', '), action: t('Manage it from here') })) return;
    await applyChanges({ take_over: true });
  };
  return html`<section class="plate arrived"><div><h2>${t('{engine} was already here', { engine: engineName(kind) })}</h2>
      <p>${tn('Its {n} site is set up in the manager. Nothing has changed for visitors yet.|Its {n} sites are set up in the manager. Nothing has changed for visitors yet.', sites)}</p>
      ${left.length > 0 && html`<ul class="moving-list">${left.map(site => html`<${Site} site=${site} />`)}</ul>`}</div>
    <div class="actions"><a class="button" href="#/changes">${t('Show the changes')}</a><${Button} kind="primary" busy=${store.applying} onClick=${start}>${t('Manage it from here')}<//></div></section>`;
}
