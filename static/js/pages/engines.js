import { html, useState, useEffect, Lamp, Action, Note, Dialog, useLoad } from '../ui.js';
import { t, api, attempt, refresh, dateTime, toast } from '../core.js';
import { programName } from './moving.js';

const ABOUT = {
  haproxy: 'Counts everything itself and changes servers without a reload',
  nginx: 'Found on most servers and familiar to everybody',
  caddy: 'One modern program with plugins for TCP and request limits',
};
const SUPPORT = { lts: 'Branch {branch}, long support (LTS)', stable: 'Stable branch {branch}', short: 'Branch {branch}, short support' };
const SOURCES = { distribution: 'packages of the system', project: 'packages of the project itself' };
const NOTES = {
  directive: 'This directive has no equivalent',
  native: 'Has directives of another server only; without them it works differently',
  sticky: 'A visitor stays on one server by address, not by cookie',
  stats_page: 'The built-in statistics page exists only in HAProxy; this interface keeps counting',
  acme_wildcard: 'Certificate checks of names under an asterisk go to this server only when the exact name is listed',
  stream_certificates: 'One certificate is used for all names of this TCP port',
  http3: 'The installed build cannot do HTTP/3, visitors keep using HTTP/2',
  udp_timeout: 'Silent UDP clients are forgotten after 30 seconds, this cannot be changed',
  udp_address: 'UDP answers leave from the main address of this server; if clients use another one, enter it in the entry point',
  speaks_first: 'Programs whose server speaks first (SMTP, MySQL, FTP) do not open on this TCP port; give them a port of their own',
  error: 'This cannot be translated',
};
const KINDS = { blocking: 'Stands in the way', different: 'Works differently', ignored: 'Will be left out' };

export function NoteList({ notes }) {
  return html`${Object.entries(KINDS).map(([kind, title]) => {
    const list = notes.filter(note => note.kind === kind);
    return list.length > 0 && html`<${Note} key=${kind} kind=${kind === 'blocking' ? 'bad' : kind === 'different' ? 'warn' : 'info'}><b>${t(title)}</b>
      <ul>${list.map(note => html`<li>${note.name && html`<b>${note.name}</b>${': '}`}${t(NOTES[note.code] || note.code)}${note.text && html`<br /><code>${note.text}</code>`}</li>`)}</ul><//>`;
  })}`;
}
export const conflictText = conflict => t(conflict.can_stop ? 'Port {port} is used by {name}. It can be stopped when you apply the changes.' : 'Port {port} is used by {name}. Free it first: the manager does not touch this program.', { port: `${conflict.port}${conflict.protocol === 'udp' ? '/udp' : ''}`, name: programName(conflict.unit) || conflict.process });

function Switching({ server, onClose }) {
  const { data, error } = useLoad(() => api(`/engines/${server.name}/preview`), [server.name]);
  const blocked = !data || data.error || data.notes.some(note => note.kind === 'blocking') || data.conflicts.some(conflict => !conflict.can_stop);
  const choose = async () => {
    if (!await attempt(() => api('/engine', 'POST', { engine: server.name }))) return;
    await refresh(); location.hash = '#/changes';
  };
  return html`<${Dialog} title=${t('Hand the sites over to {name}?', { name: server.label })} onClose=${onClose}><div class="stack">
    <p>${t('Services, entry points and certificates stay as they are, only the server behind them changes. You will see the new configuration before anything happens. When you apply it, every site is checked, and the previous server returns if one stops answering.')}</p>
    ${!data && !error && html`<p class="muted">${t('Translating your configuration…')}</p>`}
    ${error && html`<${Note} kind="bad">${error.message || String(error)}<//>`}
    ${data && html`<${NoteList} notes=${data.notes} />${data.conflicts.map(conflict => html`<${Note} kind=${conflict.can_stop ? 'warn' : 'bad'}>${conflictText(conflict)}<//>`)}
      ${data.error && html`<${Note} kind="bad">${data.error}<//>`}
      ${!blocked && !data.notes.length && html`<${Note}>${t('Everything you have set up works on {name} the same way.', { name: server.label })}<//>`}`}
    <footer class="form-foot"><${Action} onClick=${onClose}>${t('Cancel')}<//><${Action} kind="primary" disabled=${blocked} onClick=${choose}>${t('Show the changes')}<//></footer></div><//>`;
}

export function Engines() {
  const overview = useLoad(() => api('/engines'), []);
  const [target, setTarget] = useState(null);
  const { data } = overview;
  const job = data?.job || {};
  useEffect(() => {
    if (!job.running) return undefined;
    let over = false;
    const timer = setInterval(async () => {
      const next = await api('/engines').catch(() => null);
      if (!next || next.job.running || over) return;
      over = true; // a slow answer must not be followed by a second one
      clearInterval(timer); overview.reload(); await refresh();
      if (next.job.kind === 'install') toast(next.job.ok ? next.job.message : t('The installation failed'), next.job.ok ? 'ok' : 'bad');
    }, 2000);
    return () => clearInterval(timer);
  }, [job.running, job.started]);
  useEffect(() => { if (data?.stale && !job.running) api('/engines/refresh', 'POST').then(overview.reload).catch(() => {}); }, [Boolean(data)]);
  if (!data) return html`<section class="plate stack"><h2>${t('Web server')}</h2><p class="muted">${overview.error || t('Looking which versions there are…')}</p></section>`;
  const install = async (server, channel) => { await attempt(() => api(`/engines/${server.name}/install`, 'POST', { channel })); overview.reload(); };
  return html`<section class="plate stack"><h2>${t('Web server')}</h2><p>${t('Everything here works on any of the three. Install another one and hand your sites over to it whenever you like, and back again.')}</p>
    <ul class="engines">${data.servers.map(server => {
      const working = job.running && job.kind === 'install' && job.engine === server.name;
      const offers = server.channels.filter(channel => channel.version && (server.installed ? channel.newer : true));
      return html`<li key=${server.name} class=${server.live ? 'live' : ''}><div class="engine-name"><${Lamp} state=${server.live ? 'ok' : 'idle'} /><b>${server.label}</b><span>${server.version || t('not installed')}</span></div>
        <p class="muted">${t(ABOUT[server.name])}</p>
        ${server.support && html`<p class="muted">${server.name === 'caddy' ? t('Stable releases only') : t(SUPPORT[server.support], { branch: server.version.split('.').slice(0, 2).join('.') })}${server.waiting && !server.version.startsWith(`${server.waiting}.`) ? `. ${t('The newer LTS {branch} is not packaged for this system yet', { branch: server.waiting })}` : ''}</p>`}
        <div class="actions">${server.live ? html`<em>${t('serves your sites')}</em>` : server.installed && html`<${Action} kind="primary" onClick=${() => setTarget(server)}>${t('Switch to {name}', { name: server.label })}<//>`}
          ${working ? html`<span class="muted">${t('Installing, this takes a minute or two…')}</span>` : offers.map(channel => html`<${Action} key=${channel.id} disabled=${job.running} title=${server.name === 'caddy' ? undefined : t(SOURCES[channel.id])} onClick=${() => install(server, channel.id)}>${t(server.installed ? 'Update to {version}' : 'Install {version}', { version: channel.version })}<//>`)}
          ${server.installed && !offers.length && !working && server.channels.every(channel => channel.version) && html`<span class="muted">${t('no updates')}</span>`}</div>
        ${server.name !== 'caddy' && offers.length > 1 && html`<small class="muted">${t('The first is from the packages of the system, the second from the project itself')}</small>`}</li>`;
    })}</ul>
    ${job.ok === false && html`<${Note} kind=${job.kind === 'refresh' ? 'warn' : 'bad'}><b>${job.kind === 'refresh' ? t('New versions could not be checked') : t('The installation failed')}</b><pre class="job">${job.message}</pre><//>`}
    <footer class="form-foot"><span class="muted">${data.checked ? t('Versions checked {date}', { date: dateTime(data.checked) }) : ''}</span><${Action} disabled=${job.running} onClick=${async () => { await attempt(() => api('/engines/refresh', 'POST')); overview.reload(); }}>${job.running && job.kind === 'refresh' ? t('Checking…') : t('Check for new versions')}<//></footer>
    ${target && html`<${Switching} server=${target} onClose=${() => setTarget(null)} />`}</section>`;
}
