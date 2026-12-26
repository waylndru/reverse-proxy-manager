// Application shell: sign-in, navigation, change status, command palette.
import { html, render } from '/static/vendor/preact-htm.js';
import { useState, useEffect, useRef, Icon, Lamp, Action, Toasts, ConfirmHost, Text, Field, Form, Submit } from './ui.js';
import { SOURCE, t, tn, api, attempt, store, update, useStore, refresh, refreshReview, serverNow, connect, disconnect, addressesOf, ruleLabel, serviceState, lampOf, titleOf, lineStyle, neverApplied, applyChanges, node, openNode } from './core.js';
import { Overview } from './pages/overview.js';
import { Services } from './pages/services.js';
import { Entries } from './pages/entries.js';
import { Requests } from './pages/requests.js';
import { Guard, blockClient } from './pages/guard.js';
import { People } from './pages/people.js';
import { Assistants } from './pages/assistants.js';
import { Certificates } from './pages/certificates.js';
import { Changes } from './pages/changes.js';
import { Trace } from './pages/trace.js';
import { Servers } from './pages/servers.js';
import { Settings } from './pages/settings.js';

const PAGES = [
  ['overview', 'Map', Overview], ['services', 'Services', Services], ['entries', 'Entry points', Entries],
  ['requests', 'Requests', Requests], ['guard', 'Protection', Guard], ['people', 'People', People], ['assistants', 'Assistants', Assistants],
  ['trace', 'Route check', Trace], ['certificates', 'Certificates', Certificates],
  ['changes', 'Changes', Changes], ['servers', 'Servers', Servers], ['settings', 'Settings', Settings],
];

const readRoute = () => {
  const [path, query = ''] = location.hash.replace(/^#\/?/, '').split('?');
  const [page, target] = path.split('/');
  return { page: PAGES.some(([id]) => id === page) ? page : 'overview', target: target || null, query: new URLSearchParams(query) };
};

export function setTheme(theme) {
  if (theme === 'auto') { localStorage.removeItem('rpm.theme'); delete document.documentElement.dataset.theme; }
  else { localStorage.setItem('rpm.theme', theme); document.documentElement.dataset.theme = theme; }
}

function Login() {
  const [form, setForm] = useState({ username: '', password: '', code: '' });
  const [step, setStep] = useState('password');
  const [error, setError] = useState('');
  const submit = async () => {
    setError('');
    try {
      const { code, ...rest } = form;
      const { user } = await api('/auth/login', 'POST', step === 'code' ? { ...rest, code } : rest);
      update({ user });
      try { await start(); } catch (problem) { update({ ready: false, failed: problem.message }); setTimeout(boot, 3000); }
    } catch (problem) {
      if (problem.detail?.code === 'second_factor') { if (step === 'code') setError(t('This code does not fit')); setStep('code'); setForm({ ...form, code: '' }); }
      else { setError(problem.status === 401 ? t('Wrong user name or password') : problem.message); if (problem.status === 401) setStep('password'); }
    }
  };
  return html`<main class="login"><svg class="login-lines" viewBox="0 0 1200 800" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
      <g fill="none" stroke-width="16" stroke-linejoin="round">${[[0, 370, 60], [5, 390, 220], [6, 410, 560], [9, 430, 720]].map(([line, y, end]) => html`<path style=${{ stroke: `var(--line-${line})` }} d=${`M600 ${y}H${800 - Math.abs(400 - y) * 0.42}L${800 - Math.abs(400 - y) * 0.42 + Math.abs(end - y)} ${end}H1300M600 ${y}H${400 + Math.abs(400 - y) * 0.42}L${400 + Math.abs(400 - y) * 0.42 - Math.abs(end - y)} ${end}H-100`} />`)}</g></svg>
    <${Form} onSubmit=${submit}><img src="/static/icon.svg" width="52" height="52" alt="" /><h1>Reverse Proxy Manager</h1>
    ${!store.configured ? html`<p>${t('Create the owner account on the server first:')}</p><pre>sudo reverse-proxy-managerctl user create</pre>` : step === 'code' ? html`
    <p>${t('Type the code from your phone. A recovery code works too.')}</p>
    <${Field} label=${t('Code from the phone')} error=${error}><${Text} key="code" class="code-input" inputmode="numeric" autocomplete="one-time-code" value=${form.code} onInput=${code => setForm({ ...form, code })} autofocus required /><//>
    <${Submit}>${t('Sign in')}<//><button type="button" class="link" onClick=${() => { setStep('password'); setError(''); }}>${t('Back')}</button>` : html`
    <${Field} label=${t('User name')}><${Text} value=${form.username} onInput=${username => setForm({ ...form, username })} autocomplete="username" autofocus required /><//>
    <${Field} label=${t('Password')} error=${error}><${Text} type="password" value=${form.password} onInput=${password => setForm({ ...form, password })} autocomplete="current-password" required /><//>
    <${Submit}>${t('Sign in')}<//>`}
    <a class="source" href=${SOURCE} target="_blank" rel="noreferrer">${t('Source code')}</a><//></main>`;
}

function PendingBanner() {
  const { changes } = store;
  const [, tick] = useState(0);
  const pending = changes?.pending;
  useEffect(() => {
    if (!pending) return undefined;
    let asked = 0, asking = false;
    const timer = setInterval(() => {
      tick(value => value + 1);
      if (asking || serverNow() < pending.deadline * 1000 + 3000 || Date.now() - asked < 5000) return;
      asking = true;
      refreshReview().catch(() => {}).finally(() => { asking = false; asked = Date.now(); });
    }, 1000);
    return () => clearInterval(timer);
  }, [pending?.deadline]);
  if (!pending) return null;
  const left = Math.max(0, Math.ceil(pending.deadline - serverNow() / 1000));
  return html`<div class="pending" role="alert"><strong class="countdown">${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}</strong>
    <p>${t('The new configuration is running. Check your sites and keep it, or the previous one comes back.')}</p>
    <${Action} onClick=${async () => { await attempt(() => api('/changes/rollback', 'POST'), t('The previous configuration is back')); await refreshReview(); }}>${t('Undo now')}<//>
    <${Action} kind="primary" onClick=${async () => { await attempt(() => api('/changes/confirm', 'POST'), t('The new configuration stays')); await refreshReview(); }}>${t('Keep it')}<//></div>`;
}

function ChangeStatus() {
  const { changes, live } = store;
  if (!store.connected) return html`<span class="change-status bad" role="status"><${Lamp} state="bad" />${t('No connection to the manager')}</span>`;
  if (live && live.ts && !live.ok && !neverApplied()) return html`<a class="change-status bad" href="#/settings"><${Lamp} state="bad" />${t('{engine} is not answering')}</a>`;
  if (!changes) return null;
  if (changes.pending) return html`<a class="change-status warn" href="#/changes"><${Lamp} state="warn" />${t('Waiting for confirmation')}</a>`;
  if (!changes.dirty) return html`<a class="change-status" href="#/changes"><${Lamp} state="ok" />${t('Everything is applied')}</a>`;
  const count = changes.items?.length;
  const words = count ? tn('{n} change to apply|{n} changes to apply', count) : t('Changes to apply');
  // Something to decide or to read first: that is what the page is for.
  if (!store.applying && (changes.error || changes.engine || changes.conflicts?.length || !changes.known || neverApplied())) return html`<a class="change-status dirty" href="#/changes">${words}</a>`;
  return html`<div class="apply-now"><button type="button" class="change-status dirty" disabled=${store.applying} aria-busy=${Boolean(store.applying)} onClick=${() => applyChanges()}>${store.applying ? t('Applying and checking…') : words}</button>
    <a href="#/changes">${t('See what changes')}</a></div>`;
}

function NewVersion() {
  const { release } = store;
  return release?.available && html`<a class="new-version" href="#/settings/updates" title=${t('Version {version} is out', { version: release.latest })}><${Icon} name="up" /><span>${t('Version {version} is out', { version: release.latest })}</span></a>`;
}

/** Which server this tab shows. Not there while there is only one. */
function Whose() {
  const { nodes } = store;
  if (!nodes.length && !node) return null;
  const list = node && !nodes.some(item => item.id === node.id) ? [node, ...nodes] : nodes;
  return html`<label class="whose ${node ? 'elsewhere' : ''}"><span class="sr">${t('Server')}</span><select value=${node?.id ?? ''} onChange=${event => openNode(list.find(item => item.id === Number(event.target.value)))}>
    <option value="">${t('This server')}</option>${list.map(item => html`<option key=${item.id} value=${item.id}>${item.name}${item.ok === false ? ` (${t('no connection')})` : ''}</option>`)}</select><${Icon} name="down" /></label>`;
}

function Palette({ onClose }) {
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const ref = useRef(null);
  useEffect(() => { ref.current.showModal(); }, []);
  const go = hash => () => { location.hash = hash; };
  const { theme } = document.documentElement.dataset;
  const dark = theme ? theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  const items = [
    ...PAGES.map(([id, name]) => ({ kind: t('Page'), name: t(name), run: go(`#/${id}`) })),
    { kind: t('Action'), name: t('Publish a service'), run: go('#/services/new') },
    { kind: t('Action'), name: t('Open a port'), run: go('#/services/port') },
    { kind: t('Action'), name: t('Add a remote desktop'), run: go('#/services/rdp') },
    { kind: t('Action'), name: dark ? t('Day colours') : t('Night colours'), run: () => setTheme(dark ? 'light' : 'dark') },
    ...[['notifications', 'Notifications'], ['copies', 'Copies'], ['import', 'Import a configuration'], ['updates', 'Updates'], ['account', 'Account']].filter(([id]) => !node || !['copies', 'account', 'notifications'].includes(id)).map(([id, name]) => ({ kind: t('Settings'), name: t(name), run: go(`#/settings/${id}`) })),
    ...(node ? [{ kind: t('Server'), name: t('This server'), run: () => openNode(null) }] : []),
    ...store.nodes.filter(item => item.id !== node?.id).map(item => ({ kind: t('Server'), name: item.name, extra: item.address, run: () => openNode(item) })),
    ...store.backends.map(backend => ({ kind: t('Service'), name: titleOf(backend), style: lineStyle(backend), extra: addressesOf(backend).map(item => item.rule && ruleLabel(item.rule)).filter(Boolean).join(', '), lamp: lampOf[serviceState(backend)], run: go(`#/services/${backend.id}`) })),
    ...store.frontends.map(frontend => ({ kind: t('Entry point'), name: frontend.name, extra: `:${frontend.bind_port}`, run: go(`#/entries/${frontend.id}`) })),
    ...store.certificates.map(certificate => ({ kind: t('Certificate'), name: certificate.domain, extra: certificate.san_domains, run: go('#/certificates') })),
  ];
  const text = query.trim().toLowerCase();
  const found = items.filter(item => `${item.name} ${item.extra || ''} ${item.kind}`.toLowerCase().includes(text)).slice(0, 12);
  if (/^[\d.]{7,15}$|^[0-9a-f:]*:[0-9a-f:]+$/.test(text)) {
    found.push({ kind: t('Action'), name: t('Everything from {ip}', { ip: text }), run: go(`#/requests?q=${encodeURIComponent(text)}`) }, { kind: t('Action'), name: t('Block {ip} for a day', { ip: text }), run: () => blockClient(text, 86400) });
  } else if (/[^\s]\.[^\s]/.test(text)) found.push({ kind: t('Action'), name: t('Check the route of {url}', { url: query.trim() }), run: go(`#/trace?url=${encodeURIComponent(query.trim())}`) });
  const choose = item => { item?.run(); onClose(); };
  const key = event => {
    if (event.key === 'ArrowDown') { event.preventDefault(); setActive(value => Math.min(found.length - 1, value + 1)); }
    else if (event.key === 'ArrowUp') { event.preventDefault(); setActive(value => Math.max(0, value - 1)); }
    else if (event.key === 'Enter') { event.preventDefault(); choose(found[active]); }
  };
  return html`<dialog ref=${ref} class="palette" onCancel=${onClose} onMouseDown=${event => event.target === ref.current && onClose()}>
    <div><label class="palette-search"><${Icon} name="search" /><input autofocus placeholder=${t('Service, address or page')} aria-label=${t('Search')} value=${query}
      onInput=${event => { setQuery(event.target.value); setActive(0); }} onKeyDown=${key} /></label>
    <ul role="listbox">${found.map((item, index) => html`<li role="option" aria-selected=${index === active} class=${index === active ? 'active' : ''} onMouseEnter=${() => setActive(index)} onClick=${() => choose(item)}>
      ${item.style ? html`<i class="line-dot ${item.lamp}" style=${item.style}></i>` : html`<i></i>`}<b>${item.name}</b><span>${item.extra}</span><small>${item.kind}</small></li>`)}
      ${!found.length && html`<li class="muted">${t('Nothing found')}</li>`}</ul></div></dialog>`;
}

function Shell() {
  useStore();
  const [route, setRoute] = useState(readRoute);
  const [palette, setPalette] = useState(false);
  useEffect(() => {
    const changed = () => { setRoute(readRoute()); };
    const key = event => {
      if ((event.ctrlKey || event.metaKey) && event.code === 'KeyK') { event.preventDefault(); setPalette(true); }
      else if (event.key === '/' && !/INPUT|TEXTAREA|SELECT/.test(event.target.tagName)) { event.preventDefault(); setPalette(true); }
    };
    addEventListener('hashchange', changed);
    addEventListener('keydown', key);
    return () => { removeEventListener('hashchange', changed); removeEventListener('keydown', key); };
  }, []);
  useEffect(() => {
    if (store.user) connect(['requests', 'overview'].includes(route.page));
    document.title = `${t(PAGES.find(([id]) => id === route.page)[1])} · ${node ? node.name : 'Reverse Proxy Manager'}`;
    scrollTo(0, 0);
    const nav = document.querySelector('.rail-side nav');
    const stop = nav?.querySelector('[aria-current]');
    if (stop) nav.scrollLeft = stop.offsetLeft - nav.clientWidth / 2 + stop.offsetWidth / 2;
  }, [route.page, store.user]);

  if (!store.ready) return html`<main class="login">${store.failed && html`<div class="stack"><p role="alert">${store.failed}</p>${node && html`<p><button type="button" class="button" onClick=${() => openNode(null)}>${t('Back to this server')}</button></p>`}</div>`}</main>`;
  if (!store.user) return html`<${Login} /><${Toasts} />`;
  const Page = PAGES.find(([id]) => id === route.page)[2];
  return html`<div class="shell"><aside class="rail-side"><a class="brand" href="#/overview"><img src="/static/icon.svg" width="34" height="34" alt="" /><span>Reverse Proxy Manager</span></a><${Whose} />
      <nav aria-label=${t('Main')}>${PAGES.map(([id, name]) => html`<a key=${id} href="#/${id}" aria-current=${id === route.page ? 'page' : undefined}><i></i><span>${t(name)}</span></a>`)}</nav>
      <div class="rail-foot"><button type="button" class="search-button" onClick=${() => setPalette(true)}><${Icon} name="search" /><span>${t('Search')}</span><kbd>Ctrl K</kbd></button><${NewVersion} /><${ChangeStatus} /></div></aside>
    <div class="content">
    <${PendingBanner} />
    <main class="page page-${route.page}"><${Page} key=${route.page} target=${route.target} query=${route.query} /></main></div></div>
    ${palette && html`<${Palette} onClose=${() => setPalette(false)} />`}
    <${Toasts} /><${ConfirmHost} />`;
}

async function start() {
  try {
    await refresh();
    update({ events: await api('/events?limit=60') });
    connect();
  } catch (error) { if (error.status !== 401) throw error; }
}
async function boot() {
  render(html`<${Shell} />`, document.getElementById('app'));
  try {
    const { configured } = await api('/auth/state');
    const signedIn = document.cookie.includes('rpm_csrf=');
    // Only 401 means signed out. After anything else, such as a restart, the session is still good.
    const user = signedIn ? await api('/auth/me').catch(error => { if (error.status === 401) return null; throw error; }) : null;
    update({ configured, user });
    if (user) await start();
    update({ ready: true, failed: null });
  } catch (error) {
    update({ failed: error.message });
    setTimeout(boot, 3000);
  }
}
// Coming back to a sleeping tab: refresh what may have changed meanwhile.
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && store.user) { connect(); refresh().catch(() => {}); }
});
export async function signOut() {
  // A failed request leaves the session open, so it must not look closed.
  if (!await attempt(() => api('/auth/logout', 'POST'))) return;
  disconnect();
  update({ user: null });
}
boot();
