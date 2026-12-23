// Application shell: sign-in, navigation, change status, command palette.
import { html, render } from '/static/vendor/preact-htm.js';
import { useState, useEffect, useRef, Icon, Lamp, Button, Action, Toasts, ConfirmHost, Text, Field, confirmAction } from './ui.js';
import { t, tn, api, attempt, store, update, useStore, refresh, refreshReview, connect, disconnect, language, addressesOf, ruleLabel, serviceState, lampOf } from './core.js';
import { Overview } from './pages/overview.js';
import { Services } from './pages/services.js';
import { Entries } from './pages/entries.js';
import { Requests } from './pages/requests.js';
import { Certificates } from './pages/certificates.js';
import { Changes } from './pages/changes.js';
import { Trace } from './pages/trace.js';
import { Settings } from './pages/settings.js';

const PAGES = [
  ['overview', 'Scheme', Overview], ['services', 'Services', Services], ['entries', 'Entry points', Entries],
  ['requests', 'Requests', Requests], ['trace', 'Route check', Trace], ['certificates', 'Certificates', Certificates],
  ['changes', 'Changes', Changes], ['settings', 'Settings', Settings],
];

const readRoute = () => {
  const [path, query = ''] = location.hash.replace(/^#\/?/, '').split('?');
  const [page, target] = path.split('/');
  return { page: PAGES.some(([id]) => id === page) ? page : 'overview', target: target || null, query: new URLSearchParams(query) };
};

export function setTheme(theme) {
  if (theme === 'auto') { localStorage.removeItem('hpm.theme'); delete document.documentElement.dataset.theme; }
  else { localStorage.setItem('hpm.theme', theme); document.documentElement.dataset.theme = theme; }
}

function Login() {
  const [form, setForm] = useState({ username: '', password: '' });
  const [error, setError] = useState('');
  const submit = async () => {
    setError('');
    try {
      const { user } = await api('/auth/login', 'POST', form);
      update({ user });
      await start();
    } catch (problem) { setError(problem.status === 401 ? t('Wrong user name or password') : problem.message); }
  };
  return html`<main class="login"><form onSubmit=${event => { event.preventDefault(); submit(); }}>
    <img src="/static/icon.svg" width="44" height="44" alt="" /><h1>HAProxy Manager</h1>
    ${!store.configured ? html`<p>${t('Create the owner account on the server first:')}</p><pre>sudo haproxy-managerctl user create</pre>` : html`
    <${Field} label=${t('User name')}><${Text} value=${form.username} onInput=${username => setForm({ ...form, username })} autocomplete="username" autofocus required /><//>
    <${Field} label=${t('Password')} error=${error}><${Text} type="password" value=${form.password} onInput=${password => setForm({ ...form, password })} autocomplete="current-password" required /><//>
    <button class="button primary" type="submit">${t('Sign in')}</button>`}
  </form></main>`;
}

function PendingBanner() {
  const { changes } = store;
  const [, tick] = useState(0);
  const pending = changes?.pending;
  useEffect(() => {
    if (!pending) return undefined;
    const timer = setInterval(() => {
      tick(value => value + 1);
      if (pending.deadline * 1000 + 3000 < Date.now()) refreshReview().catch(() => {});
    }, 1000);
    return () => clearInterval(timer);
  }, [pending?.deadline]);
  if (!pending) return null;
  const left = Math.max(0, Math.ceil(pending.deadline - Date.now() / 1000));
  return html`<div class="pending" role="alert"><strong class="countdown">${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}</strong>
    <p>${t('The new configuration is running. Check your sites and keep it, or the previous one comes back.')}</p>
    <${Action} onClick=${async () => { await attempt(() => api('/changes/rollback', 'POST'), t('The previous configuration is back')); await refreshReview(); }}>${t('Undo now')}<//>
    <${Action} kind="primary" onClick=${async () => { await attempt(() => api('/changes/confirm', 'POST'), t('The new configuration stays')); await refreshReview(); }}>${t('Keep it')}<//></div>`;
}

function ChangeStatus() {
  const { changes, live } = store;
  if (live && live.ts && !live.ok) return html`<a class="change-status bad" href="#/settings"><${Lamp} state="bad" />${t('HAProxy is not answering')}</a>`;
  if (!changes) return null;
  if (changes.pending) return html`<a class="change-status warn" href="#/changes"><${Lamp} state="warn" />${t('Waiting for confirmation')}</a>`;
  if (!changes.dirty) return html`<a class="change-status" href="#/changes"><${Lamp} state="ok" />${t('Everything is applied')}</a>`;
  const count = changes.items?.length;
  return html`<a class="change-status dirty" href="#/changes">${count ? tn('{n} change to apply|{n} changes to apply', count) : t('Changes to apply')}</a>`;
}

function Palette({ onClose }) {
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const ref = useRef(null);
  useEffect(() => { ref.current.showModal(); }, []);
  const go = hash => () => { location.hash = hash; };
  const items = [
    ...PAGES.map(([id, name]) => ({ kind: t('Page'), name: t(name), run: go(`#/${id}`) })),
    { kind: t('Action'), name: t('Publish a service'), run: go('#/services/new') },
    ...store.backends.map(backend => ({ kind: t('Service'), name: backend.name, extra: addressesOf(backend).map(item => item.rule && ruleLabel(item.rule)).filter(Boolean).join(', '), lamp: lampOf[serviceState(backend)], run: go(`#/services/${backend.id}`) })),
    ...store.frontends.map(frontend => ({ kind: t('Entry point'), name: frontend.name, extra: `:${frontend.bind_port}`, run: go(`#/entries/${frontend.id}`) })),
    ...store.certificates.map(certificate => ({ kind: t('Certificate'), name: certificate.domain, extra: certificate.san_domains, run: go('#/certificates') })),
  ];
  const text = query.trim().toLowerCase();
  const found = items.filter(item => `${item.name} ${item.extra || ''} ${item.kind}`.toLowerCase().includes(text)).slice(0, 12);
  if (/[^\s]\.[^\s]/.test(text)) found.push({ kind: t('Action'), name: t('Check the route of {url}', { url: query.trim() }), run: go(`#/trace?url=${encodeURIComponent(query.trim())}`) });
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
      ${item.lamp && html`<${Lamp} state=${item.lamp} />`}<b>${item.name}</b><span>${item.extra}</span><small>${item.kind}</small></li>`)}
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
    if (store.user) connect(route.page === 'requests');
    document.title = `${t(PAGES.find(([id]) => id === route.page)[1])} · HAProxy Manager`;
    scrollTo(0, 0);
  }, [route.page, store.user]);

  if (!store.ready) return html`<main class="login"><span class="lamp idle"></span></main>`;
  if (!store.user) return html`<${Login} /><${Toasts} />`;
  const Page = PAGES.find(([id]) => id === route.page)[2];
  return html`<header class="topbar">
      <a class="brand" href="#/overview" aria-label="HAProxy Manager"><img src="/static/icon.svg" width="30" height="30" alt="" /></a>
      <nav aria-label=${t('Main')}>${PAGES.map(([id, name]) => html`<a key=${id} href="#/${id}" aria-current=${id === route.page ? 'page' : undefined}>${t(name)}</a>`)}</nav>
      <button type="button" class="icon-button" aria-label=${t('Search')} title="Ctrl K" onClick=${() => setPalette(true)}><${Icon} name="search" /></button>
      <${ChangeStatus} />
    </header>
    <${PendingBanner} />
    <main class="page page-${route.page}"><${Page} key=${route.page} target=${route.target} query=${route.query} /></main>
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
  const { configured } = await api('/auth/state').catch(() => ({ configured: true }));
  const signedIn = document.cookie.includes('hpm_csrf=');
  const user = signedIn ? await api('/auth/me').catch(() => null) : null;
  update({ configured, user });
  if (user) await start();
  update({ ready: true });
}
// Coming back to a sleeping tab: refresh what may have changed meanwhile.
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && store.user) { connect(); refresh().catch(() => {}); }
});
export async function signOut() {
  await attempt(() => api('/auth/logout', 'POST'));
  disconnect();
  update({ user: null });
}
boot();
