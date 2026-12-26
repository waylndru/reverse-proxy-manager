// Server access, shared state, translations and number formatting.
import { useState, useEffect } from '/static/vendor/preact-htm.js';
import ru from './ru.js';

export const language = document.documentElement.lang;
/** The license lets everyone who uses the program over a network have its source. */
export const SOURCE = 'https://github.com/waylndru/reverse-proxy-manager';

/** Translate an English source string and fill in {placeholders}. */
const ENGINES = { haproxy: 'HAProxy', nginx: 'nginx', caddy: 'Caddy' };
/** Every text may name the web server in use as {engine}. */
export const engineName = (name = store.live?.engine) => ENGINES[name] || (language === 'ru' ? 'веб-сервер' : 'the web server');
export function t(text, values) {
  let result = language === 'ru' ? ru[text] ?? text : text;
  return result.includes('{') ? result.replace(/\{(\w+)\}/g, (match, key) => values?.[key] ?? (key === 'engine' ? engineName() : match)) : result;
}

const plural = new Intl.PluralRules(language);
/** Pick a form from "one|few|many" (Russian) or "one|other" (English). */
export function tn(text, count, values) {
  const forms = t(text).split('|');
  const rule = plural.select(count);
  const index = forms.length === 3 ? { one: 0, few: 1 }[rule] ?? 2 : rule === 'one' ? 0 : 1;
  return forms[index].replace(/\{(\w+)\}/g, (match, key) => ({ n: number(count), engine: engineName(), ...values })[key] ?? match);
}

// ---- formatting ----
const plain = new Intl.NumberFormat(language, { maximumFractionDigits: 0 });
const precise = new Intl.NumberFormat(language, { maximumFractionDigits: 1 });
export const number = value => (value == null ? '–' : (Math.abs(value) < 10 ? precise : plain).format(value));
export function bytes(value) {
  if (value == null) return '–';
  const units = language === 'ru' ? ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'] : ['B', 'KB', 'MB', 'GB', 'TB'];
  let index = 0;
  while (value >= 1000 && index < units.length - 1) { value /= 1000; index += 1; }
  return `${number(value)} ${units[index]}`;
}
export const speed = value => `${bytes(value)}${t('/s')}`;
export function milliseconds(value) {
  if (value == null) return '–';
  return value < 1000 ? `${number(Math.round(value))} ${t('ms')}` : `${precise.format(value / 1000)} ${t('s')}`;
}
export function duration(seconds) {
  if (seconds == null) return '–';
  const units = [[86400, t('d')], [3600, t('h')], [60, t('min')], [1, t('s')]];
  for (let index = 0; index < units.length; index += 1) {
    const [size, name] = units[index];
    if (seconds < size && size > 1) continue;
    const main = `${Math.floor(seconds / size)} ${name}`;
    const next = units[index + 1];
    const rest = next && index < 2 ? Math.floor((seconds % size) / next[0]) : 0;
    return rest ? `${main} ${rest} ${next[1]}` : main;
  }
  return `0 ${t('s')}`;
}
const toDate = value => (typeof value === 'number' ? new Date(value * 1000)
  : new Date(/Z|[+-]\d\d:\d\d$/.test(value) ? value : `${value}Z`));
export const clock = value => toDate(value).toLocaleTimeString(language, { hourCycle: 'h23', hour: '2-digit', minute: '2-digit', second: '2-digit' });
export const dateTime = value => (value ? toDate(value).toLocaleString(language, { day: 'numeric', month: 'short', hourCycle: 'h23', hour: '2-digit', minute: '2-digit' }) : '–');
export const dateOnly = value => (value ? toDate(value).toLocaleDateString(language, { day: 'numeric', month: 'long', year: 'numeric' }) : '–');
export const daysUntil = value => (value ? Math.floor((toDate(value) - Date.now()) / 86400000) : null);

// ---- shared state ----
const listeners = new Set();
export const store = {
  ready: false, user: null, configured: true,
  frontends: [], backends: [], passthrough: [], certificates: [], certificateSets: [],
  changes: null, insights: [], release: null, nodes: [], live: null, requests: [], events: [],
  connected: true, toasts: [], applying: false, applied: null,
};
export function update(values) {
  Object.assign(store, values);
  listeners.forEach(listener => listener());
}
export function useStore() {
  const [, redraw] = useState(0);
  useEffect(() => {
    const listener = () => redraw(value => value + 1);
    listeners.add(listener);
    return () => listeners.delete(listener);
  }, []);
  return store;
}

export function toast(message, kind = 'ok') {
  const id = Math.random();
  update({ toasts: [...store.toasts.slice(-2), { id, message, kind }] });
  setTimeout(() => dismissToast(id), kind === 'bad' ? 9000 : 4000);
}
export const dismissToast = id => update({ toasts: store.toasts.filter(item => item.id !== id) });

// ---- API ----
const NODE = 'rpm.node';
/** The server whose manager this tab shows; null is the one the page came from. Each tab has its own. */
export const node = (() => { try { return JSON.parse(sessionStorage.getItem(NODE)); } catch { return null; } })();
/** Everything on the page belongs to one server, so another one begins with a fresh page. */
export function openNode(server) {
  if (server) sessionStorage.setItem(NODE, JSON.stringify({ id: server.id, name: server.name, address: server.address, port: server.port }));
  else sessionStorage.removeItem(NODE);
  location.hash = '#/overview';
  location.reload();
}
// The person, and the list of servers, belong to the manager that was opened.
const HERE = /^\/(auth|account|nodes|controllers)([/?]|$)/;
export const apiPath = path => (node && !HERE.test(path) ? `/api/at/${node.id}${path}` : `/api${path}`);
const cookie = name => document.cookie.split('; ').find(item => item.startsWith(`${name}=`))?.slice(name.length + 1) || '';
function readableError(detail, status) {
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) {
    return detail.map(item => {
      const field = (item.loc || []).filter(part => part !== 'body').join(' ');
      return `${field ? `${field}: ` : ''}${(item.msg || '').replace(/^Value error, /, '')}`;
    }).join('; ');
  }
  // What stands in the way is named together with the reason.
  const blockers = (detail?.blockers || []).flatMap(item => (item.passthrough_routes || [item]).map(row => row.name));
  if (detail?.message) return `${detail.message}${blockers.length ? `: ${[...new Set(blockers)].join(', ')}` : ''}`;
  return t('The server answered with error {status}', { status });
}
let clockError = 0;
/** The time on the server: the clock of this device may be wrong. */
export const serverNow = () => Date.now() + clockError;
export async function api(path, method = 'GET', body) {
  const options = { method, headers: {} };
  if (method !== 'GET') options.headers['X-CSRF-Token'] = decodeURIComponent(cookie('rpm_csrf'));
  if (body !== undefined) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }
  let response;
  try {
    response = await fetch(apiPath(path), options);
  } catch {
    throw new Error(t('The manager does not answer. Check that its service is running.'));
  }
  // Of the server that is shown: its deadlines are told by its own clock.
  const date = Date.parse(response.headers.get(node ? 'X-Server-Date' : 'Date'));
  // The header knows whole seconds only, so a small difference means nothing.
  if (date) clockError = Math.abs(date - Date.now()) < 2000 ? 0 : date - Date.now();
  const data = await response.json().catch(() => null);
  if (response.ok) return data;
  if (response.status === 401 && path !== '/auth/login') {
    disconnect();
    update({ user: null });
  }
  const error = new Error(readableError(data?.detail, response.status));
  error.status = response.status;
  error.detail = data?.detail;
  throw error;
}

/** Run an action and report its result; returns undefined after a failure. */
export async function attempt(action, success) {
  try {
    const result = await action();
    if (success) toast(success);
    return result ?? true;
  } catch (error) {
    toast(error.message, 'bad');
    return undefined;
  }
}

const CONFIRM = 'rpm.confirm';
/** How many seconds the owner wants for a second thought; "0" is none. */
export const confirmSeconds = () => localStorage.getItem(CONFIRM) || '120';
export const rememberConfirm = value => localStorage.setItem(CONFIRM, value);
/** Apply what is saved, from any page. What came of it is in `store.applied`; a refusal by the sites opens the page of changes. */
export async function applyChanges(options = {}) {
  if (store.applying) return;
  update({ applying: true, applied: null });
  const answer = await attempt(() => api('/changes/apply', 'POST', { confirm_seconds: Number(confirmSeconds()), check_sites: true, take_over: false, ...options }));
  await refresh().catch(() => {});
  update({ applying: false, applied: answer || null });
  if (!answer) return;
  if (answer.rolled_back) { toast(t('The previous configuration was put back'), 'bad'); location.hash = '#/changes'; return; }
  toast(t('{engine} is running the new configuration'));
  const failed = answer.dns.filter(item => item.result === 'failed').map(item => item.name);
  if (failed.length) toast(t('DNS was not updated: {names}', { names: failed.join(', ') }), 'bad');
}

let writing = Promise.resolve();
/**
 * Change a part of something saved, one change after another. It is read anew each time,
 * because an assistant, the bot or another tab may have changed it since this page got it.
 */
export function amend(path, id, make) {
  const result = writing.then(async () => {
    const answer = await api(path);
    const saved = id == null ? answer : find(answer, id);
    if (!saved) throw new Error(t('It was deleted meanwhile'));
    return api(id == null ? path : `${path}/${id}`, 'PUT', make(saved));
  });
  writing = result.catch(() => {});
  return result;
}

const landed = {};
let asked = 0;
/** Answers may overtake each other: an older one must not replace a newer one. */
async function latest(name, load) {
  asked += 1;
  const mine = asked;
  const values = await load();
  if (mine > (landed[name] || 0)) { landed[name] = mine; update(values); }
}
const loadSaved = async () => {
  const [frontends, backends, passthrough, certificates, certificateSets] = await Promise.all([
    api('/frontends'), api('/backends'), api('/passthrough'), api('/certificates'), api('/certificate-sets'),
  ]);
  return { frontends, backends, passthrough, certificates, certificateSets };
};
const loadReview = async () => {
  const [changes, insights, release, { nodes }] = await Promise.all([api('/changes'), api('/insights'), api('/release'), api('/nodes').catch(() => ({ nodes: store.nodes }))]);
  return { changes, insights, release, nodes };
};
export const refreshReview = () => latest('review', loadReview);
export async function refresh() {
  await latest('saved', loadSaved);
  await refreshReview();
}

// ---- live stream ----
const averages = new Map();
/** Smooth two-second samples, so slow traffic does not flicker between zero and one. */
function smooth(live) {
  const settle = (key, row) => {
    for (const field of ['rps', 'cps', 'in', 'out']) {
      if (row[field] == null) continue;
      const name = `${key}.${field}`;
      const value = averages.has(name) ? averages.get(name) * 0.8 + row[field] * 0.2 : row[field];
      averages.set(name, value);
      row[field] = value < 0.05 ? 0 : value;
    }
  };
  for (const [name, proxy] of Object.entries(live.proxies || {})) {
    if (proxy.frontend) settle(`${name}<`, proxy.frontend);
    if (proxy.backend) settle(`${name}>`, proxy.backend);
    for (const [server, row] of Object.entries(proxy.servers)) settle(`${name}/${server}`, row);
  }
  return live;
}
/** Events after which services, entry points or settings may differ from what this page holds. */
const CHANGING = new Set(['assistant', 'applied', 'apply_failed', 'rolled_back', 'rollback_failed', 'server_changed']);
let due = null, everything = false;
/** Look at the server again soon; several events in a row cost one look. */
function lookAgain(all) {
  everything ||= all;
  due ??= setTimeout(() => {
    const load = everything ? refresh : refreshReview;
    due = null; everything = false;
    load().catch(() => {});
  }, 200);
}
const merge = (list, items, limit) => {
  const known = new Set(list.map(item => item.id));
  return [...items.filter(item => !known.has(item.id)), ...list].sort((a, b) => b.id - a.id).slice(0, limit);
};
function takeEvents(items) {
  const known = new Set(store.events.map(item => item.id));
  const fresh = items.filter(item => !known.has(item.id));
  if (!fresh.length) return;
  update({ events: merge(store.events, fresh, 60) });
  lookAgain(fresh.some(item => CHANGING.has(item.kind)));
}
let silence = null;
let stream = null;
let streamRequests = false;
export function connect(requests = streamRequests) {
  if (stream && stream.readyState !== EventSource.CLOSED && requests === streamRequests) return;
  stream?.close();
  streamRequests = requests;
  const source = stream = new EventSource(apiPath(`/live/stream?requests=${requests}`));
  stream.onopen = () => {
    clearTimeout(silence); silence = null;
    update({ connected: true });
    // The stream only brings what happens from now on, so fetch what a gap has swallowed.
    api('/events?limit=60').then(takeEvents).catch(() => {});
    if (requests && store.requests.length) api('/requests?limit=400').then(items => update({ requests: merge(store.requests, items, 400) })).catch(() => {});
  };
  // After an answer other than 200 the browser gives up for good.
  const again = async () => {
    if (source !== stream) return;
    try { await api('/auth/me'); } catch { if (source === stream) setTimeout(again, 5000); return; }
    connect();
  };
  stream.onerror = () => {
    // The server ends every stream after some minutes; that is not worth a word.
    silence ??= setTimeout(() => update({ connected: false }), 8000);
    if (source.readyState === EventSource.CLOSED) setTimeout(again, 3000);
  };
  stream.addEventListener('live', event => {
    update({ live: smooth(JSON.parse(event.data)) });
  });
  stream.addEventListener('requests', event => {
    update({ requests: merge(store.requests, JSON.parse(event.data), 400) });
  });
  stream.addEventListener('journal', event => {
    const item = JSON.parse(event.data);
    takeEvents([item]);
    if (item.kind === 'server_down') toast(t('{name} stopped answering', { name: item.subject }), 'bad');
    if (item.kind === 'server_up') toast(t('{name} answers again', { name: item.subject }));
    if (item.kind === 'site_down') toast(t('{name} does not open', { name: item.subject }), 'bad');
    if (item.kind === 'site_up') toast(t('{name} opens again', { name: item.subject }));
  });
}
export function disconnect() {
  stream?.close();
  stream = null;
  clearTimeout(silence); silence = null;
  update({ connected: true });
}

// ---- configuration helpers ----
export const find = (list, id) => list.find(item => item.id === Number(id));
export const byPriority = rules => [...rules].sort((a, b) => a.priority - b.priority || a.id - b.id);
export const ruleLabel = rule => (rule.rule_type.startsWith('path') ? `${rule.match_host || ''}${rule.match_value}` : rule.match_value);

const LINES = 12;
/** Every service keeps one of twelve line colours; the public pages use the same rule. */
export function lineNumbers(backends) {
  const taken = new Map();
  const used = new Set();
  for (const { id } of [...backends].sort((a, b) => a.id - b.id)) {
    let line = id % LINES;
    if (used.size < LINES) {
      while (used.has(line)) line = (line + 1) % LINES;
      used.add(line);
    }
    taken.set(id, line);
  }
  return taken;
}
export const lineStyle = backend => ({ '--line': backend ? `var(--line-${lineNumbers(store.backends).get(backend.id) ?? 0})` : 'var(--line-sealed)' });
/** The web server cannot answer the manager before it got the first configuration from here. */
export const neverApplied = () => store.insights.some(item => item.code === 'not_applied');
export const titleOf = backend => backend.title || backend.name;

/** Condition of a service: down, failing, partial, slow, maintenance, up, unknown or off. */
export function serviceState(backend, live = store.live) {
  if (!backend.enabled) return 'off';
  if (backend.maintenance) return 'maintenance';
  const states = Object.values(live?.proxies[backend.name]?.servers || {}).map(server => server.up);
  const trouble = live?.trouble?.[backend.name];
  if (states.length && states.every(up => up === false)) return 'down';
  if (trouble && trouble.kind !== 'slow') return 'failing';
  if (states.includes(false)) return 'partial';
  if (trouble) return 'slow';
  return !states.length || states.every(up => up === null) ? 'unknown' : 'up';
}
export const lampOf = { up: 'ok', down: 'bad', failing: 'bad', partial: 'warn', slow: 'warn', maintenance: 'warn', unknown: 'idle', off: 'idle' };
export const stateName = state => ({
  up: t('Running'), down: t('Not answering'), failing: t('Answers with errors'),
  partial: t('Lost a server'), slow: t('Slower than usual'),
  maintenance: t('Maintenance'), unknown: t('Not checked'), off: t('Switched off'),
})[state];

export function addressesOf(backend) {
  const result = [];
  for (const frontend of store.frontends) {
    for (const rule of byPriority(frontend.routing_rules)) {
      if (rule.backend_id === backend.id) result.push({ frontend, rule });
    }
    if (frontend.default_backend_id === backend.id) result.push({ frontend, rule: null });
  }
  return result;
}
