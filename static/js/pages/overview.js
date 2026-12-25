import { html, useState, Lamp, Segmented, useLoad, useEffect } from '../ui.js';
import { t, tn, store, api, number, speed, milliseconds, clock, dateTime, serviceState, titleOf, neverApplied } from '../core.js';
import { NetworkMap } from '../map.js';
import { LineChart } from '../charts.js';
import { Arrived, MovingIn } from './moving.js';
import { TimeBar, brokenAt, momentName, pastBackends, snapshotAt, useTimeline } from '../timebar.js';
import { describeInsight, describeEvent, insightLink, toneOf } from '../insights.js';

function headline() {
  const { live, backends } = store;
  if (!live) return { state: 'idle', text: t('Reading the state of {engine}') };
  if (!live.ok && neverApplied()) return { state: 'idle', text: t('Nothing is applied yet') };
  if (!live.ok) return { state: 'bad', text: t('{engine} is not answering') };
  const used = backends.filter(backend => backend.enabled);
  const down = used.filter(backend => serviceState(backend) === 'down');
  if (down.length === 1) return { state: 'bad', text: t('{name} is not answering', { name: titleOf(down[0]) }) };
  if (down.length) return { state: 'bad', text: tn('{n} service is not answering|{n} services are not answering', down.length) };
  const failing = used.filter(backend => serviceState(backend) === 'failing');
  if (failing.length === 1) return { state: 'bad', text: t('{name} answers with errors', { name: titleOf(failing[0]) }) };
  if (failing.length) return { state: 'bad', text: tn('{n} service answers with errors|{n} services answer with errors', failing.length) };
  const partial = used.filter(backend => serviceState(backend) === 'partial');
  if (partial.length) return { state: 'warn', text: t('{name} has lost a server', { name: titleOf(partial[0]) }) };
  const slow = used.filter(backend => serviceState(backend) === 'slow');
  if (slow.length) return { state: 'warn', text: t('{name} is slower than usual', { name: titleOf(slow[0]) }) };
  if (!used.length) return { state: 'idle', text: t('No services yet') };
  return { state: 'ok', text: tn('{n} service is running|All {n} services are running', used.length) };
}

const RANGES = [[3600, '1 h'], [21600, '6 h'], [86400, '24 h'], [604800, '7 d'], [2592000, '30 d']];
export function History({ proxy = '*', metrics = ['req', 'errors', 'traffic', 'ms'] }) {
  const [seconds, setSeconds] = useState(21600);
  const [metric, setMetric] = useState(metrics[0]);
  const { data, error, reload } = useLoad(() => api(`/metrics/history?proxy=${encodeURIComponent(proxy)}&seconds=${seconds}`), [proxy, seconds]);
  useEffect(() => { const timer = setInterval(reload, 60000); return () => clearInterval(timer); }, []);
  const names = { req: t('Requests'), errors: t('Errors'), traffic: t('Traffic'), ms: t('Response time') };
  const rate = values => values.map(value => (value == null ? null : value / (data.step / 60)));
  const each = values => values.map(value => (value == null ? null : value / data.step));
  const series = data && {
    req: [{ name: names.req, values: rate(data.req), tone: 'signal' }],
    errors: [{ name: t('Server errors (5xx)'), values: rate(data.e5), tone: 'signal' }, { name: t('Refused (4xx)'), values: rate(data.e4), tone: 'second' }],
    traffic: [{ name: t('To visitors'), values: each(data.bout), tone: 'signal' }, { name: t('From visitors'), values: each(data.bin), tone: 'second' }],
    ms: [{ name: names.ms, values: data.ms, tone: 'signal' }],
  }[metric];
  const format = { req: value => `${number(value)}${t('/min')}`, errors: value => `${number(value)}${t('/min')}`, traffic: speed, ms: milliseconds }[metric];
  return html`<section class="plate"><header class="plate-head"><${Segmented} label=${t('Metric')} value=${metric} onChange=${setMetric} options=${metrics.map(key => [key, names[key]])} />
    <${Segmented} label=${t('Period')} value=${seconds} onChange=${setSeconds} options=${RANGES.map(([value, name]) => [value, t(name)])} /></header>
    ${data ? html`<${LineChart} times=${data.t} series=${series} format=${format} label=${names[metric]} />` : error ? html`<p class="muted">${error}</p>` : html`<div class="chart-space"></div>`}</section>`;
}

export function EventList({ events, limit = 8 }) {
  if (!events.length) return html`<p class="muted">${t('Nothing has happened yet')}</p>`;
  return html`<ol class="events">${events.slice(0, limit).map(event => html`<li key=${event.id}><${Lamp} state=${toneOf(event.severity)} />
    <span>${describeEvent(event)}</span><time title=${dateTime(event.ts)}>${Date.now() / 1000 - event.ts < 43200 ? clock(event.ts) : dateTime(event.ts)}</time></li>`)}</ol>`;
}

function Alerts({ insights }) {
  const urgent = insights;
  if (!urgent.length) return null;
  return html`<ul class="alerts">${urgent.slice(0, 4).map(item => { const { title, text } = describeInsight(item); return html`
    <li class=${toneOf(item.severity)}><a href=${insightLink(item)}><b>${title}</b><span>${text}</span></a></li>`; })}</ul>`;
}

function PastHead({ live, moment }) {
  const broken = brokenAt(live).map(titleOf);
  const text = live.total.rps == null ? t('Nothing was recorded then') : broken.length ? t('Did not work: {names}', { names: broken.join(', ') }) : t('Everything worked');
  return html`<header class="map-head"><div><h1 class=${broken.length ? 'bad' : ''}>${momentName(moment)}</h1><p>${text}</p></div>
    <dl class="readings"><div><dt>${t('requests')}</dt><dd>${number(live.total.rps)}${t('/s')}</dd></div><div><dt>${t('to visitors')}</dt><dd>${speed(live.total.out)}</dd></div></dl></header>`;
}

export function Overview() {
  const { live, insights, events, frontends, backends } = store;
  const total = live?.total || {};
  const status = headline();
  const urgent = insights.filter(item => item.severity !== 'info');
  // The first problem is already the headline: show only its explanation there.
  const main = urgent.find(item => describeInsight(item).title === status.text);
  const advice = insights.filter(item => item.severity === 'info' && item.code !== 'moved_in');
  const timeline = useTimeline();
  const [moment, setMoment] = useState(null);
  const index = moment == null || !timeline ? -1 : timeline.t.findIndex(ts => ts >= moment);
  const past = index >= 0 ? { live: snapshotAt(timeline, index), backends: pastBackends() } : null;
  const head = past ? html`<${PastHead} live=${past.live} moment=${timeline.t[index]} />` : html`<header class="map-head"><div><h1 class=${status.state}>${status.text}</h1>${main && html`<p><a href=${insightLink(main)}>${describeInsight(main).text}</a></p>`}</div>
      <dl class="readings"><div><dt>${t('requests')}</dt><dd>${number(total.rps)}${t('/s')}</dd></div><div><dt>${t('to visitors')}</dt><dd>${speed(total.out)}</dd></div>
        <div><dt>${t('connections')}</dt><dd>${number(total.sessions)}</dd></div>${live?.turned_away > 0 && html`<div><dt>${t('turned away')}</dt><dd><a href="#/guard">${number(live.turned_away)}</a></dd></div>`}</dl></header>`;
  return html`${head}<${Arrived} />
    ${!past && html`<${Alerts} insights=${urgent.filter(item => item !== main)} />`}
    <section class="map-sheet">${frontends.length || backends.length ? html`<${NetworkMap} past=${past} />${timeline?.proxies['*'] && html`<${TimeBar} timeline=${timeline} moment=${past ? moment : null} onChange=${setMoment} />`}` : html`<${MovingIn} quiet>
      <div class="empty"><h3>${t('The map is empty')}</h3><p>${t('Import an existing HAProxy configuration, or create the first entry point.')}</p>
      <a class="button primary" href="#/settings/import">${t('Import a configuration')}</a> <a class="button" href="#/entries/new">${t('Create an entry point')}</a></div><//>`}</section>
    <div class="columns"><${History} />
      <section class="plate"><h2>${t('Journal')}</h2><${EventList} events=${events} limit=${7} />
        ${advice.length > 0 && html`<h2>${t('Worth a look')}</h2><ul class="advice">${advice.slice(0, 5).map(item => { const { title, text } = describeInsight(item); return html`<li><a href=${insightLink(item)}>${title}</a><small>${text}</small></li>`; })}</ul>`}</section></div>`;
}
