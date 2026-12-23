import { html, useState, Lamp, Segmented, useLoad, useEffect } from '../ui.js';
import { t, tn, store, api, number, speed, bytes, milliseconds, clock, dateTime, serviceState } from '../core.js';
import { Scheme } from '../scheme.js';
import { LineChart, Sparkline } from '../charts.js';
import { describeInsight, describeEvent, insightLink, toneOf } from '../insights.js';

function headline() {
  const { live, backends } = store;
  if (!live) return { state: 'idle', text: t('Reading the state of HAProxy') };
  if (!live.ok) return { state: 'bad', text: t('HAProxy is not answering') };
  const used = backends.filter(backend => backend.enabled);
  const down = used.filter(backend => serviceState(backend) === 'down');
  if (down.length === 1) return { state: 'bad', text: t('{name} is not answering', { name: down[0].name }) };
  if (down.length) return { state: 'bad', text: tn('{n} service is not answering|{n} services are not answering', down.length) };
  const partial = used.filter(backend => serviceState(backend) === 'partial');
  if (partial.length) return { state: 'warn', text: t('{name} has lost a server', { name: partial[0].name }) };
  if (!used.length) return { state: 'idle', text: t('No services yet') };
  return { state: 'ok', text: tn('{n} service is running|All {n} services are running', used.length) };
}

const RANGES = [[3600, '1 h'], [21600, '6 h'], [86400, '24 h'], [604800, '7 d'], [2592000, '30 d']];
export function History({ proxy = '*', metrics = ['req', 'errors', 'traffic', 'ms'] }) {
  const [seconds, setSeconds] = useState(21600);
  const [metric, setMetric] = useState('req');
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
    ${error ? html`<p class="muted">${error}</p>` : data ? html`<${LineChart} times=${data.t} series=${series} format=${format} label=${names[metric]} />` : html`<div class="chart-space"></div>`}</section>`;
}

export function EventList({ events, limit = 8 }) {
  if (!events.length) return html`<p class="muted">${t('Nothing has happened yet')}</p>`;
  return html`<ol class="events">${events.slice(0, limit).map(event => html`<li key=${event.id}><${Lamp} state=${toneOf(event.severity)} />
    <span>${describeEvent(event)}</span><time title=${dateTime(event.ts)}>${Date.now() / 1000 - event.ts < 43200 ? clock(event.ts) : dateTime(event.ts)}</time></li>`)}</ol>`;
}

export function Overview() {
  const { live, series, insights, events, frontends, backends } = store;
  const total = live?.total || {};
  const status = headline();
  const recent = series.slice(-90);
  return html`<div class="headline"><h1><${Lamp} state=${status.state} />${status.text}</h1>
      <dl class="readings">
        <div><dt>${t('requests')}</dt><dd>${number(total.rps)}<small>${t('/s')}</small></dd><${Sparkline} values=${recent.map(item => item.rps)} /></div>
        <div><dt>${t('to visitors')}</dt><dd>${bytes(total.out)}<small>${t('/s')}</small></dd><${Sparkline} values=${recent.map(item => item.out)} /></div>
        <div><dt>${t('connections')}</dt><dd>${number(total.sessions)}</dd><${Sparkline} values=${recent.map(item => item.sessions)} /></div>
      </dl></div>
    <section class="board plate">${frontends.length || backends.length ? html`<${Scheme} store=${store} />` : html`
      <div class="empty"><h3>${t('The board is empty')}</h3><p>${t('Import the configuration HAProxy already has, or create the first entry point.')}</p>
      <a class="button primary" href="#/settings/import">${t('Import a configuration')}</a> <a class="button" href="#/entries/new">${t('Create an entry point')}</a></div>`}</section>
    <div class="columns">
      <${History} />
      <section class="plate"><h2>${t('Needs attention')}</h2>
        ${insights.length ? html`<ul class="insights">${insights.slice(0, 6).map(item => { const { title, text } = describeInsight(item); return html`
          <li><a href=${insightLink(item)}><${Lamp} state=${toneOf(item.severity)} /><span><b>${title}</b><small>${text}</small></span></a></li>`; })}</ul>`
          : html`<p class="muted">${t('No problems found')}</p>`}
        <h2>${t('Journal')}</h2><${EventList} events=${events} limit=${6} /></section>
    </div>`;
}
