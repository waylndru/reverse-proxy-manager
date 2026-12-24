// Looking back: the last day of the network under the map.
import { html, useEffect, useMemo, useState, Icon, Button } from './ui.js';
import { useWidth } from './charts.js';
import { api, language, t, store, serviceState, titleOf } from './core.js';

const BROKEN = 0.95; // a single missed sample is not an outage
const STEP_MS = 220;

/** The network as it was in one interval, in the shape of a live snapshot. */
export function snapshotAt(timeline, index) {
  const at = (name, field) => timeline.proxies[name]?.[field]?.[index] ?? null;
  const standing = name => { const up = at(name, 'up'); return up == null ? null : up >= BROKEN; };
  const proxies = {}, trouble = {};
  for (const backend of store.backends) {
    if (at(backend.name, 'req') == null) continue;
    const rate = at(backend.name, 'req'), up = standing(backend.name);
    proxies[backend.name] = { backend: { rps: rate, cps: rate, e4: at(backend.name, 'e4'), e5: at(backend.name, 'e5') }, servers: Object.fromEntries(backend.servers.map(server => [server.name, { up }])) };
    const hosts = store.frontends.flatMap(frontend => frontend.routing_rules.filter(rule => rule.backend_id === backend.id && rule.rule_type === 'host').map(rule => `site:${rule.match_value}`));
    const errors = at(backend.name, 'e5');
    if (hosts.some(host => standing(host) === false) || (errors * timeline.step >= 5 && errors >= rate / 2)) trouble[backend.name] = { kind: 'answers' };
  }
  for (const route of store.passthrough) {
    const name = `rpm_pt_tls_${route.id}`;
    if (at(name, 'req') != null) proxies[name] = { backend: { rps: at(name, 'req'), cps: at(name, 'req') }, servers: { passthrough_target: { up: standing(name) } } };
  }
  return { ok: true, proxies, trouble, index, total: { rps: at('*', 'req'), out: at('*', 'bout') } };
}
/** Services as they are set up today, minus the maintenance that began later. */
export const pastBackends = () => store.backends.map(backend => ({ ...backend, maintenance: false }));
export const brokenAt = live => pastBackends().filter(backend => ['down', 'failing'].includes(serviceState(backend, live)));

export function useTimeline() {
  const [timeline, setTimeline] = useState(null);
  useEffect(() => {
    const load = () => api('/metrics/timeline').then(setTimeline).catch(() => {});
    load();
    const timer = setInterval(load, 300000);
    return () => clearInterval(timer);
  }, []);
  return timeline;
}
export const momentName = seconds => new Date(seconds * 1000).toLocaleString(language, { day: 'numeric', month: 'long', hourCycle: 'h23', hour: '2-digit', minute: '2-digit' });

export function TimeBar({ timeline, moment, onChange }) {
  const [ref, width] = useWidth(900);
  const [playing, setPlaying] = useState(false);
  const last = timeline.t.length - 1;
  const index = moment == null ? last : Math.max(0, timeline.t.findIndex(ts => ts >= moment));
  const go = next => onChange(next >= last ? null : timeline.t[next]);
  useEffect(() => {
    if (!playing) return undefined;
    if (index >= last) { setPlaying(false); return undefined; }
    const timer = setTimeout(() => go(index + 1), STEP_MS);
    return () => clearTimeout(timer);
  }, [playing, index]);

  const height = 46, x = position => (position / last) * width;
  const { area, marks } = useMemo(() => {
    const total = timeline.proxies['*']?.req || [];
    const peak = Math.max(0.01, ...total.map(value => value || 0));
    const top = value => (height - Math.sqrt((value || 0) / peak) * (height - 8)).toFixed(1);
    // One lane per service that failed. What is down all day long is no news.
    const seen = total.filter(value => value != null).length;
    const failed = new Map();
    timeline.t.forEach((_, position) => {
      if (total[position] == null) return;
      for (const { id } of brokenAt(snapshotAt(timeline, position))) failed.set(id, [...(failed.get(id) || []), position]);
    });
    const lanes = [...failed.values()].filter(positions => positions.length < seen).slice(0, 6);
    return {
      area: `M0 ${height}${total.map((value, position) => `L${x(position).toFixed(1)} ${top(value)}`).join('')}L${width} ${height}Z`,
      marks: lanes.flatMap((positions, lane) => positions.reduce((runs, position) => {
        const run = runs.at(-1);
        if (run && run.to === position - 1) run.to = position; else runs.push({ lane, from: position, to: position });
        return runs;
      }, [])),
    };
  }, [timeline, width, store.backends]);
  const hours = useMemo(() => {
    const every = width > 900 ? 2 : width > 500 ? 4 : 6;
    return timeline.t.flatMap((ts, position) => {
      const date = new Date(ts * 1000);
      return date.getMinutes() === 0 && date.getHours() % every === 0 && x(position) > 20 && x(position) < width - 20 ? [{ position, text: `${String(date.getHours()).padStart(2, '0')}:00` }] : [];
    });
  }, [timeline, width]);
  return html`<div class="timebar ${moment == null ? '' : 'past'}">
    <button type="button" class="icon-button play" aria-label=${playing ? t('Pause') : t('Play the last day')} title=${playing ? t('Pause') : t('Play the last day')}
      onClick=${() => { if (!playing && index >= last) go(0); setPlaying(!playing); }}><${Icon} name=${playing ? 'pause' : 'play'} /></button>
    <div class="timebar-track" ref=${ref}><svg width=${width} height=${height + 20} aria-hidden="true">
        <path class="timebar-area" d=${area} />
        ${marks.map(({ lane, from, to }) => html`<rect key=${`${lane}-${from}`} class="timebar-trouble" x=${x(from) - 2} y=${lane * 7} width=${x(to) - x(from) + 4} height="5" rx="2.5" />`)}
        <path class="timebar-base" d="M0 ${height}H${width}" />
        ${hours.map(({ position, text }) => html`<text key=${position} x=${x(position)} y=${height + 16} text-anchor="middle">${text}</text>`)}
        <path class="timebar-cursor" d="M${Math.min(width - 2, Math.max(2, x(index)))} 0V${height}" /><circle class="timebar-stop" cx=${Math.min(width - 8, Math.max(8, x(index)))} cy=${height} r="6.5" /></svg>
      <input type="range" min="0" max=${last} value=${index} aria-label=${t('Moment on the map')} aria-valuetext=${moment == null ? t('Now') : momentName(moment)}
        onInput=${event => { setPlaying(false); go(Number(event.target.value)); }} /></div>
    <${Button} disabled=${moment == null} onClick=${() => { setPlaying(false); onChange(null); }}>${t('Now')}<//></div>`;
}
