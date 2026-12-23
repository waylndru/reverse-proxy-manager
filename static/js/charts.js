// Small SVG charts. One axis each; hover or arrow keys read exact values.
import { html, useState, useEffect, useRef } from './ui.js';
import { t, language } from './core.js';

export function useWidth(initial = 600) {
  const ref = useRef(null);
  const [width, setWidth] = useState(initial);
  useEffect(() => {
    const observer = new ResizeObserver(([entry]) => setWidth(Math.max(80, Math.floor(entry.contentRect.width))));
    observer.observe(ref.current);
    return () => observer.disconnect();
  }, []);
  return [ref, width];
}
function niceTop(value) {
  if (!(value > 0)) return 1;
  const power = 10 ** Math.floor(Math.log10(value));
  return [1, 2, 2.5, 5, 10].find(step => step * power >= value) * power;
}
/** Split at gaps, so missing observations are not drawn as zero. */
function segments(values, x, y) {
  const result = [];
  let current = null;
  values.forEach((value, index) => {
    if (value == null) { current = null; return; }
    if (!current) result.push(current = []);
    current.push([x(index), y(value)]);
  });
  return result;
}
const path = points => points.map(([x, y], index) => `${index ? 'L' : 'M'}${x.toFixed(1)} ${y.toFixed(1)}`).join('');

export function Sparkline({ values, height = 28, state = 'signal' }) {
  const [ref, width] = useWidth(100);
  const top = Math.max(...values.map(value => value || 0), 0.001);
  const x = index => (index / Math.max(1, values.length - 1)) * width;
  const y = value => height - 2 - (value / top) * (height - 5);
  return html`<div ref=${ref} class="spark"><svg width=${width} height=${height} aria-hidden="true">
    ${segments(values, x, y).map(points => html`<path class="chart-line ${state}" d=${path(points)} />`)}</svg></div>`;
}

/** series: [{ name, values, tone }], times in seconds. */
export function LineChart({ times, series, format, height = 220, label }) {
  const [ref, width] = useWidth();
  const [hover, setHover] = useState(null);
  const limit = niceTop(Math.max(0, ...series.flatMap(item => item.values.map(value => value || 0))));
  const left = Math.max(30, ...[0, 0.5, 1].map(part => format(limit * part).length * 7.4 + 12)), right = 10, top = 12, bottom = 24;
  const last = times.length - 1;
  const x = index => left + (index / Math.max(1, last)) * (width - left - right);
  const y = value => top + (1 - value / limit) * (height - top - bottom);
  const span = times[last] - times[0];
  const stamp = seconds => new Date(seconds * 1000).toLocaleString(language, span > 2 * 86400
    ? { day: 'numeric', month: 'short' } : { hourCycle: 'h23', hour: '2-digit', minute: '2-digit' });
  const marks = Math.max(2, Math.min(7, Math.floor(width / 120)));
  const empty = series.every(item => item.values.every(value => value == null));
  const move = event => {
    const box = event.currentTarget.getBoundingClientRect();
    const ratio = (event.clientX - box.left - left) / (width - left - right);
    setHover(Math.max(0, Math.min(last, Math.round(ratio * last))));
  };
  const key = event => {
    const step = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
    if (step) { event.preventDefault(); setHover(value => Math.max(0, Math.min(last, (value ?? last) + step))); }
  };
  return html`<div ref=${ref} class="chart">
    ${series.length > 1 && html`<div class="legend">${series.map(item => html`<span><i class=${item.tone}></i>${item.name}</span>`)}</div>`}
    <svg width=${width} height=${height} role="img" aria-label=${label} tabindex="0" onPointerMove=${move} onPointerLeave=${() => setHover(null)} onKeyDown=${key} onBlur=${() => setHover(null)}>
      ${[0, 0.5, 1].map(part => html`<g><line class="grid" x1=${left} x2=${width - right} y1=${y(limit * part)} y2=${y(limit * part)} />
        <text class="axis" x=${left - 8} y=${y(limit * part) + 4} text-anchor="end">${format(limit * part)}</text></g>`)}
      ${Array.from({ length: marks }, (_, index) => Math.round((index / (marks - 1)) * last)).map((index, order) => html`
        <text class="axis" x=${x(index)} y=${height - 6} text-anchor=${order === 0 ? 'start' : order === marks - 1 ? 'end' : 'middle'}>${stamp(times[index])}</text>`)}
      ${series.map(item => segments(item.values, x, y).map(points => html`
        ${series.length === 1 && html`<path class="chart-area ${item.tone}" d="${path(points)}L${points.at(-1)[0]} ${y(0)}L${points[0][0]} ${y(0)}Z" />`}
        ${points.length > 1 ? html`<path class="chart-line ${item.tone}" d=${path(points)} />` : html`<circle class="chart-dot ${item.tone}" cx=${points[0][0]} cy=${points[0][1]} r="2" />`}`))}
      ${hover != null && html`<line class="crosshair" x1=${x(hover)} x2=${x(hover)} y1=${top} y2=${height - bottom} />
        ${series.map(item => item.values[hover] != null && html`<circle class="chart-dot ${item.tone}" cx=${x(hover)} cy=${y(item.values[hover])} r="4.5" />`)}`}
    </svg>
    ${empty && html`<p class="chart-empty">${t('No observations for this period yet')}</p>`}
    ${hover != null && !empty && html`<div class="tooltip" style=${{ left: `${Math.min(Math.max(x(hover), 90), width - 90)}px` }}>
      <span>${new Date(times[hover] * 1000).toLocaleString(language, { day: 'numeric', month: 'short', hourCycle: 'h23', hour: '2-digit', minute: '2-digit' })}</span>
      ${series.map(item => html`<b>${series.length > 1 ? `${item.name}: ` : ''}${item.values[hover] == null ? t('no data') : format(item.values[hover])}</b>`)}</div>`}
  </div>`;
}

export function AvailabilityBars({ days }) {
  const known = days.filter(value => value != null);
  const average = known.length ? known.reduce((sum, value) => sum + value, 0) / known.length : null;
  const tone = value => (value == null ? 'none' : value >= 0.999 ? 'ok' : value >= 0.95 ? 'warn' : 'bad');
  const percent = value => `${new Intl.NumberFormat(language, { maximumFractionDigits: 2 }).format(Math.floor(value * 10000) / 100)}%`;
  return html`<div class="availability"><div class="bars" role="img" aria-label=${average == null ? t('no data') : percent(average)}>
    ${days.map((value, index) => {
      const day = new Date(Date.now() - (days.length - 1 - index) * 86400000).toLocaleDateString(language, { day: 'numeric', month: 'short' });
      return html`<i class=${tone(value)} title="${day}: ${value == null ? t('no data') : percent(value)}"></i>`;
    })}</div><strong>${average == null ? '–' : percent(average)}</strong></div>`;
}
