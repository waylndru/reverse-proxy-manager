// The network map: ports are gates, every service is a line, requests are trains.
import { whereIs } from './pages/containers.js';
import { html, useEffect, useMemo, useRef, useState } from './ui.js';
import { useWidth } from './charts.js';
import { t, number, byPriority, ruleLabel, serviceState, stateName, lineNumbers, titleOf, store } from './core.js';

const ROW = 60, BRANCH = 32, LANE = 11, GATE_X = 96, GATE_W = 78;
const WORDS = { down: 'not answering', failing: 'errors', partial: 'lost a server', slow: 'slow', maintenance: 'closed' };
const TONES = { down: 'bad', failing: 'bad', partial: 'warn', slow: 'warn', maintenance: 'calm' };
export const stateWord = state => (WORDS[state] ? t(WORDS[state]) : '');
export const stateTone = state => TONES[state] || '';

const sendsToTls = frontend => frontend.http_to_https || /redirect scheme https/.test(frontend.extra_config);
export const kindOf = frontend => (frontend.rdp ? 'RDP' : frontend.mode !== 'http' ? frontend.mode.toUpperCase() : frontend.ssl_enabled ? 'HTTPS' : 'HTTP');

/** Which lines leave which gate, without any coordinates. */
export function buildNetwork({ frontends, backends, passthrough, live }) {
  const colours = lineNumbers(backends);
  const lines = new Map();
  const gates = [];
  const enabled = frontends.filter(item => item.enabled).sort((a, b) => a.bind_port - b.bind_port || a.id - b.id);
  const tlsGate = enabled.find(item => item.mode === 'http' && item.ssl_enabled);

  for (const frontend of enabled) {
    const gate = { frontend, lines: [], transfer: null };
    const board = (key, make, stop) => {
      if (!lines.has(key)) lines.set(key, { key, stops: [], ...make() });
      const line = lines.get(key);
      if (stop && !line.stops.includes(stop)) line.stops.push(stop);
      if (!gate.lines.includes(line)) gate.lines.push(line);
    };
    const service = (id, stop) => {
      const backend = backends.find(item => item.id === id);
      if (!backend) return;
      const proxy = live?.proxies?.[backend.name];
      board(`b${id}`, () => ({
        name: titleOf(backend), proxy: backend.name, href: `#/services/${id}`, colour: `var(--line-${colours.get(id)})`,
        state: serviceState(backend, live), rate: proxy?.backend ? (backend.mode === 'http' ? proxy.backend.rps : proxy.backend.cps) : 0,
        guarded: (backend.mode === 'http' && (backend.sso || backend.auth_users.length > 0)) || Boolean(backend.allow_networks),
        servers: backend.servers.filter(item => item.enabled).map(item => {
          const state = proxy?.servers[item.name];
          return { name: item.name, address: whereIs(item), up: /^(MAINT|DRAIN)/.test(state?.status || '') ? null : state?.up ?? null };
        }),
      }), stop);
    };
    for (const route of passthrough.filter(item => item.enabled && item.frontend_id === frontend.id)) {
      const proxy = live?.proxies?.[`rpm_pt_tls_${route.id}`];
      const up = proxy?.servers.passthrough_target?.up ?? null;
      route.domains.forEach(domain => board(`p${route.id}`, () => ({
        name: route.name, proxy: `rpm_pt_tls_${route.id}`, href: `#/entries/${frontend.id}`, colour: 'var(--line-sealed)', sealed: true, guarded: true,
        state: up === false ? 'down' : up ? 'up' : 'unknown', rate: proxy?.backend?.cps || 0,
        servers: [{ name: route.name, address: `${route.target_address}:${route.target_port}`, up }],
      }), domain));
    }
    byPriority(frontend.routing_rules).forEach(rule => service(rule.backend_id, ruleLabel(rule)));
    if (frontend.default_backend_id) service(frontend.default_backend_id, gate.lines.length ? t('everything else') : t('everyone'));
    if (!gate.lines.length && sendsToTls(frontend) && tlsGate) gate.transfer = tlsGate.id;
    gates.push(gate);
  }
  return { gates, lines: [...lines.values()] };
}

/** SVG path through the points with rounded corners. */
function rounded(points, radius = 14) {
  let path = `M${points[0][0].toFixed(1)} ${points[0][1].toFixed(1)}`;
  for (let index = 1; index < points.length - 1; index += 1) {
    const [px, py] = points[index - 1], [x, y] = points[index], [nx, ny] = points[index + 1];
    const before = Math.hypot(x - px, y - py), after = Math.hypot(nx - x, ny - y);
    const cut = Math.min(radius, before / 2, after / 2);
    if (cut < 0.5) { path += `L${x.toFixed(1)} ${y.toFixed(1)}`; continue; }
    path += `L${(x - ((x - px) / before) * cut).toFixed(1)} ${(y - ((y - py) / before) * cut).toFixed(1)}Q${x.toFixed(1)} ${y.toFixed(1)} ${(x + ((nx - x) / after) * cut).toFixed(1)} ${(y + ((ny - y) / after) * cut).toFixed(1)}`;
  }
  const [x, y] = points.at(-1);
  return `${path}L${x.toFixed(1)} ${y.toFixed(1)}`;
}
/** Change height along 45°, or through a vertical stretch when there is no room for that. */
function climb(fromX, fromY, toY, room) {
  const rise = Math.abs(toY - fromY), way = Math.sign(toY - fromY);
  if (rise < 1) return [];
  if (rise <= room) return [[fromX, fromY], [fromX + rise, toY]];
  const slope = room / 2;
  return [[fromX, fromY], [fromX + slope, fromY + way * slope], [fromX + slope, toY - way * slope], [fromX + room, toY]];
}

const pen = document.createElement('canvas').getContext('2d');
const measure = (text, font) => { pen.font = `${font} Onest, sans-serif`; return pen.measureText(text).width; };
function fit(text, width, font) {
  if (measure(text, font) <= width) return text;
  let length = text.length;
  while (length > 3 && measure(`${text.slice(0, length)}…`, font) > width) length -= 1;
  return `${text.slice(0, length)}…`;
}

export function layout(network, width) {
  const { gates, lines } = network;
  const placed = new Set();
  const groups = gates.map(gate => {
    const own = gate.lines.filter(line => !placed.has(line) && placed.add(line));
    return { gate, own };
  });
  const heightOf = line => Math.max(ROW, line.servers.length * BRANCH + 26);
  const tall = own => own.reduce((sum, line) => sum + heightOf(line), 0);
  let y = 26;
  for (const group of groups) {
    const { gate, own } = group;
    const target = gate.transfer && groups.find(item => item.gate.frontend.id === gate.transfer);
    if (target && tall(target.own) >= 5 * ROW && !target.guest) { target.guest = group; continue; }
    const start = y;
    own.forEach(line => { line.y = y + heightOf(line) / 2; y += heightOf(line); });
    if (!own.length) y += 84;
    gate.y = own.length ? (own[0].y + own.at(-1).y) / 2 : start + 42;
    y += 22;
  }
  for (const { gate, guest } of groups) if (guest) guest.gate.y = gate.lines[0].y + 14;
  const height = y - 6;

  const right = GATE_X + GATE_W / 2;
  const wanted = Math.max(0, ...groups.flatMap(({ gate }) => gate.lines.map(line => Math.abs(line.y - gate.y))));
  const signFont = '600 16px', stopFont = '500 13.5px';
  const signWidth = Math.min(210, Math.max(0, ...lines.map(line => measure(line.name, signFont) + (line.guarded ? 20 : 0))) + 30);
  const serverX = width - Math.min(190, width * 0.17);
  const signX = Math.max(width * 0.56, serverX - signWidth - 150);
  const room = Math.min(wanted, signX - right - 60 - Math.min(230, width * 0.17));
  const stopX = right + 34 + room + 26;

  for (const { gate, own } of groups) {
    const middle = (gate.lines.length - 1) / 2;
    gate.height = Math.max(58, gate.lines.length * LANE + 22);
    gate.tracks = gate.lines.map((line, index) => {
      const offset = (index - middle) * LANE, home = own.includes(line);
      const start = right + 22 + (home ? Math.max(...gate.lines.map((_, lane) => Math.abs(lane - middle))) * LANE * 0.42 - Math.abs(offset) * 0.42 : 6 + index * 3);
      const bend = climb(start, gate.y + offset, line.y, room);
      if (bend.length === 4) { const lane = Math.abs(offset) * 0.9; bend[1][0] -= lane * 0.4; bend[2][0] -= lane * 0.4; }
      return { line, home, points: [[right - 6, gate.y + offset], ...bend, [home ? signX + 8 : stopX - 12, line.y]] };
    });
  }
  for (const line of lines) {
    line.width = Math.min(signWidth, measure(line.name, signFont) + (line.guarded ? 50 : 30));
    line.label = fit(line.name, line.width - (line.guarded ? 46 : 26), signFont);
    const space = signX - stopX - 10;
    const count = Math.max(1, Math.min(line.stops.length, Math.floor(space / 170)));
    const step = space / count;
    const extra = line.stops.length - count;
    line.marks = line.stops.slice(0, count).map((name, index) => {
      const more = extra && index === count - 1 ? ` +${extra}` : '';
      return { x: stopX + index * step, name, label: `${fit(name, step - 16 - measure(more, stopFont), stopFont)}${more}` };
    });
    line.ends = line.servers.map((server, index) => ({ ...server, y: line.y + (index - (line.servers.length - 1) / 2) * BRANCH }));
    line.branches = line.ends.map(end => [[signX + line.width - 8, line.y], ...climb(serverX - 44 - Math.abs(end.y - line.y) / 2, line.y, end.y, 400), [serverX, end.y]]);
  }
  return { ...network, height, signX, serverX, stopX, right };
}

/** The bank of the river: visitors on the left, your network on the right. */
function river(height) {
  const edge = shift => {
    const points = [[shift + 22, -40]];
    let x = 22, y = 60, out = true;
    while (y < height + 40) {
      points.push([shift + x, y]);
      x += out ? 26 : -26;
      points.push([shift + x, y + 26]);
      out = !out; y += 200;
    }
    points.push([shift + x, height + 60]);
    return points;
  };
  return rounded(edge(34), 26);
}

/** Put a train on the rails; it removes itself at the end of the line. */
const NS = 'http://www.w3.org/2000/svg';
function runTrain(layer, path, { tone, length, begin, seconds, bounce }) {
  if (layer.childElementCount > 70) return;
  const train = document.createElementNS(NS, 'g');
  train.setAttribute('class', `train ${tone}`);
  const body = document.createElementNS(NS, 'rect');
  Object.entries({ x: -length / 2, y: -3, width: length, height: 6, rx: 3 }).forEach(([key, value]) => body.setAttribute(key, value));
  const motion = document.createElementNS(NS, 'animateMotion');
  Object.entries({ path, dur: `${seconds}s`, begin: 'indefinite', rotate: 'auto', fill: 'freeze', ...(bounce ? { keyPoints: '0;1;0.35', keyTimes: '0;0.55;1', calcMode: 'linear' } : {}) })
    .forEach(([key, value]) => motion.setAttribute(key, value));
  motion.addEventListener('endEvent', () => train.remove());
  train.append(body, motion);
  setTimeout(() => { if (layer.isConnected) { layer.append(train); motion.beginElement(); setTimeout(() => train.remove(), seconds * 1000 + 400); } }, begin);
}
/** The whole way of a train: from the visitor through the gate to a server. */
function wayOf({ line, gate, points }, branch) {
  return rounded([[4, gate.y], [GATE_X, gate.y], [points[0][0] + 4, points[0][1]], ...points.slice(1), ...(branch ? branch.slice(1) : [])]);
}
const calm = matchMedia('(prefers-reduced-motion: reduce)');
function Trains({ plan }) {
  const layer = useRef(null);
  const latest = useRef(plan);
  latest.current = plan;
  const { requests, live } = store;
  const seen = useRef(requests[0]?.id || 0);
  const turned = useRef(live?.turned_away);
  useEffect(() => {
    const fresh = requests.filter(entry => entry.id > seen.current).slice(0, 24).reverse();
    seen.current = Math.max(seen.current, requests[0]?.id || 0);
    if (!fresh.length || document.hidden || calm.matches) return;
    const first = fresh[0].ts, span = Math.max(0.5, fresh.at(-1).ts - first), scale = Math.min(1, 2 / span);
    for (const entry of fresh) {
      const track = latest.current.gates.flatMap(gate => gate.tracks.map(item => ({ ...item, gate }))).find(({ line, gate }) => line.proxy === entry.be && (gate.frontend.name === entry.fe || entry.fe.endsWith(`_${gate.frontend.id}`)))
        || latest.current.gates.flatMap(gate => gate.tracks.map(item => ({ ...item, gate }))).find(({ line }) => line.proxy === entry.be);
      if (!track) continue;
      const { line } = track;
      const failed = entry.status >= 500 || entry.status <= 0 && entry.type === 'http';
      const branch = line.branches[Math.max(0, line.servers.findIndex(server => server.name === entry.srv))];
      const refused = entry.srv === '<NOSRV>' || !branch;
      runTrain(layer.current, wayOf(track, refused ? null : branch), { tone: failed ? 'bad' : entry.status >= 400 ? 'warn' : '', length: failed ? 20 : 15, begin: (entry.ts - first) * scale * 1000, seconds: 2.6 + Math.min(6, Math.max(0, entry.ms) / 700) });
    }
  }, [requests]);
  useEffect(() => {
    const count = live?.turned_away - turned.current;
    turned.current = live?.turned_away;
    if (!(count > 0) || document.hidden || calm.matches) return;
    const gate = latest.current.gates.find(item => item.frontend.ssl_enabled) || latest.current.gates[0];
    if (!gate) return;
    for (let index = 0; index < Math.min(5, count); index += 1) {
      runTrain(layer.current, `M0 ${gate.y}H${GATE_X - GATE_W / 2 - 12}`, { tone: 'bad turned', length: 13, begin: index * 330, seconds: 1.5, bounce: true });
    }
  }, [live?.turned_away]);
  return useMemo(() => html`<g ref=${layer} class="trains"></g>`, []);
}

/** Trains of a past interval: as many as the traffic suggests, not one per request. */
function PastTrains({ plan, live }) {
  const layer = useRef(null);
  useEffect(() => {
    if (document.hidden || calm.matches) return;
    for (const gate of plan.gates) {
      for (const track of gate.tracks.filter(item => item.home)) {
        const { line } = track, figures = live.proxies[line.proxy]?.backend;
        if (!(line.rate > 0)) continue;
        for (let index = 0; index < Math.min(3, Math.ceil(Math.sqrt(line.rate))); index += 1) {
          const dice = Math.random() * line.rate, failed = dice < figures.e5;
          const branch = line.branches[Math.floor(Math.random() * line.branches.length)];
          runTrain(layer.current, wayOf({ ...track, gate }, line.state === 'down' ? null : branch), { tone: failed ? 'bad' : dice < figures.e5 + figures.e4 ? 'warn' : '', length: failed ? 20 : 15, begin: Math.random() * 500, seconds: 1.8 });
        }
      }
    }
  }, [live.index]);
  return useMemo(() => html`<g ref=${layer} class="trains"></g>`, []);
}

function Gate({ gate }) {
  const { frontend } = gate;
  return html`<a href="#/entries/${frontend.id}" class="gate" aria-label=${t('Entry point {name}, port {port}', { name: frontend.name, port: frontend.bind_port })}>
    <rect x=${GATE_X - GATE_W / 2} y=${gate.y - gate.height / 2} width=${GATE_W} height=${gate.height} rx="17" />
    <text class="gate-port" x=${GATE_X} y=${gate.y + 3} text-anchor="middle">${frontend.bind_port}</text>
    <text class="gate-kind" x=${GATE_X} y=${gate.y + 18} text-anchor="middle">${kindOf(frontend)}</text><title>${frontend.name}</title></a>`;
}
function Line({ line, plan }) {
  const { signX, serverX } = plan;
  const word = stateWord(line.state);
  const badge = signX + line.width + 10;
  return html`<g class="line ${line.state}" style=${{ '--line': line.colour }}>
    ${line.marks.map(mark => html`<g key=${mark.x}><circle class="stop" cx=${mark.x} cy=${line.y} r="6.5" />
      <text class="stop-name" x=${mark.x - 6} y=${line.y - 15}>${mark.label}<title>${line.stops.join('\n')}</title></text></g>`)}
    ${line.ends.map(end => html`<g key=${end.name}><circle class="stop end ${end.up === false ? 'bad' : ''}" cx=${serverX} cy=${end.y} r="7.5" />
      ${end.up === false && html`<path class="cross" d="M${serverX - 3} ${end.y - 3}l6 6m0-6l-6 6" />`}
      <text class="server-name ${end.up === false ? 'bad' : ''}" x=${serverX + 16} y=${end.y + 4.5}>${end.address}<title>${end.name}</title></text></g>`)}
    <a href=${line.href} class="sign" aria-label="${line.name}: ${stateName(line.state)}">
      <rect x=${signX} y=${line.y - 17} width=${line.width} height="34" rx="9" />
      ${line.guarded && html`<path class="sign-lock" d="M${signX + 15} ${line.y - 1}v-3a4 4 0 018 0v3M${signX + 13} ${line.y - 1}h12v8h-12z" />`}
      <text class="sign-name" x=${signX + (line.guarded ? 34 : 15)} y=${line.y + 5.5}>${line.label}</text><title>${line.name}: ${stateName(line.state)}</title></a>
    ${word ? html`<text class="line-word ${stateTone(line.state)}" x=${badge} y=${line.y - 14}>${word}</text>`
      : line.rate > 0 && html`<text class="line-word" x=${badge} y=${line.y - 14}>${number(line.rate)}${t('/s')}</text>`}</g>`;
}

export function NetworkMap({ past }) {
  const [ref, width] = useWidth(1100);
  const [, redraw] = useState(0);
  useEffect(() => { document.fonts?.ready.then(() => redraw(1)); }, []);
  const network = buildNetwork(past ? { ...store, ...past } : store);
  if (width < 760) return html`<div ref=${ref}><${PocketMap} network=${network} /></div>`;
  const plan = layout(network, width);
  const tracks = plan.gates.flatMap(gate => gate.tracks);
  return html`<div ref=${ref} class="map"><svg width=${width} height=${plan.height} role="group" aria-label=${t('Map of the network')}>
    <path class="river" d=${river(plan.height)} />
    ${plan.gates.map(gate => html`<path key=${gate.frontend.id} class="bridge" d="M0 ${gate.y}H${GATE_X}" />`)}
    ${plan.gates.filter(gate => gate.transfer).map(gate => { const to = plan.gates.find(item => item.frontend.id === gate.transfer); return html`<g key=${gate.frontend.id}><path class="corridor" d="M${GATE_X} ${gate.y}V${to.y}" /><path class="corridor inner" d="M${GATE_X} ${gate.y}V${to.y}" /></g>`; })}
    ${plan.lines.map(line => line.branches.map((branch, index) => html`<path class="rail ${line.ends[index].up === false ? 'dead' : ''} ${line.state}" style=${{ '--line': line.colour }} d=${rounded(branch)} />`))}
    ${[...tracks].sort((a, b) => a.home - b.home).map(({ line, points, home }) => { const d = rounded(points, 18); return html`<g key=${line.key + home + points[0][1]} style=${{ '--line': line.colour }}><path class="casing" d=${d} /><path class="rail ${line.state} ${line.sealed ? 'sealed' : ''}" d=${d} /></g>`; })}
    ${past ? html`<${PastTrains} key="past" plan=${plan} live=${past.live} />` : html`<${Trains} key="live" plan=${plan} />`}
    ${plan.lines.map(line => html`<${Line} key=${line.key} line=${line} plan=${plan} />`)}
    ${plan.gates.map(gate => html`<${Gate} key=${gate.frontend.id} gate=${gate} />`)}
    ${plan.gates.filter(gate => !gate.lines.length && !gate.transfer).map(gate => html`<text class="stop-name quiet" x=${plan.right + 14} y=${gate.y + 5}>${t('leads nowhere')}</text>`)}
  </svg></div>`;
}

/** The same network for a narrow screen: one gate after another. */
function PocketMap({ network }) {
  return html`<div class="pocket-map">${network.gates.map(({ frontend, lines, transfer }) => html`<section key=${frontend.id}>
    <a class="pocket-gate" href="#/entries/${frontend.id}"><b>${frontend.bind_port}</b><span>${kindOf(frontend)}</span></a>
    ${lines.length ? html`<ul>${lines.map(line => html`<li key=${line.key} style=${{ '--line': line.colour }}><a href=${line.href}><i class="pocket-stop ${stateTone(line.state)}"></i>
      <span><b>${line.name}</b>${line.stops.slice(0, 3).map(stop => html`<small>${stop}</small>`)}${line.stops.length > 3 && html`<small>+${line.stops.length - 3}</small>`}</span>
      <em class=${stateTone(line.state)}>${stateWord(line.state) || (line.rate > 0 ? `${number(line.rate)}${t('/s')}` : '')}</em></a></li>`)}</ul>`
      : html`<p>${transfer ? t('sends everyone to HTTPS') : t('leads nowhere')}</p>`}</section>`)}</div>`;
}
