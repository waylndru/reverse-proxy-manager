// The mimic board: listeners, addresses, services and servers with live traffic.
import { html } from './ui.js';
import { useWidth } from './charts.js';
import { t, number, byPriority, ruleLabel, serviceState, lampOf, stateName } from './core.js';

const ROW = 34, GAP = 14, PLATE = 32, PORT = 58;

/** Turn the configuration into rows grouped by the service they lead to. */
export function buildBoard(store) {
  const { frontends, backends, passthrough, live } = store;
  const proxies = live?.proxies || {};
  const hosts = live?.hosts || {};
  const services = new Map();
  const entries = [];
  let y = 0;

  const service = (key, make) => {
    if (!services.has(key)) services.set(key, make());
    return services.get(key);
  };
  const backendNode = id => service(`b${id}`, () => {
    const backend = backends.find(item => item.id === id);
    if (!backend) return { name: '?', state: 'off', servers: [], href: '#/services', rps: 0 };
    const stats = proxies[backend.name];
    return {
      name: backend.name, href: `#/services/${id}`, state: serviceState(backend, live), guarded: backend.auth_users.length > 0 || Boolean(backend.allow_networks),
      rps: stats?.backend ? (backend.mode === 'http' ? stats.backend.rps : stats.backend.cps) : 0,
      servers: backend.servers.filter(item => item.enabled).map(item => {
        const state = stats?.servers[item.name];
        const lamp = state?.status?.startsWith('MAINT') || state?.status?.startsWith('DRAIN') ? 'warn'
          : state?.up === false ? 'bad' : state?.up ? 'ok' : 'idle';
        return { name: item.name, address: `${item.address}:${item.port}`, lamp, rps: state ? Math.max(state.rps, state.cps) : 0 };
      }),
    };
  });

  for (const frontend of frontends.filter(item => item.enabled).sort((a, b) => a.bind_port - b.bind_port || a.id - b.id)) {
    const groups = new Map();
    const row = (key, node, label, rps, tone = '') => {
      if (!groups.has(key)) groups.set(key, { node, rows: [] });
      groups.get(key).rows.push({ label, rps, tone });
    };
    for (const route of passthrough.filter(item => item.enabled && item.frontend_id === frontend.id)) {
      const stats = proxies[`hpm_pt_tls_${route.id}`];
      const up = stats?.servers.passthrough_target?.up;
      const node = service(`p${route.id}`, () => ({
        name: route.name, href: `#/entries/${frontend.id}`, sealed: true, state: up === false ? 'down' : up ? 'up' : 'unknown', rps: stats?.backend?.cps || 0,
        servers: [{ name: t('sealed'), address: `${route.target_address}:${route.target_port}`, lamp: up === false ? 'bad' : up ? 'ok' : 'idle', rps: stats?.backend?.cps || 0 }],
      }));
      route.domains.forEach(domain => row(`p${route.id}`, node, domain, node.rps / route.domains.length));
    }
    for (const rule of byPriority(frontend.routing_rules)) {
      const backend = backends.find(item => item.id === rule.backend_id);
      const node = backendNode(rule.backend_id);
      const host = rule.rule_type === 'host' ? rule.match_value : rule.match_host;
      const same = frontend.routing_rules.filter(item => item.backend_id === rule.backend_id).length;
      const counted = hosts[`${backend?.name}|${host}`];
      const rps = host && live?.log ? (counted || 0) / 60 : node.rps / same;
      row(`b${rule.backend_id}`, node, ruleLabel(rule), node.rps > 0 ? Math.max(rps, 0.01) : 0);
    }
    if (frontend.default_backend_id) {
      const node = backendNode(frontend.default_backend_id);
      row(`b${frontend.default_backend_id}`, node, frontend.routing_rules.length ? t('everything else') : t('all connections'), groups.size ? 0.01 * (node.rps > 0) : node.rps, 'soft');
    }
    const start = y;
    const lone = groups.size === 0 || [...groups.values()].every(group => group.rows.length === 1 && group.node.servers.length < 2) && groups.size === 1;
    if (lone) y += (PORT - ROW) / 2;
    const blocks = [];
    for (const { node, rows } of groups.values()) {
      const placed = node.y != null;
      const size = Math.max(rows.length, placed ? 0 : node.servers.length, 1);
      const offset = (size - rows.length) / 2;
      rows.forEach((item, index) => { item.y = y + (offset + index + 0.5) * ROW; });
      if (!placed) {
        node.y = y + (size * ROW) / 2;
        node.servers.forEach((server, index) => { server.y = node.y + (index - (node.servers.length - 1) / 2) * ROW; });
      }
      blocks.push({ node, rows });
      y += size * ROW + GAP;
    }
    if (!blocks.length) y += ROW + GAP;
    if (lone) y += (PORT - ROW) / 2;
    entries.push({ frontend, blocks, middle: (start + y - GAP) / 2 });
    y += GAP * 1.2;
  }
  return { entries, services: [...services.values()].filter(node => node.y != null), height: Math.max(PORT, y - GAP * 2.2) };
}

/** Horizontal runs joined by a 45° diagonal, as on a railway track diagram. */
function track(x1, y1, x2, y2, bend = 14) {
  const shift = Math.abs(y2 - y1);
  if (shift < 1) return `M${x1} ${y1}H${x2}`;
  const run = Math.min(shift, x2 - x1 - bend);
  return `M${x1} ${y1}H${x2 - bend - run}L${x2 - bend} ${y2}H${x2}`;
}
const thickness = rps => (rps > 0 ? Math.min(9, 3 + Math.log2(1 + rps) * 1.35) : 2.5);

function Line({ d, rps, state }) {
  const width = thickness(rps);
  const tone = state === 'down' ? 'bad' : rps > 0 ? 'live' : 'idle';
  return html`<g class="track ${tone}"><path class="rail" d=${d} style=${{ strokeWidth: width }} />
    ${rps > 0 && state !== 'down' && html`<path class="pulse" d=${d} style=${{ strokeWidth: Math.max(1.6, width - 2.4), animationDuration: `${Math.max(0.9, 4.5 / Math.sqrt(1 + rps)).toFixed(2)}s` }} />`}</g>`;
}
const cut = (text, length) => (text.length > length ? `${text.slice(0, length - 1)}…` : text);

export function Scheme({ store }) {
  const [ref, width] = useWidth(1100);
  const board = buildBoard(store);
  if (width < 720) return html`<div ref=${ref}><${CompactBoard} board=${board} /></div>`;

  const bus = 104;
  const serviceX = Math.round(width * 0.47), serviceW = Math.min(230, Math.round(width * 0.2));
  const serverX = Math.round(width * 0.76), serverW = width - serverX - 2;
  const labelLength = Math.floor((serviceX - bus - 60) / 7.4);
  const describe = frontend => (frontend.mode === 'tcp' ? 'TCP' : frontend.ssl_enabled ? 'HTTPS' : 'HTTP');

  return html`<div ref=${ref} class="scheme"><svg width=${width} height=${board.height + 4} role="group" aria-label=${t('Traffic scheme')}>
    ${board.entries.map(({ frontend, blocks, middle }) => {
      const rps = blocks.reduce((sum, block) => sum + block.rows.reduce((total, item) => total + item.rps, 0), 0);
      const rowsY = blocks.flatMap(block => block.rows.map(item => item.y));
      return html`<g key=${frontend.id}>
        ${rowsY.length > 0 && html`<path class="busbar ${rps > 0 ? 'live' : ''}" d="M${bus} ${Math.min(...rowsY, middle) - 5}V${Math.max(...rowsY, middle) + 5}" />
          <path class="busbar ${rps > 0 ? 'live' : ''}" d="M80 ${middle}H${bus}" />`}
        ${blocks.map(({ node, rows }) => rows.map(item => html`<g>
          <${Line} d=${track(bus + 4, item.y, serviceX, node.y)} rps=${item.rps} state=${node.state} />
          <text class="address ${item.tone}" x=${bus + 16} y=${item.y - 8}>${cut(item.label, labelLength)}<title>${item.label}</title></text></g>`))}
        <a href="#/entries/${frontend.id}" class="port" aria-label=${`${frontend.name}, ${frontend.bind_port}`}>
          <rect x="1" y=${middle - 27} width="80" height="54" rx="3" />
          <text class="port-number" x="41" y=${middle + 3}>${frontend.bind_port}</text>
          <text class="port-kind" x="41" y=${middle + 19}>${describe(frontend)}</text><title>${frontend.name}</title></a>
        ${!blocks.length && html`<text class="address soft" x="96" y=${middle + 5}>${frontend.http_to_https || /redirect scheme https/.test(frontend.extra_config) ? t('sends everyone to HTTPS') : t('leads nowhere')}</text>`}
      </g>`;
    })}
    ${board.services.map(node => html`<g key=${node.href + node.name}>
      ${node.servers.map(server => html`<g>
        <${Line} d=${track(serviceX + serviceW, node.y, serverX, server.y, 10)} rps=${server.lamp === 'bad' ? 0 : server.rps} state=${server.lamp === 'bad' ? 'down' : ''} />
        <circle class="lamp-dot ${server.lamp}" cx=${serverX + 8} cy=${server.y} r="6.5" />
        <text class="server" x=${serverX + 22} y=${server.y + 5}>${cut(server.address, Math.floor((serverW - 24) / 7.6))}<title>${server.name} ${server.address}</title></text></g>`)}
      <a href=${node.href} class="service ${node.state}" aria-label=${`${node.name}: ${stateName(node.state)}`}>
        <rect x=${serviceX} y=${node.y - PLATE / 2} width=${serviceW} height=${PLATE} rx="3" />
        <circle class="lamp-dot ${lampOf[node.state]}" cx=${serviceX + 16} cy=${node.y} r="6.5" />
        <text class="service-name" x=${serviceX + 31} y=${node.y + 6}>${cut(node.name, Math.floor((serviceW - 92) / 8))}</text>
        <text class="service-rate" x=${serviceX + serviceW - 10} y=${node.y + 5}>${node.state === 'down' ? t('down') : node.state === 'maintenance' ? t('closed') : node.rps > 0 ? `${number(node.rps)}${t('/s')}` : ''}</text>
        <title>${node.name}: ${stateName(node.state)}</title></a></g>`)}
  </svg></div>`;
}

function CompactBoard({ board }) {
  return html`<div class="compact-board">${board.entries.map(({ frontend, blocks }) => html`<section key=${frontend.id}>
    <a class="compact-port" href="#/entries/${frontend.id}">${frontend.bind_port}<small>${frontend.name}</small></a>
    <ul>${blocks.map(({ node, rows }) => html`<li><a href=${node.href}><span class="lamp ${lampOf[node.state]}"></span>
      <span class="compact-names"><b>${node.name}</b>${rows.map(item => html`<small>${item.label}</small>`)}</span>
      <span class="compact-rate">${node.state === 'down' ? t('down') : node.rps > 0 ? `${number(node.rps)}${t('/s')}` : ''}</span></a></li>`)}
      ${!blocks.length && html`<li class="muted">${frontend.http_to_https ? t('sends everyone to HTTPS') : t('leads nowhere')}</li>`}</ul></section>`)}</div>`;
}
