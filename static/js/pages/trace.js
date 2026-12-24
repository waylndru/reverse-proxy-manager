import { html, useState, useEffect, Lamp, Text, Field, Form, Submit } from '../ui.js';
import { t, api, dateOnly, milliseconds, store, ruleLabel, find, lineStyle, titleOf } from '../core.js';

const TEXT = {
  no_listener: 'Nothing listens on port {port}', listener: 'Port {port} is served by {name}', passthrough: 'Passed to {address} without decrypting ({name})',
  plain_on_tls: 'Plain HTTP came to an encrypted port', tls_on_plain: 'HTTPS came to a port without encryption', certificate: 'Certificate {domain} fits',
  certificate_mismatch: 'No certificate covers {host}, the default one is shown', certificate_rejected: 'No certificate covers {host}, the connection is refused',
  own_page: '{host} is a page of the manager itself', acme: 'Answered by Let’s Encrypt validation', redirect: 'Sent to {location}', extra_config: 'These extra directives may also apply, their conditions are not simulated', extra_applies: 'Extra directives of the entry point apply to this address', extra_answer: 'An extra directive answers by itself', blocked: 'This visitor is blocked on the page Protection',
  not_rdp: 'This entry point is not for remote desktops', only_rdp: 'This entry point is for remote desktops: check rdp://{host}',
  default: 'No rule matched, everything else goes to {name}', no_route: 'No rule matched and there is no default service', backend: 'Service {name} takes the request', backend_disabled: 'Service {name} is switched off',
  networks: 'Only some networks may enter', rate_limit: 'No more than {limit} requests a minute from one address', sign_in: 'The visitor signs in at {host} first', password: 'The visitor is asked for a password', maintenance: 'The service is closed for maintenance',
  server: 'Server {name}, {address}', no_servers: 'No server is able to answer',
};
const OUTCOME = { backend: 'The request reaches {name}', refused: 'The connection is refused', 503: 'The visitor gets error 503', 403: 'The visitor gets error 403', 400: 'The visitor gets error 400', 301: 'The visitor is sent to HTTPS', passthrough: 'The connection goes through untouched', acme: 'Let’s Encrypt gets its answer', own: 'The manager answers', unknown: 'This cannot be decided: it depends on extra directives' };
const good = new Set(['backend', '301', 'passthrough', 'acme', 'own']);

const nameOf = name => { const backend = store.backends.find(item => item.name === name); return backend ? titleOf(backend) : name; };
function describe(step, request) {
  if (step.code === 'rule') {
    const label = `${step.host || ''}${step.value}`;
    return step.state === 'ok' ? t('Rule {label} matches and leads to {backend}', { label, backend: nameOf(step.backend) }) : t('Rule {label} does not match', { label });
  }
  if (step.code === 'sign_in') return t(TEXT.sign_in, { host: step.host || t('the sign-in page') });
  return t(TEXT[step.code] || step.code, { port: request.port, host: request.host, ...step, name: nameOf(step.name) });
}

export function Trace({ query }) {
  const [url, setUrl] = useState(query.get('url') || '');
  const [source, setSource] = useState('');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const run = async (address = url) => {
    if (!address.trim()) return;
    setBusy(true); setError('');
    try { setResult(await api('/trace', 'POST', { url: address, source })); } catch (problem) { setError(problem.message); setResult(null); } finally { setBusy(false); }
  };
  useEffect(() => { if (query.get('url')) { setUrl(query.get('url')); run(query.get('url')); } }, [query.get('url')]);
  const examples = store.frontends.filter(item => item.enabled && item.mode === 'http' && item.ssl_enabled).flatMap(item => item.routing_rules.filter(rule => rule.rule_type === 'host' && !rule.match_value.includes('*')).map(rule => `https://${ruleLabel(rule)}${item.bind_port === 443 ? '' : `:${item.bind_port}`}/`)).slice(0, 4)
    .concat(store.frontends.filter(item => item.enabled && item.rdp).flatMap(item => item.routing_rules.filter(rule => !rule.match_value.includes('*')).map(rule => `rdp://${rule.match_value}${item.bind_port === 3389 ? '' : `:${item.bind_port}`}`)).slice(0, 2));
  const skipped = result?.steps.filter(step => step.state === 'skip').length || 0;
  const live = result?.live;
  return html`<header class="page-head"><h1>${t('Route check')}</h1><p>${t('See which way a request goes and where it stops. Uses the saved configuration, then asks {engine} itself.')}</p></header>
    <${Form} class="trace-form" onSubmit=${run}><${Field} label=${t('Address')} error=${error}><${Text} class="mono" value=${url} onInput=${setUrl} placeholder="https://app.example.com/path" autofocus required /><//>
      <${Field} label=${t('Visitor IP, if it matters')}><${Text} class="mono" value=${source} onInput=${setSource} placeholder="203.0.113.7" /><//><${Submit} disabled=${busy}>${busy ? t('Checking…') : t('Check the route')}<//><//>
    ${!result && examples.length > 0 && html`<p class="examples">${examples.map(item => html`<button type="button" class="link mono" onClick=${() => { setUrl(item); run(item); }}>${item}</button>`)}</p>`}
    ${result && html`<div class="columns trace-columns"><section class="plate"><h2 class="outcome"><${Lamp} state=${(good.has(result.outcome) || /^[23]/.test(result.outcome)) ? 'ok' : result.outcome === 'unknown' ? 'warn' : 'bad'} />${t(OUTCOME[result.outcome] || 'The visitor gets answer {code}', { code: result.outcome, name: nameOf(result.backend?.name) })}</h2>
        <ol class="stops route" style=${lineStyle(result.backend && find(store.backends, result.backend.id))}>${result.steps.filter(step => step.state !== 'skip').map((step, index) => html`<li key=${index} class=${step.state}><div>${describe(step, result.request)}
          ${step.code === 'networks' && html`<small class="mono">${step.networks.join(', ')}</small>`}${step.code === 'certificate' && step.expires && html`<small>${t('valid until {date}', { date: dateOnly(step.expires) })}</small>`}
          ${step.code.startsWith('extra_') && html`<small class="mono">${step.lines.join('\n')}</small>`}${step.code === 'sign_in' && html`<small>${step.users.length ? t('Only {names} may enter', { names: step.users.join(', ') }) : t('Everyone who has signed in may enter')}${step.open_paths.length > 0 && html`<br />${t('Open without signing in')}: ${step.open_paths.join(' ')}`}</small>`}${step.code === 'server' && step.status && html`<small>${step.status}</small>`}</div></li>`)}</ol>
        ${skipped > 0 && html`<p class="muted">${t('Rules checked before that and skipped: {n}', { n: skipped })}</p>`}
        ${result.backend && html`<a href="#/services/${result.backend.id}">${t('Open service {name}', { name: nameOf(result.backend.name) })}</a>`}</section>
      ${live && html`<section class="plate"><h2>${t('What {engine} answers now')}</h2>${live.error ? html`<p><${Lamp} state="bad" /> ${t('No answer: {error}', { error: live.error })}</p>` : live.computer ? html`<p><${Lamp} state="ok" /> ${live.nla ? t('The computer answers and asks to sign in (NLA)') : t('The computer answers')}</p>` : html`<p class="big-code ${live.status >= 500 ? 'bad' : ''}">${live.status}</p>`}
        <dl class="pairs"><dt>${t('Time taken')}</dt><dd>${milliseconds(live.ms)}</dd>${live.location && html`<dt>${t('Sent to')}</dt><dd class="mono">${live.location}</dd>`}${live.server && html`<dt>${t('Server')}</dt><dd>${live.server}</dd>`}
          ${live.certificate && html`<dt>${t('Certificate')}</dt><dd>${live.certificate.names.join(', ') || live.certificate.subject}</dd><dt>${t('Issued by')}</dt><dd>${live.certificate.issuer}</dd><dt>${t('Expires')}</dt><dd>${dateOnly(new Date(live.certificate.expires).toISOString())}</dd>`}</dl></section>`}</div>`}`;
}
