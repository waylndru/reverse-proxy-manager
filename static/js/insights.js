// Wording for diagnostic findings and journal events.
import { t, tn } from './core.js';

const FINDINGS = {
  haproxy_unreachable: ['HAProxy is not answering', 'Check the HAProxy service in Settings.'],
  live_data_limited: ['Request log is not connected yet', 'Apply the configuration once to see live requests.'],
  rule_unreachable: ['Rule {value} never matches', 'On {frontend}, the rule {by} above it takes these requests first.'],
  host_without_certificate: ['No certificate covers {host}', 'Browsers will warn about it on {frontend}.'],
  no_redirect: ['{frontend} does not lead to HTTPS', 'Visitors who type the address without https:// get an error.'],
  service_down: ['{service} is not answering', 'All of its servers fail the check: {check}.'],
  server_down: ['{service} has lost a server', 'Not answering: {servers}.'],
  service_unused: ['Nothing leads to {service}', 'Add an address to it or delete it.'],
  maintenance_on: ['{service} is closed for maintenance', 'Visitors see the maintenance page.'],
  no_servers: ['{service} has no servers', 'Requests to it end with error 503.'],
  no_health_check: ['{service} is not checked', 'HAProxy will keep sending requests even if it stops.'],
  certificate_expired: ['The certificate for {domain} has expired', 'Browsers refuse to open these sites.'],
  default_stats_password: ['Statistics are open with admin / admin', 'Anyone who can reach port {port} can read them.'],
  many_errors: ['{percent}% of requests end with a server error', 'Look at the errors of the last 15 minutes.'],
};
export function describeInsight({ code, data }) {
  if (code === 'certificate_expiring') {
    return { title: tn('The certificate for {domain} expires in {n} day|The certificate for {domain} expires in {n} days', data.days, data), text: t('Check that automatic renewal works or replace it.') };
  }
  const [title, text] = FINDINGS[code] || [code, ''];
  return { title: t(title, data), text: t(text, data) };
}
export function insightLink({ page, target, code }) {
  if (code === 'many_errors') return '#/requests?status=5xx';
  return `#/${page}${target && page !== 'certificates' ? `/${target}` : ''}`;
}

const EVENTS = {
  server_down: '{subject} stopped answering', server_up: '{subject} answers again',
  haproxy_down: 'HAProxy stopped answering', haproxy_up: 'HAProxy answers again',
  applied: 'Configuration applied', apply_failed: 'Configuration was not accepted',
  confirmed: 'New configuration kept', rolled_back: 'Previous configuration restored automatically',
  rollback_failed: 'Automatic rollback failed', server_state: '{subject} switched to {state}',
  certificate_expiring: 'Certificate {subject} expires soon',
};
const STATES = { ready: 'work', drain: 'draining', maint: 'maintenance' };
export function describeEvent(event) {
  const values = { ...event.data, subject: event.subject };
  if (values.state) values.state = t(STATES[values.state] || values.state);
  return t(EVENTS[event.kind] || event.kind, values);
}
export const toneOf = severity => ({ critical: 'bad', warning: 'warn', good: 'ok' })[severity] || 'idle';
