// Wording for diagnostic findings and journal events.
import { t, tn, engineName, milliseconds, bytes, store, titleOf } from './core.js';

const FINDINGS = {
  moved_in: ['{engine} was already here', 'Its sites are set up in the manager and wait to be applied.'],
  not_applied: ['Nothing is applied yet', '{engine} does not know this manager until you apply the first configuration.'],
  proxy_unreachable: ['{engine} is not answering', 'Check the {engine} service in Settings.'],
  live_data_limited: ['Request log is not connected yet', 'Apply the configuration once to see live requests.'],
  rule_unreachable: ['Rule {value} never matches', 'On {frontend}, the rule {by} above it takes these requests first.'],
  host_without_certificate: ['No certificate covers {host}', 'Browsers will warn about it on {frontend}.'],
  no_redirect: ['{frontend} does not lead to HTTPS', 'Visitors who type the address without https:// get an error.'],
  service_down: ['{service} is not answering', 'All of its servers fail the check: {check}.'],
  server_down: ['{service} has lost a server', 'Not answering: {servers}.'],
  service_failing: ['{service} opens with an error', 'The server is reachable, but visitors get error {code}.'],
  service_silent: ['{service} opens with an error', 'The server is reachable, but visitors get no answer.'],
  service_slow: ['{service} is slower than usual', 'It answers in {now}, usually in {before}.'],
  portal_without_entry: ['{host} cannot open', 'It needs an entry point with HTTPS.'],
  pass_goes_through: ['{domain} receives the passes of your people', 'Its traffic goes to {service} undecrypted, and browsers send the pass to every name inside {portal}. Whoever runs that server could sign in as them.'],
  blocking_inactive: ['Blocking is not active yet', 'Apply the configuration once so that {engine} learns to turn clients away.'],
  service_unused: ['Nothing leads to {service}', 'Add an address to it or delete it.'],
  maintenance_on: ['{service} is closed for maintenance', 'Visitors see the maintenance page.'],
  no_servers: ['{service} has no servers', 'Requests to it end with error 503.'],
  no_health_check: ['{service} is not checked', '{engine} will keep sending requests even if it stops, and you will not be told.'],
  certificate_expired: ['The certificate for {domain} has expired', 'Browsers refuse to open these sites.'],
  default_stats_password: ['Statistics are open with admin / admin', 'Anyone who can reach port {port} can read them.'],
  many_errors: ['{percent}% of requests end with a server error', 'Look at the errors of the last 15 minutes.'],
};
export function describeInsight({ code, data }) {
  const backend = data.service && store.backends.find(item => item.name === data.service);
  if (backend) data = { ...data, service: titleOf(backend) };
  if (code === 'certificate_expiring') {
    return { title: tn('The certificate for {domain} expires in {n} day|The certificate for {domain} expires in {n} days', data.days, data), text: t('Check that automatic renewal works or replace it.') };
  }
  if (code === 'service_failing') { data = { ...data, code: data.status }; if (!(data.status > 0)) code = 'service_silent'; }
  if (code === 'service_slow') data = { ...data, now: milliseconds(data.ms), before: milliseconds(data.usual) };
  const [title, text] = FINDINGS[code] || [code, ''];
  return { title: t(title, data), text: t(text, data) };
}
export function insightLink({ page, target, code }) {
  if (code === 'many_errors') return '#/requests?status=5xx';
  return `#/${page}${target && page !== 'certificates' ? `/${target}` : ''}`;
}

const EVENTS = {
  server_down: '{subject} stopped answering', server_up: '{subject} answers again', certificate_renewed: 'The certificate for {subject} was renewed',
  proxy_down: '{engine} stopped answering', proxy_up: '{engine} answers again',
  applied: 'Configuration applied', apply_failed: 'Configuration was not accepted',
  confirmed: 'New configuration kept', rolled_back: 'Previous configuration restored',
  rollback_failed: 'Automatic rollback failed', server_state: '{subject} switched to {state}',
  site_down: '{subject} does not open', site_up: '{subject} opens again',
  client_blocked: '{subject} is blocked: {why}', client_unblocked: '{subject} may come in again',
  copy_stored: 'A copy was sent to the other machine, {volume}', copy_failed: 'The copy was not sent: {error}',
  certificate_expiring: 'Certificate {subject} expires soon', certificate_expired: 'Certificate {subject} has expired',
  server_updated: '{subject} updated: {before} → {after}', server_changed: '{subject} serves the sites instead of {before}', server_installed: '{subject} {after} installed',
  dns_created: 'DNS record created: {subject} → {content}', dns_deleted: 'DNS record deleted: {subject}', dns_failed: 'DNS record of {subject} not updated: {message}',
  container_moved: '{subject} follows its container {container} to {address}', container_published: '{subject} published for the container {container}: {address}',
  container_lost: '{subject} answers with an error: container {container} does not run, and another one has its address',
  container_changed: '{subject} changed after its container {container}', container_refused: 'Container {subject} cannot get its address: {message}',
  node_added: 'Server {subject} connected', node_removed: 'Server {subject} disconnected', node_lost: 'No connection to the server {subject}: {error}', node_back: 'The server {subject} answers again',
  controller_added: 'The manager {subject} may manage this server now', controller_removed: 'The manager {subject} may no longer manage this server',
  release_available: 'Version {subject} of the manager is out',
  key_created: 'New assistant key: {subject}', key_deleted: 'Assistant key deleted: {subject}',
};
const DONE = {
  probe_application: 'Tried {target}', publish_site: 'Prepared the site {target}', publish_port: 'Prepared the port {target}', publish_remote_desktop: 'Prepared the remote desktop {target}',
  add_address: 'Prepared the address {target}', remove_address: 'Prepared the removal of {target}', change_service: 'Prepared changes of {target}', delete_service: 'Prepared the deletion of {target}', change_entry_point: 'Prepared changes of the entry point {target}', discard_changes: 'Discarded the prepared changes',
  create_dns_record: 'Created the DNS record {target}', delete_dns_record: 'Deleted the DNS record {target}',
  apply_changes: 'Applied the changes on trial', keep_changes: 'Kept the new configuration', undo_changes: 'Undid the trial', block_client: 'Blocked {target}', unblock_client: 'Let {target} in', set_server: 'Switched a server of {target}',
};
const STATES = { ready: 'work', drain: 'draining', maint: 'maintenance' };
export function describeEvent(event) {
  const values = { ...event.data, subject: event.subject };
  if (event.kind === 'assistant') {
    const text = DONE[values.tool] || values.tool;
    // Without a place in the text the target is the other server on which it was done.
    return t(text, values) + (values.target && !text.includes('{target}') ? ` (${values.target})` : '');
  }
  // The server that ran then, not the one of today.
  if (event.kind === 'proxy_down' || event.kind === 'proxy_up') values.engine = engineName(event.subject);
  if (values.state) values.state = t(STATES[values.state] || values.state);
  if (event.kind === 'client_blocked') values.why = reasonOf(values.reason);
  if (event.kind === 'copy_stored') values.volume = bytes(values.size);
  return t(EVENTS[event.kind] || event.kind, values);
}
export const toneOf = severity => ({ critical: 'bad', warning: 'warn', good: 'ok' })[severity] || 'idle';

const REASONS = { scanner: 'looked for weak spots', guessing: 'tried random pages', passwords: 'guessed passwords', manual: 'by hand' };
export const reasonOf = reason => t(REASONS[reason] || reason);
