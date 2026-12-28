import { html, useState, useEffect, Switch, Lamp, Icon, Button, Action, Field, Text, Num, Area, Select, Segmented, Dialog, Empty, useLoad, confirmAction, Failed, Form, Submit } from '../ui.js';
import { t, tn, store, api, attempt, amend, toast, refresh, dateOnly, daysUntil } from '../core.js';

const namesOf = item => [item.domain, ...item.san_domains.split(',').filter(Boolean)];
const usage = item => store.frontends.filter(frontend => frontend.ssl_cert_id === item.id || frontend.ssl_certificate_ids.includes(item.id)).map(frontend => frontend.name);
const STEPS = {
  'Preparing certificate request': 'Getting ready', 'Generating a self-signed certificate': 'Creating the certificate',
  'Checking the DNS zone and ACME challenge records': 'Checking the DNS zone',
  'Certbot is creating DNS TXT records and waiting until they are visible': 'Let’s Encrypt checks the records in DNS. This takes a minute or two.',
  'Certbot is validating the HTTP-01 challenge': 'Let’s Encrypt opens your site over port 80',
  'Certificate received; saving metadata': 'The certificate is here, saving it',
  'Certificate issued successfully': 'Choose it in an entry point and apply the changes', 'Certificate issuance failed': 'The certificate was not issued:',
};
const STAGES = { queued: 'Waiting in line', running: 'Working', completed: 'Done', failed: 'Failed' };

function IssueDialog({ providers, onClose }) {
  const [form, setForm] = useState({ kind: 'letsencrypt', names: '', email: localStorage.getItem('rpm.email') || '', challenge: 'http-01', provider: undefined, wait: 30, cert: '', key: '' });
  const [job, setJob] = useState(null);
  const change = patch => setForm(value => ({ ...value, ...patch }));
  const busy = job && !['completed', 'failed'].includes(job.status);
  const [domain, ...rest] = form.names.split(/[\s,]+/).filter(Boolean);
  const wildcard = form.names.includes('*.');
  const issue = async () => {
    if (!domain) { toast(t('Enter a host name'), 'bad'); return; }
    if (form.kind === 'upload') {
      if (await attempt(() => api('/certificates/upload', 'POST', { domain, cert_pem: form.cert, key_pem: form.key }), t('Certificate added'))) { await refresh(); onClose(); }
      return;
    }
    const encrypt = form.kind === 'letsencrypt';
    const dns = encrypt && form.challenge === 'dns-01';
    const body = { domain: domain.replace(/^\*\./, ''), san_domains: [...(domain.startsWith('*.') ? [domain] : []), ...rest].join(','), cert_type: form.kind, email: encrypt ? form.email : '', challenge_type: dns ? 'dns-01' : 'http-01', dns_provider_id: dns ? Number(form.provider ?? providers[0]?.id) : null, propagation_seconds: form.wait };
    if (encrypt) localStorage.setItem('rpm.email', form.email);
    try {
      const { job_id: id } = await api('/certificates/jobs', 'POST', body);
      let state = { status: 'queued', stage: '', detail: '' }, missed = 0;
      setJob(state);
      while (!['completed', 'failed'].includes(state.status)) {
        await new Promise(resolve => setTimeout(resolve, 1000));
        try { state = await api(`/certificates/jobs/${id}`); missed = 0; } catch (error) {
          // Issuing goes on without this page, so a lost connection is no failure yet.
          missed += 1;
          if (error.status || missed > 60) throw error;
        }
        setJob(state);
      }
      if (state.status === 'completed') { await refresh(); setTimeout(onClose, 700); }
    } catch (error) { setJob({ status: 'failed', detail: error.message, progress: 100 }); }
  };
  return html`<${Dialog} title=${t('New certificate')} onClose=${() => !busy && onClose()}><${Form} class="stack" onSubmit=${issue}>
    <${Segmented} label=${t('Kind')} value=${form.kind} onChange=${kind => change({ kind })} options=${[['letsencrypt', 'Let’s Encrypt'], ['upload', t('Upload')], ['self-signed', t('Self-signed')]]} />
    <${Field} label=${form.kind === 'upload' ? t('Main host name') : t('Host names')} hint=${form.kind === 'upload' ? '' : t('Separate with spaces, the first one is the main name')}><${Text} class="mono" value=${form.names} onInput=${names => change({ names })} placeholder="example.com www.example.com" required /><//>
    ${form.kind === 'letsencrypt' && html`<${Field} label=${t('E-mail for expiry notices')}><${Text} type="email" value=${form.email} onInput=${email => change({ email })} /><//>
      <${Field} label=${t('How to prove the names are yours')} error=${wildcard && form.challenge === 'http-01' && t('Names with * can only be proved through DNS')}><${Select} value=${form.challenge} onChange=${challenge => change({ challenge })} options=${[['http-01', t('Over port 80 (HTTP-01)')], ['dns-01', t('Through DNS (DNS-01)')]]} /><//>
      ${form.challenge === 'dns-01' && (providers.length ? html`<div class="form-grid"><${Field} label=${t('DNS account')}><${Select} value=${form.provider} onChange=${provider => change({ provider })} options=${providers.map(item => [item.id, `${item.name} (${DNS[item.provider][0]}): ${item.zones.join(', ')}`])} /><//>
        <${Field} label=${t('Wait for DNS, seconds')}><${Num} min="10" max="300" value=${form.wait} onInput=${wait => change({ wait })} /><//></div>` : html`<p class="field-error">${t('Add a DNS account first.')}</p>`)}`}
    ${form.kind === 'upload' && html`<${Field} wide label=${t('Certificate with its chain (PEM)')}><${Area} class="mono" rows="5" value=${form.cert} onInput=${cert => change({ cert })} placeholder="-----BEGIN CERTIFICATE-----" required /><//>
      <${Field} wide label=${t('Private key (PEM)')}><${Area} class="mono" rows="4" value=${form.key} onInput=${key => change({ key })} required /><//>`}
    ${job && html`<div class="job ${job.status}" role="status"><b>${t(STAGES[job.status] || 'Working')}</b><progress max="100" value=${job.progress || 0}></progress><p>${STEPS[job.stage] ? t(STEPS[job.stage]) : job.stage} ${job.status === 'failed' ? job.detail : ''}</p></div>`}
    <footer><${Button} disabled=${busy} onClick=${onClose}>${t('Close')}<//><${Submit} disabled=${busy || (form.challenge === 'dns-01' && form.kind === 'letsencrypt' && !providers.length)}>${form.kind === 'upload' ? t('Upload') : t('Issue')}<//></footer><//><//>`;
}

function SetDialog({ set, onClose }) {
  const [form, setForm] = useState(set ? { name: set.name, description: set.description, certificate_ids: set.certificate_ids, default_certificate_id: set.default_certificate_id } : { name: '', description: '', certificate_ids: [], default_certificate_id: null });
  const toggle = id => setForm(value => { const ids = value.certificate_ids.includes(id) ? value.certificate_ids.filter(item => item !== id) : [...value.certificate_ids, id]; return { ...value, certificate_ids: ids, default_certificate_id: ids.includes(value.default_certificate_id) ? value.default_certificate_id : ids[0] ?? null }; });
  const save = async () => { if (await attempt(() => api(`/certificate-sets${set ? `/${set.id}` : ''}`, set ? 'PUT' : 'POST', form), t('Saved. Apply the changes to put them to work.'))) { await refresh(); onClose(); } };
  return html`<${Dialog} title=${set ? set.name : t('New certificate set')} onClose=${onClose}><${Form} class="stack" onSubmit=${save}><p>${t('One port can hold several certificates: {engine} picks the one that fits the requested host name.')}</p>
    <${Field} label=${t('Name')}><${Text} value=${form.name} onInput=${name => setForm({ ...form, name })} required /><//>
    <fieldset><legend>${t('Certificates')}</legend>${store.certificates.map(item => html`<div class="set-row" key=${item.id}><label><input type="checkbox" checked=${form.certificate_ids.includes(item.id)} onChange=${() => toggle(item.id)} /> ${namesOf(item).join(', ')}</label>
      ${form.certificate_ids.includes(item.id) && html`<label class="muted"><input type="radio" name="default" checked=${form.default_certificate_id === item.id} onChange=${() => setForm({ ...form, default_certificate_id: item.id })} /> ${t('default')}</label>`}</div>`)}</fieldset>
    <footer><${Button} onClick=${onClose}>${t('Cancel')}<//><${Submit} disabled=${!form.certificate_ids.length}>${t('Save')}<//></footer><//><//>`;
}

const DNS = {
  cloudflare: ['Cloudflare', 'https://dash.cloudflare.com/profile/api-tokens', 'The token needs the rights Zone / DNS / Edit and Zone / Zone / Read for the needed zones only.'],
  hostinger: ['Hostinger', 'https://hpanel.hostinger.com/profile/api', 'Hostinger has no limited tokens: this one opens the whole account. The manager uses it only for the DNS of the zones below, and only root can read it on the server. If it expires, certificates stop renewing.'],
};
function ProviderDialog({ provider, onClose }) {
  const [kind, setKind] = useState(provider?.provider || 'cloudflare');
  const [label, link, rights] = DNS[kind];
  const [form, setForm] = useState({ name: provider?.name || '', zones: provider?.zones.join(' ') || '', token: '' });
  const save = async () => {
    const zones = form.zones.split(/[\s,]+/).filter(Boolean);
    if (await attempt(() => (provider ? api(`/dns-providers/${provider.id}/token`, 'PUT', { zones, api_token: form.token }) : api('/dns-providers', 'POST', { name: form.name.trim() || kind, provider: kind, zones, api_token: form.token })), t('Token checked and saved'))) onClose();
  };
  return html`<${Dialog} title=${provider ? t('Replace the token of {name}', { name: provider.name }) : t('DNS account')} onClose=${onClose}><${Form} class="stack" onSubmit=${save}>
    ${!provider && html`<${Segmented} label=${t('Provider')} value=${kind} onChange=${setKind} options=${Object.entries(DNS).map(([id, [title]]) => [id, title])} />`}
    <p>${t(rights)} <a href=${link} target="_blank" rel="noreferrer">${t('Create a token at {name}', { name: label })}</a></p>
    ${!provider && html`<${Field} label=${t('Name')}><${Text} value=${form.name} onInput=${name => setForm({ ...form, name })} placeholder=${kind} /><//>`}
    <${Field} label=${t('Zones')} hint=${t('Separate with spaces')}><${Text} class="mono" value=${form.zones} onInput=${zones => setForm({ ...form, zones })} placeholder="example.com" required /><//>
    <${Field} label=${t('API token')}><${Text} type="password" autocomplete="off" value=${form.token} onInput=${token => setForm({ ...form, token })} required /><//>
    <footer><${Button} onClick=${onClose}>${t('Cancel')}<//><${Submit}>${t('Check and save')}<//></footer><//><//>`;
}

const RECORDS = { points_here: ['ok', 'Leads here'], missing: ['warn', 'No record'], points_elsewhere: ['bad', 'Leads to another address'], unknown: ['idle', 'Could not be checked'] };
function RecordsDialog({ onClose }) {
  const names = useLoad(() => api('/dns/names'), []);
  return html`<${Dialog} title=${t('DNS records of the published names')} onClose=${onClose}>${names.error ? html`<p class="field-error">${names.error}</p>` : !names.data ? html`<p class="muted">${t('Asking the DNS provider…')}</p>` : !names.data.length ? html`<p>${t('No published name belongs to a zone of these accounts.')}</p>`
    : html`<table class="table"><tbody>${names.data.map(item => html`<tr key=${item.name}><td><${Lamp} state=${RECORDS[item.state][0]} /></td><td class="mono">${item.name}</td><td>${t(RECORDS[item.state][1])} <span class="muted">${item.points_to.join(', ') || item.reason}</span></td>
      <td>${item.state === 'missing' && html`<${Action} onClick=${async () => { if (await attempt(() => api('/dns/names', 'POST', { name: item.name }), t('Record created'))) names.reload(); }}>${t('Create')}<//>`}</td></tr>`)}</tbody></table>`}
    <footer><${Button} onClick=${onClose}>${t('Close')}<//></footer><//>`;
}
function DnsSettings({ onRecords }) {
  const saved = useLoad(() => api('/dns'), []);
  const [address, setAddress] = useState('');
  useEffect(() => { if (saved.data) setAddress(saved.data.address); }, [saved.data?.address]);
  if (!saved.data) return html`<${Failed} load=${saved} />`;
  const save = async patch => { await attempt(() => amend('/dns', null, now => ({ ...now, ...patch })), t('Saved')); saved.reload(); };
  return html`<div class="stack apart"><${Switch} checked=${saved.data.automatic} onChange=${automatic => save({ automatic })} label=${t('Create missing DNS records')} hint=${t('When a new address is applied. The record goes again with the address. Records made by others are never touched.')} />
    ${saved.data.automatic && html`<${Field} label=${t('Public address of this server')} hint=${t('Found by itself when empty')}><${Text} class="mono" value=${address} onInput=${setAddress} onBlur=${() => address.trim() !== saved.data.address && save({ address: address.trim() })} placeholder="203.0.113.10" /><//>`}
    <button type="button" class="link" onClick=${onRecords}>${t('Check the records of the published names')}</button></div>`;
}

export function Certificates() {
  const [dialog, setDialog] = useState(null);
  const providers = useLoad(() => api('/dns-providers'), []);
  const list = [...store.certificates].sort((a, b) => (daysUntil(a.expires_at) ?? 9999) - (daysUntil(b.expires_at) ?? 9999));
  const remove = async (path, name, text) => { if (await confirmAction({ title: t('Delete {name}?', { name }), text, action: t('Delete') }) && await attempt(() => api(path, 'DELETE'), t('Deleted'))) { await refresh(); providers.reload(); } };
  const kinds = { letsencrypt: 'Let’s Encrypt', upload: t('Uploaded'), 'self-signed': t('Self-signed') };
  const close = () => { setDialog(null); providers.reload(); };
  return html`<header class="page-head"><h1>${t('Certificates')}</h1><div class="actions"><${Action} onClick=${async () => { await attempt(() => api('/certificates/renew', 'POST'), t('Renewal finished')); await refresh(); }}>${t('Renew what is due')}<//><${Button} kind="primary" icon="plus" onClick=${() => setDialog({ kind: 'issue' })}>${t('New certificate')}<//></div></header>
    ${list.length ? html`<ul class="certificates">${list.map(item => { const days = daysUntil(item.expires_at); const used = usage(item); const state = days == null ? 'idle' : days < 7 ? 'bad' : days < 21 ? 'warn' : 'ok'; const share = Math.max(0, Math.min(1, (days ?? 0) / (item.cert_type === 'letsencrypt' ? 90 : 365))); return html`<li key=${item.id} class="plate">
      <div class="certificate-days ${state}"><strong>${days < 0 ? '×' : days ?? '–'}</strong><span>${days == null ? '' : days < 0 ? t('expired') : tn('day left|days left', days)}</span><i style=${{ width: `${share * 100}%` }}></i></div>
      <div class="certificate-main"><h2>${namesOf(item).slice(0, 4).join(', ')}${namesOf(item).length > 4 ? ` +${namesOf(item).length - 4}` : ''}</h2><p>${kinds[item.cert_type]}${item.auto_renew ? `, ${t('renews by itself')}` : ''}. ${t('Valid until {date}', { date: dateOnly(item.expires_at) })}</p><p class="muted">${used.length ? t('Used on {names}', { names: used.join(', ') }) : t('Not used anywhere')}</p></div>
      <button type="button" class="icon-button" aria-label=${t('Delete {name}?', { name: item.domain })} disabled=${used.length > 0} onClick=${() => remove(`/certificates/${item.id}`, item.domain, t('The files and automatic renewal will be removed.'))}><${Icon} name="trash" /></button></li>`; })}</ul>`
    : html`<${Empty} title=${t('No certificates yet')}><p>${t('Issue a free one from Let’s Encrypt or upload your own.')}</p><//>`}
    <div class="columns even"><section class="plate"><h2>${t('Sets')}</h2><p class="muted">${t('Several certificates for one port')}</p><ul class="address-list">${store.certificateSets.map(set => html`<li key=${set.id}><button type="button" class="link" onClick=${() => setDialog({ kind: 'set', set })}>${set.name}</button><span class="muted">${tn('{n} certificate|{n} certificates', set.certificate_ids.length)}</span>
        <button type="button" class="icon-button" aria-label=${t('Delete')} disabled=${set.frontend_names.length > 0} onClick=${() => remove(`/certificate-sets/${set.id}`, set.name, t('The certificates themselves stay.'))}><${Icon} name="trash" /></button></li>`)}</ul>
        <${Button} icon="plus" disabled=${!store.certificates.length} onClick=${() => setDialog({ kind: 'set' })}>${t('New certificate set')}<//></section>
      <section class="plate"><h2>${t('DNS accounts')}</h2><p class="muted">${t('For certificates with *, servers without port 80 and DNS records')}</p><ul class="address-list">${(providers.data || []).map(item => html`<li key=${item.id}><button type="button" class="link" onClick=${() => setDialog({ kind: 'provider', provider: item })}>${item.name}</button><span class="muted">${DNS[item.provider][0]}: ${item.zones.join(', ')}</span>
        <button type="button" class="icon-button" aria-label=${t('Delete')} onClick=${() => remove(`/dns-providers/${item.id}`, item.name, t('The stored token will be erased.'))}><${Icon} name="trash" /></button></li>`)}</ul><${Button} icon="plus" onClick=${() => setDialog({ kind: 'provider' })}>${t('Add an account')}<//>${providers.data?.length > 0 && html`<${DnsSettings} onRecords=${() => setDialog({ kind: 'records' })} />`}</section></div>
    ${dialog?.kind === 'records' && html`<${RecordsDialog} onClose=${close} />`}${dialog?.kind === 'issue' && html`<${IssueDialog} providers=${providers.data || []} onClose=${close} />`}${dialog?.kind === 'set' && html`<${SetDialog} set=${dialog.set} onClose=${close} />`}${dialog?.kind === 'provider' && html`<${ProviderDialog} provider=${dialog.provider} onClose=${close} />`}`;
}
