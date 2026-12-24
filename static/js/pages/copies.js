import { html, useState, useEffect, Action, Button, Field, Text, Num, Select, Note, Copy, Lamp, useLoad } from '../ui.js';
import { t, api, attempt, bytes, dateTime, toast } from '../core.js';

/** Encrypted nightly copies on another machine, and a copy for the pocket. */
export function Copies() {
  const { data, reload } = useLoad(() => api('/offsite'), []);
  const [form, setForm] = useState(null);
  const [phrase, setPhrase] = useState('');
  const [key, setKey] = useState('');
  useEffect(() => { if (data) { setForm({ kind: data.kind, url: data.url, user: data.user, keep: data.keep, hour: data.hour, password: '', passphrase: '' }); setKey(data.ssh_key); } }, [data]);
  if (!form) return null;
  const change = patch => setForm(value => ({ ...value, ...patch }));
  const choose = async kind => { change({ kind }); if (kind === 'sftp' && !key) { const answer = await attempt(() => api('/offsite/key')); if (answer) setKey(answer.ssh_key); } };
  const save = async () => { const { password, ...rest } = form; const answer = await attempt(() => api('/offsite', 'PUT', { ...rest, ...(password || !data.password_set ? { password } : {}) }), t('Saved')); if (answer) reload(); return answer; };
  const run = async () => { if (await save()) { await attempt(() => api('/offsite/run', 'POST'), t('The copy is stored')); reload(); } };
  const download = async () => {
    const token = document.cookie.match(/(?:^|; )rpm_csrf=([^;]+)/)?.[1];
    const response = await fetch('/api/offsite/download', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': token ? decodeURIComponent(token) : '' }, body: JSON.stringify({ passphrase: phrase }) }).catch(() => null);
    if (!response?.ok) {
      const reason = (await response?.json().catch(() => null))?.detail;
      toast(typeof reason === 'string' ? reason : t('The copy could not be made'), 'bad'); return;
    }
    const link = document.createElement('a');
    link.href = URL.createObjectURL(await response.blob());
    link.download = response.headers.get('Content-Disposition')?.match(/filename="([^"]+)"/)?.[1] || 'reverse-proxy-manager.tar.gz.enc';
    link.click(); setTimeout(() => URL.revokeObjectURL(link.href), 1000); setPhrase('');
  };
  const last = data.last || {};
  return html`<form class="plate stack" onSubmit=${async event => { event.preventDefault(); await save(); }}><h2>${t('Copy on another machine')}</h2>
      <p>${t('Every night the settings, certificates and keys are encrypted here and sent away. If this server dies, a new one is restored from the copy.')}</p>
      ${last.ts && html`<p class="last-copy"><${Lamp} state=${last.ok ? 'ok' : 'bad'} />${last.ok ? t('Last copy {date}, {size}', { date: dateTime(last.ts), size: bytes(last.size) }) : t('The last attempt failed: {error}', { error: last.error })}</p>`}
      <${Field} label=${t('Where to')}><${Select} value=${form.kind} onChange=${choose} options=${[['', t('nowhere')], ['webdav', t('WebDAV: Nextcloud, a NAS, a cloud disk')], ['sftp', t('SFTP: any machine with SSH')]]} /><//>
      ${form.kind && html`<div class="form-grid"><${Field} wide label=${t('Address of the folder')}><${Text} class="mono" value=${form.url} onInput=${url => change({ url })} placeholder=${form.kind === 'sftp' ? 'sftp://nas.example.com/backups' : 'https://cloud.example.com/remote.php/dav/files/me/backups'} required /><//>
        <${Field} label=${t('User name')}><${Text} value=${form.user} onInput=${user => change({ user })} /><//>
        ${form.kind === 'webdav' && html`<${Field} label=${t('Password')}><${Text} type="password" autocomplete="new-password" value=${form.password} onInput=${password => change({ password })} placeholder=${data.password_set ? t('Password is set') : ''} /><//>`}
        <${Field} label=${t('Passphrase for the encryption')} hint=${t('Write it down somewhere else: without it the copy is useless.')}><${Text} type="password" autocomplete="new-password" minlength="10" value=${form.passphrase} onInput=${passphrase => change({ passphrase })} placeholder=${data.passphrase_set ? t('It is set') : ''} required=${!data.passphrase_set} /><//>
        <${Field} label=${t('Copies to keep')}><${Num} min="1" max="365" value=${form.keep} onInput=${keep => change({ keep })} /><//>
        <${Field} label=${t('Hour of the day')}><${Num} min="0" max="23" value=${form.hour} onInput=${hour => change({ hour })} /><//></div>
        ${form.kind === 'sftp' && key && html`<${Field} group wide label=${t('Add this key to authorized_keys on that machine')}><span class="key-line"><code>${key}</code><${Copy} text=${key} /></span><//>`}`}
      <footer class="form-foot">${form.kind && html`<${Action} onClick=${run}>${t('Save and send now')}<//>`}<button class="button primary" type="submit">${t('Save')}</button></footer></form>
    <form class="plate stack" onSubmit=${async event => { event.preventDefault(); await download(); }}><h2>${t('Download a copy')}</h2><p>${t('The same encrypted file, straight to this computer. To restore it on a new server:')}</p><pre>sudo reverse-proxy-managerctl copy restore reverse-proxy-manager-….tar.gz.enc</pre>
      <${Field} label=${t('Passphrase for the encryption')} hint=${t('At least 10 characters')}><${Text} type="password" autocomplete="new-password" minlength="10" value=${phrase} onInput=${setPhrase} required /><//>
      <footer class="form-foot"><button class="button" type="submit">${t('Download')}</button></footer></form>`;
}
