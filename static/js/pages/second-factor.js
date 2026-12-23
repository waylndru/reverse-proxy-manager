import { html, useState, Button, Action, Field, Text, Dialog, Copy, Lamp } from '../ui.js';
import { t, store, update, api, attempt } from '../core.js';

function Enrolment({ setup, onClose }) {
  const [form, setForm] = useState({ code: '', password: '' });
  const [codes, setCodes] = useState(null);
  const enable = async () => { const answer = await attempt(() => api('/account/second-factor', 'POST', { secret: setup.secret, ...form })); if (answer) { setCodes(answer.recovery_codes); update({ user: { ...store.user, second_factor: true } }); } };
  if (codes) return html`<${Dialog} title=${t('Keep these codes')} onClose=${onClose}><p>${t('Each of them opens the door once if the phone is lost. They will not be shown again.')}</p>
    <ul class="recovery">${codes.map(code => html`<li>${code}</li>`)}</ul><footer><${Copy} text=${codes.join('\n')} /><${Button} kind="primary" onClick=${onClose}>${t('I have saved them')}<//></footer><//>`;
  return html`<${Dialog} title=${t('Second step when signing in')} onClose=${onClose}><form class="stack" onSubmit=${async event => { event.preventDefault(); await enable(); }}>
    <p>${t('Scan the picture with an authenticator application on your phone, then type the code it shows.')}</p>
    <div class="enrolment"><svg class="qr" viewBox="0 0 ${setup.size} ${setup.size}" role="img" aria-label=${t('QR code for the authenticator')}><path d=${setup.path} /></svg><p><small>${t('Or enter the key by hand:')}</small><code>${setup.secret.match(/.{1,4}/g).join(' ')}</code></p></div>
    <div class="form-grid"><${Field} label=${t('Code from the phone')}><${Text} class="mono" inputmode="numeric" autocomplete="one-time-code" maxlength="7" value=${form.code} onInput=${code => setForm({ ...form, code })} required /><//>
      <${Field} label=${t('Your password')}><${Text} type="password" autocomplete="current-password" value=${form.password} onInput=${password => setForm({ ...form, password })} required /><//></div>
    <footer><${Button} onClick=${onClose}>${t('Cancel')}<//><button class="button primary" type="submit">${t('Switch on')}</button></footer></form><//>`;
}

export function SecondFactor() {
  const [setup, setSetup] = useState(null);
  const [password, setPassword] = useState(null);
  const on = store.user.second_factor;
  const begin = async () => { const answer = await attempt(() => api('/account/second-factor/prepare', 'POST')); if (answer) setSetup(answer); };
  const disable = async () => { if (await attempt(() => api('/account/second-factor/disable', 'POST', { password }), t('Switched off'))) { setPassword(null); update({ user: { ...store.user, second_factor: false } }); } };
  return html`<section class="plate stack"><h2>${t('Second step when signing in')}</h2><p><${Lamp} state=${on ? 'ok' : 'idle'} />${on ? t('A code from your phone is asked for after the password.') : t('With it a stolen password alone does not open the manager.')}</p>
    ${password == null ? html`<footer class="form-foot">${on ? html`<${Button} onClick=${() => setPassword('')}>${t('Switch off')}<//>` : html`<${Action} kind="primary" onClick=${begin}>${t('Set up')}<//>`}</footer>`
      : html`<form class="inline-form" onSubmit=${async event => { event.preventDefault(); await disable(); }}><${Text} type="password" autocomplete="current-password" aria-label=${t('Your password')} placeholder=${t('Your password')} value=${password} onInput=${setPassword} required /><button class="button danger" type="submit">${t('Switch off')}</button><${Button} onClick=${() => setPassword(null)}>${t('Cancel')}<//></form>`}
    ${setup && html`<${Enrolment} setup=${setup} onClose=${() => setSetup(null)} />`}</section>`;
}
