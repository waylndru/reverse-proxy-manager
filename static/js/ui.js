// Shared interface parts.
import { html, useState, useEffect, useRef, createContext, useContext } from '/static/vendor/preact-htm.js';
import { t, store, useStore, dismissToast, toast } from './core.js';

export { html, useState, useEffect, useRef };
export { useMemo } from '/static/vendor/preact-htm.js';

const ICONS = {
  plus: 'M10 4v12M4 10h12', close: 'M5 5l10 10M15 5L5 15', search: 'M9 4a5 5 0 100 10A5 5 0 009 4zM13 13l4 4',
  up: 'M5 12l5-5 5 5', down: 'M5 8l5 5 5-5', right: 'M8 5l5 5-5 5', trash: 'M4 6h12M8 6V4h4v2M6 6l1 10h6l1-10',
  lock: 'M6 9V7a4 4 0 018 0v2M5 9h10v7H5z', sun: 'M10 6.5a3.5 3.5 0 100 7 3.5 3.5 0 000-7zM10 2v2M10 16v2M2 10h2M16 10h2M4.5 4.5l1.4 1.4M14.1 14.1l1.4 1.4M4.5 15.5l1.4-1.4M14.1 5.9l1.4-1.4',
  moon: 'M16 11.5A6.5 6.5 0 018.5 4 6.5 6.5 0 1016 11.5z', copy: 'M7 7h9v9H7zM4 13V4h9', pause: 'M7 5v10M13 5v10', play: 'M7 5l8 5-8 5z',
  external: 'M8 5H4v11h11v-4M11 4h5v5M16 4l-7 7',
};
export const Icon = ({ name }) => html`<svg class="icon" viewBox="0 0 20 20" aria-hidden="true"><path d=${ICONS[name]} /></svg>`;
export const Lamp = ({ state = 'idle', label }) => html`<span class="lamp ${state}" role=${label ? 'img' : undefined} aria-label=${label} title=${label}></span>`;

export function Button({ kind = '', icon, busy, disabled, children, ...rest }) {
  return html`<button type="button" class="button ${kind}" disabled=${busy || disabled} aria-busy=${busy} ...${rest}>
    ${icon && html`<${Icon} name=${icon} />`}${children}</button>`;
}
/** Runs one async handler at a time: what comes while it works is ignored. */
function useBusy() {
  const [busy, setBusy] = useState(false);
  const working = useRef(false);
  const mounted = useRef(true);
  useEffect(() => () => { mounted.current = false; }, []);
  const run = async (handler, event) => {
    if (working.current) return;
    working.current = true;
    setBusy(true);
    try { await handler(event); } catch (error) { toast(error.message, 'bad'); } finally {
      working.current = false;
      if (mounted.current) setBusy(false);
    }
  };
  return [busy, run];
}
/** Button that stays busy until its async handler finishes. */
export function Action({ onClick, ...rest }) {
  const [busy, run] = useBusy();
  return html`<${Button} ...${rest} busy=${busy} onClick=${event => run(onClick, event)} />`;
}
const Sending = createContext(false);
/** A form that is sent once: until its async handler finishes, its Submit is busy. */
export function Form({ onSubmit, children, ...rest }) {
  const [busy, run] = useBusy();
  return html`<form ...${rest} onSubmit=${event => { event.preventDefault(); run(onSubmit); }}><${Sending.Provider} value=${busy}>${children}<//></form>`;
}
export function Submit({ kind = 'primary', disabled, children }) {
  const busy = useContext(Sending);
  return html`<button type="submit" class="button ${kind}" disabled=${busy || disabled} aria-busy=${busy}>${children}</button>`;
}
/** A form over something saved. Only what was edited is kept apart, so the rest follows changes made elsewhere. */
export function useEdits(saved) {
  const [edits, setEdits] = useState({});
  return {
    edits, form: { ...saved, ...edits }, touched: Object.keys(edits).length > 0,
    change: patch => setEdits(value => ({ ...value, ...patch })),
    reset: () => setEdits({}),
    /** Forget what was saved; what was typed meanwhile stays. */
    settle: sent => setEdits(value => Object.fromEntries(Object.entries(value).filter(([key, item]) => !(key in sent) || sent[key] !== item))),
  };
}

/** `group` is for buttons: a click on the text of a label would press the first of them. */
export function Field({ label, hint, error, wide, group, children }) {
  const Box = group ? 'div' : 'label';
  return html`<${Box} class="field ${wide ? 'wide' : ''}"><span class="field-label">${label}</span>${children}
    ${error ? html`<span class="field-error">${error}</span>` : hint && html`<span class="field-hint">${hint}</span>`}<//>`;
}
export const Text = ({ value, onInput, ...rest }) => html`<input value=${value ?? ''} onInput=${event => onInput(event.target.value)} autocomplete="off" spellcheck="false" ...${rest} />`;
export const Num = ({ value, onInput, ...rest }) => html`<input type="number" inputmode="numeric" value=${value} onInput=${event => onInput(event.target.value === '' ? '' : Number(event.target.value))} ...${rest} />`;
export const Area = ({ value, onInput, ...rest }) => html`<textarea spellcheck="false" onInput=${event => onInput(event.target.value)} ...${rest} value=${value ?? ''}></textarea>`;
export function Select({ value, onChange, options, ...rest }) {
  return html`<select onChange=${event => onChange(event.target.value)} ...${rest}>
    ${options.map(([key, name]) => html`<option key=${key} value=${key} selected=${String(key) === String(value ?? '')}>${name}</option>`)}</select>`;
}
export function Switch({ checked, onChange, label, hint, disabled }) {
  return html`<label class="switch ${disabled ? 'disabled' : ''}"><input type="checkbox" role="switch" checked=${checked} disabled=${disabled} onChange=${event => onChange(event.target.checked)} />
    <span class="switch-track" aria-hidden="true"></span><span><span class="switch-label">${label}</span>${hint && html`<span class="field-hint">${hint}</span>`}</span></label>`;
}
export function Segmented({ value, onChange, options, label }) {
  return html`<div class="segmented" role="radiogroup" aria-label=${label}>${options.map(([key, name]) => html`
    <button type="button" role="radio" key=${key} aria-checked=${key === value} onClick=${() => onChange(key)}>${name}</button>`)}</div>`;
}

/** A click beside the dialog closes it, unless something was typed. `firm` is for what is shown only once: that also ignores Esc. */
export function Dialog({ title, onClose, children, wide, firm }) {
  const ref = useRef(null);
  const typed = useRef(false);
  useEffect(() => { ref.current.showModal(); }, []);
  return html`<dialog ref=${ref} class="dialog ${wide ? 'wide' : ''}" onCancel=${event => { event.preventDefault(); if (!firm) onClose(); }}
      onClose=${() => ref.current?.showModal() /* a second Esc closes it without asking */} onInput=${() => { typed.current = true; }}
      onMouseDown=${event => event.target === ref.current && !firm && !typed.current && onClose()}>
    <div class="dialog-body"><header><h2>${title}</h2><button type="button" class="icon-button" aria-label=${t('Close')} onClick=${onClose}><${Icon} name="close" /></button></header>${children}</div></dialog>`;
}

let ask = null;
/** Ask before something irreversible: resolves to true or false. */
export const confirmAction = options => new Promise(resolve => ask({ ...options, resolve }));
export function ConfirmHost() {
  const [request, setRequest] = useState(null);
  ask = setRequest;
  if (!request) return null;
  const close = answer => { setRequest(null); request.resolve(answer); };
  return html`<${Dialog} title=${request.title} onClose=${() => close(false)}>
    <p>${request.text}</p>
    <footer><${Button} onClick=${() => close(false)}>${t('Cancel')}<//>
    <${Button} kind=${request.kind || 'danger'} onClick=${() => close(true)}>${request.action}<//></footer><//>`;
}
export function Toasts() {
  useStore();
  return html`<div class="toasts" role="status" aria-live="polite">${store.toasts.map(item => html`
    <div key=${item.id} class="toast ${item.kind}"><${Lamp} state=${item.kind} /><span>${item.message}</span>
    <button type="button" class="icon-button" aria-label=${t('Dismiss')} onClick=${() => dismissToast(item.id)}><${Icon} name="close" /></button></div>`)}</div>`;
}
export const Empty = ({ title, children }) => html`<div class="empty"><h3>${title}</h3>${children}</div>`;
export const Failed = ({ load }) => (load.error ? html`<${Note} kind="bad">${load.error} <button type="button" class="link" onClick=${load.reload}>${t('Try again')}</button><//>` : null);
export const Note = ({ kind = 'info', children }) => html`<div class="note ${kind}">${children}</div>`;
/** Browsers offer the clipboard over HTTPS only; the old way also works over plain HTTP. */
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch { /* the old way */ }
  const area = document.createElement('textarea');
  area.value = text;
  area.setAttribute('readonly', '');
  // Outside an open dialog nothing can be selected.
  (document.querySelector('dialog[open]') || document.body).append(area);
  area.select();
  const done = document.execCommand('copy');
  area.remove();
  return done;
}
export function Copy({ text }) {
  const [done, setDone] = useState(false);
  return html`<button type="button" class="icon-button" title=${t('Copy')} aria-label=${t('Copy')} onClick=${async () => {
    if (!await copyText(text)) { toast(t('The browser did not let it be copied. Select the text by hand.'), 'bad'); return; }
    setDone(true); setTimeout(() => setDone(false), 1200);
  }}>${done ? '✓' : html`<${Icon} name="copy" />`}</button>`;
}
/** Load data for a page part; reloads when a dependency changes. `turn` counts the answers and failures. */
export function useLoad(loader, dependencies) {
  const [state, setState] = useState({ data: null, error: null, turn: 0 });
  const [round, setRound] = useState(0);
  useEffect(() => {
    let current = true;
    const key = JSON.stringify(dependencies);
    const done = next => current && setState(old => ({ key, turn: old.turn + 1, ...next(old) }));
    // After a failed reload the last answer stays, unless it was for something else.
    loader().then(data => done(() => ({ data, error: null })), error => done(old => ({ data: old.key === key ? old.data : null, error: error.message })));
    return () => { current = false; };
  }, [...dependencies, round]);
  return { ...state, reload: () => setRound(value => value + 1) };
}
