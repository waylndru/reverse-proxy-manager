import { html, useState, useEffect, Action, Field, Text, useLoad } from '../ui.js';
import { t, tn, api, attempt } from '../core.js';

/** Looks for web applications in the network and offers them for publishing. */
export function Discovery({ onPick }) {
  const { data, reload } = useLoad(() => api('/discovery'), []);
  const [network, setNetwork] = useState('');
  useEffect(() => { if (data && !network) setNetwork(data.network || data.networks[0] || ''); }, [data]);
  useEffect(() => { if (!data?.running) return undefined; const timer = setTimeout(reload, 1200); return () => clearTimeout(timer); }, [data]);
  const search = async () => { if (await attempt(() => api('/discovery', 'POST', { network }))) reload(); };
  const found = data?.found || [];
  return html`<section class="plate discovery"><h2>${t('Find in the network')}</h2><p class="muted">${t('Looks for web applications on the usual ports. Choose one and the form fills itself.')}</p>
    <form class="inline-form" onSubmit=${event => { event.preventDefault(); search(); }}><${Text} class="mono" list="networks" aria-label=${t('Network')} value=${network} onInput=${setNetwork} placeholder="192.168.1.0/24" required />
      <datalist id="networks">${(data?.networks || []).map(item => html`<option value=${item} />`)}</datalist><button class="button" type="submit" disabled=${data?.running}>${data?.running ? t('Looking…') : t('Look')}</button></form>
    ${data?.running && html`<progress max=${data.total || 1} value=${data.done}></progress>`}
    ${found.length > 0 && html`<ul class="rows">${found.map(item => html`<li key=${`${item.address}:${item.port}`} class=${item.published ? 'known' : ''}><div><b>${item.title || item.server || t('Without a name')}</b><span class="mono">${item.address}:${item.port}</span></div>
      ${item.published ? html`<span class="muted">${t('already published')}</span>` : html`<button type="button" class="button" onClick=${() => onPick(item)}>${t('Choose')}</button>`}</li>`)}</ul>`}
    ${data && !data.running && data.total > 0 && !found.length && html`<p class="muted">${t('Nothing was found there.')}</p>`}</section>`;
}
