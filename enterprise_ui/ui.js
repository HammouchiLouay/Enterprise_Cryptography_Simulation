import {pictogram, pictogramTile} from './pictograms.js';

export {pictogramTile};

const icons = {
  right:'<path d="m9 6 6 6-6 6"/>',
  arrow:'<path d="M4 12h15m-6-6 6 6-6 6"/>',
  close:'<path d="m6 6 12 12M18 6 6 18"/>', menu:'<path d="M4 6h16M4 12h16M4 18h16"/>',
  lock:'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>'
};

export const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
export function icon(name, size = 19) {
  if (!Object.hasOwn(icons, name)) return pictogram(name,size) || pictogram('file',size);
  return `<svg class="glyph" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${icons[name]}</svg>`;
}
export function initials(name) {
  const parts = String(name || '?').trim().split(/\s+/);
  return (parts[0][0] + (parts.length > 1 ? parts.at(-1)[0] : '')).toUpperCase();
}

// Avatar slot for a worker. Shows `person.icon` (an image path from the icon library) once one is
// assigned, otherwise the worker's initials on a colour derived from their email address.
export function avatar(person, size = 32, {label = false} = {}) {
  const name = person?.name || 'Unknown';
  const key = person?.email || name;
  let hash = 7;
  for (const char of key) hash = (hash * 31 + char.codePointAt(0)) >>> 0;
  const face = person?.icon
    ? `<img src="${escapeHtml(person.icon)}" alt="" width="${size}" height="${size}">`
    : escapeHtml(person?.initials || initials(name));
  const a11y = label ? `role="img" aria-label="${escapeHtml(name)}"` : 'aria-hidden="true"';
  return `<span class="avatar" style="--avatar-size:${size}px;--avatar-hue:${hash % 360}" data-avatar="${escapeHtml(key)}" ${a11y}>${face}</span>`;
}

export const empty =(title,body='') => `<div class="empty">${icon('file',25)}<strong>${title}</strong>${body ? `<p>${body}</p>` : ''}</div>`;
export const metric = (label,value,glyph,desc) => `<article class="metric"><div class="metric-top"><span>${label}</span>${pictogramTile(glyph,'metric-icon',23)}</div><strong>${value}</strong><span class="metric-note">${desc}</span></article>`;
export const sectionHead = (title,desc,action='') => `<header class="panel-heading"><div><h2>${title}</h2>${desc ? `<p>${desc}</p>` : ''}</div>${action}</header>`;
export function table(headers,rows,{numeric=[],footer,label,rowLabels=false}={}) {
  const alignment = index => numeric.includes(index) ? ' class="numeric"' : '';
  // data-label lets narrow screens show each row as a card with the column name beside each value.
  const labelFor = i => headers[i] ? ` data-label="${escapeHtml(String(headers[i]).replace(/<[^>]*>/g,''))}"` : '';
  const body = rows.map(row=>`<tr>${row.map((cell,i)=>rowLabels && i===0
    ? `<th scope="row">${cell}</th>` : `<td${alignment(i)}${labelFor(i)}>${cell}</td>`).join('')}</tr>`).join('');
  const total = footer ? `<tfoot><tr>${footer.map((cell,i)=>i===0
    ? `<th scope="row">${cell}</th>` : `<td${alignment(i)}>${cell}</td>`).join('')}</tr></tfoot>` : '';
  return `<div class="table-scroll"${label ? ` role="region" aria-label="${escapeHtml(label)}" tabindex="0"` : ''}><table>
    <thead><tr>${headers.map((header,i)=>`<th scope="col"${alignment(i)}>${header || '<span class="sr-only">Actions</span>'}</th>`).join('')}</tr></thead>
    <tbody>${body}</tbody>${total}</table></div>`;
}
