const drawings = {
  logo: ['#ffe39d', '#eead53', '#765238', `
    <path class="icon-side" d="M6 3h12a2 2 0 0 1 2 2v15l-3-1.5-3 2-3-2-3 2-3-2V5a2 2 0 0 1 1-2Z"/>
    <path class="icon-face" d="M6 2h11a2 2 0 0 1 2 2v14l-3-1.5-3 2-3-2-3 2-2.5-1.5V4A2 2 0 0 1 6 2Z"/>
    <path class="icon-line" d="M8 6h7M8 9.5h7M8 13h4"/>
  `],
  users: ['#ffc6b3', '#e88473', '#8d4156', `
    <rect class="icon-side" x="3.2" y="5.5" width="19" height="15.5" rx="3.1"/>
    <rect class="icon-face" x="2" y="4" width="19" height="15.5" rx="3"/>
    <circle class="icon-side" cx="8.2" cy="9.2" r="2.35"/>
    <path class="icon-side" d="M4.6 15.8a3.6 3.6 0 0 1 7.2 0v.6H4.6Z"/>
    <path class="icon-mark" d="M14 8.8h4m-4 3.2h4m-4 3.2h2.5"/>
  `],
  layers: ['#a8dcfa', '#61aeda', '#2b6398', `
    <path class="icon-side" d="m2 14 10-5.5L22 14v2.2l-10 5.5-10-5.5Z"/>
    <path class="icon-face" d="m2 12 10-5.5L22 12l-10 5.5Z"/>
    <path class="icon-side" d="m2 7.8 10-5.5 10 5.5V10l-10 5.5L2 10Z"/>
    <path class="icon-face" d="m2 7.6 10-5.5 10 5.5L12 13Z"/>
    <path class="icon-mark" d="m8 7.6 4-2.2 4 2.2-4 2.2Z"/>
  `],
  file: ['#d5ddff', '#99acec', '#4b5d9d', `
    <rect class="icon-side" x="4.3" y="5.2" width="14.5" height="16.7" rx="2"/>
    <path class="icon-face" d="M8 2h8l5 5v11.3a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2Z"/>
    <path fill="#f8f9ff" d="M16 2v4a1 1 0 0 0 1 1h4Z"/>
    <path class="icon-line" d="M9.7 10h7.5m-7.5 3h7.5m-7.5 3h4.4"/>
  `],
  settings: ['#e1caff', '#b28be6', '#65488f', `
    <rect class="icon-side" x="3.4" y="4.4" width="18" height="17" rx="3"/>
    <rect class="icon-face" x="2.5" y="3" width="18" height="17" rx="3"/>
    <path class="icon-line" d="M6 8.3h11m-11 6.4h11"/>
    <circle cx="9" cy="8.3" r="2.1" fill="#f7efff" stroke="var(--icon-edge)" stroke-width="1.2"/>
    <circle cx="14" cy="14.7" r="2.1" fill="#f7efff" stroke="var(--icon-edge)" stroke-width="1.2"/>
  `],
  trend: ['#b9e5b2', '#71b56d', '#386d46', `
    <rect class="icon-side" x="3.5" y="4.7" width="18" height="16.4" rx="3"/>
    <rect class="icon-face" x="2.5" y="3.3" width="18" height="16.1" rx="3"/>
    <path class="icon-line" d="M6 15.7v-8m0 8h11"/>
    <path class="icon-mark" d="m7.8 13.4 3.4-3 2 1.5L17 8.2m-2.8 0H17V11"/>
  `],
  clock: ['#ffc6a2', '#e8946d', '#904e44', `
    <circle class="icon-side" cx="12.5" cy="13" r="9.5"/>
    <circle class="icon-face" cx="11.5" cy="11.5" r="9.4"/>
    <circle cx="11.5" cy="11.5" r="6.9" fill="#fff4e9"/>
    <path class="icon-line" d="M11.5 7.4v4.4l3 1.7"/>
  `],
  list: ['#bdd6f8', '#82a5db', '#445f91', `
    <rect class="icon-side" x="4.7" y="4" width="15.2" height="17.4" rx="2.8"/>
    <rect class="icon-face" x="3.8" y="3" width="14.7" height="17" rx="2.5"/>
    <rect x="7.5" y="1.8" width="7.2" height="4.4" rx="1.3" fill="#f3f7ff"/>
    <path class="icon-line" d="M7.4 9.3h.1m2.8 0h4.8m-7.7 3.4h.1m2.8 0h4.8m-7.7 3.4h.1m2.8 0h4.8"/>
  `],
  check: ['#8ee6b9', '#3aac7a', '#25614c', `
    <circle class="icon-side" cx="12.7" cy="13.2" r="9.4"/>
    <circle class="icon-face" cx="11.7" cy="11.4" r="9.1"/>
    <path class="icon-mark" d="m7 11.4 3 3.1 6-6.1"/>
  `],
  plus: ['#a7ede2', '#55bfb2', '#266d68', `
    <rect class="icon-side" x="3.7" y="4.5" width="17.6" height="17" rx="5"/>
    <rect class="icon-face" x="2.8" y="2.7" width="17.5" height="17" rx="4.8"/>
    <path class="icon-mark" d="M11.6 7.2v8m-4-4h8"/>
  `]
};

let gradientCount = 0;

export function pictogram(name, size) {
  if (!Object.hasOwn(drawings, name)) return '';
  const [light, face, edge, shape] = drawings[name];
  const gradient = `pictogram-${++gradientCount}`;
  return `<svg class="glyph pictogram" width="${size}" height="${size}" viewBox="0 0 24 24"
    style="--icon-face:url(#${gradient});--icon-edge:${edge}" aria-hidden="true">
    <defs><linearGradient id="${gradient}" x2="0.8" y2="1">
      <stop stop-color="${light}"/><stop offset="1" stop-color="${face}"/>
    </linearGradient></defs>
    ${shape}
  </svg>`;
}

export function pictogramTile(name, kind, size) {
  const [, color] = drawings[name];
  return `<span class="icon-tile ${kind}" style="--icon-tint:${color}" aria-hidden="true">${pictogram(name,size)}</span>`;
}
