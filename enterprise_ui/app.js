import * as e2e from './e2e.js';
import {decrypt, encrypt, startKeyExchange} from './envelopes.js';
import {avatar, escapeHtml as h, empty, icon, metric, pictogramTile, sectionHead, table} from './ui.js';

const departments = {
  it: {
    name: 'IT', label: 'IT operations', glyph: 'settings', work: 'Service tickets',
    singular: 'ticket', owner: 'Assigned to', description: 'Triage incidents and manage service requests.',
    metrics: ['Open', 'Investigating', 'Resolved'],
  },
  hr: {
    name: 'HR', label: 'People operations', glyph: 'users', work: 'Employee requests',
    singular: 'request', owner: 'Employee', description: 'Track onboarding, leave, and payroll requests.',
    metrics: ['New requests', 'In review', 'Completed'],
  },
  sales: {
    name: 'Sales', label: 'Sales pipeline', glyph: 'trend', work: 'Opportunities',
    singular: 'opportunity', owner: 'Account', description: 'Track leads, negotiations, and closed opportunities.',
    metrics: ['Leads', 'In negotiation', 'Closed'],
  },
  partner: {name: 'Corvane Logistics', label: 'Partner inbox', glyph: 'layers'},
};
const levels = {
  1: ['Within department', 'AES-128-GCM'],
  2: ['Between departments', 'AES-256-GCM'],
  3: ['External boundary', 'AES-256-GCM'],
};
const pages = {work: 'work', chat: 'Secure chat', team: 'Team directory'};
const content = document.querySelector('#content');
const topbar = document.querySelector('#topbar');
const sidebar = document.querySelector('#sidebar');
const editor = document.querySelector('#editor');
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
const dateFormat = new Intl.DateTimeFormat(undefined, {
  month: 'short', day: 'numeric', hour: 'numeric', minute: 'numeric',
});
const relativeFormat = new Intl.RelativeTimeFormat(undefined, {numeric: 'auto'});

let session;
let people = new Map();
let screen;
let records = [];
let currentRoute;
let nextPoll;
let viewRequests;
let loadSequence = 0;

class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function request(path, {data, token, signal, keepalive} = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (data !== undefined) headers['Content-Type'] = 'application/json';
  const response = await fetch(path, {
    method: data === undefined ? 'GET' : 'POST',
    headers, body: data === undefined ? undefined : JSON.stringify(data), signal, keepalive,
    cache: 'no-store', credentials: 'same-origin',
  });
  const result = await response.json();
  if (!response.ok) throw new ApiError(response.status, result.error);
  return result;
}

async function dataRequest(route, value, signal) {
  const active = session;
  const data = value === undefined ? undefined : {box: await encrypt(active.key, route, value)};
  const response = await request(`/api/data/${route.scope}`, {data, token: active.token, signal});
  return decrypt(active.key, route, data === undefined ? 'read' : 'ack', response.box);
}

function setNotice(element, message) {
  element.textContent = message;
  element.hidden = !message;
}

function errorMessage(error) {
  return error instanceof ApiError ? error.message : 'The request failed. Check the connection and try again.';
}

function clearView() {
  viewRequests?.abort();
  viewRequests = new AbortController();
  clearTimeout(nextPoll);
  return viewRequests.signal;
}

/* ---------- Motion helpers ---------- */

const animate = () => !reducedMotion.matches;

// Fade and lift each top-level block of a freshly rendered view, one after the other.
function enter(root = content, selector = ':scope > *') {
  if (!animate()) return;
  root.querySelectorAll(selector).forEach((element, index) => {
    element.classList.remove('enter');
    element.style.setProperty('--stagger', Math.min(index, 12));
    void element.offsetWidth;
    element.classList.add('enter');
  });
}

function countUp(element, target) {
  if (!animate() || target === 0) {
    element.textContent = target;
    return;
  }
  const start = performance.now();
  const step = now => {
    const progress = Math.min((now - start) / 650, 1);
    element.textContent = Math.round(target * (1 - (1 - progress) ** 3));
    if (progress < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

function openDialog() {
  editor.classList.remove('closing');
  editor.showModal();
}

function closeDialog() {
  if (!editor.open || editor.classList.contains('closing')) return;
  if (!animate()) {
    editor.close();
    return;
  }
  editor.classList.add('closing');
  editor.addEventListener('animationend', () => {
    editor.classList.remove('closing');
    editor.close();
  }, {once: true});
}

editor.addEventListener('cancel', event => {
  event.preventDefault();
  closeDialog();
});
editor.addEventListener('close', () => {
  if (!editor.open) editor.replaceChildren();
});

/* ---------- People ---------- */

function person(email, fallbackWorkspace) {
  return people.get(email) || {name: departments[fallbackWorkspace]?.name || 'Unknown', email: fallbackWorkspace};
}

function since(value) {
  if (!value) return '';
  const seconds = (new Date(value) - Date.now()) / 1000;
  const units = [['day', 86400], ['hour', 3600], ['minute', 60]];
  for (const [unit, size] of units) {
    if (Math.abs(seconds) >= size) return relativeFormat.format(Math.round(seconds / size), unit);
  }
  return 'just now';
}

function workspaceName(workspace) {
  return workspace === 'partner' ? session?.partner_organization || departments.partner.name : departments[workspace].name;
}

/* ---------- Sign-in ---------- */

function resetShell() {
  clearView();
  session = undefined;
  records = [];
  currentRoute = undefined;
  screen = undefined;
  if (editor.open) editor.close();
  editor.replaceChildren();
  sidebar.replaceChildren();
  sidebar.hidden = true;
  sidebar.classList.remove('mobile-open');
  delete document.documentElement.dataset.department;
  document.documentElement.dataset.signedOut = '';
  topbar.innerHTML = `<div class="breadcrumb"><b>Enterprise Simulator</b></div>
    <span class="tls-state">${icon('lock', 15)} TLS 1.3</span>`;
}

function showChecking() {
  resetShell();
  content.innerHTML = `<div class="sso-check" role="status"><span class="spinner" aria-hidden="true"></span>
    Checking single sign-on…</div>`;
}

function showLogin(message = '') {
  resetShell();
  content.innerHTML = `<div class="login-layout">
    <section class="hero login-hero">
      <div class="hero-copy"><p class="eyebrow">Meridian Dynamics</p><h1>Enterprise Simulator</h1>
        <p>Sign in once with your Meridian account, or as a Corvane Logistics partner through their own SAML 2.0 identity provider.</p>
        ${tierList()}
      </div>
    </section>
    <section class="panel login-panel" aria-labelledby="sign-in">
      <p class="eyebrow">Meridian SSO</p>
      <h2 id="sign-in">Sign in to your workspace</h2>
      <section class="presets" aria-label="Presentation presets" hidden></section>
      <form id="login-form">
        <label class="entry-field">Work email
          <input name="email" type="email" required autocomplete="username" spellcheck="false"
            placeholder="name@meridian-dynamics.example">
        </label>
        <label class="entry-field">Password
          <input name="password" type="password" required maxlength="128" autocomplete="current-password"
            autocapitalize="off" spellcheck="false">
        </label>
        <p class="form-notice" role="alert" hidden></p>
        <button class="button primary" type="submit">Sign in ${icon('arrow', 17)}</button>
      </form>
      <details class="quick-pick"><summary>Choose a Meridian worker</summary>
        <div class="quick-people" aria-live="polite"><span class="muted">Loading the directory…</span></div>
        <p class="hint">Lab passwords are printed by <code>Start_Enterprise.bat</code> (or <code>Enterprise_App.py --show-accounts</code>).</p>
      </details>
      <div class="divider"><span>External partner</span></div>
      <a class="button federated" href="/saml/login">
        <span class="partner-logo" aria-hidden="true">CL</span>
        <span><b>Sign in with Corvane Logistics</b><small>Federated identity · SAML 2.0</small></span>
        ${icon('arrow', 17)}
      </a>
    </section>
  </div>`;
  enter(content.querySelector('.login-layout'));
  const form = document.querySelector('#login-form');
  const notice = form.querySelector('.form-notice');
  const submit = form.querySelector('button');
  setNotice(notice, message);
  if (!window.isSecureContext || !globalThis.crypto?.subtle) {
    setNotice(notice, 'Open this page using a trusted HTTPS certificate to use encrypted workspaces.');
    submit.disabled = true;
    return;
  }
  loadQuickPick(form);
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const values = new FormData(form);
    const passwordField = form.elements.namedItem('password');
    submit.disabled = true;
    setNotice(notice, '');
    try {
      await request('/sso/login', {data: {email: values.get('email').trim(), password: values.get('password').trim()}});
      passwordField.value = '';
      await openSession();
    } catch (error) {
      setNotice(notice, errorMessage(error));
      form.classList.remove('shake');
      void form.offsetWidth;
      form.classList.add('shake');
      passwordField.select();
    } finally {
      submit.disabled = false;
    }
  });
}

async function loadQuickPick(form) {
  const box = content.querySelector('.quick-people');
  try {
    const {people: list, presets = []} = await request('/sso/accounts');
    if (!box.isConnected) return;
    if (list.some(item => item.icon)) {
      content.querySelector('.login-panel').insertAdjacentHTML('beforeend',
        '<p class="icon-credit">Worker icons by <a href="https://icons8.com" target="_blank" rel="noopener">Icons8</a>.</p>');
    }
    if (presets.length) {
      showPresets(form, presets);
      box.closest('.quick-pick').hidden = true;
      return;
    }
    box.innerHTML = ['it', 'hr', 'sales'].map(workspace => `<div class="quick-group">
      <small>${departments[workspace].name}</small>
      <div>${list.filter(item => item.workspace === workspace).map(item => `<button type="button" class="quick-person"
        data-email="${h(item.email)}" title="${h(item.name)} · ${h(item.title)}">${avatar(item, 34)}<span class="sr-only">${h(item.name)}</span></button>`).join('')}</div>
    </div>`).join('');
    box.addEventListener('click', event => {
      const button = event.target.closest('[data-email]');
      if (!button) return;
      form.elements.namedItem('email').value = button.dataset.email;
      box.querySelectorAll('.quick-person').forEach(item => item.classList.toggle('picked', item === button));
      form.elements.namedItem('password').focus();
    });
  } catch {
    box.innerHTML = '<span class="muted">The directory is unavailable.</span>';
  }
}

/* ---------- Presentation presets ----------
   Shown only when the hub runs with --presets. One tap signs in as that worker: Meridian staff through
   the normal SSO form (the fields fill in visibly), Corvane staff through the full SAML 2.0 round trip. */

let presetTab = 'hr';

function showPresets(form, presets) {
  const panel = content.querySelector('.presets');
  const tabs = ['it', 'hr', 'sales', 'partner'];
  if (!tabs.includes(presetTab)) presetTab = 'hr';
  panel.innerHTML = `<div class="presets-head"><p class="eyebrow">Presentation presets</p>
      <small>One tap signs in · demo mode</small></div>
    <div class="preset-tabs" role="tablist">${tabs.map(workspace => `<button type="button" role="tab"
      data-tab="${workspace}" aria-selected="${workspace === presetTab}">${workspace === 'partner'
        ? 'Corvane' : departments[workspace].name}</button>`).join('')}<span class="preset-indicator" aria-hidden="true"></span></div>
    <div class="preset-list" role="tabpanel"></div>
    <div class="divider"><span>or sign in by hand</span></div>`;
  panel.hidden = false;
  const list = panel.querySelector('.preset-list');
  const indicator = panel.querySelector('.preset-indicator');
  const render = () => {
    const selected = panel.querySelector(`[data-tab="${presetTab}"]`);
    panel.querySelectorAll('[role=tab]').forEach(tab => tab.setAttribute('aria-selected', tab === selected));
    indicator.style.width = `${selected.offsetWidth}px`;
    indicator.style.transform = `translateX(${selected.offsetLeft}px)`;
    list.innerHTML = presets.filter(item => item.workspace === presetTab).map(item => `<button type="button"
      class="preset" data-email="${h(item.email)}">${avatar(item, 38)}<span><b>${h(item.name)}</b>
      <small>${h(item.title)}</small></span><span class="preset-go">${item.federated ? 'SAML' : 'SSO'} ${icon('arrow', 15)}</span></button>`).join('');
    enter(list);
  };
  panel.querySelector('.preset-tabs').addEventListener('click', event => {
    const tab = event.target.closest('[data-tab]');
    if (!tab || tab.dataset.tab === presetTab) return;
    presetTab = tab.dataset.tab;
    render();
  });
  list.addEventListener('click', async event => {
    const button = event.target.closest('[data-email]');
    if (!button || panel.classList.contains('busy')) return;
    const preset = presets.find(item => item.email === button.dataset.email);
    panel.classList.add('busy');
    button.classList.add('chosen');
    if (preset.federated) {
      location.assign(`/saml/login?hint=${encodeURIComponent(preset.email)}`);
      return;
    }
    await typeInto(form.elements.namedItem('email'), preset.email);
    await typeInto(form.elements.namedItem('password'), preset.password);
    form.requestSubmit();
    panel.classList.remove('busy');
    button.classList.remove('chosen');
  });
  requestAnimationFrame(render);
}

async function typeInto(field, text) {
  field.focus();
  if (!animate()) {
    field.value = text;
    return;
  }
  const steps = 14;
  for (let index = 1; index <= steps; index += 1) {
    field.value = text.slice(0, Math.ceil(text.length * index / steps));
    await new Promise(resolve => setTimeout(resolve, 16));
  }
}

async function openSession() {
  const exchange = await startKeyExchange();
  const {server_key: serverKey, ...info} = await request('/api/session', {data: {client_key: exchange.publicKey}});
  const active = {...info, key: await exchange.finish(serverKey, info.workspace)};
  // End-to-end keys belong to this device: created once, never sent anywhere. Only the public halves
  // are registered with the hub so other members can encrypt for this device.
  active.device = await e2e.loadDevice(active.user.email, () => {
    content.innerHTML = `<div class="sso-check" role="status"><span class="spinner" aria-hidden="true"></span>
      Creating this device's end-to-end keys (RSA-3072, one time only)…</div>`;
  });
  await request('/api/e2e/devices', {data: e2e.registration(active.device), token: active.token});
  if (active.routes.some(route => route.level === 3)) await registerL3(active);
  active.opened = new Map();
  session = active;
  people = new Map(session.people.map(item => [item.email, item]));
  delete document.documentElement.dataset.signedOut;
  document.documentElement.dataset.department = session.workspace;
  renderShell();
  navigate(session.workspace === 'partner' ? 'chat' : 'work');
}

async function boot() {
  if (!window.isSecureContext || !globalThis.crypto?.subtle) {
    showLogin();
    return;
  }
  showChecking();
  try {
    await openSession();
  } catch (error) {
    showLogin(error.status === 401 ? '' : errorMessage(error));
  }
}

function tierList() {
  return `<ul class="tier-list">${Object.entries(levels).map(([level, [name, cipher]]) => `
    <li><span class="level level-${level}">Level ${level}</span>
      <div><b>${name}</b><small>${cipher}${level === '3' ? ' · Partner channel' : ''}</small></div>
    </li>`).join('')}</ul>`;
}

/* ---------- Shell ---------- */

function renderShell() {
  const workspace = departments[session.workspace];
  const user = session.user;
  const links = session.workspace === 'partner' ? [] : [['work', workspace.work, workspace.glyph]];
  links.push(['chat', 'Secure chat', 'file'], ['team', 'Team directory', 'users']);
  const method = session.method === 'saml'
    ? `Federated via SAML 2.0 · ${h(session.partner_organization)}` : 'Meridian SSO · password';
  sidebar.innerHTML = `<div class="sidebar-content">
    <div class="sidebar-heading"><div class="brand">
      ${pictogramTile('logo', 'brand-mark', 25)}
      <div class="brand-copy"><strong>${h(user.organization)}</strong><small>${h(workspaceName(session.workspace))}</small></div>
    </div></div>
    <nav class="nav-group" aria-label="Workspace"><p class="nav-group-title">Workspace</p>
      <span class="nav-indicator" aria-hidden="true"></span>
      ${links.map(([page, label, glyph]) => `<button type="button" class="nav-link" data-page="${page}">
          ${pictogramTile(glyph, 'nav-icon', 19)} ${label}</button>`).join('')}
    </nav>
    <div class="sidebar-footer">
      <div class="account">${avatar(user, 38)}<span><b>${h(user.name)}</b><small>${h(user.title)}</small></span></div>
      <small class="auth-method"><i></i>${method}</small>
    </div>
  </div>`;
  sidebar.hidden = false;
  enter(sidebar, '.sidebar-heading, .nav-link, .sidebar-footer');
  sidebar.querySelectorAll('[data-page]').forEach(button => {
    button.addEventListener('click', () => navigate(button.dataset.page));
  });
}

function renderTopbar() {
  const workspace = departments[session.workspace];
  const title = screen === 'work' ? workspace.work : pages[screen];
  topbar.innerHTML = `<div class="breadcrumb">
    <button type="button" class="icon-button mobile-menu" aria-label="Toggle workspace navigation"
      aria-controls="sidebar" aria-expanded="false">${icon('menu')}</button>
    <span>${h(workspaceName(session.workspace))}</span>${icon('right', 13)}<b class="crumb-title">${h(title)}</b>
    </div><div class="top-actions"><span class="tls-state">${icon('lock', 15)} TLS 1.3</span>
      <span class="account-chip" title="${h(session.user.name)} · ${h(session.user.email)}">${avatar(session.user, 30)}<span>${h(session.user.name.split(' ')[0])}</span></span>
      <button id="sign-out" class="button" type="button">Sign out</button></div>`;
  topbar.querySelector('.mobile-menu').addEventListener('click', event => {
    const open = sidebar.classList.toggle('mobile-open');
    event.currentTarget.setAttribute('aria-expanded', String(open));
  });
  topbar.querySelector('#sign-out').addEventListener('click', signOut);
}

function signOut() {
  request('/sso/logout', {token: session.token, data: {}, keepalive: true}).catch(() => {});
  people = new Map();
  showLogin();
}

function moveIndicator() {
  const active = sidebar.querySelector('.nav-link.active');
  const indicator = sidebar.querySelector('.nav-indicator');
  if (!active || !indicator) return;
  indicator.style.transform = `translateY(${active.offsetTop}px)`;
  indicator.style.height = `${active.offsetHeight}px`;
  indicator.classList.add('ready');
}

function navigate(page) {
  const signal = clearView();
  const previous = screen;
  screen = page;
  sidebar.classList.remove('mobile-open');
  for (const button of sidebar.querySelectorAll('[data-page]')) {
    const active = button.dataset.page === page;
    button.classList.toggle('active', active);
    if (active) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
  }
  moveIndicator();
  renderTopbar();
  const render = () => {
    if (page === 'work') renderWork(signal);
    else if (page === 'team') renderTeam();
    else renderChat();
    enter();
    window.scrollTo({top: 0});
  };
  if (previous && previous !== page && animate() && content.children.length) {
    content.classList.add('leaving');
    setTimeout(() => {
      content.classList.remove('leaving');
      if (!signal.aborted) render();
    }, 140);
  } else {
    render();
  }
}

function expired(error, signal) {
  if (signal.aborted) return true;
  if (error.status === 401) {
    showLogin(error.message);
    return true;
  }
  return false;
}

/* ---------- Department work ---------- */

function teamStack(workspace) {
  const members = [...people.values()].filter(item => item.workspace === workspace);
  return `<div class="avatar-stack" aria-label="${members.length} people in ${h(workspaceName(workspace))}">
    ${members.map(item => avatar(item, 36)).join('')}<span>${members.length} people</span></div>`;
}

function renderWork(signal) {
  const workspace = departments[session.workspace];
  const route = session.routes.find(item => item.peer === null);
  content.innerHTML = `<section class="hero work-hero"><div class="hero-copy">
    <p class="workspace-name">${workspace.name} workspace · Welcome back, ${h(session.user.name.split(' ')[0])}</p><h1>${workspace.label}</h1>
    <p>${workspace.description}</p>
    <div class="hero-actions"><button type="button" id="new-record" class="button hero-button">${icon('plus', 17)} New ${workspace.singular}</button>
    ${teamStack(session.workspace)}</div>
  </div><div class="hero-art" aria-hidden="true">${pictogramTile(workspace.glyph, 'hero-icon', 64)}</div></section>
  <div id="work-metrics" class="metrics three" aria-label="Record counts"></div>
  <div class="enterprise-grid">
    <section class="panel records work-records">
      ${sectionHead(workspace.work, 'Visible within this department', '<button id="refresh-work" class="button" type="button">Refresh</button>')}
      <div id="work-table" aria-live="polite"><div class="empty loading"><span class="spinner" aria-hidden="true"></span>Loading records…</div></div>
    </section>
    <section class="panel tier-panel">${sectionHead('Encryption policy', 'AES-GCM inside TLS 1.3')}${tierList()}</section>
  </div>`;
  const refreshButton = document.querySelector('#refresh-work');
  const newButton = document.querySelector('#new-record');
  const grid = document.querySelector('#work-table');
  const metrics = document.querySelector('#work-metrics');
  let firstLoad = true;

  async function refresh() {
    const sequence = ++loadSequence;
    refreshButton.disabled = true;
    try {
      const result = await dataRequest(route, undefined, signal);
      if (signal.aborted || sequence !== loadSequence) return;
      records = result;
      const order = ['list', 'clock', 'check'];
      metrics.innerHTML = workspace.metrics.map((label, i) => metric(label, 0, order[i], '')).join('');
      metrics.querySelectorAll('.metric > strong').forEach((element, i) => {
        countUp(element, records.filter(record => record.status === session.statuses[i]).length);
      });
      if (firstLoad) enter(metrics);
      grid.innerHTML = records.length
        ? table(['Title', workspace.owner, 'Status', 'Last update', ''], records.map(record => {
          const updater = record.updated_by ? person(record.updated_by) : null;
          return [
            `<strong>${h(record.title)}</strong><small>${h(record.category)}</small>`,
            h(record.owner),
            `<span class="pill status-${session.statuses.indexOf(record.status)} ${record.status === session.statuses.at(-1) ? 'green' : 'neutral'}"><i></i>${h(record.status)}</span>`,
            updater ? `<span class="who">${avatar(updater, 28)}<span>${h(updater.name)}<small>${h(since(record.updated || record.created))}</small></span></span>`
              : `<small>${h(since(record.created))}</small>`,
            `<button type="button" class="button subtle" data-record="${h(record.id)}" aria-label="Edit ${h(record.title)}">Edit</button>`,
          ];
        }), {label: workspace.work})
        : empty(`No ${workspace.work.toLowerCase()} yet`, `Create a ${workspace.singular} to get started.`);
      if (firstLoad) enter(grid, 'tbody tr');
      firstLoad = false;
    } catch (error) {
      if (sequence === loadSequence && !expired(error, signal)) {
        grid.innerHTML = empty('Could not load records', h(errorMessage(error)));
      }
    } finally {
      if (sequence === loadSequence) refreshButton.disabled = false;
    }
  }

  refreshButton.addEventListener('click', refresh);
  newButton.addEventListener('click', () => editRecord(workspace, route, signal, refresh));
  grid.addEventListener('click', event => {
    const target = event.target.closest('[data-record]');
    if (target) editRecord(workspace, route, signal, refresh, records.find(record => record.id === target.dataset.record));
  });
  refresh();
}

function optionList(items, selected) {
  return items.map(item => `<option ${item === selected ? 'selected' : ''}>${h(item)}</option>`).join('');
}

function editRecord(workspace, route, signal, refresh, record) {
  const id = record?.id ?? crypto.randomUUID();
  let operation;
  let previousInput;
  const history = record ? [
    record.created_by && `Created by ${h(person(record.created_by).name)} ${h(since(record.created))}`,
    record.updated_by && `Last updated by ${h(person(record.updated_by).name)} ${h(since(record.updated || record.created))}`,
  ].filter(Boolean) : [];
  editor.innerHTML = `<div class="panel-heading"><h2 id="editor-title">${record ? 'Edit' : 'New'} ${workspace.singular}</h2>
    <button type="button" class="icon-button" data-close aria-label="Close">${icon('close')}</button></div>
    <form class="record-form">
      ${history.length ? `<p class="record-history">${history.join('<br>')}</p>` : ''}
      <label class="entry-field">Title<input name="title" required maxlength="100" value="${h(record?.title)}" autofocus></label>
      <label class="entry-field">${workspace.owner}<input name="owner" required maxlength="80" value="${h(record?.owner)}"
        ${session.workspace === 'it' ? 'list="it-people"' : ''}></label>
      ${session.workspace === 'it' ? `<datalist id="it-people">${[...people.values()].filter(item => item.workspace === 'it')
        .map(item => `<option value="${h(item.name)}"></option>`).join('')}</datalist>` : ''}
      <label class="entry-field"><span id="record-category">Category</span>
        <select name="category" aria-labelledby="record-category">${optionList(session.categories, record?.category)}</select></label>
      <label class="entry-field"><span id="record-status">Status</span>
        <select name="status" aria-labelledby="record-status">${optionList(session.statuses, record?.status)}</select></label>
      <p class="form-notice" role="alert" hidden></p>
      <div class="form-actions"><button type="button" class="button" data-close>Cancel</button>
        <button type="submit" class="button primary">Save ${workspace.singular}</button></div>
    </form>`;
  openDialog();
  const form = editor.querySelector('form');
  const submit = form.querySelector('[type=submit]');
  editor.querySelectorAll('[data-close]').forEach(button => button.addEventListener('click', closeDialog));
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const values = Object.fromEntries(new FormData(form));
    const input = JSON.stringify(values);
    if (previousInput !== input) {
      operation = crypto.randomUUID();
      previousInput = input;
    }
    submit.disabled = true;
    setNotice(form.querySelector('.form-notice'), '');
    try {
      await dataRequest(route, {...values, id, operation, version: record?.version ?? 0}, signal);
      if (signal.aborted) return;
      if (editor.contains(form)) closeDialog();
      refresh();
    } catch (error) {
      if (!expired(error, signal)) setNotice(form.querySelector('.form-notice'), errorMessage(error));
    } finally {
      submit.disabled = false;
    }
  });
}

/* ---------- Team directory ---------- */

function renderTeam() {
  const order = [session.workspace, ...['it', 'hr', 'sales', 'partner'].filter(item => item !== session.workspace)];
  content.innerHTML = `<div class="page-heading"><div><h1>Team directory</h1>
    <p>Everyone who can sign in to the simulator. Corvane Logistics staff use federated accounts.</p></div></div>
    ${order.map(workspace => {
      const members = [...people.values()].filter(item => item.workspace === workspace);
      const title = workspace === 'partner' ? `${session.partner_organization} · external partner` : `${departments[workspace].label}`;
      return `<section class="panel team-group" data-workspace="${workspace}">
        ${sectionHead(h(title), `${members.length} people${workspace === session.workspace ? ' · your team' : ''}`)}
        <ul class="people-grid">${members.map(item => `<li class="person-card ${item.email === session.user.email ? 'me' : ''}">
          ${avatar(item, 52)}
          <div><strong>${h(item.name)}</strong><small>${h(item.title)}</small><span class="email">${h(item.email)}</span></div>
          ${item.email === session.user.email ? '<span class="pill green"><i></i>You</span>' : ''}
          ${item.workspace === 'partner' ? '<span class="pill saml">SAML</span>' : ''}
        </li>`).join('')}</ul>
      </section>`;
    }).join('')}`;
  content.querySelectorAll('.people-grid').forEach(grid => enter(grid, '.person-card'));
}

/* ---------- Secure chat ---------- */

function routeName(route) {
  return route.level === 1 ? `Inside ${departments[route.peer].name}` : workspaceName(route.peer);
}

function renderChat() {
  const routes = session.routes.filter(route => route.peer !== null).sort((a, b) => a.level - b.level);
  currentRoute = routes.find(route => route.scope === currentRoute?.scope) || routes[0];
  content.innerHTML = `<div class="page-heading"><div><h1>${session.workspace === 'partner' ? 'Partner inbox' : 'Secure chat'}</h1>
    <p>Choose a channel to read or send messages.</p></div></div>
    <div class="chat-layout">
      <section class="panel channel-panel">${sectionHead('Channels', '')}<nav aria-label="Chat channels">
        ${routes.map(route => `<button class="channel-button" type="button" data-route="${route.scope}">
          <strong>${h(routeName(route))}</strong><span class="level level-${route.level}">Level ${route.level}</span>
        </button>`).join('')}
      </nav></section>
      <section class="panel chat-panel" aria-label="Messages"></section>
    </div>`;
  content.querySelectorAll('[data-route]').forEach(button => {
    button.addEventListener('click', () => selectChannel(routes.find(route => route.scope === button.dataset.route)));
  });
  selectChannel(currentRoute, false);
}

// Level 3 forward secrecy: a signed RSA key that lives 24 hours; the old private key is deleted.
async function registerL3(active) {
  const payload = await e2e.ensureL3(active.device);
  if (payload) await request('/api/e2e/l3key', {data: payload, token: active.token});
}

// Level 3 recipients: devices verified on this device whose short-lived key is signed and current.
async function l3Recipients(route, directory) {
  const candidates = directory.filter(entry => entry.id !== session.device.id && e2e.isVerified(session.device, entry.id));
  const checked = await Promise.all(candidates.map(async entry => (await e2e.l3KeyValid(entry)) ? entry : null));
  const recipients = checked.filter(Boolean);
  if (!recipients.some(entry => entry.workspace === route.peer)) {
    throw new ApiError(0, `Level 3 messages go only to verified devices. Compare a safety code with someone at ${
      workspaceName(route.peer)} and mark their device verified first.`);
  }
  return recipients;
}

async function channelDirectory(route, signal) {
  const {devices} = await request(`/api/e2e/devices/${route.scope}`, {token: session.token, signal});
  return devices;
}

// Decrypts and verifies each message on this device. Results are cached per message and ciphertext;
// a locked message is retried because another member device may share its key later.
async function openMessages(route, messages, directory) {
  const byId = new Map(directory.map(device => [device.id, device]));
  return Promise.all(messages.map(async message => {
    if (!message.e2e) return {message, state: 'legacy', text: message.message};
    const cacheKey = `${route.scope}|${message.id}|${message.e2e.ct}`;
    let result = session.opened.get(cacheKey);
    if (!result || result.state === 'locked') {
      result = await e2e.open(session.device, message, route.scope, byId);
      session.opened.set(cacheKey, result);
    }
    return {message, ...result};
  }));
}

// Re-wrap the keys of messages this device can read for member devices that are missing them
// (a colleague's new phone, a Pi added later). The hub never sees the message keys in clear.
// Only devices verified on this device get history, so a device the hub invents gets nothing.
async function shareMissingKeys(route, opened, directory, attempted, signal) {
  if (route.level === 3) return 0;  // Level 3 history is never re-shared: that would undo forward secrecy.
  const share = {};
  for (const item of opened) {
    if (item.state !== 'e2e' || Object.keys(share).length >= 60) continue;
    const missing = directory.filter(device => !item.message.e2e.keys[device.id]
      && e2e.isVerified(session.device, device.id)
      && !attempted.has(`${item.message.id}|${device.id}`));
    if (!missing.length) continue;
    missing.forEach(device => attempted.add(`${item.message.id}|${device.id}`));
    share[item.message.id] = await e2e.wrapFor(item.raw, missing);
  }
  if (Object.keys(share).length) await dataRequest(route, {share}, signal);
  return Object.keys(share).length;
}

function safetyList(directory, route) {
  const others = directory.filter(device => device.id !== session.device.id);
  const verified = others.filter(device => e2e.isVerified(session.device, device.id));
  const strict = route.level === 3;
  const peerVerified = verified.some(device => device.workspace === route.peer);
  return `<details class="safety-codes"${strict && !peerVerified ? ' open' : ''}><summary>${icon('lock', 15)} Verify safety codes
    <span>${directory.length} device${directory.length === 1 ? '' : 's'} in this channel · ${verified.length} of ${others.length} verified</span></summary>
    <p>Compare a code with its owner in person or on a call. If it matches, nobody (not even the hub) has
    swapped that device's keys.${strict ? ' <b>Level 3 messages go only to devices you mark as verified.</b>' : ''}</p>
    <ul>${directory.map(device => {
      const owner = person(device.email);
      const mine = device.id === session.device.id;
      const isVerified = e2e.isVerified(session.device, device.id);
      const action = mine ? '<span class="pill green"><i></i>This device</span>'
        : `<button class="button verify-button ${isVerified ? 'verified' : ''}" type="button" data-verify="${h(device.id)}"
            aria-pressed="${isVerified}">${isVerified ? 'Verified' : 'Mark verified'}</button>`;
      const note = strict && !mine && !isVerified ? '<small class="l3-skip">Won\'t receive Level 3 messages</small>' : '';
      return `<li>${avatar(owner, 26)}<div><b>${h(owner.name)}</b><small>${h(device.email)}</small></div>
        <code>${h(e2e.safetyCode(device.id))}</code>${action}${note}</li>`;
    }).join('')}</ul></details>`;
}

const messageBadges = {
  e2e: '<span class="e2e-badge ok" title="Decrypted and signature verified on this device">End-to-end</span>',
  legacy: '<span class="e2e-badge legacy" title="Stored before end-to-end encryption was enabled">Hub-encrypted, before E2E</span>',
  locked: '<span class="e2e-badge locked">Locked</span>',
  retired: '<span class="e2e-badge locked" title="Forward secrecy">Key retired</span>',
  invalid: '<span class="e2e-badge invalid">Rejected</span>',
};
const unverifiedBadge = '<span class="e2e-badge locked" title="Compare this sender\'s safety code">Unverified sender</span>';
const messageBodies = {
  locked: 'Sent before this device joined. It unlocks once a colleague verifies this device\'s safety code with the channel open.',
  retired: 'Unreadable here: its 24-hour Level 3 key was deleted (forward secrecy).',
  invalid: 'This message failed its signature or decryption check and was not shown.',
};
const lockedLevel3 = 'Not sent to this device: the sender has not verified it yet.';

function channelMembers(route) {
  const workspaces = new Set([session.workspace, route.peer]);
  return [...people.values()].filter(item => workspaces.has(item.workspace));
}

function selectChannel(route, animatePanel = true) {
  const signal = clearView();
  currentRoute = route;
  for (const button of content.querySelectorAll('[data-route]')) {
    button.setAttribute('aria-pressed', String(button.dataset.route === route.scope));
  }
  const needsConfirm = route.level === 3 && session.workspace !== 'partner';
  const panel = content.querySelector('.chat-panel');
  const members = channelMembers(route);
  panel.innerHTML = `${sectionHead(h(routeName(route)),
    `${levels[route.level][0]} · End-to-end · ${route.level === 3 ? 'AES-256-GCM + 24-hour RSA-3072 keys'
      : `RSA-3072 + ${levels[route.level][1]}`}`,
    `<div class="channel-meta"><span class="avatar-stack small">${members.slice(0, 6).map(item => avatar(item, 26)).join('')}
      ${members.length > 6 ? `<span>+${members.length - 6}</span>` : ''}</span>
      <span class="level level-${route.level}">Level ${route.level}</span></div>`)}
    <div class="safety-slot"></div>
    <div class="message-list" role="log" aria-label="Recent messages"><div class="empty loading"><span class="spinner" aria-hidden="true"></span>Loading messages…</div></div>
    <form class="chat-form">
      <label class="entry-field">Message<textarea name="message" maxlength="2000" required rows="3"></textarea></label>
      ${needsConfirm ? '<label class="confirm-egress"><input type="checkbox" name="confirmed" required> I confirm this message can leave the enterprise.</label>' : ''}
      ${needsConfirm ? `<label class="entry-field step-up" hidden>Your password (Level 3 asks again after 10 minutes)
        <input type="password" name="stepup" autocomplete="current-password"></label>` : ''}
      ${route.level === 3 ? `<p class="l3-note">${icon('lock', 14)} Level 3: sealed only for verified devices · 24-hour keys
        (forward secrecy) · length hidden · deleted after 7 days${needsConfirm ? ' · password re-check' : ''}</p>` : ''}
      <p class="form-notice" role="alert" hidden></p>
      <div class="form-actions"><button class="button primary" type="submit">Send message ${icon('arrow', 17)}</button></div>
    </form>`;
  if (animatePanel) enter(panel);
  const list = panel.querySelector('.message-list');
  const form = panel.querySelector('form');
  const seen = new Set();
  const attempted = new Set();
  const safetySlot = panel.querySelector('.safety-slot');
  const stepUp = form.querySelector('.step-up');
  let lastDirectory;
  let lastMessage;
  let id;
  let previousText;

  async function refresh() {
    clearTimeout(nextPoll);
    const sequence = ++loadSequence;
    try {
      const [messages, directory] = await Promise.all([dataRequest(route, undefined, signal),
        channelDirectory(route, signal)]);
      if (signal.aborted || sequence !== loadSequence) return;
      const directoryKey = directory.map(device => `${device.id}:${e2e.isVerified(session.device, device.id)}`).join();
      if (directoryKey !== lastDirectory) {
        const open = safetySlot.querySelector('details')?.open;
        safetySlot.innerHTML = safetyList(directory, route);
        if (open) safetySlot.querySelector('details').open = true;
        lastDirectory = directoryKey;
      }
      const opened = await openMessages(route, messages, directory);
      if (signal.aborted || sequence !== loadSequence) return;
      shareMissingKeys(route, opened, directory, attempted, signal).catch(() => {});
      opened.forEach(item => {
        item.unverified = route.level === 3 && item.state === 'e2e' && !e2e.isVerified(session.device, item.message.e2e.device);
      });
      const latest = opened.map(item => `${item.message.id}:${item.state}:${item.unverified}`).join() || null;
      if (latest === lastMessage) return;
      const initial = lastMessage === undefined;
      const nearEnd = list.scrollHeight - list.scrollTop - list.clientHeight < 60;
      list.innerHTML = opened.length ? opened.map(({message, state, text, unverified}) => {
        const author = message.author ? person(message.author, message.sender) : person(null, message.sender);
        const mine = message.author ? message.author === session.user.email : message.sender === session.workspace;
        const fresh = !initial && !seen.has(message.id);
        return `<article class="message ${mine ? 'sent' : ''} ${fresh ? 'arrived' : ''} security-${state}">
          ${avatar(author, 34)}
          <div class="bubble"><header><b>${h(author.name)}</b><span class="from">${h(workspaceName(message.sender))}</span>
          <time datetime="${h(message.created)}">${dateFormat.format(new Date(message.created))}</time>
          ${unverified ? unverifiedBadge : messageBadges[state]}</header>
          <p>${h(state === 'locked' && route.level === 3 ? lockedLevel3 : state in messageBodies ? messageBodies[state] : text)}</p></div></article>`;
      }).join('') : empty('No messages yet', 'Start the conversation below.');
      messages.forEach(message => seen.add(message.id));
      if (initial) enter(list, '.message');
      if (nearEnd || initial) list.scrollTo({top: list.scrollHeight, behavior: initial || !animate() ? 'auto' : 'smooth'});
      lastMessage = latest;
    } catch (error) {
      if (sequence === loadSequence && !expired(error, signal)) {
        list.innerHTML = empty('Could not load messages', h(errorMessage(error)));
        lastMessage = undefined;
      }
    } finally {
      if (!signal.aborted && sequence === loadSequence) nextPoll = setTimeout(refresh, 4500);
    }
  }

  form.addEventListener('submit', async event => {
    event.preventDefault();
    const message = form.elements.namedItem('message').value.trim();
    const notice = form.querySelector('.form-notice');
    if (!message) {
      setNotice(notice, 'Enter a message before sending.');
      return;
    }
    if (message !== previousText || !id) {
      id = crypto.randomUUID();
      previousText = message;
    }
    const confirmed = needsConfirm && form.elements.namedItem('confirmed').checked;
    const fields = [...form.elements];
    fields.forEach(field => { field.disabled = true; });
    setNotice(notice, '');
    try {
      const password = stepUp && !stepUp.hidden ? form.elements.namedItem('stepup').value : '';
      if (password) {
        await request('/api/e2e/step-up', {data: {password}, token: session.token, signal});
        stepUp.hidden = true;
      }
      // Seal on this device for every current device of every channel member, then send only the box.
      let directory = await channelDirectory(route, signal);
      if (route.level === 3) {
        await registerL3(session);
        directory = await l3Recipients(route, directory);
      }
      const box = await e2e.seal(session.device, {scope: route.scope, level: route.level, id,
        author: session.user.email, text: message, directory});
      await dataRequest(route, {id, e2e: box, confirmed}, signal);
      if (signal.aborted) return;
      id = undefined;
      form.reset();
      await refresh();
    } catch (error) {
      if (error.status === 428 && stepUp) {
        stepUp.hidden = false;
        fields.forEach(field => { field.disabled = false; });
        form.elements.namedItem('stepup').focus();
      }
      if (!expired(error, signal)) setNotice(notice, errorMessage(error));
    } finally {
      fields.forEach(field => { field.disabled = false; });
      if (stepUp) form.elements.namedItem('stepup').value = '';
    }
  });
  safetySlot.addEventListener('click', async event => {
    const button = event.target.closest('[data-verify]');
    if (!button) return;
    await e2e.setVerified(session.device, button.dataset.verify, button.getAttribute('aria-pressed') !== 'true');
    lastDirectory = undefined;
    lastMessage = undefined;
    refresh();
  });
  refresh();
}

addEventListener('resize', moveIndicator);
boot();
