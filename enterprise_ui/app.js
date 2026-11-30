import {decrypt, encrypt, startKeyExchange} from './envelopes.js';
import {escapeHtml as h, empty, icon, metric, pictogramTile, sectionHead, table} from './ui.js';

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
  partner: {name: 'External partner', label: 'Partner inbox', glyph: 'layers'},
};
const levels = {
  1: ['Within department', 'AES-128-GCM'],
  2: ['Between departments', 'AES-256-GCM'],
  3: ['External boundary', 'AES-256-GCM'],
};
const content = document.querySelector('#content');
const topbar = document.querySelector('#topbar');
const sidebar = document.querySelector('#sidebar');
const editor = document.querySelector('#editor');
const dateFormat = new Intl.DateTimeFormat(undefined, {
  month: 'short', day: 'numeric', hour: 'numeric', minute: 'numeric',
});

let session;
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
    cache: 'no-store',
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

function showLogin(message = '') {
  clearView();
  session = undefined;
  records = [];
  currentRoute = undefined;
  if (editor.open) editor.close();
  editor.replaceChildren();
  sidebar.replaceChildren();
  sidebar.hidden = true;
  sidebar.classList.remove('mobile-open');
  delete document.documentElement.dataset.department;
  document.documentElement.dataset.signedOut = '';
  topbar.innerHTML = `<div class="breadcrumb"><b>Enterprise Simulator</b></div>
    <span class="tls-state">${icon('lock', 15)} TLS 1.3</span>`;
  content.innerHTML = `<div class="login-layout">
    <section class="hero login-hero">
      <div class="hero-copy"><h1>Enterprise Simulator</h1>
        <p>Work inside a department or sign in as the external partner to test a message crossing the enterprise boundary.</p>
        ${tierList()}
      </div>
    </section>
    <section class="panel login-panel" aria-labelledby="sign-in">
      <h2 id="sign-in">Sign in to a workspace</h2>
      <form id="login-form">
        <fieldset class="workspace-choice"><legend>Workspace</legend>
          <div>${Object.entries(departments).map(([id, item]) => `<label>
            <input type="radio" name="workspace" value="${id}" ${id === 'it' ? 'checked' : ''}>
            <span>${pictogramTile(item.glyph, 'nav-icon', 19)} ${item.name}</span>
          </label>`).join('')}</div>
        </fieldset>
        <label class="entry-field">Access code
          <input name="code" type="password" required maxlength="64" autocomplete="off"
            autocapitalize="off" spellcheck="false">
        </label>
        <p class="form-notice" role="alert" hidden></p>
        <button class="button primary" type="submit">Sign in ${icon('arrow', 17)}</button>
      </form>
    </section>
  </div>`;
  const form = document.querySelector('#login-form');
  const notice = form.querySelector('.form-notice');
  const submit = form.querySelector('button');
  setNotice(notice, message);
  if (!window.isSecureContext || !globalThis.crypto?.subtle) {
    setNotice(notice, 'Open this page using a trusted HTTPS certificate to use encrypted workspaces.');
    submit.disabled = true;
    return;
  }
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const values = new FormData(form);
    const codeField = form.elements.namedItem('code');
    submit.disabled = true;
    setNotice(notice, '');
    try {
      const exchange = await startKeyExchange();
      const {server_key: serverKey, ...info} = await request('/api/session', {
        data: {workspace: values.get('workspace'), code: values.get('code').trim(),
               client_key: exchange.publicKey},
      });
      session = {...info, key: await exchange.finish(serverKey, info.workspace)};
      codeField.value = '';
      delete document.documentElement.dataset.signedOut;
      document.documentElement.dataset.department = session.workspace;
      sidebar.hidden = false;
      navigate(session.workspace === 'partner' ? 'chat' : 'work');
    } catch (error) {
      setNotice(notice, errorMessage(error));
      codeField.select();
    } finally {
      submit.disabled = false;
    }
  });
}

function tierList() {
  return `<ul class="tier-list">${Object.entries(levels).map(([level, [name, cipher]]) => `
    <li><span class="level level-${level}">Level ${level}</span>
      <div><b>${name}</b><small>${cipher}${level === '3' ? ' · Partner channel' : ''}</small></div>
    </li>`).join('')}</ul>`;
}

function renderNavigation() {
  const workspace = departments[session.workspace];
  const links = session.workspace === 'partner' ? [] : [['work', workspace.work, workspace.glyph]];
  links.push(['chat', 'Secure chat', 'file']);
  sidebar.innerHTML = `<div class="sidebar-content">
    <div class="sidebar-heading"><div class="brand">
      ${pictogramTile('logo', 'brand-mark', 25)}
      <div class="brand-copy"><strong>Enterprise Simulator</strong><small>${workspace.name}</small></div>
    </div></div>
    <nav class="nav-group" aria-label="Workspace"><p class="nav-group-title">Workspace</p>
      ${links.map(([page, label, glyph]) => `<button type="button" class="nav-link ${screen === page ? 'active' : ''}"
          data-page="${page}" ${screen === page ? 'aria-current="page"' : ''}>
          ${pictogramTile(glyph, 'nav-icon', 19)} ${label}</button>`).join('')}
    </nav>
    <div class="sidebar-footer"><div><i></i>${workspace.name} session</div><small>TLS 1.3 connection</small></div>
  </div>`;
  topbar.innerHTML = `<div class="breadcrumb">
    <button type="button" class="icon-button mobile-menu" aria-label="Toggle workspace navigation"
      aria-controls="sidebar" aria-expanded="false">${icon('menu')}</button>
    <span>${workspace.name}</span>${icon('right', 13)}<b>${screen === 'work' ? workspace.work : 'Secure chat'}</b>
    </div><div class="top-actions"><span class="tls-state">${icon('lock', 15)} TLS 1.3</span>
      <button id="sign-out" class="button" type="button">Sign out</button></div>`;
  sidebar.querySelectorAll('[data-page]').forEach(button => {
    button.addEventListener('click', () => navigate(button.dataset.page));
  });
  topbar.querySelector('.mobile-menu').addEventListener('click', event => {
    const open = sidebar.classList.toggle('mobile-open');
    event.currentTarget.setAttribute('aria-expanded', String(open));
  });
  topbar.querySelector('#sign-out').addEventListener('click', () => {
    request('/api/logout', {token: session.token, data: {}, keepalive: true}).catch(() => {});
    showLogin();
  });
}

function navigate(page) {
  const signal = clearView();
  screen = page;
  sidebar.classList.remove('mobile-open');
  renderNavigation();
  if (page === 'work') renderWork(signal);
  else renderChat();
}

function expired(error, signal) {
  if (signal.aborted) return true;
  if (error.status === 401) {
    showLogin(error.message);
    return true;
  }
  return false;
}

function renderWork(signal) {
  const workspace = departments[session.workspace];
  const route = session.routes.find(item => item.peer === null);
  content.innerHTML = `<section class="hero work-hero"><div class="hero-copy">
    <p class="workspace-name">${workspace.name} workspace</p><h1>${workspace.label}</h1>
    <p>${workspace.description}</p>
    <button type="button" id="new-record" class="button hero-button">${icon('plus', 17)} New ${workspace.singular}</button>
  </div><div class="hero-art" aria-hidden="true">${pictogramTile(workspace.glyph, 'hero-icon', 64)}</div></section>
  <div id="work-metrics" class="metrics three" aria-label="Record counts"></div>
  <div class="enterprise-grid">
    <section class="panel records work-records">
      ${sectionHead(workspace.work, 'Visible within this department', '<button id="refresh-work" class="button" type="button">Refresh</button>')}
      <div id="work-table" aria-live="polite"><div class="empty">Loading records…</div></div>
    </section>
    <section class="panel tier-panel">${sectionHead('Encryption policy', 'AES-GCM inside TLS 1.3')}${tierList()}</section>
  </div>`;
  const refreshButton = document.querySelector('#refresh-work');
  const newButton = document.querySelector('#new-record');
  const grid = document.querySelector('#work-table');
  const metrics = document.querySelector('#work-metrics');

  async function refresh() {
    const sequence = ++loadSequence;
    refreshButton.disabled = true;
    try {
      const result = await dataRequest(route, undefined, signal);
      if (signal.aborted || sequence !== loadSequence) return;
      records = result;
      const order = ['list', 'clock', 'check'];
      metrics.innerHTML = workspace.metrics.map((label, i) => {
        const count = records.filter(record => record.status === session.statuses[i]).length;
        return metric(label, count, order[i], '');
      }).join('');
      grid.innerHTML = records.length
        ? table(['Title', workspace.owner, 'Status', ''], records.map(record => [
          `<strong>${h(record.title)}</strong><small>${h(record.category)}</small>`,
          h(record.owner),
          `<span class="pill ${record.status === session.statuses.at(-1) ? 'green' : 'neutral'}"><i></i>${h(record.status)}</span>`,
          `<button type="button" class="button subtle" data-record="${h(record.id)}" aria-label="Edit ${h(record.title)}">Edit</button>`,
        ]), {label: workspace.work})
        : empty(`No ${workspace.work.toLowerCase()} yet`, `Create a ${workspace.singular} to get started.`);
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
  editor.innerHTML = `<div class="panel-heading"><h2 id="editor-title">${record ? 'Edit' : 'New'} ${workspace.singular}</h2>
    <button type="button" class="icon-button" data-close aria-label="Close">${icon('close')}</button></div>
    <form class="record-form">
      <label class="entry-field">Title<input name="title" required maxlength="100" value="${h(record?.title)}" autofocus></label>
      <label class="entry-field">${workspace.owner}<input name="owner" required maxlength="80" value="${h(record?.owner)}"></label>
      <label class="entry-field"><span id="record-category">Category</span>
        <select name="category" aria-labelledby="record-category">${optionList(session.categories, record?.category)}</select></label>
      <label class="entry-field"><span id="record-status">Status</span>
        <select name="status" aria-labelledby="record-status">${optionList(session.statuses, record?.status)}</select></label>
      <p class="form-notice" role="alert" hidden></p>
      <div class="form-actions"><button type="button" class="button" data-close>Cancel</button>
        <button type="submit" class="button primary">Save ${workspace.singular}</button></div>
    </form>`;
  editor.showModal();
  const form = editor.querySelector('form');
  const submit = form.querySelector('[type=submit]');
  editor.querySelectorAll('[data-close]').forEach(button => button.addEventListener('click', () => editor.close()));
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
      if (editor.contains(form)) editor.close();
      refresh();
    } catch (error) {
      if (!expired(error, signal)) setNotice(form.querySelector('.form-notice'), errorMessage(error));
    } finally {
      submit.disabled = false;
    }
  });
}

editor.addEventListener('close', () => {
  if (!editor.open) editor.replaceChildren();
});

function routeName(route) {
  return route.level === 1 ? `Inside ${departments[route.peer].name}` : departments[route.peer].name;
}

function renderChat() {
  const routes = session.routes.filter(route => route.peer !== null).sort((a, b) => a.level - b.level);
  currentRoute = routes.find(route => route.scope === currentRoute?.scope) || routes[0];
  content.innerHTML = `<div class="page-heading"><div><h1>${session.workspace === 'partner' ? 'Partner inbox' : 'Secure chat'}</h1>
    <p>Choose a channel to read or send messages.</p></div></div>
    <div class="chat-layout">
      <section class="panel channel-panel">${sectionHead('Channels', '')}<nav aria-label="Chat channels">
        ${routes.map(route => `<button class="channel-button" type="button" data-route="${route.scope}">
          <strong>${routeName(route)}</strong><span class="level level-${route.level}">Level ${route.level}</span>
        </button>`).join('')}
      </nav></section>
      <section class="panel chat-panel" aria-label="Messages"></section>
    </div>`;
  content.querySelectorAll('[data-route]').forEach(button => {
    button.addEventListener('click', () => selectChannel(routes.find(route => route.scope === button.dataset.route)));
  });
  selectChannel(currentRoute);
}

function selectChannel(route) {
  const signal = clearView();
  currentRoute = route;
  for (const button of content.querySelectorAll('[data-route]')) {
    button.setAttribute('aria-pressed', String(button.dataset.route === route.scope));
  }
  const needsConfirm = route.level === 3 && session.workspace !== 'partner';
  const panel = content.querySelector('.chat-panel');
  panel.innerHTML = `${sectionHead(routeName(route), `${levels[route.level][0]} · ${levels[route.level][1]}`,
    `<span class="level level-${route.level}">Level ${route.level}</span>`)}
    <div class="message-list" role="log" aria-label="Recent messages"><div class="empty">Loading messages…</div></div>
    <form class="chat-form">
      <label class="entry-field">Message<textarea name="message" maxlength="2000" required rows="3"></textarea></label>
      ${needsConfirm ? '<label class="confirm-egress"><input type="checkbox" name="confirmed" required> I confirm this message can leave the enterprise.</label>' : ''}
      <p class="form-notice" role="alert" hidden></p>
      <div class="form-actions"><button class="button primary" type="submit">Send message ${icon('arrow', 17)}</button></div>
    </form>`;
  const list = panel.querySelector('.message-list');
  const form = panel.querySelector('form');
  let lastMessage;
  let id;
  let previousText;

  async function refresh() {
    clearTimeout(nextPoll);
    const sequence = ++loadSequence;
    try {
      const messages = await dataRequest(route, undefined, signal);
      if (signal.aborted || sequence !== loadSequence) return;
      const latest = messages.at(-1)?.id ?? null;
      if (latest === lastMessage) return;
      const nearEnd = list.scrollHeight - list.scrollTop - list.clientHeight < 60;
      list.innerHTML = messages.length ? messages.map(message => `<article class="message ${message.sender === session.workspace ? 'sent' : ''}">
        <header><b>${h(departments[message.sender].name)}</b>
        <time datetime="${h(message.created)}">${dateFormat.format(new Date(message.created))}</time></header>
        <p>${h(message.message)}</p></article>`).join('') : empty('No messages yet');
      if (nearEnd || lastMessage === undefined) list.scrollTop = list.scrollHeight;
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
      await dataRequest(route, {id, message, confirmed}, signal);
      if (signal.aborted) return;
      id = undefined;
      form.reset();
      await refresh();
    } catch (error) {
      if (!expired(error, signal)) setNotice(notice, errorMessage(error));
    } finally {
      fields.forEach(field => { field.disabled = false; });
    }
  });
  refresh();
}

showLogin();
