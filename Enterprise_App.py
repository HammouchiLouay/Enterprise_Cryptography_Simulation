"""TLS 1.3 browser application for the IT, HR, and Sales enterprise simulator."""
import argparse
import base64
import contextlib
import html
import json
import os
import re
import secrets
import sqlite3
import ssl
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa

from enterprise_client import certificate_spki_pin
import Enterprise_E2E as e2e
from Enterprise_Identity import (BY_EMAIL, ORGANIZATION, PARTNER_ORGANIZATION, WORKERS,
                                 SingleSignOn, lab_password)
from Enterprise_SAML import ACS_PATH, IDP_PATH, PartnerIdP, SamlError, ServiceProvider, load_signing_key
from Enterprise_Seed import seed
from Enterprise_Store import EncryptedStore, derive, encode, key_agreement, seal, unseal
from HTTPS_Chat import tls_server_context

DEPARTMENTS = ('it', 'hr', 'sales')
WORKSPACES = (*DEPARTMENTS, 'partner')
WORK = {
    'it': (('Incident', 'Service request', 'Maintenance'), ('Open', 'Investigating', 'Resolved')),
    'hr': (('Onboarding', 'Leave', 'Payroll'), ('New', 'In review', 'Completed')),
    'sales': (('New business', 'Renewal', 'Expansion'), ('Lead', 'Negotiation', 'Closed')),
}
SESSION_SECONDS = 8 * 60 * 60
MAX_SESSIONS = 256
STEP_UP_SECONDS = 10 * 60  # Level 3 sends need a password check this recent
MAX_BODY = 32_768
SSO_COOKIE = '__Host-sso'
SAML_COOKIE = '__Host-saml-request'
UI = Path(__file__).resolve().with_name('enterprise_ui')
ASSETS = {
    '/': ('index.html', 'text/html; charset=utf-8'),
    '/app.js': ('app.js', 'text/javascript; charset=utf-8'),
    '/envelopes.js': ('envelopes.js', 'text/javascript; charset=utf-8'),
    '/e2e.js': ('e2e.js', 'text/javascript; charset=utf-8'),
    '/ui.js': ('ui.js', 'text/javascript; charset=utf-8'),
    '/pictograms.js': ('pictograms.js', 'text/javascript; charset=utf-8'),
    '/autopost.js': ('autopost.js', 'text/javascript; charset=utf-8'),
    '/base.css': ('base.css', 'text/css; charset=utf-8'),
    '/enterprise.css': ('enterprise.css', 'text/css; charset=utf-8'),
    '/idp.css': ('idp.css', 'text/css; charset=utf-8'),
    '/fonts/bricolage-grotesque.woff2': ('fonts/bricolage-grotesque.woff2', 'font/woff2'),
    '/fonts/bricolage-grotesque-latin-ext.woff2': ('fonts/bricolage-grotesque-latin-ext.woff2', 'font/woff2'),
}


class RequestError(Exception):
    def __init__(self, status, message):
        self.status = status
        self.message = message


@dataclass(frozen=True)
class Route:
    scope: str
    level: int
    peer: str | None = None


def routes_for(workspace):
    if workspace in DEPARTMENTS:
        yield Route(f'work:{workspace}', 1)
    for peer in WORKSPACES:
        if peer == workspace == 'partner':
            continue
        scope = 'chat:' + ':'.join(sorted({workspace, peer}))
        level = 1 if peer == workspace else 3 if 'partner' in (workspace, peer) else 2
        yield Route(scope, level, peer)


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def text_field(value, maximum):
    if not isinstance(value, str) or not 0 < len(value.strip()) <= maximum:
        raise ValueError('Enter text within the field limit.')
    value = value.strip()
    value.encode('utf-8')  # Reject invalid Unicode before it reaches storage.
    return value


def request_id(value):
    if not isinstance(value, str) or str(UUID(value, version=4)) != value:
        raise ValueError('Invalid item identifier.')
    return value


def create_once(previous, value):
    if previous is None:
        return value
    if previous != {**value, 'created': previous['created']}:
        raise RequestError(409, 'This submission identifier is already in use.')
    return previous


@dataclass(frozen=True)
class Session:
    workspace: str
    secret: bytes
    expires: float
    email: str = ''

    def transport_label(self, direction, route):
        return f'http:{direction}:{route.level}:{route.scope}'


class Enterprise:
    def __init__(self, database, master, idp_key=None, presets=False):
        # Presentation presets publish every lab password to anyone who can reach the hub.
        # They exist for live demos only and are off unless the hub is started with --presets.
        self.presets = presets
        self.store = EncryptedStore(database, master)
        self.sso = SingleSignOn(master)
        partner_secret = derive(master, 'partner-idp')
        self.idp = PartnerIdP(
            idp_key or rsa.generate_private_key(public_exponent=65537, key_size=2048),
            [worker for worker in WORKERS if worker.federated],
            lambda worker, password: secrets.compare_digest(
                lab_password(partner_secret, f'password:{worker.email}').encode(), password.encode()))
        self.partner_password = lambda worker: lab_password(partner_secret, f'password:{worker.email}')
        self.sp = ServiceProvider(self.idp.certificate)
        self.sessions = {}
        self.fresh = {}  # session -> time of the last password check, for Level 3 step-up
        self.lock = threading.Lock()
        seed(self.store, routes_for)

    def accounts(self):
        """Every fictive worker with the lab password of the identity provider that owns it."""
        return [(worker, self.partner_password(worker) if worker.federated else self.sso.password(worker))
                for worker in WORKERS]

    def preset_list(self):
        if not self.presets:
            return []
        return [{**worker.profile(), 'password': password, 'federated': worker.federated}
                for worker, password in self.accounts()]

    def password_login(self, payload):
        email, password = payload.get('email'), payload.get('password')
        if not isinstance(email, str) or not isinstance(password, str) or len(password) > 128:
            raise RequestError(401, 'The email or password is incorrect.')
        email = email.strip().lower()
        worker = BY_EMAIL.get(email)
        if worker is not None and worker.federated:
            raise RequestError(403, f'{PARTNER_ORGANIZATION} staff sign in through their own '
                                    'identity provider. Use partner sign-in.')
        try:
            worker = self.sso.check_password(email, password.strip().lower())
        except PermissionError as exc:
            raise RequestError(429, str(exc)) from exc
        if worker is None:
            raise RequestError(401, 'The email or password is incorrect.')
        return self.start_sso(worker, 'password')

    def start_sso(self, worker, method):
        try:
            return self.sso.start(worker, method)
        except OverflowError as exc:
            raise RequestError(503, 'The lab has reached its sign-in limit.') from exc

    def sign_in(self, sso_token, payload):
        sso = self.sso.lookup(sso_token)
        if sso is None:
            raise RequestError(401, 'Sign in to continue.')
        worker = sso.worker
        client_key = payload.get('client_key')
        if not isinstance(client_key, str):
            raise ValueError('A client key share is required.')
        server_key, secret = key_agreement(base64.b64decode(client_key, validate=True), worker.workspace)
        token = secrets.token_urlsafe(32)
        now = time.monotonic()
        session = Session(worker.workspace, secret, now + SESSION_SECONDS, worker.email)
        with self.lock:
            self.sessions = {key: value for key, value in self.sessions.items()
                             if value.expires > now}
            self.fresh = {key: value for key, value in self.fresh.items() if key in self.sessions.values()}
            if len(self.sessions) >= MAX_SESSIONS:
                raise RequestError(503, 'The lab has reached its active session limit.')
            self.sessions[token] = session
            self.fresh[session] = sso.authenticated
        categories, statuses = WORK.get(worker.workspace, ([], []))
        return {'token': token, 'server_key': base64.b64encode(server_key).decode('ascii'),
                'workspace': worker.workspace, 'user': worker.profile(), 'method': sso.method,
                'organization': ORGANIZATION, 'partner_organization': PARTNER_ORGANIZATION,
                'people': [person.profile() for person in WORKERS],
                'categories': categories, 'statuses': statuses,
                'routes': [vars(route) for route in routes_for(worker.workspace)]}

    def authenticate(self, token):
        with self.lock:
            session = self.sessions.get(token)
            if session is not None and session.expires > time.monotonic():
                return session
            self.sessions.pop(token, None)
        raise RequestError(401, 'Sign in again to continue.')

    def sign_out(self, token):
        with self.lock:
            self.sessions.pop(token, None)

    def read(self, route):
        if route.peer is None:
            rows = self.store.read(route.scope, route.level)
            return sorted(rows, key=lambda row: row.get('updated') or row.get('created', ''), reverse=True)
        rows = self.store.read(route.scope, route.level, limit=60)
        if route.level == 3:
            # Retention: end-to-end partner messages are deleted after L3_RETENTION_DAYS.
            old = [row['id'] for row in rows if e2e.expired(row)]
            self.store.delete(route.scope, old)
            rows = [row for row in rows if row['id'] not in old]
        return sorted(rows, key=lambda row: row['created'])

    def step_up(self, session, payload):
        """Check the password again before a Level 3 send (partner staff re-authenticate at their IdP)."""
        password = payload.get('password') if isinstance(payload, dict) else None
        if session.workspace == 'partner' or not isinstance(password, str) or len(password) > 128:
            raise RequestError(400, 'Enter your Meridian password.')
        try:
            worker = self.sso.check_password(session.email, password.strip().lower())
        except PermissionError as exc:
            raise RequestError(429, str(exc)) from exc
        if worker is None:
            raise RequestError(401, 'The password is incorrect.')
        with self.lock:
            self.fresh[session] = time.monotonic()
        return {'ok': True, 'valid_for': STEP_UP_SECONDS}

    # ---------- End-to-end encryption: device directory ----------

    def devices(self):
        return self.store.read('e2e:devices', 2)

    def register_device(self, session, payload):
        identifier, enc, sig = e2e.check_device(payload)
        mine = sorted((d for d in self.devices() if d['email'] == session.email), key=lambda d: d['created'])
        if identifier not in {d['id'] for d in mine} and len(mine) >= e2e.MAX_DEVICES_PER_USER:
            raise RequestError(409, f'A worker can have at most {e2e.MAX_DEVICES_PER_USER} devices.')
        value = {'id': identifier, 'email': session.email, 'workspace': session.workspace,
                 'enc': enc, 'sig': sig, 'created': timestamp()}

        def register(previous):
            if previous is None:
                return value
            if previous['email'] != session.email:
                raise RequestError(409, 'This device key belongs to another worker.')
            return previous
        return self.store.change('e2e:devices', 2, identifier, register)

    def register_l3_key(self, session, payload):
        """Store a device's new short-lived Level 3 key (signed by the device), replacing the old one."""
        identifier = payload.get('device') if isinstance(payload, dict) else None
        device = next((d for d in self.devices() if d['id'] == identifier and d['email'] == session.email), None)
        if device is None:
            raise RequestError(404, 'Register this device first.')
        try:
            key = e2e.check_l3_key(payload, device)
        except ValueError as exc:
            raise RequestError(422, str(exc)) from exc
        self.store.change('e2e:devices', 2, identifier, lambda previous: {**previous, 'l3': key})
        return key

    def channel_devices(self, route):
        members = set(route.scope.split(':')[1:])
        return {device['id']: device for device in self.devices() if device['workspace'] in members}

    def write(self, session, route, payload):
        if not isinstance(payload, dict):
            raise ValueError('Expected an encrypted object.')
        if route.peer is None:
            return self.write_work(session, route, payload)
        devices = self.channel_devices(route)
        if 'share' in payload:
            if route.level == 3:
                raise RequestError(422, 'Level 3 history is never re-shared: that would undo forward secrecy.')
            return self.share_keys(route, payload['share'], devices)
        if route.level == 3 and session.workspace != 'partner':
            if payload.get('confirmed') is not True:
                raise RequestError(422, 'Confirm delivery to the external partner.')
            with self.lock:
                last = self.fresh.get(session, float('-inf'))
            if time.monotonic() - last > STEP_UP_SECONDS:
                raise RequestError(428, 'For Level 3, enter your password again '
                                        f'(your last check was over {STEP_UP_SECONDS // 60} minutes ago).')
        item = request_id(payload.get('id'))
        mine = {key: device for key, device in devices.items() if device['email'] == session.email}
        try:
            sealed = e2e.check_message(payload.get('e2e'), route.scope, route.level, item, session.email,
                                       mine, devices)
        except ValueError as exc:
            raise RequestError(422, str(exc)) from exc
        # The hub stores routing metadata and the sealed message. It has no key for the content.
        value = {'id': item, 'sender': session.workspace, 'recipient': route.peer, 'author': session.email,
                 'e2e': sealed, 'created': timestamp()}
        return self.store.change(route.scope, route.level, item,
                                 lambda previous: create_once(previous, value))

    def share_keys(self, route, shares, devices):
        """Add wrapped message keys for devices that joined after a message was sent.

        Any channel member who can read a message may wrap its key for another member's device.
        Existing keys are never replaced, and the signed ciphertext cannot change, so a bad share can
        only produce a key that fails to open the message.
        """
        if not isinstance(shares, dict) or len(shares) > 60:
            raise ValueError('Expected message keys to share.')
        for item, keys in shares.items():
            request_id(item)
            try:
                keys = e2e.check_keys(keys, devices)
            except ValueError as exc:
                raise RequestError(422, str(exc)) from exc

            def merge(previous, keys=keys):
                if previous is None or 'e2e' not in previous:
                    raise RequestError(404, 'No end-to-end message with this identifier.')
                current = previous['e2e']['keys']
                new = {key: value for key, value in keys.items() if key not in current}
                return {**previous, 'e2e': {**previous['e2e'], 'keys': {**current, **new}}} if new else previous
            self.store.change(route.scope, route.level, item, merge)
        return {'ok': True}

    def write_work(self, session, route, payload):
        item = request_id(payload.get('id'))
        categories, statuses = WORK[session.workspace]
        status = payload.get('status')
        if status not in statuses:
            raise RequestError(422, 'Choose a valid status.')
        version = payload.get('version')
        if type(version) is not int or version < 0:
            raise ValueError('Invalid record version.')
        operation = request_id(payload.get('operation'))
        if payload.get('category') not in categories:
            raise RequestError(422, 'Choose a valid category.')
        value = {'id': item, 'title': text_field(payload.get('title'), 100),
                 'owner': text_field(payload.get('owner'), 80), 'category': payload['category'],
                 'status': status, 'version': version + 1, 'operation': operation,
                 'updated_by': session.email}

        def update(previous):
            if previous is not None and previous['operation'] == operation:
                if any(previous.get(key) != field for key, field in value.items()):
                    raise RequestError(409, 'This submission identifier is already in use.')
                return previous
            if version != (previous['version'] if previous else 0):
                raise RequestError(409, 'This record changed. Refresh the workspace and try again.')
            now = timestamp()
            return {**value, 'created': previous['created'] if previous else now, 'updated': now,
                    'created_by': (previous or {}).get('created_by', session.email)}

        return self.store.change(route.scope, route.level, item, update)


ICON_CREDIT = ' Worker icons by <a href="https://icons8.com" target="_blank" rel="noopener">Icons8</a>.'


def cookie(name, value, max_age):
    # __Host- cookies must be Secure, host-only and scoped to the whole origin.
    return f'{name}={value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={max_age}'


def page(title, body, css='/idp.css', script=None):
    script_tag = f'<script src="{script}" defer></script>' if script else ''
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>{html.escape(title)}</title><link rel="stylesheet" href="{css}">{script_tag}</head>'
            f'<body>{body}</body></html>').encode('utf-8')


def avatar_html(worker):
    hue = sum(worker.email.encode()) * 37 % 360
    url = worker.profile()['icon']
    face = f'<img src="{url}" alt="" width="40" height="40">' if url else html.escape(worker.initials)
    return f'<span class="avatar" style="--hue:{hue}" aria-hidden="true">{face}</span>'


def idp_login_page(app, saml_request, request, message='', email='', hint=''):
    passwords = {worker.email: password for worker, password in app.accounts()} if app.presets else {}
    autofill = ''
    if hint in passwords and hint in app.idp.workers and not message:
        email = hint
        autofill = f' data-autofill="{html.escape(passwords[hint])}"'
    people = ''.join(
        f'<li><button type="button" class="person" data-email="{html.escape(w.email)}"'
        + (f' data-password="{html.escape(passwords[w.email])}"' if w.email in passwords else '')
        + f'>{avatar_html(w)}'
        f'<span><b>{html.escape(w.name)}</b><small>{html.escape(w.title)}</small></span></button></li>'
        for w in app.idp.workers.values())
    notice = f'<p class="notice" role="alert">{html.escape(message)}</p>' if message else ''
    body = f'''<main class="idp">
  <header class="idp-brand"><span class="idp-logo" aria-hidden="true">CL</span>
    <div><b>{PARTNER_ORGANIZATION}</b><small>Partner identity provider · SAML 2.0</small></div></header>
  <section class="idp-card">
    <h1>Sign in to continue to {ORGANIZATION}</h1>
    <p class="relying">The service provider <code>{html.escape(request["issuer"])}</code> asked us to confirm
      who you are. Your password stays with {PARTNER_ORGANIZATION}; {ORGANIZATION} only receives a signed assertion.</p>
    <form method="post" action="{IDP_PATH}" class="idp-form"{autofill}>
      <input type="hidden" name="SAMLRequest" value="{html.escape(saml_request)}">
      <label>Work email<input name="email" type="email" required autocomplete="username" value="{html.escape(email)}"></label>
      <label>Password<input name="password" type="password" required autocomplete="current-password"></label>
      {notice}
      <button type="submit">Sign in</button>
    </form>
    <details{' open' if passwords else ''}><summary>Corvane workers</summary><ul class="people">{people}</ul>
      <p class="hint">{'Presentation presets are on: pick a worker to sign in.' if passwords else
        'Passwords are printed by <code>Start_Enterprise.bat</code> or <code>--show-accounts</code>.'}</p></details>
  </section>
  <p class="fine">Fictive organisation for the cryptography lab.{ICON_CREDIT if any(w.profile()['icon'] for w in app.idp.workers.values()) else ''}</p>
</main>'''
    return page(f'{PARTNER_ORGANIZATION} sign-in', body, script='/autopost.js')


def autopost_page(worker, acs, response):
    body = f'''<main class="idp">
  <header class="idp-brand"><span class="idp-logo" aria-hidden="true">CL</span>
    <div><b>{PARTNER_ORGANIZATION}</b><small>Partner identity provider · SAML 2.0</small></div></header>
  <section class="idp-card handoff">
    {avatar_html(worker)}
    <h1>Signed in as {html.escape(worker.name)}</h1>
    <p>Sending a signed SAML assertion to {ORGANIZATION}…</p>
    <form method="post" action="{html.escape(acs)}" data-autopost>
      <input type="hidden" name="SAMLResponse" value="{response}">
      <button type="submit">Continue to {ORGANIZATION}</button>
    </form>
  </section>
</main>'''
    return page('Redirecting…', body, script='/autopost.js')


def error_page(title, message, link='/', link_text='Back to sign-in'):
    body = f'''<main class="idp"><section class="idp-card">
  <h1>{html.escape(title)}</h1><p>{html.escape(message)}</p>
  <p><a class="link-button" href="{html.escape(link)}">{html.escape(link_text)}</a></p></section></main>'''
    return page(title, body)


class EnterpriseHandler(BaseHTTPRequestHandler):
    server_version = 'EnterpriseLab'

    def log_message(self, format, *args):
        # Paths, headers, and user data are excluded from persistent request logs.
        pass

    def send_data(self, status, body, content_type='application/json; charset=utf-8', headers=()):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; "
                         "style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; "
                         "frame-ancestors 'none'; form-action 'self'")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, value, headers=()):
        self.send_data(status, encode(value), headers=headers)

    def send_html(self, status, body, headers=()):
        self.send_data(status, body, 'text/html; charset=utf-8', headers)

    def redirect(self, location, headers=()):
        self.send_data(303, b'', 'text/plain; charset=utf-8', [('Location', location), *headers])

    def raw_body(self, content_type):
        length = int(self.headers.get('Content-Length', '0'))
        if not 0 < length <= MAX_BODY:
            raise RequestError(413, 'Invalid request size.')
        data = self.rfile.read(length)  # Read first so an error reply is not cut off by a reset.
        if self.headers.get_content_type() != content_type:
            raise RequestError(415, f'Use {content_type}.')
        return data

    def body(self):
        value = json.loads(self.raw_body('application/json'))
        if not isinstance(value, dict):
            raise ValueError('Expected a JSON object.')
        return value

    def form(self):
        data = self.raw_body('application/x-www-form-urlencoded').decode('ascii')
        fields = parse_qs(data, keep_blank_values=True, max_num_fields=8)
        return {key: values[0] for key, values in fields.items() if len(values) == 1}

    def cookie(self, name):
        try:
            jar = SimpleCookie(self.headers.get('Cookie', ''))
        except CookieError:
            return ''
        return jar[name].value if name in jar else ''

    def bearer(self):
        authorization = self.headers.get('Authorization', '')
        return authorization.removeprefix('Bearer ') if authorization.startswith('Bearer ') else ''

    def dispatch(self, post):
        app = self.server.enterprise
        path = urlsplit(self.path).path
        if not post and path in ASSETS:
            filename, mime = ASSETS[path]
            self.send_data(200, (UI / filename).read_bytes(), mime)
            return
        icon = re.fullmatch(r'/icons/([a-z]+\.[a-z]+)\.png', path)
        if not post and icon and (UI / 'icons' / f'{icon.group(1)}.png').is_file():
            self.send_data(200, (UI / 'icons' / f'{icon.group(1)}.png').read_bytes(), 'image/png')
            return
        if path == '/sso/accounts' and not post:
            self.send_json(200, {'organization': ORGANIZATION, 'people': [
                worker.profile() for worker in WORKERS if not worker.federated],
                'presets': app.preset_list()})
            return
        if path == '/sso/login' and post:
            token = app.password_login(self.body())
            self.send_json(200, {'ok': True}, [('Set-Cookie', cookie(SSO_COOKIE, token, 8 * 3600))])
            return
        if path == '/sso/logout' and post:
            self.body()  # Drain the request; an unread body makes the socket reset on close.
            app.sso.end(self.cookie(SSO_COOKIE))
            app.sign_out(self.bearer())
            self.send_json(200, {'ok': True}, [('Set-Cookie', cookie(SSO_COOKIE, '', 0))])
            return
        if path == '/saml/login' and not post:
            self.saml_login(app)
            return
        if path == IDP_PATH:
            self.partner_idp(app, post)
            return
        if path == ACS_PATH and post:
            self.assertion_consumer(app)
            return
        if post and path == '/api/session':
            self.send_json(200, app.sign_in(self.cookie(SSO_COOKIE), self.body()))
            return
        payload = self.body() if post else None
        if path != '/api/logout' and not path.startswith(('/api/data/', '/api/e2e/')):
            raise RequestError(404, 'Page not found.')

        token = self.bearer()
        session = app.authenticate(token)
        if path.startswith('/api/e2e/'):
            self.e2e_directory(app, session, path, post, payload)
            return
        if post and path == '/api/logout':
            app.sign_out(token)
            self.send_json(200, {'ok': True})
            return
        scope = path.removeprefix('/api/data/')
        route = next((route for route in routes_for(session.workspace) if route.scope == scope), None)
        if route is None:
            raise RequestError(404, 'Route not available in this workspace.')
        if post:
            envelope = payload.get('box')
            if not isinstance(envelope, str):
                raise ValueError('An encrypted envelope is required.')
            label = session.transport_label('write', route)
            try:
                payload = unseal(session.secret, label, route.level,
                                 base64.b64decode(envelope, validate=True))
            except InvalidTag as exc:
                raise RequestError(400, 'Invalid request or encrypted envelope.') from exc
            value = app.write(session, route, payload)
        else:
            value = app.read(route)
        label = session.transport_label('ack' if post else 'read', route)
        box = seal(session.secret, label, route.level, value)
        self.send_json(200, {'box': base64.b64encode(box).decode('ascii')})

    def e2e_directory(self, app, session, path, post, payload):
        # Public keys are not secret, so this travels as plain JSON inside TLS 1.3. Their integrity is
        # what matters: users compare safety codes to detect a hub that substitutes keys.
        if post and path == '/api/e2e/devices':
            device = app.register_device(session, payload)
            self.send_json(200, {'id': device['id']})
            return
        if post and path == '/api/e2e/l3key':
            key = app.register_l3_key(session, payload)
            self.send_json(200, {'id': key['id']})
            return
        if post and path == '/api/e2e/step-up':
            self.send_json(200, app.step_up(session, payload))
            return
        scope = path.removeprefix('/api/e2e/devices/')
        route = next((r for r in routes_for(session.workspace) if r.scope == scope and r.peer), None)
        if post or route is None:
            raise RequestError(404, 'Route not available in this workspace.')
        devices = [{**{key: device[key] for key in ('id', 'email', 'workspace', 'enc', 'sig', 'created')},
                    **({'l3': e2e.current_l3(device)} if route.level == 3 and e2e.current_l3(device) else {})}
                   for device in app.channel_devices(route).values()]
        self.send_json(200, {'devices': sorted(devices, key=lambda d: (d['email'], d['created']))})

    def saml_login(self, app):
        try:
            request_id, location = app.sp.start(self.headers.get('Host', ''))
        except SamlError as exc:
            self.send_html(400, error_page('Partner sign-in unavailable', str(exc)))
            return
        hint = parse_qs(urlsplit(self.path).query).get('hint', [''])[0].strip().lower()
        if hint in app.idp.workers:
            # A login_hint only pre-selects the account at the IdP; it is not part of the SAML exchange.
            location += '&' + urlencode({'login_hint': hint})
        self.redirect(location, [('Set-Cookie', cookie(SAML_COOKIE, request_id, 600))])

    def partner_idp(self, app, post):
        if not post:
            encoded = parse_qs(urlsplit(self.path).query).get('SAMLRequest', [''])[0]
            try:
                request = app.idp.read_request(encoded)
            except SamlError as exc:
                self.send_html(400, error_page('Invalid sign-in request', str(exc)))
                return
            hint = parse_qs(urlsplit(self.path).query).get('login_hint', [''])[0].strip().lower()
            self.send_html(200, idp_login_page(app, encoded, request, hint=hint))
            return
        fields = self.form()
        encoded = fields.get('SAMLRequest', '')
        try:
            request = app.idp.read_request(encoded)
        except SamlError as exc:
            self.send_html(400, error_page('Invalid sign-in request', str(exc)))
            return
        email = fields.get('email', '').strip().lower()
        worker = app.idp.authenticate(email, fields.get('password', '').strip().lower())
        if worker is None:
            self.send_html(401, idp_login_page(app, encoded, request,
                                               'The email or password is incorrect.', email))
            return
        self.send_html(200, autopost_page(worker, request['acs'], app.idp.respond(worker, request)))

    def assertion_consumer(self, app):
        clear = ('Set-Cookie', cookie(SAML_COOKIE, '', 0))
        try:
            email = app.sp.consume(self.form().get('SAMLResponse', ''), self.cookie(SAML_COOKIE))
        except SamlError as exc:
            self.send_html(403, error_page('Partner sign-in rejected', str(exc)), [clear])
            return
        worker = BY_EMAIL.get(email)
        if worker is None or not worker.federated:
            # Account linking: only provisioned partner accounts may use the federation.
            self.send_html(403, error_page('No partner account',
                                           f'{email} has no federated account at {ORGANIZATION}.'), [clear])
            return
        token = app.start_sso(worker, 'saml')
        self.redirect('/', [clear, ('Set-Cookie', cookie(SSO_COOKIE, token, 8 * 3600))])

    def handle_route(self, post):
        try:
            self.dispatch(post)
        except RequestError as exc:
            self.send_json(exc.status, {'error': exc.message})
        except (ValueError, TypeError, UnicodeDecodeError):
            self.send_json(HTTPStatus.BAD_REQUEST, {'error': 'Invalid request or encrypted envelope.'})
        except (sqlite3.Error, FileNotFoundError, InvalidTag):
            self.send_json(HTTPStatus.SERVICE_UNAVAILABLE, {'error': 'The lab is temporarily unavailable.'})

    def do_GET(self):
        self.handle_route(False)

    def do_POST(self):
        self.handle_route(True)


class EnterpriseServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, enterprise, context):
        self.enterprise = enterprise
        self.context = context
        super().__init__(address, EnterpriseHandler)

    def finish_request(self, request, client_address):
        request.settimeout(15)
        try:
            with self.context.wrap_socket(request, server_side=True) as connection:
                super().finish_request(connection, client_address)
        except (ssl.SSLError, TimeoutError, ConnectionError):
            pass


def load_master(key_file, database):
    if not key_file.exists():
        if database.exists():
            raise ValueError('Restore the original master key before opening this database.')
        key_file.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, 'wb') as target:
                target.write(secrets.token_bytes(32))
    master = key_file.read_bytes()
    if len(master) != 32:
        raise ValueError('The enterprise master key must contain exactly 32 bytes.')
    return master


def print_accounts(app):
    labels = {'it': 'IT', 'hr': 'HR', 'sales': 'Sales', 'partner': 'Partner (SAML)'}
    width = max(len(worker.email) for worker in WORKERS)
    for worker, password in app.accounts():
        print(f'{labels[worker.workspace]:<15} {worker.email:<{width}}  {password}  {worker.name}')


@contextlib.contextmanager
def advertised(enabled, port, pin):
    if not enabled:
        yield
        return
    try:
        from Hub_Discovery import Advertiser
        advertiser = Advertiser(port, pin)
    except (ImportError, OSError) as exc:
        print(f'Automatic discovery is off ({exc}). Clients can still connect by address.')
        yield
        return
    print(f'Announced on the local network as https://{advertiser.host_name}:{port} (mDNS / DNS-SD).')
    try:
        yield
    finally:
        advertiser.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=55443)
    parser.add_argument('--cert', default='certs/server.crt')
    parser.add_argument('--key-file', default='certs/server.key')
    parser.add_argument('--database', type=Path, default=Path('enterprise-data/lab.sqlite3'))
    parser.add_argument('--master-key', type=Path, default=Path('enterprise-secrets/master.key'))
    parser.add_argument('--idp-key', type=Path, default=Path('enterprise-secrets/partner-idp.pem'),
                        help='Signing key of the fictive Corvane Logistics SAML identity provider.')
    parser.add_argument('--presets', action='store_true',
                        help='Presentation mode: show one-click sign-in presets with every lab password. '
                             'Anyone who can reach the hub can then sign in as any worker.')
    parser.add_argument('--advertise', action='store_true',
                        help='Announce the hub on the local network (mDNS / DNS-SD) so the PC, Pi and '
                             'Android apps find it automatically.')
    parser.add_argument('--show-accounts', '--show-codes', action='store_true',
                        help='Print the fictive workers and their lab passwords, then exit.')
    args = parser.parse_args()
    try:
        app = Enterprise(args.database, load_master(args.master_key, args.database),
                         load_signing_key(args.idp_key), presets=args.presets)
        if args.show_accounts:
            print_accounts(app)
            return
        context = tls_server_context(args.cert, args.key_file)
        pin = certificate_spki_pin(args.cert)
        with EnterpriseServer((args.host, args.port), app, context) as server, \
                advertised(args.advertise, server.server_port, pin):
            print(f'Enterprise simulator listening on {args.host}:{server.server_port} (TLS 1.3)')
            print(f'Hub key pin (SHA-256 of the public key): {pin}')
            if args.presets:
                print('Presentation presets are ON: every lab password is shown on the sign-in page.')
            print('Press Ctrl+C to stop.', flush=True)
            server.serve_forever()
    except (OSError, ValueError, sqlite3.Error) as exc:
        parser.exit(1, f'{exc}\n')
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    main()
