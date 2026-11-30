"""TLS 1.3 browser application for the IT, HR, and Sales enterprise simulator."""
import argparse
import base64
import hmac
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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from uuid import UUID

from cryptography.exceptions import InvalidTag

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
MAX_BODY = 32_768
UI = Path(__file__).resolve().with_name('enterprise_ui')
ASSETS = {
    '/': ('index.html', 'text/html; charset=utf-8'),
    '/app.js': ('app.js', 'text/javascript; charset=utf-8'),
    '/envelopes.js': ('envelopes.js', 'text/javascript; charset=utf-8'),
    '/ui.js': ('ui.js', 'text/javascript; charset=utf-8'),
    '/pictograms.js': ('pictograms.js', 'text/javascript; charset=utf-8'),
    '/base.css': ('base.css', 'text/css; charset=utf-8'),
    '/enterprise.css': ('enterprise.css', 'text/css; charset=utf-8'),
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

    def transport_label(self, direction, route):
        return f'http:{direction}:{route.level}:{route.scope}'


class Enterprise:
    def __init__(self, database, master):
        self.store = EncryptedStore(database, master)
        self.codes = {workspace: derive(master, f'access:{workspace}').hex()
                      for workspace in WORKSPACES}
        self.sessions = {}
        self.lock = threading.Lock()

    def sign_in(self, payload):
        workspace, code = payload.get('workspace'), payload.get('code')
        if (not isinstance(workspace, str) or workspace not in self.codes
                or not isinstance(code, str) or not re.fullmatch(r'[0-9a-f]{64}', code)
                or not hmac.compare_digest(self.codes[workspace], code)):
            raise RequestError(401, 'The workspace or access code is incorrect.')
        client_key = payload.get('client_key')
        if not isinstance(client_key, str):
            raise ValueError('A client key share is required.')
        server_key, secret = key_agreement(base64.b64decode(client_key, validate=True), workspace)
        token = secrets.token_urlsafe(32)
        now = time.monotonic()
        session = Session(workspace, secret, now + SESSION_SECONDS)
        with self.lock:
            self.sessions = {key: value for key, value in self.sessions.items()
                             if value.expires > now}
            if len(self.sessions) >= MAX_SESSIONS:
                raise RequestError(503, 'The lab has reached its active session limit.')
            self.sessions[token] = session
        categories, statuses = WORK.get(workspace, ([], []))
        return {'token': token, 'server_key': base64.b64encode(server_key).decode('ascii'),
                'workspace': workspace, 'categories': categories, 'statuses': statuses,
                'routes': [vars(route) for route in routes_for(workspace)]}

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
            return self.store.read(route.scope, route.level)
        return list(reversed(self.store.read(route.scope, route.level, limit=60)))

    def write(self, session, route, payload):
        if not isinstance(payload, dict):
            raise ValueError('Expected an encrypted object.')
        if route.peer is None:
            return self.write_work(session.workspace, route, payload)
        if route.level == 3 and session.workspace != 'partner' and payload.get('confirmed') is not True:
            raise RequestError(422, 'Confirm delivery to the external partner.')
        item = request_id(payload.get('id'))
        value = {'id': item, 'sender': session.workspace, 'recipient': route.peer,
                 'message': text_field(payload.get('message'), 2000), 'created': timestamp()}
        return self.store.change(route.scope, route.level, item,
                                 lambda previous: create_once(previous, value))

    def write_work(self, workspace, route, payload):
        item = request_id(payload.get('id'))
        categories, statuses = WORK[workspace]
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
                 'status': status, 'version': version + 1, 'operation': operation}

        def update(previous):
            if previous is not None and previous['operation'] == operation:
                if any(previous[key] != field for key, field in value.items()):
                    raise RequestError(409, 'This submission identifier is already in use.')
                return previous
            if version != (previous['version'] if previous else 0):
                raise RequestError(409, 'This record changed. Refresh the workspace and try again.')
            return {**value, 'created': previous['created'] if previous else timestamp()}

        return self.store.change(route.scope, route.level, item, update)


class EnterpriseHandler(BaseHTTPRequestHandler):
    server_version = 'EnterpriseLab'

    def log_message(self, format, *args):
        # Paths, headers, and user data are excluded from persistent request logs.
        pass

    def send_data(self, status, body, content_type='application/json; charset=utf-8'):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; "
                         "style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; "
                         "frame-ancestors 'none'; form-action 'self'")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, value):
        self.send_data(status, encode(value))

    def body(self):
        length = int(self.headers.get('Content-Length', '0'))
        if not 0 < length <= MAX_BODY:
            raise RequestError(413, 'Invalid request size.')
        if self.headers.get_content_type() != 'application/json':
            raise RequestError(415, 'Use application/json.')
        value = json.loads(self.rfile.read(length))
        if not isinstance(value, dict):
            raise ValueError('Expected a JSON object.')
        return value

    def dispatch(self, post):
        app = self.server.enterprise
        payload = self.body() if post else None
        if not post and self.path in ASSETS:
            filename, mime = ASSETS[self.path]
            self.send_data(200, (UI / filename).read_bytes(), mime)
            return
        if post and self.path == '/api/session':
            self.send_json(200, app.sign_in(payload))
            return
        if self.path != '/api/logout' and not self.path.startswith('/api/data/'):
            raise RequestError(404, 'Page not found.')

        authorization = self.headers.get('Authorization', '')
        token = authorization.removeprefix('Bearer ') if authorization.startswith('Bearer ') else ''
        session = app.authenticate(token)
        if post and self.path == '/api/logout':
            app.sign_out(token)
            self.send_json(200, {'ok': True})
            return
        scope = self.path.removeprefix('/api/data/')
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

    def handle_route(self, post):
        try:
            self.dispatch(post)
        except RequestError as exc:
            self.send_json(exc.status, {'error': exc.message})
        except (ValueError, TypeError):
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=55443)
    parser.add_argument('--cert', default='certs/server.crt')
    parser.add_argument('--key-file', default='certs/server.key')
    parser.add_argument('--database', type=Path, default=Path('enterprise-data/lab.sqlite3'))
    parser.add_argument('--master-key', type=Path, default=Path('enterprise-secrets/master.key'))
    parser.add_argument('--show-codes', action='store_true', help='Print access codes and exit.')
    args = parser.parse_args()
    try:
        app = Enterprise(args.database, load_master(args.master_key, args.database))
        if args.show_codes:
            for workspace, code in app.codes.items():
                print(f'{workspace.upper():>7}  {code}')
            return
        context = tls_server_context(args.cert, args.key_file)
        with EnterpriseServer((args.host, args.port), app, context) as server:
            print(f'Enterprise simulator listening on {args.host}:{server.server_port} (TLS 1.3)',
                  flush=True)
            server.serve_forever()
    except (OSError, ValueError, sqlite3.Error) as exc:
        parser.exit(1, f'{exc}\n')
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    main()
