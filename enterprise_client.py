"""Native client for the Enterprise Simulator hub, shared by the Raspberry Pi client and the tests.

It speaks exactly the protocol the browser uses (see PROTOCOL.md):
TLS 1.3 with a pinned hub certificate, Meridian SSO or Corvane SAML 2.0 sign-in, an ephemeral
ECDH P-256 session key, and AES-GCM envelopes whose key size follows the route's trust level.
Only the `cryptography` package is needed, so it stays light enough for a Raspberry Pi.
"""
import base64
import os
import hashlib
import http.client
import json
import re
import secrets
import ssl
import uuid
from datetime import datetime, timedelta, timezone
from html import unescape
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import Enterprise_E2E as e2e

SALT = b'enterprise-lab-v1'
KEY_BYTES = {1: 16, 2: 32, 3: 32}
LEVEL_NAMES = {1: 'Level 1 · within department · AES-128-GCM',
               2: 'Level 2 · between departments · AES-256-GCM',
               3: 'Level 3 · external boundary · AES-256-GCM'}
SSO_COOKIE = '__Host-sso'
SAML_COOKIE = '__Host-saml-request'


class HubError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class PinError(HubError):
    def __init__(self, expected, actual):
        super().__init__(0, f'The hub certificate does not match the pinned fingerprint.\n'
                            f'  expected {expected}\n  received {actual}')


# ---------- Protocol primitives (identical in Python, browser JavaScript and Android Java) ----------

def hkdf(secret, info, size):
    return HKDF(algorithm=hashes.SHA256(), length=size, salt=SALT, info=info).derive(secret)


def session_secret(shared, workspace, client_public, server_public):
    return hkdf(shared, b'session:' + workspace.encode('ascii') + client_public + server_public, 32)


def envelope_label(direction, level, scope):
    return f'http:{direction}:{level}:{scope}'


def route_key(secret, direction, level, scope):
    return hkdf(secret, envelope_label(direction, level, scope).encode('ascii'), KEY_BYTES[level])


def seal_bytes(secret, direction, level, scope, plaintext, nonce=None):
    nonce = nonce or secrets.token_bytes(12)
    label = envelope_label(direction, level, scope).encode('ascii')
    return nonce + AESGCM(route_key(secret, direction, level, scope)).encrypt(nonce, plaintext, label)


def open_bytes(secret, direction, level, scope, box):
    if len(box) < 28:
        raise ValueError('Incomplete envelope')
    label = envelope_label(direction, level, scope).encode('ascii')
    return AESGCM(route_key(secret, direction, level, scope)).decrypt(box[:12], box[12:], label)


def public_point(private_key):
    return private_key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def normalize_pin(text):
    """Accept a hub key pin (base64 SHA-256 of the public key, as printed by the hub and used by
    Chromium's --ignore-certificate-errors-spki-list) or, for older setups, a hex certificate fingerprint."""
    text = (text or '').strip()
    if re.fullmatch(r'[A-Za-z0-9+/]{43}=', text):
        return text
    pin = re.sub(r'[^0-9a-fA-F]', '', text).lower()
    if len(pin) != 64:
        raise ValueError('Expected the hub key pin printed by the hub (44 characters ending in "=").')
    return pin


def spki_pin(certificate_der):
    """Base64 SHA-256 of the certificate's SubjectPublicKeyInfo. It stays the same when the hub
    renews its certificate with the same key, so clients pin it once."""
    from cryptography import x509
    public_key = x509.load_der_x509_certificate(certificate_der).public_key()
    spki = public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(hashlib.sha256(spki).digest()).decode('ascii')


def leaf_der(path):
    with open(path, encoding='ascii') as handle:
        leaf = re.search(r'-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----', handle.read(), re.S)
    if not leaf:
        raise ValueError(f'{path} does not contain a PEM certificate.')
    return ssl.PEM_cert_to_DER_cert(leaf.group(0))


def certificate_spki_pin(path):
    return spki_pin(leaf_der(path))


def certificate_fingerprint(path):
    """Fingerprint of the first (leaf) certificate in a PEM file, which may hold a whole chain."""
    return hashlib.sha256(leaf_der(path)).hexdigest()


def pretty_pin(pin):
    if pin.endswith('='):
        return pin
    return ':'.join(pin[i:i + 2] for i in range(0, len(pin), 2)).upper()


# ---------- End-to-end encryption (identical in the browser, see enterprise_ui/e2e.js) ----------

def spki_der(private_key):
    return private_key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


class DeviceKeys:
    """This device's RSA-OAEP (receive) and RSA-PSS (sign) key pairs. Private keys never leave it."""

    def __init__(self, enc, sig, path=None):
        self.enc, self.sig = enc, sig
        self.enc_spki, self.sig_spki = spki_der(enc), spki_der(sig)
        self.id = e2e.device_id(self.enc_spki, self.sig_spki)
        self.path = Path(path) if path else None
        self.l3_keys = {}      # short-lived Level 3 keys: id -> {'private', 'created', 'expires'}
        self.verified = set()  # device ids whose safety code a person confirmed on this device
        self._load_extras()

    # Level 3: short-lived keys (forward secrecy) and verified devices ---------------------

    def _extras_file(self):
        return self.path.with_suffix('.level3.json') if self.path else None

    def _load_extras(self):
        file = self._extras_file()
        if not file or not file.exists():
            return
        data = json.loads(file.read_text(encoding='utf-8'))
        self.verified = set(data.get('verified', []))
        now = datetime.now(timezone.utc)
        for kid, entry in data.get('l3', {}).items():
            if e2e.parse_time(entry['expires']) > now:
                self.l3_keys[kid] = {**entry, 'private': serialization.load_pem_private_key(
                    entry['private'].encode('ascii'), None)}

    def _save_extras(self):
        file = self._extras_file()
        if not file:
            return
        pem = lambda key: key.private_bytes(Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()).decode('ascii')
        data = {'verified': sorted(self.verified),
                'l3': {kid: {**entry, 'private': pem(entry['private'])} for kid, entry in self.l3_keys.items()}}
        temporary = file.with_suffix('.tmp')
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, 'w', encoding='utf-8') as handle:
            json.dump(data, handle)
        os.replace(temporary, file)

    def verify(self, device_id):
        """Record that a person compared this device's safety code with its owner."""
        self.verified.add(device_id)
        self._save_extras()

    def l3_private(self, key_id):
        entry = self.l3_keys.get(key_id)
        if entry and e2e.parse_time(entry['expires']) > datetime.now(timezone.utc):
            return entry['private']
        return None

    def current_l3(self):
        now = datetime.now(timezone.utc) + timedelta(minutes=5)
        return next((kid for kid, entry in self.l3_keys.items() if e2e.parse_time(entry['expires']) > now), None)

    def rotate_l3(self, force=False):
        """Make a new short-lived Level 3 key when the current one is (nearly) expired.

        Every older private key is forgotten, so a later theft of this device cannot open Level 3
        messages that were wrapped for those keys. Returns the signed public half to register, or None.
        """
        if self.current_l3() and not force:
            return None
        private = rsa.generate_private_key(public_exponent=65537, key_size=e2e.RSA_BITS)
        spki = spki_der(private)
        kid = e2e.l3_key_id(spki)
        now = datetime.now(timezone.utc).replace(microsecond=0)
        created, expires = now.isoformat(), (now + timedelta(hours=e2e.L3_KEY_HOURS)).isoformat()
        signature = self.sig.sign(e2e.l3_signed_bytes(self.id, kid, created, expires), e2e.PSS, hashes.SHA256())
        self.l3_keys = {kid: {'private': private, 'created': created, 'expires': expires}}
        self._save_extras()
        return {'device': self.id, 'enc': e2e.b64(spki), 'created': created, 'expires': expires,
                'sig': e2e.b64(signature)}

    @classmethod
    def create(cls):
        new = lambda: rsa.generate_private_key(public_exponent=65537, key_size=e2e.RSA_BITS)
        return cls(new(), new())

    @classmethod
    def load_or_create(cls, path=None):
        """Keep the keys in a private file (mode 600) so the device stays the same across runs."""
        if path is None:
            return cls.create()
        path = Path(path)
        if path.exists():
            pems = re.findall(rb'-----BEGIN PRIVATE KEY-----.+?-----END PRIVATE KEY-----', path.read_bytes(), re.S)
            return cls(*(serialization.load_pem_private_key(pem, None) for pem in pems), path=path)
        device = cls.create()
        device.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        pem = lambda key: key.private_bytes(Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption())
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, 'wb') as handle:
            handle.write(pem(device.enc) + pem(device.sig))
        return device

    def registration(self):
        return {'enc': e2e.b64(self.enc_spki), 'sig': e2e.b64(self.sig_spki)}

    def wrap(self, raw_key, enc_b64):
        public = serialization.load_der_public_key(base64.b64decode(enc_b64))
        return e2e.b64(public.encrypt(raw_key, e2e.OAEP))


def seal_e2e(device, scope, level, item, author, text, directory):
    """Encrypt for every device in `directory` ({id: {'enc': ...}}) and sign as this device.

    On Level 3 each key is wrapped with the device's short-lived key ('l3' in the directory entry,
    already checked by the caller) and the plaintext is padded.
    """
    raw = secrets.token_bytes(e2e.AES_BYTES[level])
    iv = secrets.token_bytes(12)
    ct = AESGCM(raw).encrypt(iv, e2e.padded_plaintext(text, level), e2e.aad(scope, level, item, author, device.id))
    iv64, ct64 = e2e.b64(iv), e2e.b64(ct)
    sealed = {'v': e2e.VERSION, 'level': level, 'device': device.id, 'iv': iv64, 'ct': ct64}
    if level == 3:
        own = device.current_l3()
        targets = {identifier: entry['l3'] for identifier, entry in directory.items() if identifier != device.id}
        sealed['keys'] = {identifier: device.wrap(raw, key['enc']) for identifier, key in targets.items()}
        sealed['keys'][device.id] = e2e.b64(device.l3_keys[own]['private'].public_key().encrypt(raw, e2e.OAEP))
        sealed['epochs'] = {**{identifier: key['id'] for identifier, key in targets.items()}, device.id: own}
    else:
        sealed['keys'] = {identifier: device.wrap(raw, entry['enc']) for identifier, entry in directory.items()}
        sealed['keys'][device.id] = device.wrap(raw, e2e.b64(device.enc_spki))
    signature = device.sig.sign(e2e.signed_bytes(scope, level, item, author, device.id, iv64, ct64),
                                e2e.PSS, hashes.SHA256())
    return {**sealed, 'sig': e2e.b64(signature)}


def open_e2e(device, message, scope, directory):
    """Return (state, text, raw_key). state: 'e2e', 'locked' (no key for this device), 'retired' (Level 3
    key wrapped for a short-lived key this device has deleted) or 'invalid'."""
    box, author = message['e2e'], message['author']
    sender = directory.get(box['device'])
    if sender is None or sender['email'] != author:
        return 'invalid', None, None
    try:
        serialization.load_der_public_key(base64.b64decode(sender['sig'])).verify(
            base64.b64decode(box['sig']),
            e2e.signed_bytes(scope, box['level'], message['id'], author, box['device'], box['iv'], box['ct']),
            e2e.PSS, hashes.SHA256())
    except InvalidSignature:
        return 'invalid', None, None
    wrapped = box['keys'].get(device.id)
    if wrapped is None:
        return 'locked', None, None
    private = device.enc
    if box['level'] == 3:
        private = device.l3_private((box.get('epochs') or {}).get(device.id))
        if private is None:
            return 'retired', None, None
    try:
        raw = private.decrypt(base64.b64decode(wrapped), e2e.OAEP)
        if len(raw) != e2e.AES_BYTES[box['level']]:
            raise ValueError('wrong key size for the level')
        plaintext = AESGCM(raw).decrypt(base64.b64decode(box['iv']), base64.b64decode(box['ct']),
                                        e2e.aad(scope, box['level'], message['id'], author, box['device']))
        return 'e2e', json.loads(plaintext)['message'], raw
    except (ValueError, InvalidTag, KeyError):
        return 'invalid', None, None


# ---------- Hub client ----------

class HubClient:
    def __init__(self, host, port, pin, timeout=10, device=None):
        self.host, self.port, self.pin, self.timeout = host, int(port), normalize_pin(pin), timeout
        self.device = device or DeviceKeys.create()
        self.cookies = {}
        self.session = None
        self.secret = None

    def _connect(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        # The hub is pinned by the SHA-256 of its public key (or of its certificate), checked before any
        # request byte is sent. CA validation is therefore not used for this self-signed lab cert.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        connection = http.client.HTTPSConnection(self.host, self.port, context=context, timeout=self.timeout)
        connection.connect()
        der = connection.sock.getpeercert(binary_form=True)
        actual = spki_pin(der) if self.pin.endswith('=') else hashlib.sha256(der).hexdigest()
        if not secrets.compare_digest(actual, self.pin):
            connection.close()
            raise PinError(pretty_pin(self.pin), pretty_pin(actual))
        if connection.sock.version() != 'TLSv1.3':
            connection.close()
            raise HubError(0, 'The hub did not negotiate TLS 1.3.')
        return connection

    def request(self, method, path, body=None, content_type=None, token=None):
        headers = {}
        if content_type:
            headers['Content-Type'] = content_type
        if token:
            headers['Authorization'] = f'Bearer {token}'
        if self.cookies:
            headers['Cookie'] = '; '.join(f'{name}={value}' for name, value in self.cookies.items())
        connection = self._connect()
        try:
            connection.request(method, path, body, headers)
            response = connection.getresponse()
            data = response.read()
            for line in response.headers.get_all('Set-Cookie') or []:
                jar = SimpleCookie()
                jar.load(line)
                for name, morsel in jar.items():
                    if morsel['max-age'] == '0':
                        self.cookies.pop(name, None)
                    else:
                        self.cookies[name] = morsel.value
            return response.status, response.headers, data
        finally:
            connection.close()

    def json(self, method, path, value=None, token=None, expect=200):
        body = None if value is None else json.dumps(value)
        status, _, data = self.request(method, path, body, 'application/json' if body else None, token)
        try:
            result = json.loads(data)
        except ValueError:
            result = {'error': data.decode('utf-8', 'replace')[:200]}
        if status != expect:
            raise HubError(status, result.get('error', f'HTTP {status}'))
        return result

    # Sign-in -----------------------------------------------------------------------------

    def login(self, email, password):
        """Meridian SSO: email and password, answered with the single sign-on cookie."""
        self.json('POST', '/sso/login', {'email': email, 'password': password})
        return self.open_session()

    def login_partner(self, email, password):
        """Corvane Logistics: run the SAML 2.0 SP-initiated flow the browser would follow."""
        status, headers, _ = self.request('GET', '/saml/login')
        if status != 303:
            raise HubError(status, 'The hub did not start a SAML sign-in.')
        location = headers['Location']
        saml_request = parse_qs(urlsplit(location).query)['SAMLRequest'][0]
        status, _, page = self.request('POST', urlsplit(location).path, urlencode({
            'SAMLRequest': saml_request, 'email': email, 'password': password}),
            'application/x-www-form-urlencoded')
        if status != 200:
            raise HubError(status, 'Corvane Logistics rejected the email or password.')
        page = page.decode('utf-8')
        action = re.search(r'<form method="post" action="([^"]+)" data-autopost', page)
        response = re.search(r'name="SAMLResponse" value="([^"]+)"', page)
        if not action or not response:
            raise HubError(status, 'The identity provider did not return a SAML response.')
        status, _, page = self.request('POST', urlsplit(unescape(action.group(1))).path,
                                       urlencode({'SAMLResponse': unescape(response.group(1))}),
                                       'application/x-www-form-urlencoded')
        if status != 303 or SSO_COOKIE not in self.cookies:
            raise HubError(status, 'The hub rejected the SAML assertion.')
        return self.open_session()

    def open_session(self):
        private = ec.generate_private_key(ec.SECP256R1())
        client_public = public_point(private)
        session = self.json('POST', '/api/session', {'client_key': base64.b64encode(client_public).decode()})
        server_public = base64.b64decode(session['server_key'])
        peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), server_public)
        shared = private.exchange(ec.ECDH(), peer)
        self.secret = session_secret(shared, session['workspace'], client_public, server_public)
        self.session = session
        self.json('POST', '/api/e2e/devices', self.device.registration(), token=session['token'])
        if any(route['level'] == 3 for route in session['routes']):
            self.ensure_l3()
        return session

    def ensure_l3(self):
        """Replace this device's short-lived Level 3 key once it is close to expiring."""
        payload = self.device.rotate_l3()
        if payload:
            self.json('POST', '/api/e2e/l3key', payload, token=self.session['token'])

    def step_up(self, password):
        """Level 3 sends need a recent password check; this renews it for STEP_UP minutes."""
        return self.json('POST', '/api/e2e/step-up', {'password': password}, token=self.session['token'])

    def l3_recipients(self, directory):
        """Devices a Level 3 message may go to: verified here and holding a valid signed short-lived key."""
        return {identifier: entry for identifier, entry in directory.items()
                if identifier != self.device.id and identifier in self.device.verified and entry.get('l3')
                and e2e.l3_key_problem(entry['l3'], entry['sig']) is None}

    def logout(self):
        if self.session:
            try:
                self.json('POST', '/sso/logout', {}, token=self.session['token'])
            finally:
                self.session = self.secret = None

    # Data --------------------------------------------------------------------------------

    @property
    def chat_routes(self):
        routes = [route for route in self.session['routes'] if route['peer'] is not None]
        return sorted(routes, key=lambda route: (route['level'], route['scope']))

    def person(self, email):
        return next((p for p in self.session['people'] if p['email'] == email), None)

    def directory(self, route):
        result = self.json('GET', f'/api/e2e/devices/{route["scope"]}', token=self.session['token'])
        return {device['id']: device for device in result['devices']}

    def _post(self, route, value):
        box = seal_bytes(self.secret, 'write', route['level'], route['scope'], json.dumps(value).encode('utf-8'))
        result = self.json('POST', f'/api/data/{route["scope"]}', {'box': base64.b64encode(box).decode()},
                           token=self.session['token'])
        return json.loads(open_bytes(self.secret, 'ack', route['level'], route['scope'],
                                     base64.b64decode(result['box'])))

    def read(self, route, share=True):
        """Messages with 'message' filled in and 'security' set to 'e2e', 'legacy', 'locked' or 'invalid'.

        Readable messages whose key is missing for another member's newer device are re-wrapped for
        that device once a person verified it here, so a verified new device gets the history.
        """
        result = self.json('GET', f'/api/data/{route["scope"]}', token=self.session['token'])
        rows = json.loads(open_bytes(self.secret, 'read', route['level'], route['scope'],
                                     base64.b64decode(result['box'])))
        directory = self.directory(route)
        shares = {}
        for row in rows:
            if 'e2e' not in row:
                row['security'] = 'legacy'
                continue
            row['security'], row['message'], raw = open_e2e(self.device, row, route['scope'], directory)
            row['verified_sender'] = row['e2e']['device'] in self.device.verified | {self.device.id}
            if raw is not None and route['level'] != 3:
                # History goes only to devices verified here, never to one the hub merely lists.
                missing = {i: self.device.wrap(raw, d['enc']) for i, d in directory.items()
                           if i not in row['e2e']['keys'] and i in self.device.verified}
                if missing and len(shares) < 60:
                    shares[row['id']] = missing
        if share and shares:
            self._post(route, {'share': shares})
        return rows

    def send(self, route, message, confirmed=False):
        item = str(uuid.uuid4())
        directory = self.directory(route)
        if route['level'] == 3:
            self.ensure_l3()
            directory = self.l3_recipients(directory)
            if not any(entry['workspace'] == route['peer'] for entry in directory.values()):
                raise HubError(0, 'Level 3 messages go only to verified devices. Compare a safety code with '
                                  'someone on the other side and verify their device first.')
        sealed = seal_e2e(self.device, route['scope'], route['level'], item, self.session['user']['email'],
                          message, directory)
        sent = self._post(route, {'id': item, 'e2e': sealed, 'confirmed': confirmed})
        return {**sent, 'message': message, 'security': 'e2e'}
