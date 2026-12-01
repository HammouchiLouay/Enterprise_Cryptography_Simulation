"""Native client for the Enterprise Simulator hub, shared by the Raspberry Pi client and the tests.

It speaks exactly the protocol the browser uses (see PROTOCOL.md):
TLS 1.3 with a pinned hub certificate, Meridian SSO or Corvane SAML 2.0 sign-in, an ephemeral
ECDH P-256 session key, and AES-GCM envelopes whose key size follows the route's trust level.
Only the `cryptography` package is needed, so it stays light enough for a Raspberry Pi.
"""
import base64
import hashlib
import http.client
import json
import re
import secrets
import ssl
import uuid
from html import unescape
from http.cookies import SimpleCookie
from urllib.parse import parse_qs, urlencode, urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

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


# ---------- Hub client ----------

class HubClient:
    def __init__(self, host, port, pin, timeout=10):
        self.host, self.port, self.pin, self.timeout = host, int(port), normalize_pin(pin), timeout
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
        return session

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

    def read(self, route):
        result = self.json('GET', f'/api/data/{route["scope"]}', token=self.session['token'])
        box = base64.b64decode(result['box'])
        return json.loads(open_bytes(self.secret, 'read', route['level'], route['scope'], box))

    def send(self, route, message, confirmed=False):
        value = {'id': str(uuid.uuid4()), 'message': message, 'confirmed': confirmed}
        box = seal_bytes(self.secret, 'write', route['level'], route['scope'], json.dumps(value).encode('utf-8'))
        result = self.json('POST', f'/api/data/{route["scope"]}', {'box': base64.b64encode(box).decode()},
                           token=self.session['token'])
        return json.loads(open_bytes(self.secret, 'ack', route['level'], route['scope'],
                                     base64.b64decode(result['box'])))
