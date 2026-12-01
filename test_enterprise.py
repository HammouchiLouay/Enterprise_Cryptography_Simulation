"""Exercise the enterprise simulator through authenticated HTTPS requests."""
import base64
import http.client
import json
import re
import secrets
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from html import unescape
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import uuid4

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from Enterprise_App import SAML_COOKIE, SSO_COOKIE, Enterprise, EnterpriseServer
from Enterprise_Identity import BY_EMAIL, WORKERS
from Enterprise_Store import KEY_BYTES, SALT, unseal, seal
from Generate_TLS_Cert import create_certificate
from HTTPS_Chat import tls_client_context, tls_server_context

PEOPLE = {'it': 'priya.raman@meridian-dynamics.example', 'hr': 'daniel.okafor@meridian-dynamics.example',
          'sales': 'ravi.patel@meridian-dynamics.example',
          'partner': 'samuel.adeyemi@corvane-logistics.example'}


class EnterpriseIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cert, key = create_certificate(cls.temp.name, ip_addresses=['192.0.2.10'])
        cls.context = tls_client_context(cert)
        cls.database = Path(cls.temp.name) / 'lab.sqlite3'
        cls.master = secrets.token_bytes(32)
        cls.app = Enterprise(cls.database, cls.master)
        cls.passwords = {worker.email: password for worker, password in cls.app.accounts()}
        cls.server = EnterpriseServer(('127.0.0.1', 0), cls.app, tls_server_context(cert, key))
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()
        cls.temp.cleanup()

    def raw(self, method, path, body=None, headers=None):
        with closing(http.client.HTTPSConnection('127.0.0.1', self.server.server_port,
                                                 context=self.context, timeout=6)) as connection:
            connection.request(method, path, body, headers or {})
            self.assertEqual(connection.sock.version(), 'TLSv1.3')
            response = connection.getresponse()
            return response.status, response.headers, response.read()

    def request(self, path, data=None, session=None, status=200, cookies=None):
        headers = {}
        if session:
            headers['Authorization'] = f'Bearer {session["token"]}'
        if data is not None:
            headers['Content-Type'] = 'application/json'
        if cookies:
            headers['Cookie'] = '; '.join(f'{k}={v}' for k, v in cookies.items())
        code, _, body = self.raw('GET' if data is None else 'POST', path,
                                 None if data is None else json.dumps(data), headers)
        value = json.loads(body)
        self.assertEqual(code, status, value)
        return value

    @staticmethod
    def set_cookies(headers):
        jar = SimpleCookie()
        for line in headers.get_all('Set-Cookie') or []:
            self_check = line.lower()
            assert 'secure' in self_check and 'httponly' in self_check and 'samesite=strict' in self_check
            jar.load(line)
        return {name: morsel.value for name, morsel in jar.items()}

    def password_login(self, email, password=None, status=200):
        code, headers, body = self.raw('POST', '/sso/login', json.dumps(
            {'email': email, 'password': password or self.passwords[email]}),
            {'Content-Type': 'application/json'})
        self.assertEqual(code, status, body)
        return self.set_cookies(headers).get(SSO_COOKIE)

    def open_session(self, sso_token, workspace):
        # Act as the browser: send an ECDH share and derive the session secret locally.
        private = ec.generate_private_key(ec.SECP256R1())
        client = private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        session = self.request('/api/session', {'client_key': base64.b64encode(client).decode()},
                               cookies={SSO_COOKIE: sso_token})
        self.assertNotIn('key', session)
        self.assertEqual(session['workspace'], workspace)
        server = base64.b64decode(session['server_key'])
        shared = private.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), server))
        info = b'session:' + workspace.encode() + client + server
        secret = HKDF(algorithm=hashes.SHA256(), length=32, salt=SALT, info=info).derive(shared)
        return {**session, 'key': base64.b64encode(secret).decode(), 'sso': sso_token}

    def sign_in(self, workspace):
        if workspace == 'partner':
            return self.open_session(self.saml_login(PEOPLE['partner']), 'partner')
        return self.open_session(self.password_login(PEOPLE[workspace]), workspace)

    def saml_login(self, email, password=None, tamper=None):
        code, headers, _ = self.raw('GET', '/saml/login', headers={'Host': 'lab.test:55443'})
        self.assertEqual(code, 303)
        bound = self.set_cookies(headers)[SAML_COOKIE]
        location = headers['Location']
        self.assertTrue(location.startswith('/partner-idp/sso?SAMLRequest='))
        code, _, page = self.raw('GET', location)
        self.assertEqual(code, 200)
        self.assertIn(b'Corvane Logistics', page)
        saml_request = parse_qs(urlsplit(location).query)['SAMLRequest'][0]
        code, _, page = self.raw('POST', '/partner-idp/sso', urlencode({
            'SAMLRequest': saml_request, 'email': email, 'password': password or self.passwords[email]}),
            {'Content-Type': 'application/x-www-form-urlencoded'})
        if password:
            self.assertEqual(code, 401)
            return None
        self.assertEqual(code, 200)
        page = page.decode()
        self.assertIn('action="https://lab.test:55443/saml/acs"', page)
        response = unescape(re.search(r'name="SAMLResponse" value="([^"]+)"', page).group(1))
        if tamper:
            response = tamper(response)
        code, headers, body = self.raw('POST', '/saml/acs', urlencode({'SAMLResponse': response}), {
            'Content-Type': 'application/x-www-form-urlencoded', 'Cookie': f'{SAML_COOKIE}={bound}'})
        if tamper:
            self.assertEqual(code, 403)
            return body.decode()
        self.assertEqual(code, 303, body)
        self.assertEqual(headers['Location'], '/')
        return self.set_cookies(headers)[SSO_COOKIE]

    def channel(self, session, scope, level, data=None, status=200):
        key = base64.b64decode(session['key'])
        box = None
        if data is not None:
            envelope = seal(key, f'http:write:{level}:{scope}', level, data)
            box = {'box': base64.b64encode(envelope).decode()}
        result = self.request(f'/api/data/{scope}', box, session, status)
        if status != 200:
            return result
        direction = 'read' if data is None else 'ack'
        return unseal(key, f'http:{direction}:{level}:{scope}', level, base64.b64decode(result['box']))

    def test_record_isolation_versioning_and_encrypted_persistence(self):
        it = self.sign_in('it')
        hr = self.sign_in('hr')
        marker = 'Private IT ticket with non-ASCII text é'
        record = {'id': str(uuid4()), 'version': 0, 'operation': str(uuid4()),
                  'title': marker, 'owner': 'Lab technician', 'category': 'Incident', 'status': 'Open'}
        saved = self.channel(it, 'work:it', 1, record)
        self.assertEqual(saved['updated_by'], PEOPLE['it'])
        self.assertEqual(self.channel(it, 'work:it', 1, record), saved)
        self.assertNotIn(marker, [row['title'] for row in self.channel(hr, 'work:hr', 1)])
        self.channel(hr, 'work:it', 1, status=404)
        update = {**record, 'version': 1, 'operation': str(uuid4()), 'status': 'Resolved'}
        self.assertEqual(self.channel(it, 'work:it', 1, update)['version'], 2)
        self.channel(it, 'work:it', 1, {**update, 'operation': str(uuid4())}, status=409)
        restarted = Enterprise(self.database, self.master)
        self.assertTrue(any(row['status'] == 'Resolved' and row['title'] == marker
                            for row in restarted.store.read('work:it', 1)))
        with closing(sqlite3.connect(self.database)) as db:
            boxes = db.execute('SELECT box FROM data').fetchall()
        self.assertTrue(all(marker.encode() not in box for box, in boxes))
        self.assertNotIn(marker.encode(), self.database.read_bytes())
        with self.assertRaises(ValueError):
            Enterprise(self.database, secrets.token_bytes(32))

    def test_routes_apply_all_tiers_and_scope_partner_delivery(self):
        self.assertEqual(KEY_BYTES, {1: 16, 2: 32, 3: 32})
        it, hr, sales, partner = (self.sign_in(workspace)
                                  for workspace in ('it', 'hr', 'sales', 'partner'))
        cases = [('chat:it', 1, it), ('chat:hr:it', 2, hr), ('chat:it:partner', 3, partner)]
        for scope, level, receiver in cases:
            with self.subTest(level=level):
                message = {'id': str(uuid4()), 'message': f'Tier {level} check'}
                self.channel(it, scope, level, message, status=422 if level == 3 else 200)
                sent = self.channel(it, scope, level, {**message, 'confirmed': True})
                self.assertEqual(sent['author'], PEOPLE['it'])
                self.assertIn(sent, self.channel(receiver, scope, level))
                self.assertEqual(self.channel(receiver, scope, level).count(sent), 1)
        self.channel(sales, 'chat:hr:it', 2, status=404)
        self.channel(partner, 'chat:it', 1, status=404)
        self.channel(hr, 'chat:it:partner', 3, status=404)

    def test_key_exchange_rejects_bad_shares_and_never_sends_the_secret(self):
        sso = self.password_login(PEOPLE['it'])
        self.request('/api/session', {}, status=400, cookies={SSO_COOKIE: sso})
        bad_point = base64.b64encode(b'\x04' + bytes(64)).decode()
        self.request('/api/session', {'client_key': bad_point}, status=400, cookies={SSO_COOKIE: sso})
        session = self.open_session(sso, 'it')
        secret = self.app.sessions[session['token']].secret
        self.assertEqual(base64.b64decode(session['key']), secret)
        self.assertNotIn(base64.b64encode(secret).decode(),
                         json.dumps({k: v for k, v in session.items() if k != 'key'}))
        other = self.open_session(sso, 'it')  # Single sign-on: a second tab needs no password.
        self.assertNotEqual(self.app.sessions[other['token']].secret, secret)

    def test_sso_credentials_and_logout(self):
        self.password_login(PEOPLE['hr'], 'wrong-password', status=401)
        self.password_login(PEOPLE['partner'], self.passwords[PEOPLE['partner']], status=403)
        self.password_login('nobody@meridian-dynamics.example', 'x', status=401)
        self.request('/api/session', {'client_key': 'AA=='}, status=401)
        self.request('/api/data/work:hr', status=401)
        hr = self.sign_in('hr')
        self.assertEqual(hr['user']['email'], PEOPLE['hr'])
        self.assertEqual(hr['user']['initials'], 'DO')
        self.assertEqual(len(hr['people']), len(WORKERS))
        code, headers, _ = self.raw('POST', '/sso/logout', '{}', {
            'Content-Type': 'application/json', 'Authorization': f'Bearer {hr["token"]}',
            'Cookie': f'{SSO_COOKIE}={hr["sso"]}'})
        self.assertEqual(code, 200)
        self.assertIn('Max-Age=0', headers['Set-Cookie'])
        self.channel(hr, 'work:hr', 1, status=401)
        self.request('/api/session', {'client_key': 'AA=='}, status=401, cookies={SSO_COOKIE: hr['sso']})

    def test_lockout_after_repeated_failures(self):
        email = 'mei.chen@meridian-dynamics.example'
        for _ in range(5):
            self.password_login(email, 'guess', status=401)
        self.password_login(email, status=429)

    def test_partner_saml_federation(self):
        partner = self.sign_in('partner')
        self.assertEqual(partner['method'], 'saml')
        self.assertEqual(partner['user']['organization'], 'Corvane Logistics')
        self.assertIsNone(self.saml_login(PEOPLE['partner'], password='wrong'))
        # The IdP knows only its own workers.
        self.assertIsNone(self.saml_login(PEOPLE['it'], password=self.passwords[PEOPLE['it']]))

        other = 'lea.fischer@corvane-logistics.example'

        def swap_subject(response):
            xml = base64.b64decode(response).replace(PEOPLE['partner'].encode(), other.encode())
            return base64.b64encode(xml).decode()

        def wrap_assertion(response):
            xml = base64.b64decode(response).decode()
            assertion = re.search(r'<saml:Assertion.*</saml:Assertion>', xml, re.S).group(0)
            forged = assertion.replace(PEOPLE['partner'], other)
            forged = re.sub(r'<ds:Signature>.*</ds:Signature>', '', forged, flags=re.S)
            forged = re.sub(r'ID="[^"]+"', 'ID="_forged"', forged, count=1)
            return base64.b64encode(xml.replace('</samlp:Response>', forged + '</samlp:Response>').encode()).decode()

        def unsign(response):
            xml = base64.b64decode(response).decode()
            return base64.b64encode(re.sub(r'<ds:Signature>.*</ds:Signature>', '', xml, flags=re.S).encode()).decode()

        self.assertIn('modified after it was signed', self.saml_login(PEOPLE['partner'], tamper=swap_subject))
        self.assertIn('exactly one assertion', self.saml_login(PEOPLE['partner'], tamper=wrap_assertion))
        self.assertIn('exactly one enveloped signature', self.saml_login(PEOPLE['partner'], tamper=unsign))

        # A response is bound to the browser that started the sign-in and cannot be replayed.
        code, headers, _ = self.raw('GET', '/saml/login', headers={'Host': 'lab.test:55443'})
        location = headers['Location']
        saml_request = parse_qs(urlsplit(location).query)['SAMLRequest'][0]
        _, _, page = self.raw('POST', '/partner-idp/sso', urlencode({
            'SAMLRequest': saml_request, 'email': other, 'password': self.passwords[other]}),
            {'Content-Type': 'application/x-www-form-urlencoded'})
        response = unescape(re.search(r'name="SAMLResponse" value="([^"]+)"', page.decode()).group(1))
        form = {'Content-Type': 'application/x-www-form-urlencoded'}
        self.assertEqual(self.raw('POST', '/saml/acs', urlencode({'SAMLResponse': response}), form)[0], 403)
        bound = self.set_cookies(headers)[SAML_COOKIE]
        accepted = self.raw('POST', '/saml/acs', urlencode({'SAMLResponse': response}),
                            {**form, 'Cookie': f'{SAML_COOKIE}={bound}'})
        self.assertEqual(accepted[0], 303)  # The first attempt without the cookie consumed nothing.
        replay = self.raw('POST', '/saml/acs', urlencode({'SAMLResponse': response}),
                          {**form, 'Cookie': f'{SAML_COOKIE}={bound}'})
        self.assertEqual(replay[0], 403)

    def test_fictive_history_is_seeded_once(self):
        it = self.sign_in('it')
        tickets = self.channel(it, 'work:it', 1)
        self.assertGreaterEqual(len(tickets), 10)
        self.assertTrue(all(row['updated_by'] in BY_EMAIL for row in tickets if 'updated_by' in row))
        chat = self.channel(it, 'chat:it:partner', 3)
        self.assertTrue(any(BY_EMAIL[m['author']].workspace == 'partner' for m in chat if 'author' in m))
        self.assertEqual([m['created'] for m in chat], sorted(m['created'] for m in chat))
        before = len(self.app.store.read('work:hr', 1))
        Enterprise(self.database, self.master)
        self.assertEqual(len(self.app.store.read('work:hr', 1)), before)

    def test_static_assets_and_directory(self):
        for path in ('/', '/app.js', '/ui.js', '/autopost.js', '/idp.css', '/enterprise.css'):
            with self.subTest(path=path):
                self.assertEqual(self.raw('GET', path)[0], 200)
        accounts = self.request('/sso/accounts')
        self.assertTrue(accounts['people'])
        self.assertTrue(all(person['workspace'] != 'partner' for person in accounts['people']))
        self.assertNotIn('password', json.dumps(accounts))
