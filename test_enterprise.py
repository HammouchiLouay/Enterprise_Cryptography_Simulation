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

import enterprise_client as client_lib
from Enterprise_App import SAML_COOKIE, SSO_COOKIE, Enterprise, EnterpriseServer
from Enterprise_Identity import BY_EMAIL, WORKERS
import Enterprise_E2E as e2e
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
        cls.pin = client_lib.certificate_spki_pin(cert)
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

    def client(self, workspace, device=None):
        client = client_lib.HubClient('127.0.0.1', self.server.server_port, self.pin, device=device)
        email = PEOPLE[workspace]
        (client.login_partner if workspace == 'partner' else client.login)(email, self.passwords[email])
        return client

    @staticmethod
    def route(client, scope):
        return next(route for route in client.session['routes'] if route['scope'] == scope)

    def test_routes_apply_all_tiers_and_scope_partner_delivery(self):
        self.assertEqual(KEY_BYTES, {1: 16, 2: 32, 3: 32})
        it, hr, sales, partner = (self.client(workspace) for workspace in ('it', 'hr', 'sales', 'partner'))
        cases = [('chat:it', 1, it), ('chat:hr:it', 2, hr), ('chat:it:partner', 3, partner)]
        for scope, level, receiver in cases:
            with self.subTest(level=level):
                route = self.route(it, scope)
                self.assertEqual(route['level'], level)
                text = f'Tier {level} check {uuid4()}'
                if level == 3:
                    with self.assertRaises(client_lib.HubError):  # Partner device not verified yet.
                        it.send(route, text, confirmed=True)
                    it.device.verify(partner.device.id)
                    with self.assertRaises(client_lib.HubError):  # No egress confirmation.
                        it.send(route, text)
                sent = it.send(route, text, confirmed=True)
                self.assertEqual(sent['author'], PEOPLE['it'])
                # The message key size follows the level; the RSA-wrapped key decrypts to it.
                private = it.device.l3_private(sent['e2e']['epochs'][it.device.id]) if level == 3 else it.device.enc
                raw = private.decrypt(base64.b64decode(sent['e2e']['keys'][it.device.id]), e2e.OAEP)
                self.assertEqual(len(raw), KEY_BYTES[level])
                received = [m for m in receiver.read(self.route(receiver, scope)) if m['id'] == sent['id']]
                self.assertEqual([(m['message'], m['security']) for m in received], [(text, 'e2e')])
        for client, scope in ((sales, 'chat:hr:it'), (partner, 'chat:it'), (hr, 'chat:it:partner')):
            with self.assertRaises(client_lib.HubError):
                client.json('GET', f'/api/data/{scope}', token=client.session['token'])
            with self.assertRaises(client_lib.HubError):
                client.directory({'scope': scope})

    def test_hub_stores_only_sealed_messages_it_cannot_read(self):
        hr, it = self.client('hr'), self.client('it')
        route = self.route(hr, 'chat:hr:it')
        secret_text = f'Salary review for Kwame {uuid4()}'
        sent = hr.send(route, secret_text)
        stored = [row for row in self.app.read(next(r for r in __import__('Enterprise_App').routes_for('hr')
                                                     if r.scope == 'chat:hr:it')) if row['id'] == sent['id']]
        self.assertEqual(len(stored), 1)
        self.assertNotIn('message', stored[0])
        self.assertNotIn(secret_text, json.dumps(stored))
        self.assertNotIn(secret_text.encode(), self.database.read_bytes())
        # Plain text is refused: chat must be sealed on the device.
        with self.assertRaises(client_lib.HubError):
            hr._post(route, {'id': str(uuid4()), 'message': 'plain text'})
        # A forged signature or a message signed for another channel level is refused.
        item = str(uuid4())
        sealed = client_lib.seal_e2e(hr.device, 'chat:hr:it', 2, item, PEOPLE['hr'], 'x', hr.directory(route))
        for broken in ({**sealed, 'sig': sealed['sig'][:-8] + 'AAAAAAA='}, {**sealed, 'level': 1},
                       {**sealed, 'keys': {**sealed['keys'], 'f' * 32: next(iter(sealed['keys'].values()))}}):
            with self.assertRaises(client_lib.HubError):
                hr._post(route, {'id': item, 'e2e': broken})
        # Another worker cannot post with HR's device.
        with self.assertRaises(client_lib.HubError):
            it._post(self.route(it, 'chat:hr:it'), {'id': item, 'e2e': sealed})
        self.assertEqual(it.read(self.route(it, 'chat:hr:it'))[-1]['message'], secret_text)

    def test_a_new_device_receives_history_from_another_member_device(self):
        sales = self.client('sales')
        route = self.route(sales, 'chat:sales')
        text = f'Pipeline note {uuid4()}'
        sent = sales.send(route, text)
        laptop = client_lib.DeviceKeys.create()
        late = self.client('sales', device=laptop)
        mine = next(m for m in late.read(route, share=False) if m['id'] == sent['id'])
        self.assertEqual(mine['security'], 'locked')  # Sent before this device existed.
        sales.read(route)  # Unverified: the hub listing a device is not enough to get history.
        self.assertEqual(next(m for m in late.read(route) if m['id'] == sent['id'])['security'], 'locked')
        sales.device.verify(laptop.id)
        sales.read(route)  # A member device re-wraps the key for the verified new device.
        mine = next(m for m in late.read(route) if m['id'] == sent['id'])
        self.assertEqual((mine['security'], mine['message']), ('e2e', text))
        # Seeded history from before E2E is labelled as such.
        self.assertIn('legacy', {m['security'] for m in late.read(route)})

    def test_level_three_adds_forward_secrecy_verification_step_up_padding_and_expiry(self):
        from datetime import datetime, timedelta, timezone
        import Enterprise_App
        it, partner = self.client('it'), self.client('partner')
        route, partner_route = self.route(it, 'chat:it:partner'), self.route(partner, 'chat:it:partner')
        hub_route = next(r for r in Enterprise_App.routes_for('it') if r.scope == 'chat:it:partner')
        it.device.verify(partner.device.id)
        sent = it.send(route, 'Pallet manifest 7', confirmed=True)
        box = sent['e2e']
        # Wrapped only with short-lived keys, and padded so the length says little.
        self.assertEqual(set(box['keys']), {it.device.id, partner.device.id})
        self.assertEqual((len(base64.b64decode(box['ct'])) - 16) % e2e.L3_PAD, 0)
        received = next(m for m in partner.read(partner_route) if m['id'] == sent['id'])
        self.assertEqual((received['security'], received['message']), ('e2e', 'Pallet manifest 7'))
        self.assertFalse(received['verified_sender'])  # The partner has not compared codes yet.
        partner.device.verify(it.device.id)
        self.assertTrue(next(m for m in partner.read(partner_route) if m['id'] == sent['id'])['verified_sender'])

        # The hub refuses unpadded messages, long-term key wraps and history re-sharing on Level 3.
        directory = it.l3_recipients(it.directory(route))
        item = str(uuid4())
        original = e2e.padded_plaintext
        try:
            e2e.padded_plaintext = lambda text, level: json.dumps({'message': text}).encode()
            unpadded = client_lib.seal_e2e(it.device, route['scope'], 3, item, PEOPLE['it'], 'x', directory)
        finally:
            e2e.padded_plaintext = original
        sealed = client_lib.seal_e2e(it.device, route['scope'], 3, item, PEOPLE['it'], 'x', directory)
        for broken in (unpadded, {**sealed, 'epochs': {k: '0' * 32 for k in sealed['epochs']}},
                       {key: value for key, value in sealed.items() if key != 'epochs'}):
            with self.assertRaises(client_lib.HubError) as caught:
                it._post(route, {'id': item, 'e2e': broken, 'confirmed': True})
            self.assertEqual(caught.exception.status, 422)
        with self.assertRaises(client_lib.HubError):
            partner._post(partner_route, {'share': {sent['id']: {it.device.id: box['keys'][partner.device.id]}}})
        # A short-lived key must be signed by the device it claims; IT cannot register one for itself
        # with another device's identifier, nor sign one with the wrong key.
        forged = it.device.rotate_l3(force=True)
        it.json('POST', '/api/e2e/l3key', forged, token=it.session['token'])
        with self.assertRaises(client_lib.HubError):
            it.json('POST', '/api/e2e/l3key', {**forged, 'device': partner.device.id}, token=it.session['token'])
        with self.assertRaises(client_lib.HubError):
            it.json('POST', '/api/e2e/l3key', {**forged, 'expires': (datetime.now(timezone.utc)
                     + timedelta(days=3)).isoformat()}, token=it.session['token'])

        # Forward secrecy: once the partner device replaces its short-lived key, the old message is
        # unreadable even on that device, while new messages use the new key.
        partner.json('POST', '/api/e2e/l3key', partner.device.rotate_l3(force=True), token=partner.session['token'])
        old = next(m for m in partner.read(partner_route) if m['id'] == sent['id'])
        self.assertEqual((old['security'], old['message']), ('retired', None))
        fresh = it.send(route, 'Pallet manifest 8', confirmed=True)
        self.assertEqual(next(m for m in partner.read(partner_route) if m['id'] == fresh['id'])['message'],
                         'Pallet manifest 8')

        # Step-up: a Meridian sender whose password check is older than 10 minutes must re-enter it.
        session = self.app.sessions[it.session['token']]
        self.app.fresh[session] = float('-inf')  # Last password check long ago.
        with self.assertRaises(client_lib.HubError) as caught:
            it.send(route, 'Needs a fresh password', confirmed=True)
        self.assertEqual(caught.exception.status, 428)
        with self.assertRaises(client_lib.HubError):
            it.step_up('wrong-password')
        it.step_up(self.passwords[PEOPLE['it']])
        it.send(route, 'Needs a fresh password', confirmed=True)

        # Retention: end-to-end Level 3 messages older than 7 days are deleted by the hub.
        stale = str(uuid4())
        row = next(r for r in self.app.store.read(hub_route.scope, 3) if r['id'] == fresh['id'])
        created = (datetime.now(timezone.utc) - timedelta(days=e2e.L3_RETENTION_DAYS, hours=1)).isoformat()
        self.app.store.change(hub_route.scope, 3, stale, lambda previous: {**row, 'id': stale, 'created': created})
        self.assertNotIn(stale, [r['id'] for r in self.app.read(hub_route)])
        self.assertNotIn(stale, [r['id'] for r in self.app.store.read(hub_route.scope, 3)])
        self.assertIn('legacy', {m['security'] for m in partner.read(partner_route)})  # Seeds stay.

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
