"""Exercise the enterprise simulator through authenticated HTTPS requests."""
import base64
import http.client
import json
import secrets
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from uuid import uuid4

from Enterprise_App import Enterprise, EnterpriseServer
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from Enterprise_Store import KEY_BYTES, SALT, unseal, seal
from Generate_TLS_Cert import create_certificate
from HTTPS_Chat import tls_client_context, tls_server_context


class EnterpriseIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cert, key = create_certificate(cls.temp.name, ip_addresses=['192.0.2.10'])
        cls.context = tls_client_context(cert)
        cls.database = Path(cls.temp.name) / 'lab.sqlite3'
        cls.master = secrets.token_bytes(32)
        cls.app = Enterprise(cls.database, cls.master)
        cls.server = EnterpriseServer(('127.0.0.1', 0), cls.app, tls_server_context(cert, key))
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()
        cls.temp.cleanup()

    def request(self, path, data=None, session=None, status=200):
        headers = {}
        if session:
            headers['Authorization'] = f'Bearer {session["token"]}'
        if data is not None:
            headers['Content-Type'] = 'application/json'
        with closing(http.client.HTTPSConnection('127.0.0.1', self.server.server_port,
                                                 context=self.context, timeout=4)) as connection:
            connection.request('GET' if data is None else 'POST', path,
                               None if data is None else json.dumps(data), headers)
            self.assertEqual(connection.sock.version(), 'TLSv1.3')
            response = connection.getresponse()
            value = json.loads(response.read())
            self.assertEqual(response.status, status, value)
            return value

    def sign_in(self, workspace):
        # Act as the browser: send an ECDH share and derive the session secret locally.
        private = ec.generate_private_key(ec.SECP256R1())
        client = private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        session = self.request('/api/session', {'workspace': workspace, 'code': self.app.codes[workspace],
                                                'client_key': base64.b64encode(client).decode()})
        self.assertNotIn('key', session)
        server = base64.b64decode(session['server_key'])
        shared = private.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), server))
        info = b'session:' + workspace.encode() + client + server
        secret = HKDF(algorithm=hashes.SHA256(), length=32, salt=SALT, info=info).derive(shared)
        return {**session, 'key': base64.b64encode(secret).decode()}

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
                self.assertIn(sent, self.channel(receiver, scope, level))
                self.assertEqual(self.channel(receiver, scope, level).count(sent), 1)
        self.channel(sales, 'chat:hr:it', 2, status=404)
        self.channel(partner, 'chat:it', 1, status=404)
        self.channel(hr, 'chat:it:partner', 3, status=404)

    def test_key_exchange_rejects_bad_shares_and_never_sends_the_secret(self):
        code = self.app.codes['it']
        self.request('/api/session', {'workspace': 'it', 'code': code}, status=400)
        bad_point = base64.b64encode(b'\x04' + bytes(64)).decode()
        self.request('/api/session', {'workspace': 'it', 'code': code, 'client_key': bad_point}, status=400)
        session = self.sign_in('it')
        token = session['token']
        secret = self.app.sessions[token].secret
        self.assertEqual(base64.b64decode(session['key']), secret)
        self.assertNotIn(base64.b64encode(secret).decode(), json.dumps({k: v for k, v in session.items() if k != 'key'}))
        other = self.sign_in('it')
        self.assertNotEqual(self.app.sessions[other['token']].secret, secret)

    def test_workspace_credentials_and_logout(self):
        self.request('/api/session', {'workspace': 'hr', 'code': self.app.codes['it']}, status=401)
        self.request('/api/data/work:hr', status=401)
        hr = self.sign_in('hr')
        self.request('/api/logout', {}, hr)
        self.channel(hr, 'work:hr', 1, status=401)
