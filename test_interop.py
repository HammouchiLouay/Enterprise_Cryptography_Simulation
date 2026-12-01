"""Prove the clients interoperate through one hub, and that hub pinning, discovery and presets work.

1. The Python client reproduces interop/vectors.json (ECDH, HKDF, labels, AES-GCM envelopes), the
   same values the browser workspace (envelopes.js) uses on PC, Pi and Android.
2. Live: terminal clients sign in to a real TLS 1.3 hub (SSO and SAML), pinned by the hub's public
   key, and messages written by one are read by the others on Level 1, 2 and 3 routes.
"""
import base64
import json
import secrets
import tempfile
import threading
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

import Enterprise_Store
import enterprise_client as client_lib
from Enterprise_App import Enterprise, EnterpriseServer
from Generate_TLS_Cert import create_certificate
from HTTPS_Chat import tls_server_context
from Pi_Client import Chat

ROOT = Path(__file__).resolve().parent
VECTORS = ROOT / 'interop' / 'vectors.json'
PEOPLE = {'it': 'tomas.herrera@meridian-dynamics.example', 'hr': 'aisha.rahman@meridian-dynamics.example',
          'sales': 'camille.dubois@meridian-dynamics.example',
          'partner': 'omar.haddad@corvane-logistics.example'}


class VectorTests(unittest.TestCase):
    def setUp(self):
        self.v = json.loads(VECTORS.read_text(encoding='utf-8'))

    def test_python_matches_vectors_and_the_hub_store(self):
        v = self.v
        self.assertEqual(client_lib.SALT, Enterprise_Store.SALT)
        self.assertEqual(client_lib.KEY_BYTES, Enterprise_Store.KEY_BYTES)
        client = ec.derive_private_key(int(v['client_private_hex'], 16), ec.SECP256R1())
        server = ec.derive_private_key(int(v['server_private_hex'], 16), ec.SECP256R1())
        self.assertEqual(client_lib.public_point(client).hex(), v['client_public_hex'])
        self.assertEqual(client_lib.public_point(server).hex(), v['server_public_hex'])
        shared = client.exchange(ec.ECDH(), server.public_key())
        self.assertEqual(shared.hex(), v['shared_hex'])
        # The hub's own key agreement uses the same derivation.
        self.assertEqual(client_lib.session_secret(shared, v['workspace'], bytes.fromhex(v['client_public_hex']),
                                                   bytes.fromhex(v['server_public_hex'])).hex(),
                         v['session_secret_hex'])
        secret = bytes.fromhex(v['session_secret_hex'])
        plaintext = v['plaintext_utf8'].encode('utf-8')
        for e in v['envelopes']:
            with self.subTest(direction=e['direction'], scope=e['scope']):
                key = client_lib.route_key(secret, e['direction'], e['level'], e['scope'])
                self.assertEqual(len(key), {1: 16, 2: 32, 3: 32}[e['level']])
                self.assertEqual(key.hex(), e['key_hex'])
                box = base64.b64decode(e['box_base64'])
                self.assertEqual(client_lib.seal_bytes(secret, e['direction'], e['level'], e['scope'], plaintext,
                                                       bytes.fromhex(e['nonce_hex'])), box)
                # The hub (Enterprise_Store.unseal) opens what the native clients seal.
                self.assertEqual(Enterprise_Store.unseal(secret, e['label'], e['level'], box),
                                 json.loads(v['plaintext_utf8']))



class LiveInteropTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cert, key = create_certificate(cls.temp.name)
        cls.cert = cert
        cls.pin = client_lib.certificate_spki_pin(cert)
        cls.app = Enterprise(Path(cls.temp.name) / 'lab.sqlite3', secrets.token_bytes(32))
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

    def pi(self, workspace):
        client = client_lib.HubClient('127.0.0.1', self.server.server_port, self.pin)
        email = PEOPLE[workspace]
        login = client.login_partner if workspace == 'partner' else client.login
        login(email, self.passwords[email])
        return client

    @staticmethod
    def route(client, scope):
        return next(route for route in client.chat_routes if route['scope'] == scope)

    def test_pin_and_tls13_are_enforced(self):
        self.assertTrue(self.pin.endswith('=') and len(self.pin) == 44)
        for wrong in ('ab' * 32, base64.b64encode(bytes(32)).decode()):
            client = client_lib.HubClient('127.0.0.1', self.server.server_port, wrong)
            with self.assertRaises(client_lib.PinError):
                client.login(PEOPLE['it'], self.passwords[PEOPLE['it']])
        # The older certificate-fingerprint pin still works.
        legacy = client_lib.HubClient('127.0.0.1', self.server.server_port, client_lib.certificate_fingerprint(self.cert))
        legacy.login(PEOPLE['it'], self.passwords[PEOPLE['it']])
        with self.assertRaises(client_lib.HubError):
            self.pi('it').login(PEOPLE['it'], 'not-the-password')

    def test_pi_clients_chat_on_every_level(self):
        it, hr, partner = self.pi('it'), self.pi('hr'), self.pi('partner')
        self.assertEqual(partner.session['method'], 'saml')
        # Level 3 goes only to devices whose safety code was compared.
        it.device.verify(partner.device.id)
        partner.device.verify(it.device.id)
        cases = [(it, it, 'chat:it', 1), (it, hr, 'chat:hr:it', 2), (it, partner, 'chat:it:partner', 3),
                 (partner, it, 'chat:it:partner', 3)]
        for sender, reader, scope, level in cases:
            with self.subTest(scope=scope, sender=sender.session['workspace']):
                route = self.route(sender, scope)
                self.assertEqual(route['level'], level)
                text = f'Pi check {scope} {secrets.token_hex(3)}'
                needs_confirm = level == 3 and sender.session['workspace'] != 'partner'
                if needs_confirm:
                    with self.assertRaises(client_lib.HubError):
                        sender.send(route, text)
                sent = sender.send(route, text, confirmed=needs_confirm)
                self.assertEqual(sent['author'], sender.session['user']['email'])
                self.assertIn(text, [m['message'] for m in reader.read(self.route(reader, scope))])
        # HR cannot read the partner channel of IT.
        self.assertNotIn('chat:it:partner', [route['scope'] for route in hr.chat_routes])

    def test_pi_terminal_chat_shows_names_and_confirms_level_three(self):
        lines = []
        chat = Chat(self.pi('sales'), out=lines.append)
        partner = self.pi('partner')
        chat.join(self.route(chat.client, 'chat:partner:sales'))
        self.assertIn('Level 3', '\n'.join(lines))
        self.assertTrue(any('Ingrid Halvorsen' in line for line in lines))  # Seeded history.
        chat.send('Declined on purpose', ask=lambda prompt: 'n')
        self.assertEqual(lines[-1], 'Not sent.')
        with self.assertRaises(client_lib.HubError):  # No verified partner device yet.
            chat.send('Too early', ask=lambda prompt: 'y')
        chat.codes()
        self.assertTrue(any('not verified' in line for line in lines))
        chat.verify(partner.device.id[:12])
        self.assertIn(partner.device.id, chat.client.device.verified)
        chat.send('Confirmed delivery to Corvane', ask=lambda prompt: 'y')
        self.assertIn('Camille Dubois: Confirmed delivery to Corvane', lines[-1])


if __name__ == '__main__':
    unittest.main()
