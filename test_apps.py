"""The cross-platform app layer: presentation presets, a hub key that survives renewal, and discovery."""
import json
import secrets
import ssl
import tempfile
import threading
import unittest
from html import unescape
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
import http.client

import enterprise_client as client_lib
from Enterprise_App import Enterprise, EnterpriseServer
from Generate_TLS_Cert import create_certificate
from HTTPS_Chat import tls_server_context
from Hub_Setup import prepare


class Hub:
    def __init__(self, presets):
        self.temp = tempfile.TemporaryDirectory()
        cert, key = create_certificate(self.temp.name)
        self.app = Enterprise(Path(self.temp.name) / 'lab.sqlite3', secrets.token_bytes(32), presets=presets)
        self.server = EnterpriseServer(('127.0.0.1', 0), self.app, tls_server_context(cert, key))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def get(self, path):
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        connection = http.client.HTTPSConnection('127.0.0.1', self.server.server_port, context=context)
        connection.request('GET', path, headers={'Host': 'lab.test:55443'})
        response = connection.getresponse()
        result = response.status, dict(response.getheaders()), response.read().decode()
        connection.close()
        return result

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temp.cleanup()


class PresetTests(unittest.TestCase):
    def test_presets_are_off_unless_the_hub_enables_them(self):
        hub = Hub(presets=False)
        try:
            status, _, body = hub.get('/sso/accounts')
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)['presets'], [])
            for _, password in hub.app.accounts():
                self.assertNotIn(password, body)
        finally:
            hub.close()

    def test_presets_sign_in_meridian_staff_and_corvane_staff_through_saml(self):
        hub = Hub(presets=True)
        try:
            presets = json.loads(hub.get('/sso/accounts')[2])['presets']
            self.assertEqual({item['workspace'] for item in presets}, {'it', 'hr', 'sales', 'partner'})
            passwords = dict(((worker.email, password) for worker, password in hub.app.accounts()))
            self.assertTrue(all(item['password'] == passwords[item['email']] for item in presets))

            client = client_lib.HubClient('127.0.0.1', hub.server.server_port,
                                          client_lib.certificate_fingerprint(Path(hub.temp.name) / 'server.crt'))
            hr = next(item for item in presets if item['workspace'] == 'hr')
            self.assertEqual(client.login(hr['email'], hr['password'])['workspace'], 'hr')

            # A Corvane preset goes through the real SAML round trip; the hint only pre-fills the IdP form.
            partner = next(item for item in presets if item['federated'])
            status, headers, _ = hub.get(f'/saml/login?hint={partner["email"]}')
            self.assertIn(status, (302, 303))
            location = headers['Location']
            self.assertEqual(parse_qs(urlsplit(location).query)['login_hint'], [partner['email']])
            page = unescape(hub.get(location)[2])
            self.assertIn(f'data-autofill="{partner["password"]}"', page)
            self.assertIn(f'value="{partner["email"]}"', page)
            # An unknown hint is ignored rather than reflected.
            status, headers, _ = hub.get('/saml/login?hint=mallory@evil.example')
            self.assertNotIn('login_hint', headers['Location'])
        finally:
            hub.close()


class HubKeyTests(unittest.TestCase):
    def test_reissued_certificate_keeps_the_pinned_key(self):
        with tempfile.TemporaryDirectory() as folder:
            cert, _ = prepare(folder, ['192.0.2.10'], ['meridian-hub.local'])
            pin = client_lib.certificate_spki_pin(cert)
            fingerprint = client_lib.certificate_fingerprint(cert)
            cert, _ = prepare(folder, ['192.0.2.99'], ['meridian-hub.local'])  # New LAN address.
            self.assertNotEqual(client_lib.certificate_fingerprint(cert), fingerprint)
            self.assertEqual(client_lib.certificate_spki_pin(cert), pin)


class DiscoveryTests(unittest.TestCase):
    def test_hub_announces_itself_with_its_key_pin(self):
        try:
            from Hub_Discovery import Advertiser, discover
            advertiser = Advertiser(55999, 'A' * 43 + '=', addresses=['127.0.0.1'], instance='Test hub')
        except (ImportError, OSError) as exc:
            self.skipTest(f'multicast unavailable: {exc}')
        try:
            hubs = [hub for hub in discover(4.0) if hub['port'] == 55999]
        finally:
            advertiser.close()
        if not hubs:
            self.skipTest('multicast loopback is blocked on this machine')
        self.assertEqual((hubs[0]['pin'], hubs[0]['host']), ('A' * 43 + '=', 'meridian-hub.local'))


if __name__ == '__main__':
    unittest.main()
