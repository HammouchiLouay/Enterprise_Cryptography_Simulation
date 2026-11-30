"""HTTPS/TLS 1.3 integration tests with generated, verified localhost certificate."""
import ssl
import tempfile
import threading
import unittest

from Generate_TLS_Cert import create_certificate
from HTTPS_Chat import ChatStore, ChatHTTPServer, HTTPSClient, tls_client_context, tls_server_context
from Chat_App import make_chat_packet, decode_chat_packet
from RSA_Key_Encryption import generate_rsa_keys


class HTTPSIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.cert, cls.key = create_certificate(cls.temp.name)
        cls.s_private, cls.s_public = generate_rsa_keys(2048)
        cls.c_private, cls.c_public = generate_rsa_keys(2048)
        cls.store = ChatStore(cls.s_public)
        cls.server = ChatHTTPServer(('127.0.0.1', 0), cls.store,
                                    tls_server_context(cls.cert, cls.key))
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.temp.cleanup()

    def test_tls13_certificate_verified_and_chat(self):
        context = tls_client_context(self.cert)
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_3)
        self.assertEqual(context.maximum_version, ssl.TLSVersion.TLSv1_3)
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        client = HTTPSClient('127.0.0.1', self.port, context)
        try:
            hello = client.request('GET', '/api/identity')
            self.assertEqual(int(hello['n']), self.s_public.n)
            self.assertEqual(client.conn.sock.version(), 'TLSv1.3')
            client.request('POST', '/api/identity', {'n': str(self.c_public.n),
                                                     'e': self.c_public.e})
            for index, mode in enumerate(('PLAIN', 'ECB', 'CBC', 'CBC_CMAC', 'GCM'), start=1):
                pkt = make_chat_packet('Hello over HTTPS', mode, 256, self.s_public, index)
                client.request('POST', '/api/messages', {'packet': pkt})
                self.assertEqual(decode_chat_packet(pkt, self.s_private, index),
                                 'Hello over HTTPS')
            tampered = make_chat_packet('Message', 'GCM', 256, self.s_public, 99, inject=True)
            with self.assertRaises(ValueError):
                decode_chat_packet(tampered, self.s_private, 99)
        finally:
            client.close()

    def test_tls12_is_rejected(self):
        ctx = ssl.create_default_context(cafile=str(self.cert))
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        client = HTTPSClient('127.0.0.1', self.port, ctx)
        try:
            with self.assertRaises((ssl.SSLError, ConnectionResetError, OSError)):
                client.request('GET', '/api/identity')
        finally:
            client.close()


if __name__ == '__main__':
    unittest.main()
