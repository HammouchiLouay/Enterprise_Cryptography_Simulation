import unittest
from Chat_App import make_chat_packet, decode_chat_packet, unb64, b64
from RSA_Key_Encryption import generate_rsa_keys

class TestChat(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.private, cls.public = generate_rsa_keys(2048)

    def test_modes_all_keys(self):
        for mode in ('PLAIN', 'ECB', 'CBC', 'CBC_CMAC'):
            for bits in (128, 192, 256):
                with self.subTest(mode=mode, bits=bits):
                    pkt = make_chat_packet('Hello 123', mode, bits, self.public, 1)
                    self.assertEqual('Hello 123', decode_chat_packet(pkt, self.private, 1))

    def test_flip_cmac_rejected(self):
        pkt = make_chat_packet('Hello', 'CBC_CMAC', 256, self.public, 1, inject=True)
        with self.assertRaisesRegex(ValueError, 'CMAC authentication FAILED'):
            decode_chat_packet(pkt, self.private, 1)

    def test_flip_cbc_changes_plaintext(self):
        pkt = make_chat_packet('Hello', 'CBC', 256, self.public, 1, inject=True)
        self.assertEqual('Iello', decode_chat_packet(pkt, self.private, 1))

    def test_plain_is_not_encrypted(self):
        pkt = make_chat_packet('visible text', 'PLAIN', 256, self.public, 1)
        self.assertEqual(b'visible text', unb64(pkt['data']))

if __name__ == '__main__':
    unittest.main()
