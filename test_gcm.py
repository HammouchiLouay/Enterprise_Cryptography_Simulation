"""NIST AES-GCM known-answer vectors plus network packet integration tests."""
import unittest
from AES_GCM import gcm_encrypt, gcm_decrypt
from Chat_App import make_chat_packet, decode_chat_packet, b64, unb64
from RSA_Key_Encryption import generate_rsa_keys

class TestGCM(unittest.TestCase):
    def test_nist_empty_plaintext(self):
        key = bytes(16)
        nonce = bytes(12)
        ct, tag = gcm_encrypt(b'', key, nonce)
        self.assertEqual(ct, b'')
        self.assertEqual(tag.hex(), '58e2fccefa7e3061367f1d57a4e7455a')
        self.assertEqual(gcm_decrypt(ct, key, nonce, tag), b'')

    def test_nist_one_block(self):
        key = bytes(16)
        nonce = bytes(12)
        ct, tag = gcm_encrypt(bytes(16), key, nonce)
        self.assertEqual(ct.hex(), '0388dace60b6a392f328c2b971b2fe78')
        self.assertEqual(tag.hex(), 'ab6e47d42cec13bdf53a67b21257bddf')

    def test_nist_aad_multiblock(self):
        key = bytes.fromhex('feffe9928665731c6d6a8f9467308308')
        nonce = bytes.fromhex('cafebabefacedbaddecaf888')
        aad = bytes.fromhex('feedfacedeadbeeffeedfacedeadbeefabaddad2')
        plain = bytes.fromhex('d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39')
        expected_ct = '42831ec2217774244b7221b784d0d49c' + 'e3aa212f2c02a4e035c17e2329aca12e' + '21d514b25466931c7d8f6a5aac84aa05' + '1ba30b396a0aac973d58e091'
        expected_tag = '5bc94fbc3221a5db94fae95ae7121a47'
        ct, tag = gcm_encrypt(plain, key, nonce, aad)
        self.assertEqual(ct.hex(), expected_ct)
        self.assertEqual(tag.hex(), expected_tag)
        self.assertEqual(gcm_decrypt(ct, key, nonce, tag, aad), plain)

    @classmethod
    def setUpClass(cls):
        cls.private, cls.public = generate_rsa_keys(2048)

    def test_chat_roundtrips_all_keys(self):
        for bits in (128, 192, 256):
            with self.subTest(bits=bits):
                packet = make_chat_packet('Hello Wireshark GCM 🔒', 'GCM', bits, self.public, 1)
                self.assertEqual(decode_chat_packet(packet, self.private, 1), 'Hello Wireshark GCM 🔒')
                self.assertEqual(len(unb64(packet['nonce'])), 12)
                self.assertEqual(len(unb64(packet['tag'])), 16)
                self.assertEqual(len(unb64(packet['data'])), len('Hello Wireshark GCM 🔒'.encode()))

    def test_tampered_ciphertext_rejected(self):
        packet = make_chat_packet('Hello', 'GCM', 256, self.public, 1, inject=True)
        with self.assertRaisesRegex(ValueError, 'GCM authentication FAILED'):
            decode_chat_packet(packet, self.private, 1)

    def test_tampered_nonce_rejected(self):
        packet = make_chat_packet('Hello', 'GCM', 256, self.public, 1)
        changed = bytearray(unb64(packet['nonce']))
        changed[0] ^= 1
        packet['nonce'] = b64(changed)
        with self.assertRaisesRegex(ValueError, 'GCM authentication FAILED'):
            decode_chat_packet(packet, self.private, 1)

    def test_tampered_tag_rejected(self):
        packet = make_chat_packet('Hello', 'GCM', 256, self.public, 1)
        changed = bytearray(unb64(packet['tag']))
        changed[0] ^= 1
        packet['tag'] = b64(changed)
        with self.assertRaisesRegex(ValueError, 'GCM authentication FAILED'):
            decode_chat_packet(packet, self.private, 1)

    def test_changed_mode_rejected(self):
        packet = make_chat_packet('Hello', 'GCM', 256, self.public, 1)
        packet['mode'] = 'CBC'
        with self.assertRaises((ValueError, KeyError)):
            decode_chat_packet(packet, self.private, 1)

if __name__ == '__main__':
    unittest.main()
