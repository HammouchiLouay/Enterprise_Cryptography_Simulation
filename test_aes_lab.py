import unittest
import secrets
from AES_Modes import (bytes_to_matrix, key_to_matrix, encrypt_block, decrypt_block,
                       encrypt_ecb, decrypt_ecb, encrypt_cbc, decrypt_cbc, random_key)

class TestAESLab(unittest.TestCase):
    def test_auto_rotation_and_fresh_keys(self):
        from Auto_Key_Rotation import AutoKeyManager, SECURE, ROTATE_DEMO
        secure = AutoKeyManager(SECURE, rotate_every=2, start_index=0)
        secure_keys = [secure.next_key() for _ in range(5)]
        self.assertEqual([bits for bits, _ in secure_keys], [256] * 5)
        self.assertEqual(len({key for _, key in secure_keys}), 5)
        manager = AutoKeyManager(ROTATE_DEMO, rotate_every=2, start_index=0)
        pairs = [manager.next_key() for _ in range(8)]
        self.assertEqual([bits for bits, _ in pairs], [128, 128, 192, 192, 256, 256, 128, 128])
        self.assertEqual(len({key for _, key in pairs}), 8)
        for bits, key in pairs:
            message = secrets.token_bytes(37)
            iv = secrets.token_bytes(16)
            self.assertEqual(len(key) * 8, bits)
            self.assertEqual(decrypt_cbc(encrypt_cbc(message, key, iv), key, iv), message)

    def test_nist_known_answers_all_key_sizes(self):
        # FIPS-197 Appendix C known-answer vectors (byte order is column-major).
        plaintext = bytes.fromhex('00112233445566778899aabbccddeeff')
        vectors = [
            ('000102030405060708090a0b0c0d0e0f',
             '69c4e0d86a7b0430d8cdb78070b4c55a'),
            ('000102030405060708090a0b0c0d0e0f1011121314151617',
             'dda97ca4864cdfe06eaf70a0ec0d7191'),
            ('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
             '8ea2b7ca516745bfeafc49904b496089'),
        ]
        for k, result in vectors:
            with self.subTest(bits=len(k)*4):
                key = bytes.fromhex(k)
                expected = bytes.fromhex(result)
                self.assertEqual(encrypt_block(plaintext, key_to_matrix(key)), expected)
                self.assertEqual(decrypt_block(expected, key_to_matrix(key)), plaintext)

    def test_round_trips_every_mode_and_size(self):
        for bits in (128, 192, 256):
            for size in (0, 1, 15, 16, 17, 31, 32, 64, 77):
                with self.subTest(bits=bits, size=size):
                    key, iv = random_key(bits), secrets.token_bytes(16)
                    message = secrets.token_bytes(size)
                    self.assertEqual(decrypt_ecb(encrypt_ecb(message, key), key), message)
                    self.assertEqual(decrypt_cbc(encrypt_cbc(message, key, iv), key, iv), message)

    def test_cbc_iv_changes_ciphertext(self):
        for bits in (128, 192, 256):
            key = random_key(bits)
            p = b'a fixed message'
            self.assertNotEqual(encrypt_cbc(p, key, b'\x00' * 16),
                                encrypt_cbc(p, key, b'\x01' * 16))

    def test_ecb_patterns(self):
        for bits in (128, 192, 256):
            key = random_key(bits)
            cipher = encrypt_ecb(b'ABCDEFGHIJKLMNOP' * 3, key)
            self.assertEqual(cipher[:16], cipher[16:32])
            self.assertEqual(cipher[:16], cipher[32:48])

    def test_invalid_keys(self):
        for key in (b'', b'x'*15, b'x'*17, b'x'*33):
            with self.assertRaises(ValueError):
                encrypt_ecb(b'hello', key)
        with self.assertRaises(ValueError):
            random_key(512)

    def test_rsa_wrap_all_aes_keys(self):
        from RSA_Key_Encryption import generate_rsa_keys, encrypt_aes_key, decrypt_aes_key
        private, public = generate_rsa_keys(2048)
        for bits in (128, 192, 256):
            with self.subTest(bits=bits):
                key = random_key(bits)
                wrapped1 = encrypt_aes_key(key, public)
                wrapped2 = encrypt_aes_key(key, public)
                self.assertNotEqual(wrapped1, wrapped2)
                self.assertEqual(decrypt_aes_key(wrapped1, private), key)
                wrong_private, _ = generate_rsa_keys(2048)
                with self.assertRaises(ValueError):
                    decrypt_aes_key(wrapped1, wrong_private)

    def test_bit_injection_changes_exactly_one_bit_and_mac_rejects(self):
        from Attack_Demo import cbc_single_bit_injection, authenticated_defense
        for bits in (128, 192, 256):
            with self.subTest(bits=bits):
                key = random_key(bits)
                iv, ciphertext, edited_iv, old, new = cbc_single_bit_injection(key, 5, 0)
                self.assertEqual(sum((a ^ b).bit_count() for a,b in zip(old,new)), 1)
                self.assertEqual(old[5] ^ new[5], 1)
                self.assertEqual(authenticated_defense(key, iv, ciphertext, edited_iv), (True,False))

if __name__ == '__main__':
    unittest.main()
