"""Run: python -m unittest -v test_aes_lab.py test_cmac_rsa.py"""
import secrets
import unittest
from AES_CMAC import aes_cmac, verify_cmac
from AES_Modes import random_key
from Hybrid_Authenticated import encrypt_authenticated, decrypt_authenticated
from RSA_Key_Encryption import (generate_rsa_keys, encrypt_aes_key,
                                decrypt_aes_key, encrypt_session_keys,
                                decrypt_session_keys, rsa_oaep_encrypt, rsa_oaep_decrypt)


class TestCMACRSA(unittest.TestCase):
    def test_nist_sp800_38b_cmac_vectors(self):
        # Official NIST AES-CMAC examples: empty message and 16-byte message.
        vectors = [
            ('2b7e151628aed2a6abf7158809cf4f3c',
             'bb1d6929e95937287fa37d129b756746',
             '070a16b46b4d4144f79bdd9dd04a287c'),
            ('8e73b0f7da0e6452c810f32b809079e5'
             '62f8ead2522c6b7b',
             'd17ddf46adaacde531cac483de7a9367',
             '9e99a7bf31e710900662f65e617c5184'),
            ('603deb1015ca71be2b73aef0857d7781'
             '1f352c073b6108d72d9810a30914dff4',
             '028962f61b7bf89efc6b551f4667d983',
             '28a7023f452e8f82bd4bf28d8c37c35c'),
        ]
        sample = bytes.fromhex('6bc1bee22e409f96e93d7e117393172a')
        for key_hex, empty_tag, block_tag in vectors:
            with self.subTest(bits=len(key_hex) * 4):
                key = bytes.fromhex(key_hex)
                self.assertEqual(aes_cmac(b'', key).hex(), empty_tag)
                self.assertEqual(aes_cmac(sample, key).hex(), block_tag)
                self.assertFalse(verify_cmac(sample + b'!', key, bytes.fromhex(block_tag)))

    def test_authenticated_encryption_rejects_bit_flips(self):
        for bits in (128, 192, 256):
            key, mac_key = random_key(bits), random_key(256)
            iv, cipher, tag = encrypt_authenticated(b'Hello, authenticated CBC', key, mac_key)
            self.assertEqual(decrypt_authenticated(iv, cipher, tag, key, mac_key), b'Hello, authenticated CBC')
            changed_iv = bytearray(iv)
            changed_iv[2] ^= 0x01
            with self.assertRaises(ValueError):
                decrypt_authenticated(bytes(changed_iv), cipher, tag, key, mac_key)
            changed_cipher = bytearray(cipher)
            changed_cipher[0] ^= 0x01
            with self.assertRaises(ValueError):
                decrypt_authenticated(iv, bytes(changed_cipher), tag, key, mac_key)

    def test_rsa_oaep_and_key_bundle(self):
        private, public = generate_rsa_keys(2048)
        for bits in (128, 192, 256):
            key = random_key(bits)
            mac_key = random_key(256)
            wrapped = encrypt_aes_key(key, public)
            self.assertEqual(decrypt_aes_key(wrapped, private), key)
            self.assertNotEqual(wrapped, encrypt_aes_key(key, public))
            wrapped_pair = encrypt_session_keys(key, mac_key, public)
            self.assertEqual(decrypt_session_keys(wrapped_pair, private), (key, mac_key))
            altered = bytearray(wrapped_pair)
            altered[-1] ^= 1
            with self.assertRaises(ValueError):
                rsa_oaep_decrypt(bytes(altered), private)

if __name__ == '__main__':
    unittest.main()
