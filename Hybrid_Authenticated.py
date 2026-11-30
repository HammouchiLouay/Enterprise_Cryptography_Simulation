"""Encrypt-then-CMAC message format using our own AES-CBC and AES-CMAC.

For teaching: separate encryption and CMAC keys; authenticate mode,
AES key-size identifier, IV, and ciphertext before CBC decryption.
"""
import secrets
from AES_Modes import encrypt_cbc, decrypt_cbc
from AES_CMAC import aes_cmac, verify_cmac

DOMAIN = b'AES-CBC-CMAC-demo-v1'


# STEP 1: Generate a fresh IV and CBC-encrypt the message.
def encrypt_authenticated(plaintext, aes_key, cmac_key):
    iv = secrets.token_bytes(16)
    ciphertext = encrypt_cbc(plaintext, aes_key, iv)
    protected_bytes = DOMAIN + bytes([len(aes_key)]) + iv + ciphertext
    tag = aes_cmac(protected_bytes, cmac_key)
    return iv, ciphertext, tag


# STEP 2: Verify the tag BEFORE touching CBC decryption.
def decrypt_authenticated(iv, ciphertext, tag, aes_key, cmac_key):
    if len(iv) != 16 or not ciphertext or len(ciphertext) % 16:
        raise ValueError('Invalid authenticated message format.')
    protected_bytes = DOMAIN + bytes([len(aes_key)]) + iv + ciphertext
    if not verify_cmac(protected_bytes, cmac_key, tag):
        raise ValueError('Authentication failed: message was modified or keys are wrong.')
    return decrypt_cbc(ciphertext, aes_key, iv)
