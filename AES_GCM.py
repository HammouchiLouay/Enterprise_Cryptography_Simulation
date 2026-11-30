"""Educational AES-GCM authenticated encryption from scratch.

The AES block primitive comes from AES_Modes.py. This implements NIST
SP 800-38D GCM (96-bit nonce, 128-bit tag) in Python; it is NOT a production cryptographic implementation.
"""
import hmac
from AES_Modes import encrypt_block, key_to_matrix, xor_bytes

BLOCK = 16
FIELD_POLY = 0xE1000000000000000000000000000000
MASK128 = (1 << 128) - 1


def gf128_multiply(x, y):
    """GHASH multiply in GF(2^128), NIST SP 800-38D Algorithm 1."""
    z = 0
    v = y
    for bit in range(128):
        if (x >> (127 - bit)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ FIELD_POLY
        else:
            v >>= 1
    return z


def blocks_padded(data):
    """GHASH requires zero-padded 16-byte blocks (not PKCS#7)."""
    for offset in range(0, len(data), BLOCK):
        chunk = data[offset:offset + BLOCK]
        yield chunk.ljust(BLOCK, b'\x00')


def ghash(hash_subkey, aad, ciphertext):
    """Hash AAD and ciphertext, including their original bit lengths."""
    if len(aad) >= (1 << 61) or len(ciphertext) >= (1 << 61):
        raise ValueError('Data exceeds GHASH length encoding limit')
    h = int.from_bytes(hash_subkey, 'big')
    state = 0
    for block in blocks_padded(aad):
        state = gf128_multiply(state ^ int.from_bytes(block, 'big'), h)
    for block in blocks_padded(ciphertext):
        state = gf128_multiply(state ^ int.from_bytes(block, 'big'), h)
    lengths = (len(aad) * 8).to_bytes(8, 'big') + (len(ciphertext) * 8).to_bytes(8, 'big')
    state = gf128_multiply(state ^ int.from_bytes(lengths, 'big'), h)
    return state.to_bytes(16, 'big')


def increment_counter(counter):
    """Increment only the rightmost 32 bits of the GCM counter block."""
    left = counter[:12]
    right = (int.from_bytes(counter[12:], 'big') + 1) % (1 << 32)
    return left + right.to_bytes(4, 'big')


def gctr(data, key_matrix, initial_counter):
    """AES-CTR encryption/decryption; does not need PKCS#7 padding."""
    if len(data) > ((1 << 32) - 2) * 16:
        raise ValueError('GCM message too long')
    output = bytearray()
    counter = initial_counter
    for offset in range(0, len(data), BLOCK):
        keystream = encrypt_block(counter, key_matrix)
        chunk = data[offset:offset + BLOCK]
        output.extend(xor_bytes(chunk, keystream[:len(chunk)]))
        counter = increment_counter(counter)
    return bytes(output)


def gcm_encrypt(plaintext, aes_key, nonce, aad=b''):
    """Return (ciphertext, 16-byte tag); nonce must be unique per AES key."""
    if len(nonce) != 12:
        raise ValueError('GCM requires a 12-byte (96-bit) nonce')
    key_matrix = key_to_matrix(aes_key)
    hash_subkey = encrypt_block(b'\x00' * 16, key_matrix)
    j0 = nonce + b'\x00\x00\x00\x01'
    ciphertext = gctr(plaintext, key_matrix, increment_counter(j0))
    tag = xor_bytes(encrypt_block(j0, key_matrix), ghash(hash_subkey, aad, ciphertext))
    return ciphertext, tag


def gcm_decrypt(ciphertext, aes_key, nonce, tag, aad=b''):
    """Authenticate ciphertext and metadata BEFORE returning plaintext."""
    if len(nonce) != 12 or len(tag) != 16:
        raise ValueError('Invalid GCM nonce or authentication tag')
    key_matrix = key_to_matrix(aes_key)
    hash_subkey = encrypt_block(b'\x00' * 16, key_matrix)
    j0 = nonce + b'\x00\x00\x00\x01'
    calculated = xor_bytes(encrypt_block(j0, key_matrix), ghash(hash_subkey, aad, ciphertext))
    if not hmac.compare_digest(tag, calculated):
        raise ValueError('GCM authentication FAILED: modified packet rejected')
    return gctr(ciphertext, key_matrix, increment_counter(j0))

