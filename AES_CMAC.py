"""AES-CMAC (NIST SP 800-38B) implemented using our own AES block cipher.

CMAC authenticates bytes; it does NOT encrypt data.
Only Python standard-library helpers and our AES_Modes.py are used.
"""
import hmac
from AES_Modes import BLOCK_SIZE, encrypt_block, key_to_matrix, xor_bytes

# STEP 1: Double a 128-bit value in GF(2^128).
def double_block(block):
    if len(block) != 16:
        raise ValueError('CMAC subkeys must be 16 bytes.')
    value = int.from_bytes(block, 'big')
    carry = (value >> 127) & 1
    doubled = ((value << 1) & ((1 << 128) - 1))
    if carry:
        doubled ^= 0x87   # Reduction polynomial constant from SP 800-38B.
    return doubled.to_bytes(16, 'big')


# STEP 2: Generate two subkeys K1 and K2 from AES_K(0^128).
def generate_cmac_subkeys(aes_key):
    key_matrix = key_to_matrix(aes_key)
    L = encrypt_block(b'\x00' * BLOCK_SIZE, key_matrix)
    K1 = double_block(L)
    K2 = double_block(K1)
    return K1, K2


# STEP 3: For an incomplete final block, append 0x80 followed by zeros.
def pad_cmac(block):
    if len(block) >= BLOCK_SIZE:
        raise ValueError('Only incomplete CMAC blocks can be padded.')
    return block + b'\x80' + b'\x00' * (BLOCK_SIZE - len(block) - 1)


# STEP 4: Chain AES blocks and compute the 128-bit CMAC tag.
def aes_cmac(message, aes_key, show_steps=False):
    key_matrix = key_to_matrix(aes_key)
    K1, K2 = generate_cmac_subkeys(aes_key)
    complete = (len(message) != 0 and len(message) % BLOCK_SIZE == 0)
    number_of_blocks = max(1, (len(message) + BLOCK_SIZE - 1) // BLOCK_SIZE)

    if complete:
        final_block = xor_bytes(message[-BLOCK_SIZE:], K1)
    else:
        start = (number_of_blocks - 1) * BLOCK_SIZE
        final_block = xor_bytes(pad_cmac(message[start:]), K2)

    state = b'\x00' * BLOCK_SIZE
    for index in range(number_of_blocks - 1):
        current = message[index * BLOCK_SIZE:(index + 1) * BLOCK_SIZE]
        state = encrypt_block(xor_bytes(state, current), key_matrix)
        if show_steps:
            print(f'CMAC chained block {index + 1}: {state.hex()}')

    tag = encrypt_block(xor_bytes(state, final_block), key_matrix)
    if show_steps:
        print('CMAC K1:', K1.hex())
        print('CMAC K2:', K2.hex())
        print('CMAC final tag:', tag.hex())
    return tag


# STEP 5: Compare tags in constant time at Python API level.
def verify_cmac(message, aes_key, expected_tag):
    if not isinstance(expected_tag, bytes) or len(expected_tag) != BLOCK_SIZE:
        return False
    return hmac.compare_digest(aes_cmac(message, aes_key), expected_tag)


if __name__ == '__main__':
    from AES_Modes import random_key
    key = random_key(256)
    message = b'CMAC provides integrity, not encryption.'
    tag = aes_cmac(message, key, show_steps=True)
    print('Original accepted:', verify_cmac(message, key, tag))
    print('Modified accepted:', verify_cmac(message + b'!', key, tag))
