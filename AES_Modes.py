import secrets
import numpy as np
from KeyExpansion import key_expansion, S_BOX
from AES_Encryption import aes_encrypt_block, add_round_key

# --- STEP 1: Convert Between 16 Bytes and Your 4x4 AES Matrices ---
BLOCK_SIZE = 16

def bytes_to_matrix(data):
    """AES fills a 4x4 state column by column, not row by row."""
    if len(data) != BLOCK_SIZE:
        raise ValueError('One AES block must contain exactly 16 bytes.')
    values = np.frombuffer(data, dtype=np.uint8).reshape((4, 4), order='F')
    return np.array([[f'0x{x:02X}' for x in row] for row in values])


def matrix_to_bytes(matrix):
    values = np.array([[int(x, 16) for x in row] for row in matrix], dtype=np.uint8)
    return values.tobytes(order='F')


def xor_bytes(left, right):
    if len(left) != len(right):
        raise ValueError('XOR inputs must be the same length.')
    return bytes(a ^ b for a, b in zip(left, right))

# --- STEP 2: Add PKCS#7 Padding (ECB and CBC Need Complete Blocks) ---
def pad_pkcs7(data):
    amount = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([amount]) * amount


def unpad_pkcs7(data):
    if not data or len(data) % BLOCK_SIZE:
        raise ValueError('Invalid padded message.')
    amount = data[-1]
    if not 1 <= amount <= BLOCK_SIZE or data[-amount:] != bytes([amount]) * amount:
        raise ValueError('Invalid PKCS#7 padding (or ciphertext/key was modified).')
    return data[:-amount]

# --- STEP 3: AES-128/192/256 Decryption (Inverse Operations) ---
INVERSE_S_BOX = np.zeros(256, dtype=int)
for byte_value, substituted_value in enumerate(S_BOX):
    INVERSE_S_BOX[substituted_value] = byte_value


def galois_multiply(a, b):
    """Multiply bytes in GF(2^8), needed for inverse MixColumns."""
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry:
            a ^= 0x1B
        b >>= 1
    return result


def inverse_mix_columns(hex_matrix):
    state = np.array([[int(x, 16) for x in row] for row in hex_matrix])
    output = np.zeros((4, 4), dtype=int)
    coefficients = ((14, 11, 13, 9), (9, 14, 11, 13),
                    (13, 9, 14, 11), (11, 13, 9, 14))
    for c in range(4):
        for r in range(4):
            output[r, c] = 0
            for j in range(4):
                output[r, c] ^= galois_multiply(coefficients[r][j], int(state[j, c]))
    return np.array([[f'0x{x:02X}' for x in row] for row in output])


def inverse_shift_rows(hex_matrix):
    output = hex_matrix.copy()
    for r in range(4):
        output[r] = np.roll(hex_matrix[r], r)
    return output


def inverse_sub_bytes(hex_matrix):
    state = np.array([[int(x, 16) for x in row] for row in hex_matrix])
    return np.array([[f'0x{x:02X}' for x in row] for row in INVERSE_S_BOX[state]])


def aes_decrypt_block(ciphertext_matrix, key_matrix, show_steps=False):
    """Reverse 10, 12 or 14 AES rounds using the expanded round keys."""
    round_keys = key_expansion(key_matrix)
    nr = len(round_keys) - 1
    state = add_round_key(ciphertext_matrix, round_keys[nr])
    for round_number in range(nr - 1, 0, -1):
        state = inverse_shift_rows(state)
        state = inverse_sub_bytes(state)
        state = add_round_key(state, round_keys[round_number])
        state = inverse_mix_columns(state)
        if show_steps:
            print(f'After inverse round {round_number}:\n{state}')
    state = inverse_shift_rows(state)
    state = inverse_sub_bytes(state)
    return add_round_key(state, round_keys[0])

# --- STEP 4: Single-Block Encryption and Decryption Helpers ---
def encrypt_block(block, key_matrix, show_steps=False):
    return matrix_to_bytes(aes_encrypt_block(bytes_to_matrix(block), key_matrix, show_steps))


def decrypt_block(block, key_matrix):
    return matrix_to_bytes(aes_decrypt_block(bytes_to_matrix(block), key_matrix))


def random_key(key_size=128):
    """Generate a fresh AES key; key_size must be 128, 192, or 256 bits."""
    if key_size not in (128, 192, 256):
        raise ValueError("Key size must be 128, 192, or 256 bits.")
    return secrets.token_bytes(key_size // 8)


def key_to_matrix(key):
    """Turn a 16/24/32-byte AES key into a 4x4/4x6/4x8 matrix."""
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes.")
    values = np.frombuffer(key, dtype=np.uint8).reshape((4, len(key)//4), order='F')
    return np.array([[f'0x{x:02X}' for x in row] for row in values])

# --- STEP 5: Electronic Codebook (ECB): Encrypt Each Block Independently ---
def encrypt_ecb(plaintext, key, show_steps=False):
    key_matrix = key_to_matrix(key)
    padded = pad_pkcs7(plaintext)
    ciphertext = bytearray()
    for index in range(0, len(padded), BLOCK_SIZE):
        block = padded[index:index + BLOCK_SIZE]
        encrypted = encrypt_block(block, key_matrix)
        ciphertext.extend(encrypted)
        if show_steps:
            print(f'ECB block {index // 16 + 1}: {block.hex()} -> {encrypted.hex()}')
    return bytes(ciphertext)


def decrypt_ecb(ciphertext, key):
    if not ciphertext or len(ciphertext) % BLOCK_SIZE:
        raise ValueError('Invalid ciphertext length.')
    key_matrix = key_to_matrix(key)
    plaintext = b''.join(decrypt_block(ciphertext[i:i+16], key_matrix)
                         for i in range(0, len(ciphertext), BLOCK_SIZE))
    return unpad_pkcs7(plaintext)

# --- STEP 6: Cipher Block Chaining (CBC): XOR Previous Ciphertext First ---
def encrypt_cbc(plaintext, key, iv, show_steps=False):
    if len(iv) != BLOCK_SIZE:
        raise ValueError('CBC needs a 16-byte IV.')
    key_matrix = key_to_matrix(key)
    previous = iv
    ciphertext = bytearray()
    padded = pad_pkcs7(plaintext)
    for index in range(0, len(padded), BLOCK_SIZE):
        block = padded[index:index + BLOCK_SIZE]
        aes_input = xor_bytes(block, previous)
        encrypted = encrypt_block(aes_input, key_matrix)
        ciphertext.extend(encrypted)
        if show_steps:
            print(f'CBC block {index // 16 + 1}:')
            print(f'  plaintext: {block.hex()}')
            print(f'  previous : {previous.hex()}')
            print(f'  AES input: {aes_input.hex()}')
            print(f'  encrypted: {encrypted.hex()}')
        previous = encrypted
    return bytes(ciphertext)


def decrypt_cbc(ciphertext, key, iv):
    if len(iv) != BLOCK_SIZE or not ciphertext or len(ciphertext) % BLOCK_SIZE:
        raise ValueError('Invalid IV or ciphertext length.')
    key_matrix = key_to_matrix(key)
    previous = iv
    plaintext = bytearray()
    for index in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[index:index + BLOCK_SIZE]
        plaintext.extend(xor_bytes(decrypt_block(block, key_matrix), previous))
        previous = block
    return unpad_pkcs7(bytes(plaintext))
