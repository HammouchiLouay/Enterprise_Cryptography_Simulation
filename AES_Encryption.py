import numpy as np
from KeyExpansion import key_expansion, S_BOX, original_key

# STEP 1: The Input Plaintext Matrix
# This is the example block shown in the AES reference table.
plaintext = np.array([
    ['0x32', '0x88', '0x31', '0xE0'],
    ['0x43', '0x5A', '0x31', '0x37'],
    ['0xF6', '0x30', '0x98', '0x07'],
    ['0xA8', '0x8D', '0xA2', '0x34']
])

# STEP 2: AES Transformation Functions
def sub_bytes(hex_matrix):
    """Replace each state byte with its AES S-Box value."""
    to_int_func = np.vectorize(lambda h: int(h, 16))
    state = to_int_func(hex_matrix)
    to_hex_func = np.vectorize(lambda x: f"0x{x:02X}")
    return to_hex_func(S_BOX[state])


def shift_rows(hex_matrix):
    """Shift row 0 by 0, row 1 by 1, row 2 by 2, row 3 by 3."""
    shifted_state = hex_matrix.copy()
    for r in range(4):
        shifted_state[r] = np.roll(hex_matrix[r], -r)
    return shifted_state


def galois_mult_by_2(x):
    """Multiply one byte by 2 in GF(2^8)."""
    shifted = (x << 1) & 0xFF
    if x & 0x80:
        return shifted ^ 0x1B
    return shifted


def galois_mult_by_3(x):
    """Multiply one byte by 3 in GF(2^8)."""
    return galois_mult_by_2(x) ^ x


def mix_columns(hex_matrix):
    """Mix each column using the AES Galois-field formulas."""
    to_int_func = np.vectorize(lambda h: int(h, 16))
    state = to_int_func(hex_matrix)
    mixed_state = np.zeros((4, 4), dtype=int)

    for c in range(4):
        c0 = state[0, c]
        c1 = state[1, c]
        c2 = state[2, c]
        c3 = state[3, c]
        mixed_state[0, c] = galois_mult_by_2(c0) ^ galois_mult_by_3(c1) ^ c2 ^ c3
        mixed_state[1, c] = c0 ^ galois_mult_by_2(c1) ^ galois_mult_by_3(c2) ^ c3
        mixed_state[2, c] = c0 ^ c1 ^ galois_mult_by_2(c2) ^ galois_mult_by_3(c3)
        mixed_state[3, c] = galois_mult_by_3(c0) ^ c1 ^ c2 ^ galois_mult_by_2(c3)

    to_hex_func = np.vectorize(lambda x: f"0x{x:02X}")
    return to_hex_func(mixed_state)


def add_round_key(hex_matrix, round_key):
    """XOR the state with the round key, byte by byte."""
    to_int_func = np.vectorize(lambda h: int(h, 16))
    state = to_int_func(hex_matrix)
    key = to_int_func(round_key)
    to_hex_func = np.vectorize(lambda x: f"0x{x:02X}")
    return to_hex_func(np.bitwise_xor(state, key))


# --- STEP 3: Complete AES-128 / AES-192 / AES-256 Encryption ---
def aes_encrypt_block(plaintext_matrix, key_matrix, show_steps=True):
    """Encrypt one 128-bit plaintext block using AES-128/192/256."""
    if plaintext_matrix.shape != (4, 4):
        raise ValueError("Plaintext must be a 4x4 byte matrix.")

    round_keys = key_expansion(key_matrix)
    state = plaintext_matrix.copy()
    nr = len(round_keys) - 1

    # Round 0: Initial AddRoundKey happens before SubBytes.
    state = add_round_key(state, round_keys[0])
    if show_steps:
        print("\nRound 0 - Initial AddRoundKey:")
        print(state)

    # All rounds except the last contain four transformations.
    for round_number in range(1, nr):
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[round_number])
        if show_steps:
            print(f"\nRound {round_number} - After AddRoundKey:")
            print(state)

    # The final round (10, 12 or 14) omits MixColumns.
    state = sub_bytes(state)
    state = shift_rows(state)
    state = add_round_key(state, round_keys[nr])
    if show_steps:
        print(f"\nRound {nr} - Final AddRoundKey (no MixColumns):")
        print(state)

    return state


# --- STEP 4: Execute and Output ---
if __name__ == "__main__":
    print("Original Plaintext Matrix:")
    print(plaintext)
    print("\nOriginal AES Key Matrix:")
    print(original_key)

    final_ciphertext = aes_encrypt_block(plaintext, original_key)

    print("\nFinal AES-128 Encrypted Matrix:")
    print(final_ciphertext)

    # Check the result using the published AES example.
    expected_ciphertext = np.array([
        ['0x39', '0x02', '0xDC', '0x19'],
        ['0x25', '0xDC', '0x11', '0x6A'],
        ['0x84', '0x09', '0x85', '0x0B'],
        ['0x1D', '0xFB', '0x97', '0x32']
    ])
    print("\nMatches AES reference example:", np.array_equal(final_ciphertext, expected_ciphertext))