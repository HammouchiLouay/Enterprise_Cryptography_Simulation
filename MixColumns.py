import numpy as np

# --- STEP 1: The Input Matrix (Output from your ShiftRows step) ---
shiftrows_output = np.array([
    ['0xD4', '0xE0', '0xB8', '0x1E'],
    ['0xBF', '0xB4', '0x41', '0x27'],
    ['0x5D', '0x52', '0x11', '0x98'],
    ['0x30', '0xAE', '0xF1', '0xE5']
])

print("Initial ShiftRows Output Matrix:")
print(shiftrows_output)


# --- STEP 2: Galois Field Helper Functions ---

def galois_mult_by_2(x):
    """Multiplies a byte by 2 in GF(2^8) using a conditional shift and bitwise XOR."""
    # Shift left by 1 bit.
    shifted = (x << 1) & 0xFF
    # If the original byte had its highest bit (0x80) set, XOR with the AES polynomial 0x1B
    if x & 0x80:
        return shifted ^ 0x1B
    return shifted


def galois_mult_by_3(x):
    """Multiplies a byte by 3 in GF(2^8). Mathematically, (3 * x) is just (2 * x) ^ x."""
    return galois_mult_by_2(x) ^ x


# --- STEP 3: MixColumns Logic ---

def mix_columns(hex_matrix):
    # Convert your Hex text matrix into a raw integer matrix for math
    to_int_func = np.vectorize(lambda h: int(h, 16))
    state = to_int_func(hex_matrix)

    # Create an empty matrix to hold the mixed values
    mixed_state = np.zeros((4, 4), dtype=int)

    # Process column by column (AES mixes data vertically inside columns)
    for c in range(4):
        # Extract the 4 bytes belonging to the current column
        c0 = state[0, c]
        c1 = state[1, c]
        c2 = state[2, c]
        c3 = state[3, c]

        # Apply the AES polynomial matrix multiplication formulas
        mixed_state[0, c] = galois_mult_by_2(c0) ^ galois_mult_by_3(c1) ^ c2 ^ c3
        mixed_state[1, c] = c0 ^ galois_mult_by_2(c1) ^ galois_mult_by_3(c2) ^ c3
        mixed_state[2, c] = c0 ^ c1 ^ galois_mult_by_2(c2) ^ galois_mult_by_3(c3)
        mixed_state[3, c] = galois_mult_by_3(c0) ^ c1 ^ c2 ^ galois_mult_by_2(c3)

    # Convert the raw integer matrix back into your preferred hex string formatting
    to_hex_func = np.vectorize(lambda x: f"0x{x:02X}")
    return to_hex_func(mixed_state)


# --- STEP 4: Execute and Output ---
final_mixcolumns_output = mix_columns(shiftrows_output)

print("\nFinal Matrix After MixColumns:")
print(final_mixcolumns_output)