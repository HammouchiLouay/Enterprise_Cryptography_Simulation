import numpy as np

# --- STEP 1: The Input Matrix (Output from your SubBytes step) ---
subbytes_output = np.array([
    ['0xD4', '0xE0', '0xB8', '0x1E'],
    ['0x27', '0xBF', '0xB4', '0x41'],
    ['0x11', '0x98', '0x5D', '0x52'],
    ['0xAE', '0xF1', '0xE5', '0x30']
])

print("Initial Input Matrix:")
print(subbytes_output)


# --- STEP 2: The ShiftRows Function ---
def shift_rows(state_matrix):
    """
    Cyclically shifts the rows of a 4x4 matrix to the left.
    Works natively on strings or integer arrays.
    """
    # Create a copy so we don't accidentally overwrite original data
    shifted_matrix = state_matrix.copy()

    # Loop through each row index (0, 1, 2, 3)
    for r in range(4):
        # np.roll moves elements along an axis.
        # A negative shift (-r) moves elements to the LEFT.
        shifted_matrix[r, :] = np.roll(shifted_matrix[r, :], -r)

    return shifted_matrix


# --- STEP 3: Execute and Output ---
final_shiftrows_output = shift_rows(subbytes_output)

print("\nMatrix After ShiftRows:")
print(final_shiftrows_output)
