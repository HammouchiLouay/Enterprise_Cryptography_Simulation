import secrets
from KeyExpansion import key_expansion
from AES_Encryption import sub_bytes, shift_rows, mix_columns, add_round_key
from AES_Modes import bytes_to_matrix, matrix_to_bytes, key_to_matrix

# --- STEP 1: Choose AES key size and generate a fresh plaintext block and key ---
choice = input("Choose AES key size (128 / 192 / 256) [128]: ").strip() or "128"
if choice not in ("128", "192", "256"):
    raise ValueError("Choose 128, 192, or 256.")
plaintext = secrets.token_bytes(16)
key = secrets.token_bytes(int(choice) // 8)
state = bytes_to_matrix(plaintext)
key_matrix = key_to_matrix(key)
round_keys = key_expansion(key_matrix)

print('Original plaintext (16 bytes):', plaintext.hex())
print(f'New random AES-{choice} key ({len(key)} bytes):', key.hex())
print('Original state (AES fills columns first):\n', state)

# --- STEP 2: Initial AddRoundKey ---
state = add_round_key(state, round_keys[0])
print('\nRound 0 - Initial AddRoundKey:\n', state)

# --- STEP 3: Print Intermediate Matrices in All Non-Final Rounds ---
for round_number in range(1, len(round_keys) - 1):
    print(f'\n: ROUND {round_number} :')
    state = sub_bytes(state)
    print('After SubBytes:\n', state)
    state = shift_rows(state)
    print('After ShiftRows:\n', state)
    state = mix_columns(state)
    print('After MixColumns:\n', state)
    print('Round Key:\n', round_keys[round_number])
    state = add_round_key(state, round_keys[round_number])
    print('After AddRoundKey:\n', state)

# --- STEP 4: The Final Round Has No MixColumns ---
final_round = len(round_keys) - 1
print(f'\n: FINAL ROUND {final_round} :')
state = sub_bytes(state)
print('After SubBytes:\n', state)
state = shift_rows(state)
print('After ShiftRows:\n', state)
print('Round Key:\n', round_keys[final_round])
state = add_round_key(state, round_keys[final_round])
print('Final ciphertext matrix:\n', state)
print('Final ciphertext hex:', matrix_to_bytes(state).hex())
