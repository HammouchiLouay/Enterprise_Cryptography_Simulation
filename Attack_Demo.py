"""Compare ECB leakage and CBC bit injection; reject tampering using AES-CMAC."""
import secrets
from AES_Modes import encrypt_ecb, encrypt_cbc, decrypt_cbc, random_key
from AES_CMAC import aes_cmac, verify_cmac
from Hybrid_Authenticated import DOMAIN, encrypt_authenticated, decrypt_authenticated


# STEP 1: Repeated plaintext blocks reveal structure in ECB.
def ecb_pattern_attack(aes_key):
    print('\nAttack 1: ECB repeated-block information leakage')
    repeated = secrets.token_bytes(16)
    message = repeated * 4
    ecb = encrypt_ecb(message, aes_key)
    ecb_blocks = [ecb[i:i + 16] for i in range(0, 64, 16)]
    print('Repeated plaintext block:', repeated.hex())
    for i, block in enumerate(ecb_blocks, 1):
        print(f'ECB ciphertext block {i}: {block.hex()}')
    print('Four ECB blocks identical:', len(set(ecb_blocks)) == 1)
    iv = secrets.token_bytes(16)
    cbc = encrypt_cbc(message, aes_key, iv)
    cbc_blocks = [cbc[i:i + 16] for i in range(0, 64, 16)]
    for i, block in enumerate(cbc_blocks, 1):
        print(f'CBC ciphertext block {i}: {block.hex()}')
    print('Four CBC blocks all distinct:', len(set(cbc_blocks)) == 4)


# STEP 2: Flip exactly ONE bit in the CBC IV. This changes one plaintext bit.
def cbc_single_bit_injection(aes_key, byte_index=None, bit_index=None):
    print('\nAttack 2: single-bit injection into CBC IV')
    message = b'role=user;abc123' + b'READ-ONLY-BLOCK!'
    assert len(message) == 32
    iv = secrets.token_bytes(16)
    ciphertext = encrypt_cbc(message, aes_key, iv)
    if byte_index is None:
        byte_index = secrets.randbelow(16)
    if bit_index is None:
        bit_index = secrets.randbelow(8)
    if not 0 <= byte_index < 16 or not 0 <= bit_index < 8:
        raise ValueError('byte index must be 0..15, bit index must be 0..7.')
    altered = bytearray(iv)
    altered[byte_index] ^= (1 << bit_index)
    altered = bytes(altered)
    recovered = decrypt_cbc(ciphertext, aes_key, altered)
    changes = sum((x ^ y).bit_count() for x, y in zip(message, recovered))
    print('IV original :', iv.hex())
    print('IV modified :', altered.hex())
    print('Modified byte index:', byte_index, '| bit index:', bit_index)
    print('IV byte before:', f'{iv[byte_index]:08b}')
    print('IV byte after :', f'{altered[byte_index]:08b}')
    print('Plaintext before:', message.hex())
    print('Plaintext after :', recovered.hex())
    print('Decrypted bit changes:', changes)
    return iv, ciphertext, altered, message, recovered


# STEP 3: Detect one flipped IV bit using handmade AES-CMAC.
# Signature preserved for the original test file's use.
def authenticated_defense(aes_key, iv, ciphertext, edited_iv):
    print('\nDefense: AES-CMAC rejects IV bit injection before decryption')
    cmac_key = random_key(256)  # Independent key, NOT the CBC encryption key.
    original_data = DOMAIN + bytes([len(aes_key)]) + iv + ciphertext
    altered_data = DOMAIN + bytes([len(aes_key)]) + edited_iv + ciphertext
    original_tag = aes_cmac(original_data, cmac_key)
    genuine = verify_cmac(original_data, cmac_key, original_tag)
    tampered = verify_cmac(altered_data, cmac_key, original_tag)
    print('CMAC tag:', original_tag.hex())
    print('Original message accepted:', genuine)
    print('Modified message accepted:', tampered)
    return genuine, tampered


# STEP 4: Test the actual authenticated decrypt wrapper.
def verify_authenticated_attack(aes_key):
    cmac_key = random_key(256)
    iv, cipher, tag = encrypt_authenticated(b'authorized payment', aes_key, cmac_key)
    altered = bytearray(iv)
    altered[0] ^= 1
    try:
        decrypt_authenticated(bytes(altered), cipher, tag, aes_key, cmac_key)
    except ValueError:
        print('Actual authenticated decryption rejected the injected bit: True')
        return True
    print('Actual authenticated decryption rejected the injected bit: False')
    return False


def run_attack_demos(key=None):
    key = random_key(256) if key is None else key
    print('\nSecurity experiments using AES-', len(key) * 8, sep='')
    ecb_pattern_attack(key)
    iv, ciphertext, altered, _, _ = cbc_single_bit_injection(key)
    authenticated_defense(key, iv, ciphertext, altered)
    verify_authenticated_attack(key)


if __name__ == '__main__':
    run_attack_demos()
