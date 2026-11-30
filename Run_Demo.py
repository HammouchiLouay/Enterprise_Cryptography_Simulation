"""Continuous AES/RSA hybrid encryption using handwritten RSA and AES-CMAC."""
import secrets
from AES_Modes import encrypt_ecb, decrypt_ecb, random_key
from RSA_Key_Encryption import (generate_rsa_keys, encrypt_session_keys,
                                decrypt_session_keys)
from Auto_Key_Rotation import AutoKeyManager, SECURE, ROTATE_DEMO
from Hybrid_Authenticated import encrypt_authenticated, decrypt_authenticated
from Attack_Demo import run_attack_demos

# STEP 1: Configure the key policy and RSA strength.
KEY_POLICY = ROTATE_DEMO     # Change to SECURE for fresh AES-256 on every message.
ROTATE_EVERY_MESSAGES = 2
RSA_BITS = 2048


def run_demo():
    print('AES + RSA + CMAC Security Lab')
    print('AES block size: always 16 bytes.')
    print('Key policy:', KEY_POLICY)
    print('The teaching policy rotates key SIZES, not for added security.')
    print('RSA and CMAC are implemented directly in Python.')

    # STEP 2: Generate RSA keys once; this does Miller-Rabin prime generation.
    print('Generating RSA-', RSA_BITS, ' key pair using our own code...', sep='')
    private_key, public_key = generate_rsa_keys(RSA_BITS)
    manager = AutoKeyManager(policy=KEY_POLICY, rotate_every=ROTATE_EVERY_MESSAGES)
    print('Enter plaintext, /attack for experiments, or /quit to exit.')

    count = 0
    last_key = None
    while True:
        try:
            message = input('\nPlaintext > ')
        except (KeyboardInterrupt, EOFError):
            print('\nDemo stopped.')
            break
        command = message.strip().lower()
        if command == '/quit':
            print('Demo stopped.')
            break
        if command == '/attack':
            run_attack_demos(last_key if last_key is not None else random_key(256))
            continue
        if not message:
            message = 'Experiment-' + secrets.token_hex(8)

        # STEP 3: Fresh and independent encryption and authentication keys.
        count += 1
        aes_bits, sender_aes_key = manager.next_key()
        sender_cmac_key = random_key(256)

        # STEP 4: RSA-OAEP encrypts both secret keys for the recipient.
        wrapped_keys = encrypt_session_keys(sender_aes_key, sender_cmac_key, public_key)
        receiver_aes_key, receiver_cmac_key = decrypt_session_keys(wrapped_keys, private_key)

        # STEP 5: ECB for comparison; CBC+CMAC for authenticated encryption.
        plaintext = message.encode('utf-8')
        ecb_cipher = encrypt_ecb(plaintext, sender_aes_key)
        iv, cbc_cipher, cmac_tag = encrypt_authenticated(plaintext, sender_aes_key, sender_cmac_key)
        recovered_ecb = decrypt_ecb(ecb_cipher, receiver_aes_key)
        recovered_cbc = decrypt_authenticated(iv, cbc_cipher, cmac_tag,
                                               receiver_aes_key, receiver_cmac_key)

        print(f'\nMessage {count}')
        print('AES version:', f'AES-{aes_bits}')
        print('Fresh encryption key:', last_key is None or last_key != sender_aes_key)
        print('RSA-wrapped key bundle:', len(wrapped_keys), 'bytes')
        print('ECB ciphertext:', ecb_cipher.hex())
        print('CBC IV:', iv.hex())
        print('CBC ciphertext:', cbc_cipher.hex())
        print('AES-CMAC tag:', cmac_tag.hex())
        print('ECB recovered:', recovered_ecb.decode('utf-8'))
        print('CBC + CMAC authenticated:', recovered_cbc == plaintext)
        last_key = sender_aes_key


if __name__ == '__main__':
    run_demo()
