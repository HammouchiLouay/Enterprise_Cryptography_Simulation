"""Automatic AES session-key generation and educational key-size rotation.

SECURE policy always uses AES-256 and a NEW random key per message.
ROTATE_DEMO policy cycles through 128/192/256 every N messages.
Changing key sizes is for education, NOT an improvement to security.
"""
import secrets
from AES_Modes import random_key

SECURE = 'secure'
ROTATE_DEMO = 'rotate_demo'
AES_SIZES = (128, 192, 256)


class AutoKeyManager:
    # STEP 1: Choose automatic policy once, not on every encryption.
    def __init__(self, policy=SECURE, rotate_every=2, start_index=None):
        if policy not in (SECURE, ROTATE_DEMO):
            raise ValueError('Policy must be secure or rotate_demo.')
        if not isinstance(rotate_every, int) or rotate_every < 1:
            raise ValueError('rotate_every must be a positive integer.')
        if start_index is None:
            start_index = secrets.randbelow(3)
        if start_index not in (0, 1, 2):
            raise ValueError('start_index must be 0, 1, or 2.')
        self.policy = policy
        self.rotate_every = rotate_every
        self.start_index = start_index
        self.message_count = 0

    # STEP 2: On each message, generate fresh random key material.
    def next_key(self):
        if self.policy == SECURE:
            key_size = 256
        else:
            period = self.message_count // self.rotate_every
            key_size = AES_SIZES[(self.start_index + period) % len(AES_SIZES)]
        aes_key = random_key(key_size)
        self.message_count += 1
        return key_size, aes_key
