"""Educational, from-scratch RSA key generation and RSA-OAEP-SHA256.

No RSA cryptography library is used. This illustrates the mathematics;
not suitable for production (Python big integers, timing, side channels,
and key handling are not hardened).
"""
import hashlib
import math
import secrets
from dataclasses import dataclass

# STEP 1: Store the public and private RSA numbers.
@dataclass(frozen=True)
class RSAPublicKey:
    n: int
    e: int

@dataclass(frozen=True)
class RSAPrivateKey:
    n: int
    d: int
    p: int
    q: int
    dp: int
    dq: int
    qinv: int


def int_to_bytes(number, length):
    return number.to_bytes(length, 'big')


def modulus_bytes(n):
    return (n.bit_length() + 7) // 8


# STEP 2: Find large probable primes using trial division and Miller-Rabin.
SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47)


def is_probable_prime(n, rounds=40):
    if n < 2:
        return False
    for prime in SMALL_PRIMES:
        if n == prime:
            return True
        if n % prime == 0:
            return False

    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_prime(bits, e=65537):
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if math.gcd(candidate - 1, e) == 1 and is_probable_prime(candidate):
            return candidate


# STEP 3: Create RSA keys from two primes (p, q).
def generate_rsa_keys(key_size=2048):
    if key_size not in (2048, 3072):
        raise ValueError('Select RSA-2048 or RSA-3072.')
    e = 65537
    while True:
        p = generate_prime(key_size // 2, e)
        q = generate_prime(key_size - key_size // 2, e)
        if p == q:
            continue
        n = p * q
        if n.bit_length() == key_size:
            break
    lam = math.lcm(p - 1, q - 1)
    d = pow(e, -1, lam)
    public = RSAPublicKey(n, e)
    private = RSAPrivateKey(n, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p))
    return private, public


# STEP 4: Generate an OAEP mask using MGF1 with SHA-256.
def mgf1(seed, length):
    digest_len = hashlib.sha256().digest_size
    if length < 0 or length > (2**32) * digest_len:
        raise ValueError('Invalid MGF1 output length.')
    output = bytearray()
    for counter in range((length + digest_len - 1) // digest_len):
        output.extend(hashlib.sha256(seed + counter.to_bytes(4, 'big')).digest())
    return bytes(output[:length])


def xor_bytes(a, b):
    if len(a) != len(b):
        raise ValueError('XOR operands must be the same length.')
    return bytes(x ^ y for x, y in zip(a, b))


# STEP 5: Encode a short AES key payload using OAEP-SHA256.
def oaep_encode(message, modulus_length, label=b''):
    hlen = hashlib.sha256().digest_size
    if len(message) > modulus_length - 2 * hlen - 2:
        raise ValueError('Message is too long for RSA-OAEP.')
    label_hash = hashlib.sha256(label).digest()
    padding_zeros = b'\x00' * (modulus_length - len(message) - 2 * hlen - 2)
    data_block = label_hash + padding_zeros + b'\x01' + message
    seed = secrets.token_bytes(hlen)
    masked_db = xor_bytes(data_block, mgf1(seed, modulus_length - hlen - 1))
    masked_seed = xor_bytes(seed, mgf1(masked_db, hlen))
    return b'\x00' + masked_seed + masked_db


# STEP 6: Decode an RSA-OAEP block (reject invalid padding).
def oaep_decode(encoded, label=b''):
    hlen = hashlib.sha256().digest_size
    k = len(encoded)
    if k < 2 * hlen + 2:
        raise ValueError('RSA-OAEP decoding failed.')
    masked_seed = encoded[1:1 + hlen]
    masked_db = encoded[1 + hlen:]
    seed = xor_bytes(masked_seed, mgf1(masked_db, hlen))
    db = xor_bytes(masked_db, mgf1(seed, k - hlen - 1))
    lhash = hashlib.sha256(label).digest()
    valid = encoded[0] == 0 and secrets.compare_digest(db[:hlen], lhash)
    rest = db[hlen:]
    separator_index = rest.find(b'\x01')
    if separator_index == -1 or any(x != 0 for x in rest[:separator_index]):
        valid = False
    if not valid:
        raise ValueError('RSA-OAEP decoding failed.')
    return rest[separator_index + 1:]


# STEP 7: Apply RSA public operation c = m^e mod n.
def rsa_oaep_encrypt(message, public_key):
    k = modulus_bytes(public_key.n)
    em = oaep_encode(message, k)
    m = int.from_bytes(em, 'big')
    ciphertext = pow(m, public_key.e, public_key.n)
    return int_to_bytes(ciphertext, k)


# STEP 8: Apply RSA private CRT operation and reverse OAEP.
def rsa_oaep_decrypt(ciphertext, private_key):
    k = modulus_bytes(private_key.n)
    if len(ciphertext) != k:
        raise ValueError('RSA-OAEP decoding failed.')
    c = int.from_bytes(ciphertext, 'big')
    if c >= private_key.n:
        raise ValueError('RSA-OAEP decoding failed.')
    # Chinese Remainder Theorem: faster than pow(c, d, n).
    m1 = pow(c % private_key.p, private_key.dp, private_key.p)
    m2 = pow(c % private_key.q, private_key.dq, private_key.q)
    h = (private_key.qinv * (m1 - m2)) % private_key.p
    m = m2 + h * private_key.q
    return oaep_decode(int_to_bytes(m, k))


# STEP 9: Backward-compatible AES key wrap/unwrap API.
def encrypt_aes_key(aes_key, public_key):
    if len(aes_key) not in (16, 24, 32):
        raise ValueError('AES keys must contain 16, 24, or 32 bytes.')
    return rsa_oaep_encrypt(aes_key, public_key)


def decrypt_aes_key(encrypted_key, private_key):
    key = rsa_oaep_decrypt(encrypted_key, private_key)
    if len(key) not in (16, 24, 32):
        raise ValueError('Recovered key is not a valid AES key.')
    return key


# STEP 10: Protect separate AES encryption and CMAC keys together.
def encrypt_session_keys(aes_key, cmac_key, public_key):
    if len(aes_key) not in (16, 24, 32) or len(cmac_key) not in (16, 24, 32):
        raise ValueError('Both AES encryption and CMAC keys must be AES-length.')
    payload = bytes([len(aes_key), len(cmac_key)]) + aes_key + cmac_key
    return rsa_oaep_encrypt(payload, public_key)


def decrypt_session_keys(wrapped_keys, private_key):
    payload = rsa_oaep_decrypt(wrapped_keys, private_key)
    if len(payload) < 2:
        raise ValueError('Invalid wrapped session key structure.')
    aes_len, cmac_len = payload[0], payload[1]
    if aes_len not in (16, 24, 32) or cmac_len not in (16, 24, 32):
        raise ValueError('Invalid wrapped session key lengths.')
    if len(payload) != 2 + aes_len + cmac_len:
        raise ValueError('Invalid wrapped session key structure.')
    return payload[2:2 + aes_len], payload[2 + aes_len:]


def rsa_key_exchange_demo(aes_key, rsa_bits=2048):
    private_key, public_key = generate_rsa_keys(rsa_bits)
    wrapped = encrypt_aes_key(aes_key, public_key)
    restored = decrypt_aes_key(wrapped, private_key)
    print('RSA public modulus:', rsa_bits, 'bits')
    print('AES session key:', len(aes_key) * 8, 'bits')
    print('Wrapped key length:', len(wrapped), 'bytes')
    print('Key recovered:', restored == aes_key)
    return restored, wrapped, private_key, public_key


if __name__ == '__main__':
    rsa_key_exchange_demo(secrets.token_bytes(32))
