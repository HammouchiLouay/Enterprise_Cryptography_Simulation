# AES + RSA + CMAC Cryptography Lab (source implementations)

The browser-based [Enterprise Simulator](ENTERPRISE_README.md) adds IT, HR, and Sales workspaces, tiered encrypted chat, and encrypted records.

An educational Python application demonstrating **AES-128 / AES-192 / AES-256**, ECB vs CBC, RSA-OAEP key wrapping implemented directly in Python, and AES-CMAC implemented using the project's own AES block cipher. It also demonstrates a CBC IV single-bit injection attack and its rejection by CMAC authentication.

## Install and run in PyCharm

1. Extract the folder and open `AES_Continuous_Lab` in PyCharm.
2. Open the PyCharm terminal, using the same `.venv` interpreter as your project.
3. Install `python -m pip install -r requirements.txt` (only NumPy is required).
4. Start `python Run_Demo.py`.
5. Enter any plaintext (or an empty line to generate some), `/attack` to show two attacks and the CMAC defense, or `/quit` to exit.
6. Run the full suite (28 tests) with `python -m unittest -v test_aes_lab test_cmac_rsa test_chat test_gcm test_https_tls13 test_enterprise`.

Key configuration at the top of `Run_Demo.py`:

```python
KEY_POLICY = ROTATE_DEMO  # switch to SECURE for AES-256 each message
ROTATE_EVERY_MESSAGES = 2
RSA_BITS = 2048           # also supports 3072
```

Key sizes change **only for demonstration**. The cipher block is always 16 bytes and PKCS#7 padding is always block-aligned to 16 bytes. Each message receives a fresh AES key and a separate random 256-bit CMAC key. RSA key generation occurs once at startup; large primes may take some time to generate.

## Overview of the modules

- **`KeyExpansion.py`, `AES_Encryption.py`, `AES_Modes.py`**: original pure-Python/NumPy AES key schedule and block encryption/decryption; ECB and CBC encrypt/decrypt; PKCS#7 padding.
- **`Auto_Key_Rotation.py`**: fresh random key for each message, demonstration key-size rotation or fixed AES-256.
- **`RSA_Key_Encryption.py`**: RSA from scratch. Uses `secrets` for randomness, Miller–Rabin for probable-prime selection, `n = p*q`, `lambda(n) = lcm(p-1,q-1)`, `d = e^-1 mod lambda(n)`, modular exponentiation via Python `pow(..., ..., modulus)`, CRT for private operation, plus custom SHA-256 OAEP and MGF1. `hashlib` provides the SHA-256 hash primitive; **no RSA library is used**. Stores keys in memory.
- **`AES_CMAC.py`**: AES-CMAC from scratch, using its own AES block function; NIST SP 800-38B GF(2^128) subkeys K1/K2 via doubling, `0x80` padding for incomplete blocks, chaining and final 16-byte tag. Uses `hmac.compare_digest()` only for constant-time API-level tag comparison, not HMAC tag generation.
- **`Hybrid_Authenticated.py`**: Encrypt-then-MAC composition. Protects the domain identifier, AES key-size field, CBC IV and ciphertext with AES-CMAC. **Verify CMAC before AES-CBC decryption**.
- **`Run_Demo.py`**: interactive, continuous sender/receiver simulation. Wraps *both* independent AES encryption and CMAC keys inside the **same RSA-OAEP payload**; ECB is shown only for comparison. Each message goes through CBC encryption + CMAC tagging + key wrapping + recipient unwrapping + tag verification + decryption.
- **`Attack_Demo.py`**: ECB repeated-block equality leakage; one-bit flip in IV causing one-bit plaintext difference in unauthenticated CBC; AES-CMAC rejects modified IV in the authenticated variant.
- **`Inspect_Block.py`**: view step-by-step AES state transformations.
- **`test_aes_lab.py`, `test_cmac_rsa.py`**: 11 tests for AES vectors, round-trip behavior, RSA key wrapping and OAEP, official NIST CMAC AES-128/192/256 vectors, and single-bit tamper rejection.
- **`test_chat.py`, `test_gcm.py`, `test_https_tls13.py`, `test_enterprise.py`**: chat modes and tamper rejection, NIST GCM vectors, TLS 1.3 negotiation and certificate checks, and Enterprise Simulator access, tiers and encrypted storage (17 tests).

## Crypto workflow

Sender:
1. Generate random AES session encryption key (16, 24 or 32 bytes) and a **different** random 32-byte CMAC key.
2. RSA-OAEP-SHA256 wrap both keys with the recipient's RSA public key.
3. Generate random 16-byte CBC IV; PKCS#7 pad plaintext to 16-byte blocks; encrypt with AES-CBC.
4. Compute `CMAC(cmac_key, b'AES-CBC-CMAC-demo-v1' || bytes([aes_key_length]) || IV || ciphertext)`.
5. Send key wrap, IV, ciphertext, CMAC tag, and format metadata.

Receiver:
1. RSA-OAEP decrypt the wrapped key bundle with the RSA private key.
2. Check AES-CMAC over the **received** IV and ciphertext, **before decrypting**.
3. Reject invalid tags; otherwise AES-CBC decrypt and remove padding.

## Security boundaries and caveats

**Educational demonstration only; do not deploy handwritten cryptography for real confidentiality or authentication.** Python's big integer arithmetic and this OAEP decoder are not hardened against timing/side-channel leakage, physical/remote key exposure, or chosen-ciphertext adversaries. In a real system use vetted libraries, authenticated recipient public keys/certificates, a standardized secure messaging protocol and AES-GCM (or other vetted AEAD). The application is a single-process sender/receiver demonstration; it does not establish a network connection, persist keys, or provide key confirmation, replay protection or authenticated sender identities.

**CMAC is an integrity/authentication primitive, not encryption.** CBC+CMAC with separate keys is shown to teach the difference. ECB remains intentionally available as an insecure comparison mode.

RSA key and ciphertext length are distinct: RSA-2048 gives a 256-byte wrapped key payload; RSA-3072 gives 384 bytes. SHA-256 OAEP encoding adds randomized padding; AES PKCS#7 padding applies only to plaintext messages.

## Added HTTPS / TLS 1.3 variant

See **`HTTPS_TLS13_README.md`**. Run `Generate_TLS_Cert.py` to create your local certificate, then run `HTTPS_Chat.py server` and `HTTPS_Chat.py client` in different terminals. It uses **HTTPS on port 54443**, versus the original raw TCP chat on port 50555. TLS protects the HTTP traffic even when the application mode is `PLAIN`.
