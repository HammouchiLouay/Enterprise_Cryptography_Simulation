# AES-GCM live chat and Wireshark lab

This update adds **AES-GCM (Galois/Counter Mode)** to the existing educational TCP chat and sets it as the default mode. It retains `PLAIN`, `ECB`, `CBC`, and `CBC_CMAC` for comparison, with the project’s handwritten AES and RSA-OAEP.

## What is new

- `AES_GCM.py` implements GCM directly with the project's AES block cipher: AES counter encryption (`GCTR`), 128-bit finite-field GHASH, 96-bit nonce, 128-bit authentication tag, and verification before returning decrypted data.
- `Chat_App.py` supports `/mode GCM` (default), includes per-message 12-byte random nonces, and authenticates message sequence number, AES key size, and a protocol identifier as additional authenticated data (AAD).
- `test_gcm.py` tests published NIST known-answer vectors, AES-128/192/256 chat messages, and one-bit tampering rejection.

A fresh AES key is generated for each encrypted message and wrapped with RSA-OAEP. The random nonce is transmitted as metadata. **For GCM, never reuse the same nonce under the same AES key.** This example uses fresh AES keys per message and fresh 96-bit nonces. The RSA public-key handshake is NOT authenticated, so this is an educational lab, not a secure messenger.

## Setup

Inside the extracted project folder (`AES_Continuous_Lab`):

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

If a working `.venv` already exists, skip the creation step.

In terminal 1:

```powershell
.\.venv\Scripts\python.exe Chat_App.py server
```

In terminal 2:

```powershell
.\.venv\Scripts\python.exe Chat_App.py client
```

Use the exact same `Chat_App.py` version on both sides.

## Chat commands

- `/mode GCM` — authenticated AES-GCM (default).
- `/mode CBC_CMAC` — authenticated AES-CBC with separate AES-CMAC key.
- `/mode CBC` — CBC without an integrity tag (deliberately vulnerable).
- `/mode ECB` — ECB pattern leakage experiment.
- `/mode PLAIN` — unencrypted message comparison.
- `/key 128`, `/key 192`, `/key 256` — change AES key size; 256 is the default.
- `/flip` — flip one bit in the next **GCM ciphertext** after generating its tag, or in the CBC IV when in CBC/CBC_CMAC. The receiver rejects a tampered GCM or CBC_CMAC packet. For GCM use a nonempty plaintext.
- `/quit` — exit.

## Wireshark

Capture **Adapter for loopback traffic capture** (both programs default to `127.0.0.1`).

Capture filter: `tcp port 50555`

Display filter: `tcp.port == 50555 && tcp.len > 0`

Right-click a packet and use **Follow → TCP Stream**.

In `GCM` mode, each JSON message includes:

```json
{
  "type": "message",
  "seq": 1,
  "mode": "GCM",
  "aes_bits": 256,
  "nonce": "<base64 12-byte nonce>",
  "wrapped_keys": "<base64 RSA-OAEP ciphertext>",
  "data": "<base64 AES-GCM ciphertext>",
  "tag": "<base64 16-byte authentication tag>"
}
```

For a 5-byte `Hello` message, GCM encrypts exactly **5 bytes** (no PKCS#7 padding). CBC encrypts 16 bytes because of padding. In `PLAIN`, the `data` field is Base64-encoded text and is **not encrypted**.

## How AES-GCM works

1. AES encrypts the zero block to obtain GHASH subkey `H`.
2. The 96-bit nonce defines `J0 = nonce || 00000001`.
3. AES counter mode encrypts the plaintext (no padding needed).
4. GHASH authenticates the additional authenticated data and ciphertext lengths/blocks.
5. `AES_K(J0) XOR GHASH(...)` produces the 16-byte authentication tag.
6. The receiver checks the tag **before returning any plaintext**.

Unlike AES-CMAC, GCM provides **confidentiality and authentication in one AEAD mode**. It is not GCMP, which refers to a Wi-Fi protocol using GCM and its own nonce/AAD framing rules.

## Run tests

```powershell
.\.venv\Scripts\python.exe -m unittest -v test_aes_lab.py test_cmac_rsa.py test_chat.py test_gcm.py
```

The handwritten AES, RSA and GCM implementations are for learning. They are not constant-time and have not been independently security-audited. For production applications use a reputable AEAD library with authenticated peer identity and robust nonce/key management.
