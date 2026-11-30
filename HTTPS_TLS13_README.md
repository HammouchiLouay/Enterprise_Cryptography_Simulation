# HTTPS + TLS 1.3 chat lab

This is an extension of the original AES/RSA TCP chat. Two terminal users still exchange messages, but the **new `HTTPS_Chat.py`** uses actual **HTTP/1.1 requests/responses inside TLS 1.3**, not raw JSON on plaintext TCP.

## 1. Installation in Windows PowerShell / PyCharm

Open the `AES_Continuous_Lab` folder as your PyCharm project. Python 3.11+ is recommended.

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

If `py` isn't available, configure an installed Python interpreter in PyCharm, or use its absolute executable path to create the environment.

## 2. Create a localhost HTTPS certificate

In the project root, run once:

```powershell
.\.venv\Scripts\python.exe Generate_TLS_Cert.py
```

Creates local files (NOT included in the ZIP):

- `certs/server.crt`: self-signed localhost certificate. The chat client explicitly trusts this certificate and **verifies the hostname** (`127.0.0.1` or `localhost`).
- `certs/server.key`: secret TLS private key. **Do not share or commit this file.**

The certificate is valid for 30 days. When it expires, rerun the generator with `--force`, then restart both participants.

This certificate is intended for this local demonstration only. It is NOT issued by a public Certificate Authority and shouldn't be trusted globally in Windows. For other computers, generate an appropriate certificate and explicitly trust the correct server identity; the example certificate is only for `localhost` and `127.0.0.1`.

## 3. Start the HTTPS server, then the client

Terminal 1:

```powershell
.\.venv\Scripts\python.exe HTTPS_Chat.py server
```

Terminal 2:

```powershell
.\.venv\Scripts\python.exe HTTPS_Chat.py client
```

The server listens at `https://127.0.0.1:54443`, with TLS **1.3 only**. The client prints the negotiated version, e.g. `TLSv1.3`, and TLS cipher suite. TLS itself is provided by Python `ssl`/OpenSSL, not by the handwritten educational RSA or AES code.

The server uses HTTPS `GET /api/identity`, `POST /api/identity`, `POST /api/messages`, and long-polling `GET /api/messages` for the chat. The terminal on each side can send messages at any time.

Commands in either chat terminal:

- `/mode PLAIN`: no **application-level** AES. However, the HTTP exchange is **still protected by TLS 1.3**.
- `/mode ECB`, `/mode CBC`, `/mode CBC_CMAC`, `/mode GCM`: layer your existing educational AES encryption over HTTPS.
- `/key 128`, `/key 192`, `/key 256`: set educational AES key size for newly sent messages.
- `/flip`: modify one CBC IV or GCM ciphertext bit after application encryption; CBC has no integrity protection, CBC_CMAC/GCM should reject it at the application layer. This is **not** a TLS on-the-wire bit-flip attack; direct TLS tampering is detected independently by TLS.
- `/quit`: exit.

As before, encrypted application messages use a new random AES session key wrapped with the peer's RSA public key. These extra cryptographic layers are for comparing modes; TLS 1.3 **already protects the connection**.

## 4. Wireshark experiments

On a single Windows computer, capture **Adapter for loopback traffic capture** (Npcap). Use **display filter**:

```text
tcp.port == 54443
```

The TLS handshake includes negotiated-version, key-share and cipher-suite details; after the handshake you should see TLS **Application Data** rather than readable JSON. A filter such as `tls` may help. TLS 1.3 encrypts application data regardless of the selection `/mode PLAIN` or `/mode GCM`.

For an *actual packet comparison*, leave Wireshark capturing and run the old raw TCP app in separate terminals:

```powershell
.\.venv\Scripts\python.exe Chat_App.py server
.\.venv\Scripts\python.exe Chat_App.py client
```

Its original **TCP port 50555** has no transport TLS. Filter with `tcp.port == 50555` and **Follow TCP Stream** to see its JSON messages, including public RSA parameters and Base64 fields. In raw TCP `/mode PLAIN`, Base64 is reversible and doesn't hide message content.

For HTTPS/TLS, you normally won't see JSON or recover even the PLAIN-mode message from Wireshark without access to TLS session keys. That's the point of TLS. Note that because TLS traffic is encrypted, you can't visually inspect application-level AES ciphertext there without a deliberately configured TLS decryption lab.

**TLS 1.3 is not equivalent to RSA-OAEP key wrapping.** Modern TLS 1.3 uses an ephemeral authenticated key exchange and derives traffic keys, often encrypting records with AES-GCM or ChaCha20-Poly1305. Your handwritten RSA and AES/CBC code remain *application-layer exercises*.

## 5. Automated tests

```powershell
.\.venv\Scripts\python.exe -m unittest -v test_https_tls13.py
.\.venv\Scripts\python.exe -m unittest -v test_aes_lab.py test_cmac_rsa.py test_chat.py test_gcm.py
```

The HTTPS tests verify TLS 1.3 negotiation, trusted-certificate/hostname checking, five chat modes, GCM bit-tamper detection, and rejection of TLS 1.2.

## Limitations

- **Localhost teaching lab, not production-ready.** The HTTP service isn't a multi-user authenticated service: a local process can register as the single client, and there is no user-account authentication or rate limiting.
- The self-signed certificate is trusted only because the client is explicitly configured to trust that particular certificate. Checking a downloaded fingerprint out-of-band would be necessary before trusting a remote certificate.
- Handwritten AES/RSA/CMAC/GCM implementations are **not side-channel hardened**; rely on TLS/OpenSSL or audited libraries for actual security.
- No browser-based UI. Chat runs in terminals but **does use real HTTPS** for all application communication. The app uses HTTP/1.1 long polling rather than WebSockets.
- No permanent message history; messages are held in RAM, up to 500 records.
