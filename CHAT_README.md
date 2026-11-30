# Live AES/RSA TCP Chat + Wireshark Lab

This project is a teaching demonstration using your own AES block implementation, RSA-OAEP math and AES-CMAC algorithm. It is **not a secure production messenger**. In particular, RSA public keys are exchanged without certificates or fingerprint verification, so an active network attacker could substitute keys. AES-ECB and unauthenticated CBC are intentionally insecure comparison modes. The Python crypto is not side-channel hardened.

## Setup (Windows / PyCharm)

In PowerShell, from the project folder:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

If `py` isn't recognized, install Python or configure PyCharm's interpreter first.

## Start two terminals

Terminal 1:

```powershell
.\.venv\Scripts\python.exe Chat_App.py server
```

Terminal 2:

```powershell
.\.venv\Scripts\python.exe Chat_App.py client
```

The server listens on `127.0.0.1:50555`. Each side generates an RSA-2048 key pair (a moment may be required). Messages are exchanged across **real TCP sockets**. Both terminals can send messages. `/quit` ends a side's session.

For two machines on your own trusted lab LAN, on the server use `--host 0.0.0.0` and on the client use `--host SERVER_LAN_IP`. Windows Firewall may prompt for access. The loopback setup is simpler and safer.

## Interactive commands

- `/mode PLAIN` — actual UTF-8 text on wire, no encryption.
- `/mode ECB` — AES-ECB with a fresh random AES key, RSA-OAEP wrapped per message. **Intentionally unsafe mode.**
- `/mode CBC` — AES-CBC and random IV, with RSA-wrapped AES key. **Unauthenticated and intentionally unsafe mode.**
- `/mode CBC_CMAC` — AES-CBC + independent AES-CMAC key, with both keys RSA-OAEP wrapped. Default and recommended **within this educational lab**.
- `/key 128`, `/key 192`, `/key 256` — set AES key length for subsequent messages (default 256). Every message gets fresh random keys.
- `/flip` — flip the lowest bit of byte 0 of the **next CBC mode packet's IV**, after the CMAC is computed, simulating bit injection in transit. Use `/mode CBC` and send an ASCII message starting with e.g. `Hello` to see `H` turn into `I`; repeat in `/mode CBC_CMAC` to see the packet rejected.
- `/quit` — exit.

`/flip` with `ECB` or `PLAIN` does not send anything; choose a CBC mode first. It remains pending until a CBC-mode message is sent.

## Wireshark

1. Start Wireshark before sending messages. For local loopback on Windows choose the **Npcap Loopback Adapter** (requires Npcap loopback support). Otherwise use two lab computers and capture on their Ethernet/Wi-Fi adapter.
2. Use the display filter `tcp.port == 50555`.
3. Right-click a packet, **Follow → TCP Stream** to inspect the JSON-framed messages.
4. In `PLAIN`, the UTF-8 message is base64-encoded under `data` for easy packet framing. **Base64 is not encryption:** decode it in Wireshark or Python to see the message.
5. In `ECB` or `CBC`, the `data` field is base64-encoded **ciphertext**. `wrapped_keys` holds an RSA-OAEP encrypted session-key payload. CBC includes `iv`.
6. In `CBC_CMAC`, you also see a 16-byte `tag`. The receiver rejects messages with modified authenticated IV/ciphertext. Use `/flip` to reproduce this result.

To decode an observed `data` field manually: `import base64; print(base64.b64decode('...'))`. This gives readable plaintext only in PLAIN mode; for the encrypted modes the result is raw ciphertext bytes.

**Caution:** The startup `hello` packets carry *public* RSA parameters `n` and `e`; this is normal. The receiver's RSA private key stays local. Wireshark cannot alone prove cryptographic correctness; run the known-answer tests as well.

## Tests

```powershell
.\.venv\Scripts\python.exe -m unittest -v test_aes_lab.py test_cmac_rsa.py test_chat.py
```
