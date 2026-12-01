# Enterprise Simulator wire protocol

Every client speaks this protocol: the workspace app (`enterprise_ui/`, opened by `Meridian_App.py` on PC and Pi and by the Android app in `android/`) and the terminal client (`Pi_Client.py`, `enterprise_client.py`). All of them connect to one hub that runs `Enterprise_App.py`. The hub can be the PC or a Raspberry Pi. Because every client uses the same keys, labels and envelopes, a message written on one device can be read on any other.

`interop/vectors.json` holds fixed inputs with the outputs each implementation must reproduce. `test_interop.py` checks the Python client against those vectors and against a live hub.

## 1. Transport

- HTTPS over TLS 1.3 only. The hub refuses older versions.
- Clients pin the hub by its **key pin**: base64 SHA-256 of the certificate's SubjectPublicKeyInfo (the format of Chromium's `--ignore-certificate-errors-spki-list`). The hub prints it when it starts. The key survives certificate renewal, so the pin stays the same. Clients check it after the handshake and before sending a request byte. The terminal client also still accepts a hex SHA-256 certificate fingerprint.
- Discovery: the hub announces `_meridian-hub._tcp.local.` over mDNS / DNS-SD, with host `meridian-hub.local` and TXT keys `pin`, `v=1`, `machine`, `org`, `path`. The announcement is unauthenticated, so clients remember the pin per hub (trust on first use) and refuse a hub whose pin changes.
- Port 55443 by default.

## 2. Sign-in

| Who | Flow | Result |
| --- | --- | --- |
| Meridian worker (IT, HR, Sales) | `POST /sso/login` with JSON `{"email", "password"}` | `Set-Cookie: __Host-sso=…` |
| Corvane Logistics worker | SAML 2.0 SP-initiated flow, see below | `Set-Cookie: __Host-sso=…` |

The SAML flow for a native client is the same one a browser follows:

1. `GET /saml/login` returns `303`, a `Location` of `/partner-idp/sso?SAMLRequest=…`, and `Set-Cookie: __Host-saml-request=…`.
2. `POST /partner-idp/sso` as a form (`SAMLRequest`, `email`, `password`) returns an HTML page. Its form posts to `https://<hub>/saml/acs` with a hidden `SAMLResponse`.
3. `POST /saml/acs` as a form (`SAMLResponse`), sent with the `__Host-saml-request` cookie, returns `303` and `Set-Cookie: __Host-sso=…`.

The hub verifies the signed assertion: Exclusive C14N, RSA-SHA256, issuer, audience, time window, replay, and that the request is bound to this client.

`POST /sso/logout` ends the single sign-on session and the API session given in `Authorization`.

## 3. Session key (ephemeral ECDH P-256)

1. The client generates a P-256 key pair and sends `POST /api/session` with `{"client_key": base64(Q_c)}` and the SSO cookie. `Q_c` is the 65-byte uncompressed point `04‖X‖Y`.
2. The hub answers with a new key pair: `{"token", "server_key": base64(Q_s), "workspace", "user", "people", "routes", …}`.
3. Both sides compute `Z` = the x-coordinate of the ECDH result (32 bytes), then:

```
session_secret = HKDF-SHA256(IKM = Z, salt = "enterprise-lab-v1",
                             info = "session:" ‖ workspace ‖ Q_c ‖ Q_s, L = 32)
```

`session_secret` never crosses the network. Later requests carry `Authorization: Bearer <token>`.

## 4. Routes and trust levels

The hub assigns the routes from the authenticated workspace (`routes` in the session response):

| Level | Route | Example scope | AES-GCM key |
| --- | --- | --- | --- |
| 1 | Within a department: work records and same-department chat | `work:it`, `chat:it` | 128-bit |
| 2 | Between two Meridian departments | `chat:hr:it` | 256-bit |
| 3 | Across the enterprise boundary, with Corvane Logistics | `chat:it:partner` | 256-bit. Meridian senders must set `"confirmed": true`. |

Chat scopes are `chat:` followed by the two workspace names, sorted and joined with `:`.

## 5. Envelopes

For each request or response:

```
label   = "http:" ‖ direction ‖ ":" ‖ level ‖ ":" ‖ scope        (ASCII)
key     = HKDF-SHA256(IKM = session_secret, salt = "enterprise-lab-v1", info = label,
                      L = 16 for level 1, 32 for levels 2 and 3)
box     = nonce(12 random bytes) ‖ AES-GCM(key, nonce, plaintext = UTF-8 JSON, AAD = label)
```

`box` is 12 bytes of nonce followed by the ciphertext and a 16-byte tag. It travels as `{"box": base64(box)}`.

| Call | Request envelope | Response envelope |
| --- | --- | --- |
| `GET /api/data/<scope>` | none | `read`: an array of records or messages |
| `POST /api/data/<scope>` | `write`: `{"id": uuid4, "message", "confirmed"}` for chat | `ack`: the stored message |

Each direction derives its own key, and the label is bound as AAD. As a result, an envelope cannot be replayed into another route, level or direction.

A stored chat message is `{"id", "sender": workspace, "recipient": workspace, "author": email, "message", "created": ISO-8601 UTC}`. The hub keeps it in SQLite, encrypted again under a storage key with the same level-dependent key size.

## 6. Trust model and limits

- The hub decrypts and re-encrypts every message, so this is not end-to-end encryption between devices.
- The certificate pin protects native clients against a different certificate, even one signed by a trusted CA.
- Lab passwords, accounts and data are fictive.
