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
| `POST /api/data/<scope>` | `write`: `{"id": uuid4, "e2e": sealed message, "confirmed"}` for chat, or `{"share": …}` (section 6) | `ack`: the stored message |

Each direction derives its own key, and the label is bound as AAD. As a result, an envelope cannot be replayed into another route, level or direction.

A stored chat message is `{"id", "sender": workspace, "recipient": workspace, "author": email, "e2e": sealed message, "created": ISO-8601 UTC}`. The hub keeps it in SQLite, encrypted again under a storage key with the same level-dependent key size. Messages seeded before end-to-end encryption carry a plain `"message"` instead of `"e2e"`; apps label them "Hub-encrypted, before E2E".

## 6. End-to-end chat (RSA + AES)

Chat content is encrypted on the sending device and decrypted only on the receiving devices. The envelopes above still protect it in transit, but the hub holds no key that opens a chat message. Work records are not end-to-end: the hub must read them to enforce statuses and versions.

**Device keys.** Every device (browser profile, Android app, Pi client) creates two key pairs the first time a worker signs in, and keeps the private halves: in the browser they are non-extractable WebCrypto keys in IndexedDB, in the Pi client a PEM file with mode 0600.

- `enc`: RSA-OAEP-3072, SHA-256 and MGF1-SHA-256, no label. Receives message keys.
- `sig`: RSA-PSS-3072, SHA-256 and MGF1-SHA-256, 32-byte salt. Signs what the device sends.

`device id = hex(SHA-256(enc SPKI ‖ sig SPKI))[:32]`. Shown in groups of four, it is the device's **safety code**.

| Call | Body | Answer |
| --- | --- | --- |
| `POST /api/e2e/devices` | `{"enc": base64 SPKI, "sig": base64 SPKI}` | `{"id"}`. At most 8 devices per worker. |
| `GET /api/e2e/devices/<chat scope>` | none | `{"devices": [{"id", "email", "enc", "sig", "created"}]}` for every worker in both workspaces |

Public keys are not secret, so these calls use plain JSON inside TLS 1.3 with the bearer token.

**Sealing a message.** For each message the sender:

```
k    = random AES key: 16 bytes on level 1, 32 bytes on levels 2 and 3
aad  = "meridian-e2e:v1|" scope "|" level "|" id "|" author "|" device
ct   = AES-GCM(k, iv = 12 random bytes, plaintext = UTF-8 JSON {"message": text}, AAD = aad)
keys = {device id: RSA-OAEP(device.enc, k)} for every channel device, including its own
sig  = RSA-PSS(own sig key, "meridian-e2e-sig:v1|" scope "|" level "|" id "|" author "|" device "|" iv "|" ct)
e2e  = {"v": 1, "level", "device", "iv", "ct", "keys", "sig"}     (iv, ct, keys and sig in base64)
```

The hub checks the format, that `device` belongs to the signed-in author, that every key is addressed to a device of the channel, and the signature. It cannot check the content.

**Opening a message.** A receiver looks up the sending device in the directory, requires that it belongs to `author`, verifies the signature, unwraps its own key, checks its length against the level and decrypts. Any failure shows the message as rejected. A message with no key for this device is "locked".

**History for new devices.** A device that joins later cannot read older messages. Any member device that can read a message wraps its key for missing devices **that a person verified on that member device** (by comparing safety codes) and posts `{"share": {message id: {device id: wrapped key}}}` to the chat route. The hub adds only keys for channel devices that do not have one yet; it never replaces a key, and the signed ciphertext cannot change, so a bad share can only produce a key that fails to open the message.

### Level 3: the partner boundary

Messages to and from Corvane Logistics are the most sensitive, so Level 3 adds five protections on top of the format above. All of them use the same RSA and AES primitives.

| Protection | How | Enforced by |
| --- | --- | --- |
| Forward secrecy | Message keys are wrapped only with a **short-lived RSA-OAEP-3072 key** per device, signed by the device's long-term RSA-PSS key and replaced every 24 hours. The old private key is deleted, so a later theft of the device cannot open older Level 3 messages. | Devices; the hub refuses keys not wrapped for each device's current short-lived key |
| Verified recipients | A message is sealed only for devices whose safety code a person marked as verified on the sending device. A device the sender has not verified receives nothing. Receivers see "Unverified sender" until they verify the sender's device too. | Devices (the hub is the party this protects against) |
| Step-up sign-in | A Meridian sender whose last password check is older than 10 minutes gets `428` and must call `POST /api/e2e/step-up` with `{"password"}` first. Partner staff are authenticated by their own IdP. | Hub |
| Hidden length | The plaintext is `{"message": text, "pad": spaces}` padded to a multiple of 256 bytes. | Hub checks `(len(ct) - 16) mod 256 = 0` |
| Retention | End-to-end Level 3 messages are deleted from the hub 7 days after they were sent. Seeded pre-E2E history is not affected. | Hub |

A short-lived key is registered with `POST /api/e2e/l3key`:

```
key id  = hex(SHA-256(SPKI))[:32]
body    = {"device", "enc": base64 SPKI, "created", "expires", "sig"}      (expires - created ≤ 24 h, ISO 8601 with offset)
sig     = RSA-PSS(device sig key, "meridian-e2e-l3key:v1|" device "|" key id "|" created "|" expires)
```

The Level 3 directory entry carries it as `"l3"`. Senders check its signature against the device's `sig` key (which the safety code commits to) before using it. A Level 3 `e2e` object adds `"epochs": {device id: short-lived key id}` for every wrapped key. Level 3 history is never re-shared with new devices (`share` is refused), because that would undo forward secrecy. A message wrapped for a key the device has already deleted shows as "Key retired".

## 7. Trust model and limits

- Chat is end-to-end encrypted, but the hub runs the public-key directory. A malicious hub could add a device of its own or substitute a key. Workers detect that by comparing safety codes ("Verify safety codes" in each channel).
- RSA-3072 gives about 128-bit security, matching AES-128 on level 1; AES-256 on levels 2 and 3 is stronger than the key wrap.
- Levels 1 and 2 have no forward secrecy: whoever steals a device's private key can read the messages wrapped for it. Level 3 limits that to the current short-lived key, at most 24 hours of partner traffic. Removing a lost device is not implemented in the lab.
- Verification is recorded per device, in that device's own storage. A worker with two devices verifies on each.
- The hub could still drop or delay Level 3 messages; it cannot read, change or forge them. Signed delivery receipts and a hash chain would make that visible, but are not implemented.
- Metadata (who wrote to which channel, and when) stays visible to the hub.
- The web app is served by the hub. A hub that changed `e2e.js` could steal keys, which is a limit of every web-based E2E design; the Pi client does not have it.
- The certificate pin protects native clients against a different certificate, even one signed by a trusted CA.
- Lab passwords, accounts and data are fictive.
