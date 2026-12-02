# Enterprise Simulator

The simulator extends the HTTPS chat lab with a browser interface for a fictive company, **Meridian Dynamics**, and its external partner, **Corvane Logistics**. Every worker has a personal account. Each department has a private work queue and can create records and update their status. On first start the database is filled with a few weeks of invented history, such as tickets, HR requests, deals and chat threads, so the workspaces look like they are already in use.

| Workspace | Daily work |
| --- | --- |
| IT | Triage incidents, service requests, and maintenance tickets |
| HR | Track employee onboarding, leave, and payroll requests |
| Sales | Track leads, renewals, and expansions through negotiation and closure |
| Corvane Logistics (external partner) | Exchange messages through a dedicated channel with each department |

## Run locally

Use a Python interpreter with TLS 1.3 support and install the existing requirements. On Windows, you can use the existing virtual environment in the lab folder.

On Windows, double-click `Start_Enterprise.bat`; on a Raspberry Pi, run `./start_meridian.sh`. Either one creates the venv on first start. It then finds the hub on the network, or becomes the hub, and opens the workspace in its own window with presentation presets. See [One app on PC, Raspberry Pi and Android](#one-app-on-pc-raspberry-pi-and-android).

To run the hub by hand:

```sh
python -m pip install -r requirements.txt
python Hub_Setup.py --out certs/lan
python Enterprise_App.py --show-accounts
python Enterprise_App.py --host 0.0.0.0 --cert certs/lan/server.crt --key-file certs/lan/server.key --advertise --presets
```

A plain browser does not know the hub's self-signed certificate and warns once. The launcher's app window avoids that by pinning the hub key.

Open [https://localhost:55443](https://localhost:55443) and sign in as one of the workers listed by `--show-accounts`. In **Secure chat**, choose **Corvane Logistics** and confirm the boundary crossing before sending. A Corvane worker sees the message in their partner inbox and can reply.

## Workers and sign-in

| Organisation | Workers | How they sign in |
| --- | --- | --- |
| Meridian Dynamics IT | 6 (for example Priya Raman, IT Operations Lead) | Meridian SSO, email and password |
| Meridian Dynamics HR | 5 (for example Sofia Lindgren, HR Director) | Meridian SSO, email and password |
| Meridian Dynamics Sales | 6 (for example Marcus Reid, Head of Sales) | Meridian SSO, email and password |
| Corvane Logistics | 4 (for example Ingrid Halvorsen, Partner Account Manager) | Federated: SAML 2.0 through the Corvane identity provider |

All people, companies and data are fictive. Each worker's lab password is derived from the master key, so the server stores no password list, and `--show-accounts` prints them. Corvane passwords come from a separate secret that belongs to the Corvane identity provider. Meridian only holds federated accounts for Corvane staff and never sees their passwords. After five wrong passwords, an account is locked for 30 seconds.

**Single sign-on.** A successful Meridian sign-in sets an `HttpOnly`, `Secure`, `SameSite=Strict` `__Host-sso` cookie for eight hours. Each tab or reload uses that cookie to open its own encrypted session with a fresh ECDH key exchange, without asking for the password again. **Sign out** ends the single sign-on session on the server. To use two workers at once, for example IT and Corvane, use a second browser profile or a private window.

**SAML 2.0 federation (Corvane Logistics).** **Sign in with Corvane Logistics** starts the SP-initiated web browser SSO flow:

1. The gateway (service provider `https://gateway.meridian-dynamics.example/saml2`) sends an `AuthnRequest` to `/partner-idp/sso` with the HTTP-Redirect binding. It binds the request ID to the browser with a short-lived `__Host-saml-request` cookie.
2. The fictive Corvane identity provider (`https://idp.corvane-logistics.example/saml2`) checks that the request comes from the registered service provider and its `/saml/acs` endpoint. It then authenticates its own worker.
3. The identity provider returns a `Response` with the HTTP-POST binding. The response contains one assertion signed with RSA-SHA256 (XML-DSig, enveloped signature) using its own key in `enterprise-secrets/partner-idp.pem`.
4. The gateway accepts the assertion only if all of these checks pass:
   - The signature is valid against the identity provider certificate it trusts. The embedded `KeyInfo` is ignored.
   - The digest covers the assertion.
   - Exactly one assertion is present, so signature-wrapping attacks fail.
   - The issuer, audience, destination, recipient and `InResponseTo` values match.
   - The time window is valid, with 60 seconds of allowed clock skew.
   - The assertion has not been used before.
   - The browser's request cookie matches.

   It then maps the `NameID` email to a provisioned partner account and starts a single sign-on session.

The assertion signature follows the same XML-DSig profile as production SAML products: enveloped signature, Exclusive XML Canonicalization 1.0, RSA-SHA256 and SHA-256, through the `signxml` library. The gateway trusts only the IdP certificate it was configured with and continues with the signed bytes only. Both run on the same gateway origin under different paths for the lab.

**Avatars.** Every worker has an avatar slot, which currently shows their initials. To use pictures later, set `icon` in `Worker.profile()` (`Enterprise_Identity.py`) to an image path served by the gateway. The UI shows the image instead of the initials wherever the avatar appears.

The UI uses short enter, stagger, dialog and message animations. They are disabled when the system requests reduced motion.
## Trust levels

| Level | Route | Application and storage encryption | Chat content |
| --- | --- | --- | --- |
| 1 | Department records and same-department chat | AES-128-GCM | End-to-end: AES-128-GCM per message, key wrapped with RSA-OAEP-3072, signed with RSA-PSS-3072 |
| 2 | Chat between two departments | AES-256-GCM | End-to-end: AES-256-GCM per message, RSA-3072 key wrap and signature |
| 3 | Chat across the simulated enterprise boundary | AES-256-GCM with independent channel keys and explicit outbound confirmation | End-to-end: AES-256-GCM per message, wrapped with 24-hour RSA-3072 keys (forward secrecy), only for verified devices, padded, deleted after 7 days, password re-check every 10 minutes |

The server assigns the level from the authenticated workspace and destination. A department can read its own records and the chat channels it participates in. All browser traffic uses TLS 1.3. Business payloads also use route-bound authenticated encryption in both directions. The key for that layer comes from an ephemeral ECDH P-256 exchange at sign-in: the browser and gateway each derive the same session secret with HKDF over both public keys, so the secret never crosses the network, even inside TLS. Someone who can read decrypted TLS traffic, such as an HTTPS-inspecting proxy, still cannot open the payloads. The gateway's ECDH key is authenticated only by the TLS certificate, so an active attacker who can impersonate the gateway's certificate could still substitute it. The TLS cipher is negotiated separately from the application tier.

SQLite stores ciphertext for record fields, message bodies, sender and recipient names, statuses, and timestamps. It also stores opaque bucket IDs, random item IDs, and row order. The default database is `enterprise-data/lab.sqlite3`. The separate master key is generated in `enterprise-secrets/master.key`. Use `--database` and `--master-key` to place them on separate storage if needed. Back up the master key separately and restrict access to it. Restoring the database requires its original master key.

**End-to-end chat.** Each device creates its own RSA key pairs and never sends the private keys anywhere. Every chat message gets a fresh AES-GCM key that only the devices of the channel's members can unwrap, and is signed by the sending device. The hub stores and relays the sealed messages but cannot read them. A device that joins later receives older message keys from another member's device once that member has verified its safety code, so a device the hub invents gets no history. Each channel has a "Verify safety codes" list: if two workers see the same code for a device, nobody has swapped its keys. Messages created before end-to-end encryption are labelled "Hub-encrypted, before E2E".

**Level 3 in the demo.** Open the Corvane Logistics channel as an IT worker and try to send: the app refuses until you mark a partner device as verified in "Verify safety codes" (read the code aloud with the partner first). The partner then sees "Unverified sender" until they verify you back. On the Pi client the same steps are `/codes` and `/verify <first 8 characters>`. The format and its limits are in [PROTOCOL.md](PROTOCOL.md), sections 6 and 7.

The gateway is trusted to decrypt and route work records, and it runs the device-key directory. The partner workspace models an external identity on the same gateway. Delivery stays inside the simulator. The lab authenticates individual workers, but authorisation is per workspace: every worker in a department has the same access. It does not implement roles, physical network segments, or end-to-end encryption for work records. The tier choices are configured policy. Their performance impact has yet to be measured.

## One app on PC, Raspberry Pi and Android

All three platforms run the same workspace: the same screens, presets, animations and in-browser encryption. The hub serves it over TLS 1.3, and each platform opens it in an app window.

| Device | Install | Start |
| --- | --- | --- |
| PC (Windows 10/11) | Python 3.11+ and Edge (already installed) | Double-click `Start_Enterprise.bat` |
| Raspberry Pi OS (Bookworm, desktop) | `git clone` this repository, then `chmod +x start_meridian.sh` | `./start_meridian.sh` (add `--kiosk` for full screen) |
| Android 10+ | Install `MeridianWorkspace.apk` | Open **Meridian Workspace** |

`--install-shortcut` adds a desktop and menu shortcut on the PC or Pi.

### How the devices find each other

1. The PC and Pi launcher (`Meridian_App.py`) first looks for a hub on the local network for 3 seconds. Discovery uses mDNS / DNS-SD, the "zero-configuration DNS" that printers and Chromecasts use.
   - If a hub is found, the launcher opens the workspace from it.
   - If none is found, that machine becomes the hub. It serves TLS 1.3 on port 55443 and announces itself as `meridian-hub.local`, with the service type `_meridian-hub._tcp`.
2. The Android app listens for the same announcement on Wi-Fi and lists the hub. One tap connects.
3. The announcement carries the **hub key pin**: the base64 SHA-256 of the hub's public key. Each app accepts the hub's self-signed certificate only if it carries exactly that key.
   - On PC and Pi, this is Chromium's `--ignore-certificate-errors-spki-list` in a dedicated app profile.
   - On Android, the app checks the key in the WebView's certificate callback.
   - No certificate has to be imported anywhere, and no other certificate is accepted.
4. Multicast DNS is not authenticated. Each app therefore remembers a hub's key the first time you trust it (trust on first use, like SSH) and refuses that hub if its key ever changes.
   - The hub prints its pin when it starts, so you can compare the pin once on each device.
   - `Hub_Setup.py` renews the certificate when the IP address changes, but always keeps the same private key. The pin therefore never changes.

Typing an address still works when multicast is blocked, for example on guest Wi-Fi with client isolation:
- PC or Pi: `Meridian_App.py --address 192.168.1.20 --pin <pin>`
- Android: tap **Enter an address instead**.

### Presentation presets

The launcher starts the hub with `--presets`, so the sign-in page shows a **Presentation presets** panel with tabs for IT, HR, Sales and Corvane.
- One tap on a Meridian worker fills in their email and lab password visibly and signs in through Meridian SSO.
- One tap on a Corvane worker runs the full SAML 2.0 round trip. The Corvane identity provider page appears, fills in the password and signs in, then posts the signed assertion back to Meridian.

Presets publish every lab password to anyone who can reach the hub. Use them only for demos, and start the hub with `--no-presets` otherwise.

### Firewall

- **Windows:** the first time the hub starts, Windows asks whether Python may use the network. Allow it on **Private** networks. This covers port 55443 and the mDNS announcement. The Wi-Fi must be set to Private.
- **Raspberry Pi OS:** has no firewall by default. With `ufw`, run `sudo ufw allow 55443/tcp` and `sudo ufw allow 5353/udp`.

### Encryption per route (the same on every device)

| Route | Level | Cipher |
| --- | --- | --- |
| Same-department chat and records | 1 | AES-128-GCM |
| Chat between two Meridian departments | 2 | AES-256-GCM |
| Chat with Corvane Logistics | 3 | AES-256-GCM. Meridian senders must confirm. |

Chat messages are end-to-end encrypted on every device with that AES key size, the key wrapped with RSA-OAEP-3072 and the message signed with RSA-PSS-3072. Level 3 also uses 24-hour keys, verified recipients, padding, 7-day retention and a password re-check. All of this runs inside TLS 1.3, with a fresh session key from ephemeral ECDH P-256 at every sign-in.

### Headless Pi

A Pi without a desktop can use the terminal chat client. It needs only `cryptography` and `zeroconf`, and finds the hub by itself:

```sh
./start_pi_client.sh --email priya.raman@meridian-dynamics.example
./start_pi_client.sh --partner --email lea.fischer@corvane-logistics.example
```

Use one hub per lab: two hubs do not exchange messages with each other.

## Verification

```sh
python -m unittest -v test_enterprise test_interop
```

`test_interop.py` checks that the Python client reproduces `interop/vectors.json`, that the hub's own store opens what the client seals, and that Pi clients sign in to a live TLS 1.3 hub through SSO and SAML and exchange messages on Levels 1, 2 and 3.

`test_enterprise.py` also checks the end-to-end chat: the hub stores only sealed messages, refuses plain, forged, wrong-level or foreign-device messages, and a new device receives older message keys from another member's device. It also checks every Level 3 protection: forward secrecy after a key rotation, verified recipients, step-up, padding and expiry.
