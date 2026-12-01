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

On Windows, double-click `Start_Enterprise.bat`: it creates the venv and certificate if missing, prints the fictive worker accounts and their lab passwords, opens the browser and starts the server.

```sh
python -m pip install -r requirements.txt
python Generate_TLS_Cert.py --out certs/enterprise
python Enterprise_App.py --show-accounts
python Enterprise_App.py --cert certs/enterprise/server.crt --key-file certs/enterprise/server.key
```

Generate the certificate once. For browser testing, use a certificate trusted by the device and valid for the URL you open. The generated certificate is self-signed. On a Windows lab machine, it can be trusted for this exercise by importing its public certificate into the current user's trusted roots, then removing it when the exercise is over. Alternatively, supply a certificate issued by a trusted lab CA and its server key.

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

| Level | Route | Application and storage encryption |
| --- | --- | --- |
| 1 | Department records and same-department chat | AES-128-GCM |
| 2 | Chat between two departments | AES-256-GCM |
| 3 | Chat across the simulated enterprise boundary | AES-256-GCM with independent channel keys and explicit outbound confirmation |

The server assigns the level from the authenticated workspace and destination. A department can read its own records and the chat channels it participates in. All browser traffic uses TLS 1.3. Business payloads also use route-bound authenticated encryption in both directions. The key for that layer comes from an ephemeral ECDH P-256 exchange at sign-in: the browser and gateway each derive the same session secret with HKDF over both public keys, so the secret never crosses the network, even inside TLS. Someone who can read decrypted TLS traffic, such as an HTTPS-inspecting proxy, still cannot open the payloads. The gateway's ECDH key is authenticated only by the TLS certificate, so an active attacker who can impersonate the gateway's certificate could still substitute it. The TLS cipher is negotiated separately from the application tier.

SQLite stores ciphertext for record fields, message bodies, sender and recipient names, statuses, and timestamps. It also stores opaque bucket IDs, random item IDs, and row order. The default database is `enterprise-data/lab.sqlite3`. The separate master key is generated in `enterprise-secrets/master.key`. Use `--database` and `--master-key` to place them on separate storage if needed. Back up the master key separately and restrict access to it. Restoring the database requires its original master key.

The gateway is trusted to decrypt and route messages. The partner workspace models an external identity on the same gateway. Delivery stays inside the simulator. The lab authenticates individual workers, but authorisation is per workspace: every worker in a department has the same access. It does not implement roles, physical network segments, or end-to-end encryption between browsers. The tier choices are configured policy. Their performance impact has yet to be measured.

## PC, Raspberry Pi and Android on one LAN

Three clients chat through one hub with the same protocol. [PROTOCOL.md](PROTOCOL.md) describes it.

| Device | Client | Start |
| --- | --- | --- |
| PC (Windows) | Browser UI, plus the hub itself | `Start_Enterprise_Hub.bat` |
| Raspberry Pi OS | Hub (optional) and/or the terminal client `Pi_Client.py` | `./start_pi_hub.sh`, `./start_pi_client.sh …` |
| Android 10+ | Native app in `android/` (see [android/README.md](android/README.md)) | Install the APK from Android Studio |

The hub assigns the encryption level from the route, not from the device. The browser, `Pi_Client.py` and the Android app all derive the same keys:

| Route | Level | Cipher |
| --- | --- | --- |
| Same-department chat and records | 1 | AES-128-GCM |
| Chat between two Meridian departments | 2 | AES-256-GCM |
| Chat with Corvane Logistics | 3 | AES-256-GCM. Meridian senders must confirm. |

All of this runs inside TLS 1.3, with a session key from ephemeral ECDH P-256.

### 1. Start one hub

Run the hub on either the PC or the Raspberry Pi. Every other device connects to it.

- **PC:** double-click `Start_Enterprise_Hub.bat`.
- **Raspberry Pi** (Raspberry Pi OS Bookworm, Python 3.11): copy or `git clone` this repository to the Pi, then run `chmod +x start_pi_hub.sh start_pi_client.sh` and `./start_pi_hub.sh`. With the hub on the Pi, the Pi and the phone can chat without a PC.

Both scripts run `Hub_Setup.py` first. It creates `certs/lan/server.crt`, valid for 30 days, whose subject alternative names include the machine's LAN IP addresses, its host name and `<hostname>.local`. It recreates the certificate when the IP address changes. It then prints:

```
Hub addresses for the Pi and Android clients:
  https://192.168.1.20:55443
  https://pi-lab.local:55443
Hub certificate SHA-256 fingerprint (pin this on every client):
  AB:CD:…
```

The hub prints the same fingerprint again when it starts. The worker accounts and lab passwords are printed too, or run `Enterprise_App.py --show-accounts`.

**Firewall.**
- On a Windows hub, allow inbound TCP 55443 once, from an administrator PowerShell:

  ```powershell
  New-NetFirewallRule -DisplayName "Enterprise Simulator hub" -Direction Inbound -Protocol TCP -LocalPort 55443 -Action Allow -Profile Private
  ```

  The Wi-Fi network must use the Private profile.
- Raspberry Pi OS has no firewall enabled by default. If you use `ufw`, run `sudo ufw allow 55443/tcp`.

### 2. Connect the clients

- **PC browser:** open `https://localhost:55443` on the hub PC, or `https://<hub-ip>:55443` from another PC. Browsers need the certificate trusted once. Import `certs/lan/server.crt` into the trusted roots for the lab, and remove it afterwards.
- **Raspberry Pi terminal client.** It needs only `cryptography`; `start_pi_client.sh` creates `.venv-client` on first run.

  ```sh
  ./start_pi_client.sh --hub 192.168.1.20 --pin "AB:CD:…" --email priya.raman@meridian-dynamics.example
  ./start_pi_client.sh --hub 192.168.1.20 --pin "AB:CD:…" --partner --email lea.fischer@corvane-logistics.example
  ```

  Instead of `--pin`, `--cert hub.crt` pins a copied certificate file. Inside the chat, use `/channels`, `/join <n>`, `/who` and `/quit`. Level 3 messages ask for confirmation before they leave the enterprise.
- **Android:** enter the hub address, the fingerprint, the email and the password. Tick **Corvane Logistics** for SAML partner sign-in.

The Pi and Android clients pin the hub certificate by fingerprint, so they need no certificate import. They refuse anything but TLS 1.3. When the certificate is renewed after 30 days or an IP change, copy the new fingerprint to each client.

One hub per lab: two hubs do not exchange messages with each other. Every device must point at the same hub.

## Verification

```sh
python -m unittest -v test_enterprise test_interop
```

`test_interop.py` performs these checks:
- The Python client and the Android Java core (compiled with a desktop JDK when `javac` is available) reproduce `interop/vectors.json`.
- The hub's own store opens what the clients seal.
- Pi clients and the Java core sign in to a live TLS 1.3 hub through SSO and SAML.
- Messages pass between them on Levels 1, 2 and 3.