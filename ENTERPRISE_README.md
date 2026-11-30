# Enterprise Simulator

The simulator extends the HTTPS chat lab with a browser interface. Each department has a private work queue and can create records and update their status.

| Workspace | Daily work |
| --- | --- |
| IT | Triage incidents, service requests, and maintenance tickets |
| HR | Track employee onboarding, leave, and payroll requests |
| Sales | Track leads, renewals, and expansions through negotiation and closure |
| External partner | Exchange messages through a dedicated channel with each department |

## Run locally

Use a Python interpreter with TLS 1.3 support and install the existing requirements. On Windows, you can use the existing virtual environment in the lab folder.

On Windows, double-click `Start_Enterprise.bat`: it creates the venv and certificate if missing, prints the access codes, opens the browser and starts the server.

```sh
python -m pip install -r requirements.txt
python Generate_TLS_Cert.py --out certs/enterprise
python Enterprise_App.py --show-codes
python Enterprise_App.py --cert certs/enterprise/server.crt --key-file certs/enterprise/server.key
```

Generate the certificate once. For browser testing, use a certificate trusted by the device and valid for the URL you open. The generated certificate is self-signed. On a Windows lab machine, it can be trusted for this exercise by importing its public certificate into the current user's trusted roots, then removing it when the exercise is over. Alternatively, supply a certificate issued by a trusted lab CA and its server key.

Open [https://localhost:55443](https://localhost:55443), choose a workspace, and enter its matching access code from the terminal. Open another tab to sign in as a different workspace and exchange messages. In a department, choose **External partner** in **Secure chat** and confirm the boundary crossing before sending. In the partner workspace, open the sending department's channel to see the message and reply.

Codes are shared per workspace. Each browser tab holds a separate session in memory until sign-out, refresh, or expiry. The server expires sessions after eight hours. Keep the codes inside the lab.

## Trust levels

| Level | Route | Application and storage encryption |
| --- | --- | --- |
| 1 | Department records and same-department chat | AES-128-GCM |
| 2 | Chat between two departments | AES-256-GCM |
| 3 | Chat across the simulated enterprise boundary | AES-256-GCM with independent channel keys and explicit outbound confirmation |

The server assigns the level from the authenticated workspace and destination. A department can read its own records and the chat channels it participates in. All browser traffic uses TLS 1.3. Business payloads also use route-bound authenticated encryption in both directions. The key for that layer comes from an ephemeral ECDH P-256 exchange at sign-in: the browser and gateway each derive the same session secret with HKDF over both public keys, so the secret never crosses the network, even inside TLS. Someone who can read decrypted TLS traffic, such as an HTTPS-inspecting proxy, still cannot open the payloads. The gateway's ECDH key is authenticated only by the TLS certificate, so an active attacker who can impersonate the gateway's certificate could still substitute it. The TLS cipher is negotiated separately from the application tier.

SQLite stores ciphertext for record fields, message bodies, sender and recipient names, statuses, and timestamps. It also stores opaque bucket IDs, random item IDs, and row order. The default database is `enterprise-data/lab.sqlite3`. The separate master key is generated in `enterprise-secrets/master.key`. Use `--database` and `--master-key` to place them on separate storage if needed. Back up the master key separately and restrict access to it. Restoring the database requires its original master key.

The gateway is trusted to decrypt and route messages. The partner workspace models an external identity on the same gateway. Delivery stays inside the simulator. The lab uses workspace-level access codes and logical compartments. It does not implement individual roles, physical network segments, or end-to-end encryption between browsers. The tier choices are configured policy. Their performance impact has yet to be measured.

## Raspberry Pi and Android

Run the Python gateway on Raspberry Pi OS. Use a certificate whose subject alternative name matches the Pi's LAN hostname or IP address. The existing certificate generator accepts repeatable `--dns` and `--ip` options for lab testing. Use a certificate chain Android trusts for Chrome testing.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python Enterprise_App.py --show-codes
python Enterprise_App.py --host 0.0.0.0 --cert /path/to/server-chain.pem --key-file /path/to/server.key
```

On the same lab LAN, open the matching HTTPS address on Android Chrome, for example `https://pi-lab.example:55443`. Sign into each department using separate tabs. The Pi hosts the simulator and Android runs the browser client. Use a separate device or browser session for the partner when tracing the simulated boundary.

## Verification

```sh
python -m unittest -v test_enterprise
```
