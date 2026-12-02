"""Headless secure-chat client for Raspberry Pi OS (works on any OS with Python 3.10+).

For a Pi without a desktop. With a desktop, start_meridian.sh opens the full workspace instead.
Connects to an Enterprise Simulator hub on the LAN, signs in as a fictive worker and chats on
the same encrypted channels as the workspace app on PC, Pi and Android.

  python3 Pi_Client.py --email priya.raman@meridian-dynamics.example          # finds the hub by itself
  python3 Pi_Client.py --hub 192.168.1.20 --pin <hub key pin> --email ...
  python3 Pi_Client.py --partner --email lea.fischer@corvane-logistics.example

Commands inside the chat: /channels, /join <number>, /who, /codes, /verify <code>, /quit.
Anything else is sent. Level 3 (partner) messages go only to devices verified with /verify.
"""
import argparse
import getpass
import sys
import threading
from datetime import datetime

from pathlib import Path

from enterprise_client import (LEVEL_NAMES, DeviceKeys, HubClient, HubError, certificate_spki_pin,
                               normalize_pin)
import Enterprise_E2E as e2e

NAMES = {'it': 'IT', 'hr': 'HR', 'sales': 'Sales', 'partner': 'Corvane Logistics'}
POLL_SECONDS = 3


def channel_name(client, route):
    if route['level'] == 1:
        return f'Inside {NAMES[route["peer"]]}'
    return NAMES[route['peer']]


class Chat:
    def __init__(self, client, out=print):
        self.client = client
        self.out = out
        self.route = client.chat_routes[0]
        self.seen = set()
        self.lock = threading.Lock()
        self.stop = threading.Event()

    def author(self, message):
        person = self.client.person(message.get('author', ''))
        return person['name'] if person else NAMES.get(message['sender'], message['sender'])

    def show(self, messages, announce=False):
        for message in messages:
            if message['id'] in self.seen:
                continue
            self.seen.add(message['id'])
            when = datetime.fromisoformat(message['created']).astimezone().strftime('%d %b %H:%M')
            marker = '>' if message.get('author') == self.client.session['user']['email'] else ' '
            security = message.get('security')
            locked = ('[not sent to this device: the sender has not verified it]' if self.route['level'] == 3
                      else '[sent before this device joined; unlocks once a colleague verifies this device]')
            text = {'locked': locked,
                    'retired': '[unreadable: its short-lived Level 3 key was deleted (forward secrecy)]',
                    'invalid': '[REJECTED: signature or encryption check failed]'}.get(security, message.get('message'))
            badge = {'e2e': '', 'legacy': ' (hub-encrypted, before E2E)'}.get(security, '')
            if security == 'e2e' and not message.get('verified_sender', True) and self.route['level'] == 3:
                badge = ' (sender device NOT verified: compare safety codes)'
            self.out(f'{marker} [{when}] {self.author(message)}: {text}{badge}')
        if announce:
            self.out('')

    def join(self, route):
        with self.lock:
            self.route = route
            self.seen = set()
            self.out(f'\n=== {channel_name(self.client, route)} · {LEVEL_NAMES[route["level"]]} ===')
            self.show(self.client.read(route)[-15:], announce=True)

    def poll(self):
        while not self.stop.wait(POLL_SECONDS):
            try:
                with self.lock:
                    self.show(self.client.read(self.route))
            except HubError as exc:
                self.out(f'! {exc}')
                if exc.status == 401:
                    self.stop.set()
            except OSError as exc:
                self.out(f'! Connection problem: {exc}')

    def channels(self):
        for number, route in enumerate(self.client.chat_routes, 1):
            current = '*' if route['scope'] == self.route['scope'] else ' '
            self.out(f' {current}{number}. {channel_name(self.client, route):<20} {LEVEL_NAMES[route["level"]]}')

    def codes(self):
        """Safety codes of every device in the channel, so two people can compare them."""
        for device in self.client.directory(self.route).values():
            person = self.client.person(device['email'])
            mark = 'this device' if device['id'] == self.client.device.id else \
                'verified' if device['id'] in self.client.device.verified else 'not verified'
            self.out(f'  {e2e.safety_code(device["id"])}  {person["name"] if person else device["email"]:<20} ({mark})')

    def verify(self, code):
        wanted = code.replace(' ', '').lower()
        matches = [d for d in self.client.directory(self.route) if wanted and d.startswith(wanted) and len(wanted) >= 8]
        if len(matches) != 1:
            self.out('Type at least the first 8 characters of one safety code from /codes.')
            return
        self.client.device.verify(matches[0])
        self.out(f'Verified {e2e.safety_code(matches[0])}. Level 3 messages will now include this device.')

    def send(self, text, ask=input):
        route = self.route
        confirmed = False
        if route['level'] == 3 and self.client.session['workspace'] != 'partner':
            confirmed = ask('This message will leave the enterprise. Send it? [y/N] ').strip().lower() == 'y'
            if not confirmed:
                self.out('Not sent.')
                return
        try:
            sent = self.client.send(route, text, confirmed)
        except HubError as exc:
            if exc.status != 428:
                raise
            # Step-up: Level 3 needs a password check from the last few minutes.
            self.client.step_up(getpass.getpass(f'{exc} Password: '))
            sent = self.client.send(route, text, confirmed)
        with self.lock:
            if route is self.route:
                self.show([sent])


def main():
    parser = argparse.ArgumentParser(description='Secure chat client for the Enterprise Simulator hub.')
    parser.add_argument('--hub', help='Hub address, e.g. 192.168.1.20. Without it the hub is found on the LAN.')
    pin = parser.add_mutually_exclusive_group()
    pin.add_argument('--pin', help='Hub key pin (printed by the hub at start).')
    pin.add_argument('--cert', help='Copy of the hub certificate (server.crt) to pin.')
    parser.add_argument('--email', required=True)
    parser.add_argument('--partner', action='store_true', help='Sign in through the Corvane SAML 2.0 IdP.')
    args = parser.parse_args()

    if args.hub:
        if not (args.pin or args.cert):
            parser.exit(2, '--hub needs --pin or --cert.\n')
        host, _, port = args.hub.partition(':')
        try:
            fingerprint = normalize_pin(args.pin) if args.pin else certificate_spki_pin(args.cert)
        except (OSError, ValueError) as exc:
            parser.exit(2, f'{exc}\n')
    else:
        from Hub_Discovery import discover
        hubs = discover(3.0, first=True)
        if not hubs:
            parser.exit(1, 'No hub announced itself on this network. Use --hub and --pin.\n')
        host, port, fingerprint = hubs[0]['address'], hubs[0]['port'], hubs[0]['pin']
        print(f'Found {hubs[0]["name"]} at {host}:{port}, key pin {fingerprint}')
    # This device's end-to-end keys: RSA-3072 private keys that never leave this machine.
    keys_file = Path.home() / '.local/share/meridian-workspace/e2e' / f'{args.email.strip().lower()}.pem'
    if not keys_file.exists():
        print('Creating this device\'s end-to-end encryption keys (RSA-3072, a few seconds on a Pi)...')
    client = HubClient(host, port or 55443, fingerprint, device=DeviceKeys.load_or_create(keys_file))
    password = getpass.getpass(f'Password for {args.email}: ')
    try:
        session = (client.login_partner if args.partner else client.login)(args.email.strip().lower(), password)
    except (HubError, OSError) as exc:
        parser.exit(1, f'Sign-in failed: {exc}\n')
    user = session['user']
    method = 'SAML 2.0 via Corvane Logistics' if session['method'] == 'saml' else 'Meridian SSO'
    print(f'Signed in as {user["name"]} ({user["title"]}, {NAMES[session["workspace"]]}) · {method}')
    print(f'Hub key pinned: {fingerprint[:16]}… · TLS 1.3 · ECDH P-256 session key')
    print(f'End-to-end: messages are sealed on this device. Safety code {e2e.safety_code(client.device.id)}')

    chat = Chat(client)
    chat.channels()
    chat.join(chat.route)
    threading.Thread(target=chat.poll, daemon=True).start()
    print('Type a message and press Enter. Commands: /channels /join <n> /who /codes /verify <code> /quit')
    try:
        while not chat.stop.is_set():
            line = input().strip()
            if not line:
                continue
            if line in ('/quit', '/exit'):
                break
            if line == '/channels':
                chat.channels()
            elif line.startswith('/join'):
                try:
                    chat.join(client.chat_routes[int(line.split()[1]) - 1])
                except (IndexError, ValueError):
                    print('Use /join <number> from /channels.')
            elif line == '/who':
                peers = {session['workspace'], chat.route['peer']}
                for person in client.session['people']:
                    if person['workspace'] in peers:
                        print(f'  {person["initials"]:<3} {person["name"]:<20} {person["title"]}')
            elif line == '/codes':
                chat.codes()
            elif line.startswith('/verify'):
                chat.verify(line.removeprefix('/verify'))
            elif line.startswith('/'):
                print('Unknown command.')
            else:
                try:
                    chat.send(line)
                except HubError as exc:
                    print(f'! {exc}')
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        chat.stop.set()
        try:
            client.logout()
        except (HubError, OSError):
            pass
        print('Signed out.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
