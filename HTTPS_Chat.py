"""HTTPS/TLS 1.3 chat, using the educational AES/RSA/GCM packet formats.

HTTP requests and responses travel inside actual TLS 1.3 connections.
This app runs two terminals on localhost; it is not an internet-ready messenger.
"""
import argparse
import http.client
import json
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from Chat_App import MODES, make_chat_packet, decode_chat_packet
from RSA_Key_Encryption import generate_rsa_keys, RSAPublicKey

PORT = 54443
MAX_BODY = 130000


def tls_server_context(cert_file, key_file):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(str(cert_file), str(key_file))
    return context


def tls_client_context(cert_file):
    # Verify both certificate signature and hostname; never use CERT_NONE.
    context = ssl.create_default_context(cafile=str(cert_file))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname = True
    return context


class ChatStore:
    def __init__(self, server_public):
        self.server_public = server_public
        self.client_public = None
        self.messages = []
        self.cond = threading.Condition()
        self.next_id = 0

    def register_client(self, key):
        with self.cond:
            if self.client_public is not None:
                raise ValueError('Client identity already registered')
            self.client_public = key
            self.cond.notify_all()

    def add_message(self, sender, packet):
        with self.cond:
            self.next_id += 1
            self.messages.append({'id': self.next_id, 'sender': sender, 'packet': packet})
            # Educational lab: bounded RAM history; long-running production apps need persistence.
            if len(self.messages) > 500:
                self.messages = self.messages[-500:]
            self.cond.notify_all()
            return self.next_id

    def messages_for(self, receiver, after, timeout=6):
        with self.cond:
            def collect():
                return [m for m in self.messages if m['id'] > after and m['sender'] != receiver]
            result = collect()
            if not result and timeout:
                self.cond.wait_for(lambda: bool(collect()), timeout=timeout)
                result = collect()
            return result


class ChatHTTPHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    server_version = 'AES-HTTPS-Lab/1.0'

    def log_message(self, format, *args):
        # Avoid very noisy output from periodic long-poll HTTP requests.
        return

    def reply(self, status, obj):
        body = json.dumps(obj, separators=(',', ':')).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path)
        state = self.server.state
        if path.path == '/api/identity':
            key = state.server_public
            self.reply(200, {'type': 'hello', 'n': str(key.n), 'e': key.e})
            return
        if path.path == '/api/messages':
            qs = parse_qs(path.query)
            if qs.get('recipient') != ['client']:
                self.reply(400, {'error': 'Only client polling is supported by this endpoint'})
                return
            try:
                after = int(qs.get('after', ['0'])[0])
                if after < 0:
                    raise ValueError()
            except ValueError:
                self.reply(400, {'error': 'Invalid after index'})
                return
            self.reply(200, {'messages': state.messages_for('client', after)})
            return
        self.reply(404, {'error': 'Not found'})

    def do_POST(self):
        try:
            length = int(self.headers.get('Content-Length', '-1'))
            if not 0 <= length <= MAX_BODY:
                self.reply(413, {'error': 'Invalid request size'})
                return
            body = json.loads(self.rfile.read(length))
            if not isinstance(body, dict):
                raise ValueError('Expected JSON object')
        except (ValueError, json.JSONDecodeError):
            self.reply(400, {'error': 'Malformed JSON request'})
            return
        state = self.server.state
        if self.path == '/api/identity':
            try:
                n, e = int(body['n']), int(body['e'])
                if not (2048 <= n.bit_length() <= 4096 and e == 65537):
                    raise ValueError('Invalid RSA public key parameters')
                state.register_client(RSAPublicKey(n, e))
            except (ValueError, KeyError, TypeError) as exc:
                self.reply(400, {'error': str(exc)})
                return
            print('\nHTTPS client registered; you may send messages now.', flush=True)
            self.reply(200, {'ok': True})
            return
        if self.path == '/api/messages':
            if state.client_public is None:
                self.reply(409, {'error': 'Client must register its RSA public key first'})
                return
            packet = body.get('packet')
            if not isinstance(packet, dict) or packet.get('type') != 'message':
                self.reply(400, {'error': 'Invalid packet'})
                return
            state.add_message('client', packet)
            self.reply(200, {'ok': True})
            return
        self.reply(404, {'error': 'Not found'})


class ChatHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, state, context):
        super().__init__(address, ChatHTTPHandler)
        self.state = state
        self.socket = context.wrap_socket(self.socket, server_side=True)


class HTTPSClient:
    """Verified HTTPS connection; one instance should be used from one thread."""
    def __init__(self, host, port, context):
        self.conn = http.client.HTTPSConnection(host, port, context=context, timeout=15)
        self.reported_tls = False

    def request(self, method, path, data=None):
        body = None if data is None else json.dumps(data, separators=(',', ':')).encode('utf-8')
        headers = {} if body is None else {'Content-Type': 'application/json'}
        self.conn.request(method, path, body=body, headers=headers)
        response = self.conn.getresponse()
        if not self.reported_tls and self.conn.sock is not None:
            print(f'HTTPS established: {self.conn.sock.version()}, '
                  f'cipher={self.conn.sock.cipher()[0]}', flush=True)
            self.reported_tls = True
        content = response.read()
        result = json.loads(content)
        if response.status != 200:
            raise ValueError(f'HTTP {response.status}: {result}')
        return result

    def close(self):
        self.conn.close()


def print_help():
    print('Modes: PLAIN, ECB, CBC, CBC_CMAC, GCM (default)')
    print('Commands: /mode GCM | /mode CBC | /mode ECB | /mode CBC_CMAC | /mode PLAIN')
    print('          /key 128 | /key 192 | /key 256 | /flip | /quit')
    print('Wireshark display filter: tcp.port == 54443')
    print('TLS encrypts the *entire HTTP request*, even when mode is PLAIN.')


def terminal_loop(role, get_peer, send_packet, private_key, stop):
    selected_mode, key_bits, inject, sent_seq = 'GCM', 256, False, 0
    print_help()
    while not stop.is_set():
        try:
            entry = input('You > ')
        except (EOFError, KeyboardInterrupt):
            break
        command = entry.strip()
        if command == '/quit':
            break
        if command.startswith('/mode '):
            candidate = command.split(maxsplit=1)[1].upper()
            if candidate in MODES:
                selected_mode = candidate
                print('App encryption mode:', selected_mode)
            else:
                print('Choose:', ', '.join(MODES))
            continue
        if command.startswith('/key '):
            candidate = command.split(maxsplit=1)[1]
            if candidate in ('128', '192', '256'):
                key_bits = int(candidate)
                print('AES key size:', key_bits)
            else:
                print('Choose 128, 192, or 256')
            continue
        if command == '/flip':
            inject = True
            print('Next GCM ciphertext bit or CBC IV bit will be flipped.')
            continue
        if not entry:
            continue
        if entry.startswith('/'):
            print('Unknown command')
            continue
        peer_key = get_peer()
        if peer_key is None:
            print('Peer not connected yet')
            continue
        try:
            packet = make_chat_packet(entry, selected_mode, key_bits, peer_key,
                                      sent_seq + 1, inject=inject)
            send_packet(packet)
            sent_seq += 1
            print(f'Sent #{sent_seq} via HTTPS/TLS 1.3; app mode={selected_mode}')
            if inject:
                print('One bit was modified AFTER generating ciphertext/tag.')
            inject = False
        except (ValueError, OSError, ssl.SSLError) as exc:
            print('Send failed:', exc)
    stop.set()


def server_main(host, port, cert, key, rsa_bits):
    private, public = generate_rsa_keys(rsa_bits)
    state = ChatStore(public)
    server = ChatHTTPServer((host, port), state, tls_server_context(cert, key))
    stop = threading.Event()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f'Listening at https://{host}:{port} (TLS 1.3 only)')
    print('Self-signed certificate: clients must trust the generated server.crt.')

    def watch_messages():
        next_id, expected_seq = 0, 1
        while not stop.is_set():
            records = state.messages_for('server', next_id, timeout=1)
            for record in records:
                next_id = record['id']
                packet = record['packet']
                try:
                    decoded = decode_chat_packet(packet, private, expected_seq)
                    print(f'\nPeer [{packet["mode"]}; #{expected_seq}]: {decoded}', flush=True)
                except Exception as exc:
                    print(f'\nPeer message #{expected_seq} REJECTED: {exc}', flush=True)
                expected_seq += 1

    threading.Thread(target=watch_messages, daemon=True).start()
    try:
        terminal_loop('server', lambda: state.client_public,
                      lambda packet: state.add_message('server', packet), private, stop)
    finally:
        stop.set()
        server.shutdown()
        server.server_close()


def client_main(host, port, cert, rsa_bits):
    context = tls_client_context(cert)
    private, public = generate_rsa_keys(rsa_bits)
    sender = HTTPSClient(host, port, context)
    identity = sender.request('GET', '/api/identity')
    server_public = RSAPublicKey(int(identity['n']), int(identity['e']))
    sender.request('POST', '/api/identity', {'n': str(public.n), 'e': public.e})
    print('Connected to verified HTTPS server; RSA chat identity exchanged over TLS.')
    stop = threading.Event()

    def watch_messages():
        receiver = HTTPSClient(host, port, context)
        after, expected_seq = 0, 1
        try:
            while not stop.is_set():
                try:
                    data = receiver.request('GET', f'/api/messages?recipient=client&after={after}')
                    for record in data['messages']:
                        after = record['id']
                        packet = record['packet']
                        try:
                            decoded = decode_chat_packet(packet, private, expected_seq)
                            print(f'\nPeer [{packet["mode"]}; #{expected_seq}]: {decoded}', flush=True)
                        except Exception as exc:
                            print(f'\nPeer message #{expected_seq} REJECTED: {exc}', flush=True)
                        expected_seq += 1
                except (OSError, ssl.SSLError, ValueError) as exc:
                    if not stop.is_set():
                        print('Receive channel stopped:', exc)
                    break
        finally:
            receiver.close()

    threading.Thread(target=watch_messages, daemon=True).start()
    try:
        terminal_loop('client', lambda: server_public,
                      lambda packet: sender.request('POST', '/api/messages', {'packet': packet}),
                      private, stop)
    finally:
        stop.set()
        sender.close()


def main():
    parser = argparse.ArgumentParser(description='Two-terminal HTTPS/TLS 1.3 encrypted chat')
    parser.add_argument('role', choices=('server', 'client'))
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=PORT)
    parser.add_argument('--cert', default='certs/server.crt')
    parser.add_argument('--key-file', default='certs/server.key')
    parser.add_argument('--rsa-bits', type=int, choices=(2048, 3072), default=2048)
    args = parser.parse_args()
    if not ssl.HAS_TLSv1_3:
        parser.error('Your Python/OpenSSL build does not support TLS 1.3')
    if not Path(args.cert).exists():
        parser.error('TLS certificate not found; run python Generate_TLS_Cert.py first')
    if args.role == 'server':
        if not Path(args.key_file).exists():
            parser.error('TLS private key missing; run python Generate_TLS_Cert.py first')
        server_main(args.host, args.port, args.cert, args.key_file, args.rsa_bits)
    else:
        client_main(args.host, args.port, args.cert, args.rsa_bits)


if __name__ == '__main__':
    main()
