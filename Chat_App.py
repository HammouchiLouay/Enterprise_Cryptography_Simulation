"""Two-terminal TCP chat for observing AES/RSA packets in Wireshark.

Educational only. The handmade crypto and unauthenticated public-key handshake
are NOT suitable for real confidential communication.
"""
import argparse
import base64
import json
import secrets
import socket
import threading
from RSA_Key_Encryption import (generate_rsa_keys, RSAPublicKey,
    encrypt_session_keys, decrypt_session_keys)
from AES_Modes import random_key, encrypt_ecb, decrypt_ecb, encrypt_cbc, decrypt_cbc
from AES_CMAC import aes_cmac, verify_cmac
from AES_GCM import gcm_encrypt, gcm_decrypt

PORT = 50555
MAX_FRAME = 120000
MODES = ('PLAIN', 'ECB', 'CBC', 'CBC_CMAC', 'GCM')


def b64(data):
    return base64.b64encode(data).decode('ascii')


def unb64(value):
    return base64.b64decode(value, validate=True)


def send_frame(sock, obj, send_lock):
    content = (json.dumps(obj, separators=(',', ':'), ensure_ascii=True) + '\n').encode('ascii')
    if len(content) > MAX_FRAME:
        raise ValueError('Packet too large.')
    with send_lock:
        sock.sendall(content)


def read_frame(stream):
    line = stream.readline(MAX_FRAME + 1)
    if not line:
        raise EOFError('Peer disconnected')
    if len(line) > MAX_FRAME or not line.endswith(b'\n'):
        raise ValueError('Invalid or oversized frame')
    obj = json.loads(line)
    if not isinstance(obj, dict):
        raise ValueError('Expected JSON object')
    return obj


def authenticated_bytes(seq, bits, iv, ciphertext):
    # Bind message sequence, AES key size, IV and ciphertext to the CMAC tag.
    return (b'AES-CHAT-v1|CBC_CMAC|' + seq.to_bytes(8, 'big') +
            bits.to_bytes(2, 'big') + iv + ciphertext)


def gcm_aad(sequence, bits):
    # Authenticate protocol identity, message sequence, and key length.
    if type(sequence) is not int or not 1 <= sequence < (1 << 64):
        raise ValueError('Invalid message sequence number')
    if bits not in (128, 192, 256):
        raise ValueError('Unsupported AES key size')
    return b'AES-CHAT-v3|GCM|' + sequence.to_bytes(8, 'big') + bits.to_bytes(2, 'big')


def make_chat_packet(message, mode, bits, peer_public, sequence, inject=False):
    data = message.encode('utf-8')
    if len(data) > 4000:
        raise ValueError('Message exceeds 4000 UTF-8 bytes')
    if mode == 'PLAIN':
        return {'type': 'message', 'seq': sequence, 'mode': mode, 'data': b64(data)}

    aes_key = random_key(bits)
    cmac_key = secrets.token_bytes(32)
    wrapped = encrypt_session_keys(aes_key, cmac_key, peer_public)
    if mode == 'GCM':
        # Unique random 96-bit nonce; a fresh independent AES key is used per message.
        nonce = secrets.token_bytes(12)
        aad = gcm_aad(sequence, bits)
        ciphertext, tag = gcm_encrypt(data, aes_key, nonce, aad)
        packet = {'type': 'message', 'seq': sequence, 'mode': mode,
                  'aes_bits': bits, 'nonce': b64(nonce), 'wrapped_keys': b64(wrapped),
                  'data': b64(ciphertext), 'tag': b64(tag)}
        if inject:
            # Tamper after authentication, exactly like a bit-injection attacker.
            changed = bytearray(ciphertext)
            if not changed:
                raise ValueError('Cannot flip an empty ciphertext')
            changed[0] ^= 0x01
            packet['data'] = b64(bytes(changed))
        return packet
    iv = secrets.token_bytes(16) if mode != 'ECB' else b''
    if mode == 'ECB':
        ciphertext = encrypt_ecb(data, aes_key)
    else:
        ciphertext = encrypt_cbc(data, aes_key, iv)
    tag = (aes_cmac(authenticated_bytes(sequence, bits, iv, ciphertext), cmac_key)
           if mode == 'CBC_CMAC' else b'')
    packet = {'type': 'message', 'seq': sequence, 'mode': mode,
              'aes_bits': bits, 'wrapped_keys': b64(wrapped),
              'iv': b64(iv), 'data': b64(ciphertext), 'tag': b64(tag)}
    if inject:
        if mode not in ('CBC', 'CBC_CMAC'):
            raise ValueError('Single-bit IV injection requires CBC or CBC_CMAC')
        # Tamper AFTER calculating the authentication tag, as an attacker would.
        changed = bytearray(iv)
        changed[0] ^= 0x01
        packet['iv'] = b64(bytes(changed))
    return packet


def decode_chat_packet(packet, private_key, expected_seq):
    mode = packet['mode']
    sequence = packet['seq']
    if type(sequence) is not int or sequence != expected_seq:
        raise ValueError('Unexpected sequence number (possible replay/out-of-order)')
    if mode not in MODES:
        raise ValueError('Unknown encryption mode')
    content = unb64(packet['data'])
    if mode == 'PLAIN':
        return content.decode('utf-8')
    bits = packet['aes_bits']
    if bits not in (128, 192, 256):
        raise ValueError('Unsupported AES key length')
    aes_key, cmac_key = decrypt_session_keys(unb64(packet['wrapped_keys']), private_key)
    if len(aes_key) * 8 != bits:
        raise ValueError('Key size does not match message header')
    tag = unb64(packet['tag'])
    if mode == 'GCM':
        nonce = unb64(packet['nonce'])
        if len(nonce) != 12:
            raise ValueError('Invalid GCM nonce')
        aad = gcm_aad(sequence, bits)
        return gcm_decrypt(content, aes_key, nonce, tag, aad).decode('utf-8')
    iv = unb64(packet['iv'])
    if mode == 'ECB':
        if iv or tag:
            raise ValueError('Unexpected IV or tag')
        plaintext = decrypt_ecb(content, aes_key)
    else:
        if len(iv) != 16:
            raise ValueError('Invalid CBC IV')
        if mode == 'CBC_CMAC':
            if len(tag) != 16 or not verify_cmac(
                    authenticated_bytes(sequence, bits, iv, content), cmac_key, tag):
                raise ValueError('CMAC authentication FAILED: modified packet rejected')
        elif tag:
            raise ValueError('Unexpected CMAC tag')
        plaintext = decrypt_cbc(content, aes_key, iv)
    return plaintext.decode('utf-8')


def chat(sock, is_server, rsa_bits):
    send_lock = threading.Lock()
    print(f'Generating RSA-{rsa_bits} identity key pair (educational implementation)...', flush=True)
    private_key, public_key = generate_rsa_keys(rsa_bits)
    stream = sock.makefile('rb')
    # Exchange PUBLIC keys only. The private keys never go across TCP.
    my_hello = {'type': 'hello', 'n': str(public_key.n), 'e': public_key.e}
    if is_server:
        send_frame(sock, my_hello, send_lock)
        peer_hello = read_frame(stream)
    else:
        peer_hello = read_frame(stream)
        send_frame(sock, my_hello, send_lock)
    if peer_hello.get('type') != 'hello':
        raise ValueError('Missing RSA handshake')
    peer_n, peer_e = int(peer_hello['n']), int(peer_hello['e'])
    if not (2048 <= peer_n.bit_length() <= 4096 and peer_e == 65537):
        raise ValueError('Unexpected RSA public key parameters')
    peer_public = RSAPublicKey(peer_n, peer_e)
    print('Connected. Warning: this RSA public-key exchange is NOT authenticated.')
    print('Modes: PLAIN, ECB, CBC, CBC_CMAC, GCM (default).')
    print('Commands: /mode GCM | /mode CBC | /mode ECB | /mode CBC_CMAC | /mode PLAIN')
    print('          /key 128 | /key 192 | /key 256 | /flip | /quit')
    print('To observe packets: filter Wireshark with tcp.port == 50555')
    stop = threading.Event()
    received = {'seq': 1}

    def receive_loop():
        while not stop.is_set():
            try:
                packet = read_frame(stream)
                if packet.get('type') != 'message':
                    print('\n[unexpected packet type]')
                    continue
                seq = packet.get('seq')
                mode = packet.get('mode')
                try:
                    plaintext = decode_chat_packet(packet, private_key, received['seq'])
                    print(f'\nPeer [{mode}; #{seq}]: {plaintext}', flush=True)
                except Exception as error:
                    print(f'\nPeer [{mode}; #{seq}] REJECTED: {error}', flush=True)
                # Every well-framed message consumes a sequence number, even if invalid.
                received['seq'] += 1
            except (EOFError, OSError):
                print('\nPeer disconnected. Press Enter to close.', flush=True)
                stop.set()
                break
            except Exception as error:
                print(f'\nBad network frame: {error}', flush=True)
                stop.set()
                break

    thread = threading.Thread(target=receive_loop, daemon=True)
    thread.start()
    mode, key_bits, inject_next, sent_seq = 'GCM', 256, False, 0
    try:
        while not stop.is_set():
            try:
                entry = input('You > ')
            except (EOFError, KeyboardInterrupt):
                break
            command = entry.strip()
            if command == '/quit':
                break
            if command.startswith('/mode '):
                chosen = command.split(maxsplit=1)[1].upper()
                if chosen not in MODES:
                    print('Valid modes:', ', '.join(MODES))
                else:
                    mode = chosen
                    print('Encryption mode set to', mode)
                continue
            if command.startswith('/key '):
                chosen = command.split(maxsplit=1)[1]
                if chosen not in ('128', '192', '256'):
                    print('Choose 128, 192 or 256.')
                else:
                    key_bits = int(chosen)
                    print('Next AES session keys will be', key_bits, 'bits.')
                continue
            if command == '/flip':
                inject_next = True
                print('Next CBC packet: flip IV bit; next GCM packet: flip ciphertext bit.')
                continue
            if not entry:
                continue
            if entry.startswith('/'):
                print('Unknown command')
                continue
            try:
                packet = make_chat_packet(entry, mode, key_bits, peer_public,
                                          sent_seq + 1, inject=inject_next)
                send_frame(sock, packet, send_lock)
                sent_seq += 1
                print(f'Sent #{sent_seq}: {mode}, AES-{key_bits if mode != "PLAIN" else "none"}, '
                      f'wire data {len(unb64(packet["data"]))} bytes')
                if inject_next:
                    print('Injected: flipped one bit after encryption/tag generation.')
                inject_next = False
            except (ValueError, OSError) as error:
                print('Send failed:', error)
    finally:
        stop.set()
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        sock.close()
        stream.close()


def main():
    parser = argparse.ArgumentParser(description='AES/RSA Wireshark TCP chat lab')
    parser.add_argument('role', choices=('server', 'client'))
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=PORT)
    parser.add_argument('--rsa-bits', type=int, choices=(2048, 3072), default=2048)
    args = parser.parse_args()
    if args.role == 'server':
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((args.host, args.port))
            listener.listen(1)
            print(f'Listening on {args.host}:{args.port}...')
            sock, address = listener.accept()
            print('Client:', address)
    else:
        sock = socket.create_connection((args.host, args.port), timeout=30)
        sock.settimeout(None)
    with sock:
        chat(sock, args.role == 'server', args.rsa_bits)


if __name__ == '__main__':
    main()
