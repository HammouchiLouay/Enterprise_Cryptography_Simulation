"""Regenerate interop/vectors.json: fixed inputs and the outputs every client must reproduce.

Run from the repository root:  python interop/make_vectors.py
"""
import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from enterprise_client import (KEY_BYTES, SALT, envelope_label, public_point, route_key,  # noqa: E402
                               seal_bytes, session_secret)

CLIENT_PRIVATE = 0x1F3C5A7E9B2D4F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8
SERVER_PRIVATE = 0x2A4C6E80A2C4E6081A3C5E7092B4D6F8102A3B4C5D6E7F8091A2B3C4D5E6F708
WORKSPACE = 'it'
ROUTES = [('chat:it', 1), ('chat:hr:it', 2), ('chat:it:partner', 3), ('work:it', 1)]
PLAINTEXT = '{"id":"6f1c2b8e-3d4a-4c5b-9e7f-0a1b2c3d4e5f","message":"Grüße from the lab ✓","confirmed":true}'


def hexs(data):
    return data.hex()


def build():
    client = ec.derive_private_key(CLIENT_PRIVATE, ec.SECP256R1())
    server = ec.derive_private_key(SERVER_PRIVATE, ec.SECP256R1())
    client_public, server_public = public_point(client), public_point(server)
    shared = client.exchange(ec.ECDH(), server.public_key())
    secret = session_secret(shared, WORKSPACE, client_public, server_public)
    envelopes = []
    for index, (scope, level) in enumerate(ROUTES):
        for direction in ('write', 'read', 'ack'):
            nonce = bytes([index * 3 + ('write', 'read', 'ack').index(direction)] * 12)
            envelopes.append({
                'scope': scope, 'level': level, 'direction': direction,
                'label': envelope_label(direction, level, scope),
                'key_hex': hexs(route_key(secret, direction, level, scope)),
                'nonce_hex': hexs(nonce),
                'box_base64': base64.b64encode(seal_bytes(secret, direction, level, scope,
                                                          PLAINTEXT.encode('utf-8'), nonce)).decode(),
            })
    return {
        'description': 'Shared vectors for the Enterprise Simulator wire protocol (PROTOCOL.md).',
        'salt_utf8': SALT.decode('ascii'),
        'key_bytes': {str(level): size for level, size in KEY_BYTES.items()},
        'workspace': WORKSPACE,
        'client_private_hex': f'{CLIENT_PRIVATE:064x}',
        'server_private_hex': f'{SERVER_PRIVATE:064x}',
        'client_public_hex': hexs(client_public),
        'server_public_hex': hexs(server_public),
        'shared_hex': hexs(shared),
        'session_secret_hex': hexs(secret),
        'plaintext_utf8': PLAINTEXT,
        'envelopes': envelopes,
    }


if __name__ == '__main__':
    target = Path(__file__).with_name('vectors.json')
    target.write_text(json.dumps(build(), indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print(f'Wrote {target}')
