"""Authenticated envelopes and encrypted SQLite storage for the enterprise lab."""
import hashlib
import hmac
import json
import secrets
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_BYTES = {1: 16, 2: 32, 3: 32}
SALT = b'enterprise-lab-v1'


def derive(secret, label, size=32):
    return HKDF(algorithm=hashes.SHA256(), length=size, salt=SALT,
                info=label.encode('ascii')).derive(secret)


def key_agreement(client_public, context):
    """Ephemeral ECDH P-256: return the server public key and the shared session secret.

    Both public keys and the context are bound into the HKDF info, so the browser
    derives the same secret only if it saw the same exchange. The secret itself never
    crosses the network, not even inside TLS.
    """
    if len(client_public) != 65 or client_public[0] != 4:
        raise ValueError('Expected an uncompressed P-256 public key')
    peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), client_public)
    private = ec.generate_private_key(ec.SECP256R1())
    server_public = private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    shared = private.exchange(ec.ECDH(), peer)
    info = b'session:' + context.encode('ascii') + client_public + server_public
    secret = HKDF(algorithm=hashes.SHA256(), length=32, salt=SALT, info=info).derive(shared)
    return server_public, secret


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def seal(secret, label, level, value):
    nonce = secrets.token_bytes(12)
    cipher = AESGCM(derive(secret, label, KEY_BYTES[level]))
    return nonce + cipher.encrypt(nonce, encode(value), label.encode('ascii'))


def unseal(secret, label, level, envelope):
    if len(envelope) < 28:
        raise ValueError('Incomplete envelope')
    cipher = AESGCM(derive(secret, label, KEY_BYTES[level]))
    return json.loads(cipher.decrypt(envelope[:12], envelope[12:], label.encode('ascii')))


class EncryptedStore:
    def __init__(self, database, master):
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self.encryption_key = derive(master, 'storage')
        self.index_key = derive(master, 'storage-index')
        fingerprint = derive(master, 'storage-key-check')
        with self.transaction(write=True) as db:
            db.execute('CREATE TABLE IF NOT EXISTS key_check (id INTEGER PRIMARY KEY, value BLOB)')
            db.execute('''CREATE TABLE IF NOT EXISTS data (
                sequence INTEGER PRIMARY KEY, bucket BLOB NOT NULL, item TEXT NOT NULL,
                box BLOB NOT NULL, UNIQUE (bucket, item))''')
            current = db.execute('SELECT value FROM key_check WHERE id = 1').fetchone()
            if current is None:
                db.execute('INSERT INTO key_check VALUES (1, ?)', (fingerprint,))
            elif not hmac.compare_digest(current[0], fingerprint):
                raise ValueError('This database belongs to a different enterprise master key')

    @contextmanager
    def transaction(self, write=False):
        with closing(sqlite3.connect(self.database, timeout=5)) as db, db:
            if write:
                db.execute('BEGIN IMMEDIATE')
            yield db

    def bucket(self, scope):
        return hmac.digest(self.index_key, scope.encode('ascii'), hashlib.sha256)

    def read(self, scope, level, limit=-1):
        with self.transaction() as db:
            rows = db.execute('''SELECT item, box FROM data WHERE bucket = ?
                ORDER BY sequence DESC LIMIT ?''', (self.bucket(scope), limit)).fetchall()
        return [self.open_row(scope, level, item, box) for item, box in rows]

    def open_row(self, scope, level, item, box):
        return unseal(self.encryption_key, f'row:{scope}:{item}', level, box)

    def delete(self, scope, items):
        if items:
            with self.transaction(write=True) as db:
                db.executemany('DELETE FROM data WHERE bucket = ? AND item = ?',
                               [(self.bucket(scope), item) for item in items])

    def change(self, scope, level, item, apply):
        """Apply an idempotent create or a versioned update in one transaction."""
        bucket = self.bucket(scope)
        with self.transaction(write=True) as db:
            row = db.execute('SELECT box FROM data WHERE bucket = ? AND item = ?',
                             (bucket, item)).fetchone()
            previous = self.open_row(scope, level, item, row[0]) if row else None
            value = apply(previous)
            if value != previous:
                box = seal(self.encryption_key, f'row:{scope}:{item}', level, value)
                db.execute('''INSERT INTO data (bucket, item, box) VALUES (?, ?, ?)
                    ON CONFLICT (bucket, item) DO UPDATE SET box = excluded.box''',
                           (bucket, item, box))
            return value
