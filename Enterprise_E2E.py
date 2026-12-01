"""End-to-end encrypted chat: what the hub may check, and the shared message format (see PROTOCOL.md).

Every device creates its own key pairs and keeps the private keys:
  * RSA-OAEP-3072 (SHA-256) to receive message keys,
  * RSA-PSS-3072 (SHA-256, 32-byte salt) to sign what it sends.
The hub only stores the public keys (the "device directory") and the sealed messages. It can check
the format, who is allowed to post where, and that a device belongs to its author, but it holds no
key that opens a message. Each message has a fresh AES-GCM key (128-bit on Level 1, 256-bit on
Levels 2 and 3), wrapped with RSA-OAEP once for every device of every channel member.

Level 3 (the partner boundary) adds four protections:
  * forward secrecy: message keys are wrapped only with short-lived RSA-OAEP keys that each device
    signs with its long-term RSA-PSS key and replaces every 24 hours, deleting the old private key;
  * verified recipients: apps seal only for devices whose safety code a person confirmed
    (enforced on the devices, since the hub is the party this protects against);
  * padding: the plaintext is padded to a multiple of 256 bytes, so the length leaks little;
  * retention: the hub deletes end-to-end Level 3 messages after 7 days.
"""
import base64
import binascii
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

VERSION = 1
RSA_BITS = 3072
PSS_SALT = 32
DEVICE_ID = re.compile(r'[0-9a-f]{32}')
MAX_DEVICES_PER_USER = 8
MAX_KEYS = 256
MAX_CIPHERTEXT = 12_000
AES_BYTES = {1: 16, 2: 32, 3: 32}
L3_KEY_HOURS = 24
L3_RETENTION_DAYS = 7
L3_PAD = 256
GCM_TAG = 16
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=PSS_SALT)


def b64(data):
    return base64.b64encode(data).decode('ascii')


def unb64(value, limit, exact=None):
    if not isinstance(value, str) or len(value) > limit * 4 // 3 + 4:
        raise ValueError('Invalid encoded value.')
    try:
        data = base64.b64decode(value, validate=True)
    except binascii.Error as exc:
        raise ValueError('Invalid encoded value.') from exc
    if exact is not None and len(data) != exact:
        raise ValueError('Invalid encoded length.')
    return data


def device_id(enc_spki, sig_spki):
    """Also the device's safety code: it commits to both public keys."""
    return hashlib.sha256(enc_spki + sig_spki).hexdigest()[:32]


def safety_code(identifier):
    return ' '.join(identifier[i:i + 4] for i in range(0, 32, 4)).upper()


def load_public(spki):
    key = serialization.load_der_public_key(spki)
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != RSA_BITS or key.public_numbers().e != 65537:
        raise ValueError(f'Device keys must be RSA-{RSA_BITS} with exponent 65537.')
    return key


def check_device(payload):
    """Validate a device registration and return (id, enc_b64, sig_b64)."""
    if not isinstance(payload, dict):
        raise ValueError('Expected the device public keys.')
    enc, sig = unb64(payload.get('enc'), 600), unb64(payload.get('sig'), 600)
    load_public(enc), load_public(sig)
    return device_id(enc, sig), b64(enc), b64(sig)


def aad(scope, level, item, author, device):
    return f'meridian-e2e:v{VERSION}|{scope}|{level}|{item}|{author}|{device}'.encode('utf-8')


def signed_bytes(scope, level, item, author, device, iv, ct):
    return f'meridian-e2e-sig:v{VERSION}|{scope}|{level}|{item}|{author}|{device}|{iv}|{ct}'.encode('utf-8')


def l3_key_id(spki):
    return hashlib.sha256(spki).hexdigest()[:32]


def l3_signed_bytes(device, key_id, created, expires):
    return f'meridian-e2e-l3key:v{VERSION}|{device}|{key_id}|{created}|{expires}'.encode('utf-8')


def parse_time(value):
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError('Invalid time.')
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        raise ValueError('Times must include a time zone.')
    return moment


def l3_key_problem(key, sig_b64, now=None):
    """Why a short-lived Level 3 key must not be used, or None if its signature and lifetime are good."""
    now = now or datetime.now(timezone.utc)
    try:
        created, expires = parse_time(key['created']), parse_time(key['expires'])
        enc = unb64(key['enc'], 600)
        load_public(enc)
        if l3_key_id(enc) != key['id']:
            return 'key identifier mismatch'
        load_public(base64.b64decode(sig_b64)).verify(
            unb64(key['sig'], RSA_BITS // 8, exact=RSA_BITS // 8),
            l3_signed_bytes(key['device'], key['id'], key['created'], key['expires']), PSS, hashes.SHA256())
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return 'bad signature'
    if not created - timedelta(minutes=5) <= now < expires or expires - created > timedelta(hours=L3_KEY_HOURS):
        return 'expired'
    return None


def check_l3_key(payload, device):
    """Validate a short-lived Level 3 key that `device` (a directory entry) signed for itself."""
    if not isinstance(payload, dict):
        raise ValueError('Expected a Level 3 key.')
    enc = unb64(payload.get('enc'), 600)
    key = {'device': device['id'], 'id': l3_key_id(enc), 'enc': b64(enc), 'created': payload.get('created'),
           'expires': payload.get('expires'), 'sig': payload.get('sig')}
    problem = l3_key_problem(key, device['sig'])
    if problem:
        raise ValueError(f'The Level 3 key was refused ({problem}).')
    return key


def current_l3(device, now=None):
    key = device.get('l3')
    return key if key and l3_key_problem(key, device['sig'], now) is None else None


def padded_plaintext(text, level):
    """UTF-8 JSON {"message": text}; on Level 3 padded with spaces to a multiple of L3_PAD bytes."""
    plain = json.dumps({'message': text, 'pad': ''}, ensure_ascii=False).encode('utf-8')
    if level != 3:
        return json.dumps({'message': text}, ensure_ascii=False).encode('utf-8')
    return plain[:-2] + b' ' * (-len(plain) % L3_PAD) + plain[-2:]


def expired(row, now=None):
    now = now or datetime.now(timezone.utc)
    return 'e2e' in row and row['e2e']['level'] == 3 and \
        parse_time(row['created']) < now - timedelta(days=L3_RETENTION_DAYS)


def check_keys(keys, allowed_devices):
    if not isinstance(keys, dict) or not 0 < len(keys) <= MAX_KEYS:
        raise ValueError('Expected wrapped message keys.')
    for identifier, wrapped in keys.items():
        if not DEVICE_ID.fullmatch(identifier) or identifier not in allowed_devices:
            raise ValueError('A message key is addressed to a device outside this channel.')
        unb64(wrapped, RSA_BITS // 8, exact=RSA_BITS // 8)
    return dict(keys)


def check_message(e2e, scope, level, item, author, author_devices, member_devices):
    """Structural checks the hub can do without being able to read the message.

    The signature is verified too, so the hub never stores a message that recipients would reject,
    but recipients verify it themselves: they do not have to trust this check.
    """
    if not isinstance(e2e, dict) or e2e.get('v') != VERSION or e2e.get('level') != level:
        raise ValueError('Expected an end-to-end encrypted message for this channel level.')
    device = e2e.get('device')
    if device not in author_devices:
        raise ValueError('The sending device is not registered to this worker.')
    iv, ct, sig = e2e.get('iv'), e2e.get('ct'), e2e.get('sig')
    unb64(iv, 12, exact=12)
    ct_length = len(unb64(ct, MAX_CIPHERTEXT))
    if ct_length < 17:
        raise ValueError('Invalid ciphertext.')
    keys = check_keys(e2e.get('keys'), member_devices)
    if device not in keys:
        raise ValueError('The sender must be able to read their own message.')
    epochs = e2e.get('epochs')
    if level == 3:
        # Forward secrecy: every key must be wrapped with that device's current short-lived key.
        if not isinstance(epochs, dict) or set(epochs) != set(keys):
            raise ValueError('Level 3 message keys must name the short-lived key they use.')
        for identifier, epoch in epochs.items():
            current = current_l3(member_devices[identifier])
            if current is None or current['id'] != epoch:
                raise ValueError('Level 3 messages must use each device\'s current short-lived key.')
        if (ct_length - GCM_TAG) % L3_PAD:
            raise ValueError('Level 3 messages must be padded to hide their length.')
    elif epochs is not None:
        raise ValueError('Only Level 3 messages use short-lived keys.')
    public = load_public(base64.b64decode(author_devices[device]['sig']))
    try:
        public.verify(unb64(sig, RSA_BITS // 8, exact=RSA_BITS // 8),
                      signed_bytes(scope, level, item, author, device, iv, ct), PSS, hashes.SHA256())
    except InvalidSignature as exc:
        raise ValueError('The message signature does not match the sending device.') from exc
    sealed = {'v': VERSION, 'level': level, 'device': device, 'iv': iv, 'ct': ct, 'keys': keys, 'sig': sig}
    if level == 3:
        sealed['epochs'] = dict(epochs)
    return sealed
