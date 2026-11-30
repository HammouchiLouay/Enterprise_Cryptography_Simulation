const encoder = new TextEncoder();
const decoder = new TextDecoder();
const salt = encoder.encode('enterprise-lab-v1');

function fromBase64(value) {
  return Uint8Array.from(atob(value), character => character.charCodeAt(0));
}

function toBase64(bytes) {
  return btoa(Array.from(bytes, byte => String.fromCharCode(byte)).join(''));
}

export async function importSecret(value) {
  const bytes = fromBase64(value);
  try {
    return await crypto.subtle.importKey('raw', bytes, 'HKDF', false, ['deriveKey']);
  } finally {
    bytes.fill(0);
  }
}

async function routeCipher(secret, route, direction, iv) {
  const label = encoder.encode(`http:${direction}:${route.level}:${route.scope}`);
  const key = await crypto.subtle.deriveKey(
    {name: 'HKDF', hash: 'SHA-256', salt, info: label},
    secret,
    {name: 'AES-GCM', length: route.level === 1 ? 128 : 256},
    false,
    [direction === 'write' ? 'encrypt' : 'decrypt'],
  );
  return {key, algorithm: {name: 'AES-GCM', iv, additionalData: label, tagLength: 128}};
}

export async function encrypt(secret, route, value) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const {key, algorithm} = await routeCipher(secret, route, 'write', iv);
  const ciphertext = await crypto.subtle.encrypt(algorithm, key, encoder.encode(JSON.stringify(value)));
  const box = new Uint8Array(iv.length + ciphertext.byteLength);
  box.set(iv);
  box.set(new Uint8Array(ciphertext), iv.length);
  return toBase64(box);
}

export async function decrypt(secret, route, direction, value) {
  const box = fromBase64(value);
  const {key, algorithm} = await routeCipher(secret, route, direction, box.subarray(0, 12));
  const plaintext = await crypto.subtle.decrypt(algorithm, key, box.subarray(12));
  return JSON.parse(decoder.decode(plaintext));
}
