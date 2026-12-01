// End-to-end encrypted chat in the browser (the same format as enterprise_client.py; see PROTOCOL.md).
//
// Each device keeps two RSA-3072 key pairs in IndexedDB as NON-EXTRACTABLE keys: RSA-OAEP to receive
// message keys and RSA-PSS to sign. Every message gets a fresh AES-GCM key (128-bit on Level 1,
// 256-bit on Levels 2 and 3) that is wrapped with RSA-OAEP for each device of each channel member.
// The hub stores and relays the sealed result but has no key that opens it.

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const RSA = {modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256'};
const PSS = {name: 'RSA-PSS', saltLength: 32};
const VERSION = 1;

export const toBase64 = bytes => btoa(Array.from(new Uint8Array(bytes), byte => String.fromCharCode(byte)).join(''));
export const fromBase64 = value => Uint8Array.from(atob(value), character => character.charCodeAt(0));
const hex = bytes => Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join('');

export const safetyCode = id => id.toUpperCase().match(/.{4}/g).join(' ');
export const keyBytes = level => level === 1 ? 16 : 32;

const aad = (scope, level, id, author, device) =>
  encoder.encode(`meridian-e2e:v${VERSION}|${scope}|${level}|${id}|${author}|${device}`);
const signedBytes = (scope, level, id, author, device, iv, ct) =>
  encoder.encode(`meridian-e2e-sig:v${VERSION}|${scope}|${level}|${id}|${author}|${device}|${iv}|${ct}`);

/* ---------- This device's keys (IndexedDB) ---------- */

function database() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open('meridian-e2e', 1);
    request.onupgradeneeded = () => request.result.createObjectStore('devices', {keyPath: 'email'});
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function stored(mode, action) {
  const db = await database();
  try {
    return await new Promise((resolve, reject) => {
      const request = action(db.transaction('devices', mode).objectStore('devices'));
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  } finally {
    db.close();
  }
}

// One device identity per worker per browser profile. onCreate runs before the (slow) key generation.
export async function loadDevice(email, onCreate) {
  const existing = await stored('readonly', store => store.get(email));
  if (existing) return existing;
  onCreate?.();
  const [enc, sig] = await Promise.all([
    crypto.subtle.generateKey({name: 'RSA-OAEP', ...RSA}, false, ['encrypt', 'decrypt']),
    crypto.subtle.generateKey({name: 'RSA-PSS', ...RSA}, false, ['sign', 'verify']),
  ]);
  const encSpki = new Uint8Array(await crypto.subtle.exportKey('spki', enc.publicKey));
  const sigSpki = new Uint8Array(await crypto.subtle.exportKey('spki', sig.publicKey));
  const both = new Uint8Array(encSpki.length + sigSpki.length);
  both.set(encSpki);
  both.set(sigSpki, encSpki.length);
  const id = hex(await crypto.subtle.digest('SHA-256', both)).slice(0, 32);
  const device = {email, id, enc, sig, encSpki: toBase64(encSpki), sigSpki: toBase64(sigSpki),
    created: new Date().toISOString()};
  await stored('readwrite', store => store.put(device));
  return device;
}

export const registration = device => ({enc: device.encSpki, sig: device.sigSpki});

/* ---------- Sealing and opening ---------- */

const publicKeys = new Map();
function importPublic(value, usage) {
  const cacheKey = `${usage}:${value}`;
  if (!publicKeys.has(cacheKey)) {
    const algorithm = usage === 'encrypt' ? {name: 'RSA-OAEP', hash: 'SHA-256'} : {name: 'RSA-PSS', hash: 'SHA-256'};
    publicKeys.set(cacheKey, crypto.subtle.importKey('spki', fromBase64(value), algorithm, false, [usage]));
  }
  return publicKeys.get(cacheKey);
}

export async function wrapFor(raw, devices) {
  const entries = await Promise.all(devices.map(async device => [device.id,
    toBase64(await crypto.subtle.encrypt({name: 'RSA-OAEP'}, await importPublic(device.enc, 'encrypt'), raw))]));
  return Object.fromEntries(entries);
}

// directory: the channel's devices from the hub, [{id, email, enc, sig}].
export async function seal(device, {scope, level, id, author, text, directory}) {
  const raw = crypto.getRandomValues(new Uint8Array(keyBytes(level)));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
  const ct = await crypto.subtle.encrypt({name: 'AES-GCM', iv, additionalData: aad(scope, level, id, author, device.id)},
    key, encoder.encode(JSON.stringify({message: text})));
  const recipients = directory.filter(entry => entry.id !== device.id);
  const keys = await wrapFor(raw, [...recipients, {id: device.id, enc: device.encSpki}]);
  raw.fill(0);
  const iv64 = toBase64(iv);
  const ct64 = toBase64(ct);
  const signature = await crypto.subtle.sign(PSS, device.sig.privateKey,
    signedBytes(scope, level, id, author, device.id, iv64, ct64));
  return {v: VERSION, level, device: device.id, iv: iv64, ct: ct64, keys, sig: toBase64(signature)};
}

// Returns {state: 'e2e' | 'locked' | 'invalid', text?, raw?}. 'locked': sent before this device existed
// and no member device has shared the key yet.
export async function open(device, message, scope, directory) {
  const box = message.e2e;
  const sender = directory.get(box.device);
  if (!sender || sender.email !== message.author) return {state: 'invalid'};
  try {
    const verified = await crypto.subtle.verify(PSS, await importPublic(sender.sig, 'verify'), fromBase64(box.sig),
      signedBytes(scope, box.level, message.id, message.author, box.device, box.iv, box.ct));
    if (!verified) return {state: 'invalid'};
    const wrapped = box.keys[device.id];
    if (!wrapped) return {state: 'locked'};
    const raw = new Uint8Array(await crypto.subtle.decrypt({name: 'RSA-OAEP'}, device.enc.privateKey, fromBase64(wrapped)));
    if (raw.length !== keyBytes(box.level)) return {state: 'invalid'};
    const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
    const plain = await crypto.subtle.decrypt({name: 'AES-GCM', iv: fromBase64(box.iv),
      additionalData: aad(scope, box.level, message.id, message.author, box.device)}, key, fromBase64(box.ct));
    return {state: 'e2e', text: JSON.parse(decoder.decode(plain)).message, raw};
  } catch {
    return {state: 'invalid'};
  }
}
