// End-to-end encrypted chat in the browser (the same format as enterprise_client.py; see PROTOCOL.md).
//
// Each device keeps two RSA-3072 key pairs in IndexedDB as NON-EXTRACTABLE keys: RSA-OAEP to receive
// message keys and RSA-PSS to sign. Every message gets a fresh AES-GCM key (128-bit on Level 1,
// 256-bit on Levels 2 and 3) that is wrapped with RSA-OAEP for each device of each channel member.
// The hub stores and relays the sealed result but has no key that opens it.
//
// Level 3 (the partner boundary) wraps message keys only with short-lived RSA-OAEP keys that this
// device signs and replaces every 24 hours, deleting the old private key (forward secrecy). It seals
// only for devices a person verified, and pads the plaintext to a multiple of 256 bytes.

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const RSA = {modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256'};
const PSS = {name: 'RSA-PSS', saltLength: 32};
const VERSION = 1;
const L3_HOURS = 24;
const L3_PAD = 256;

export const toBase64 = bytes => btoa(Array.from(new Uint8Array(bytes), byte => String.fromCharCode(byte)).join(''));
export const fromBase64 = value => Uint8Array.from(atob(value), character => character.charCodeAt(0));
const hex = bytes => Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join('');

export const safetyCode = id => id.toUpperCase().match(/.{4}/g).join(' ');
export const keyBytes = level => level === 1 ? 16 : 32;

const aad = (scope, level, id, author, device) =>
  encoder.encode(`meridian-e2e:v${VERSION}|${scope}|${level}|${id}|${author}|${device}`);
const signedBytes = (scope, level, id, author, device, iv, ct) =>
  encoder.encode(`meridian-e2e-sig:v${VERSION}|${scope}|${level}|${id}|${author}|${device}|${iv}|${ct}`);
const l3SignedBytes = (device, id, created, expires) =>
  encoder.encode(`meridian-e2e-l3key:v${VERSION}|${device}|${id}|${created}|${expires}`);
// ISO 8601 with an explicit offset and no milliseconds, readable by every Python 3 version.
const isoTime = date => date.toISOString().replace(/\.\d{3}Z$/, '+00:00');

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
  await save(device);
  return device;
}

export const registration = device => ({enc: device.encSpki, sig: device.sigSpki});

const save = device => stored('readwrite', store => store.put(device));

/* ---------- Level 3: short-lived keys and verified devices ---------- */

// Returns the signed public half of a new short-lived key to register, or null if the current one is
// still good for more than five minutes. The previous private key is overwritten, so it is gone.
export async function ensureL3(device) {
  if (device.l3 && Date.parse(device.l3.expires) - Date.now() > 5 * 60_000) return null;
  const pair = await crypto.subtle.generateKey({name: 'RSA-OAEP', ...RSA}, false, ['encrypt', 'decrypt']);
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const id = hex(await crypto.subtle.digest('SHA-256', spki)).slice(0, 32);
  const now = new Date();
  const created = isoTime(now);
  const expires = isoTime(new Date(now.getTime() + L3_HOURS * 3600_000));
  const sig = toBase64(await crypto.subtle.sign(PSS, device.sig.privateKey, l3SignedBytes(device.id, id, created, expires)));
  device.l3 = {id, created, expires, pair, enc: toBase64(spki)};
  await save(device);
  return {device: device.id, enc: device.l3.enc, created, expires, sig};
}

export const isVerified = (device, id) => id === device.id || Boolean(device.verified?.[id]);

export async function setVerified(device, id, verified) {
  device.verified = {...device.verified};
  if (verified) device.verified[id] = new Date().toISOString();
  else delete device.verified[id];
  await save(device);
}

// Checks a directory entry's short-lived key: signed by that device, matching its id, not expired.
export async function l3KeyValid(entry) {
  const key = entry.l3;
  if (!key) return false;
  try {
    const created = Date.parse(key.created);
    const expires = Date.parse(key.expires);
    const id = hex(await crypto.subtle.digest('SHA-256', fromBase64(key.enc))).slice(0, 32);
    if (id !== key.id || !(created - 300_000 <= Date.now() && Date.now() < expires)
        || expires - created > L3_HOURS * 3600_000) return false;
    return await crypto.subtle.verify(PSS, await importPublic(entry.sig, 'verify'), fromBase64(key.sig),
      l3SignedBytes(entry.id, key.id, key.created, key.expires));
  } catch {
    return false;
  }
}

function plaintext(text, level) {
  if (level !== 3) return encoder.encode(JSON.stringify({message: text}));
  const length = encoder.encode(JSON.stringify({message: text, pad: ''})).length;
  return encoder.encode(JSON.stringify({message: text, pad: ' '.repeat((L3_PAD - length % L3_PAD) % L3_PAD)}));
}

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

// directory: the devices to seal for, [{id, email, enc, sig, l3?}]. On Level 3 the caller passes only
// verified devices whose short-lived key passed l3KeyValid.
export async function seal(device, {scope, level, id, author, text, directory}) {
  const raw = crypto.getRandomValues(new Uint8Array(keyBytes(level)));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
  const ct = await crypto.subtle.encrypt({name: 'AES-GCM', iv, additionalData: aad(scope, level, id, author, device.id)},
    key, plaintext(text, level));
  const recipients = directory.filter(entry => entry.id !== device.id);
  let keys;
  let epochs;
  if (level === 3) {
    const targets = [...recipients.map(entry => ({id: entry.id, enc: entry.l3.enc, epoch: entry.l3.id})),
      {id: device.id, enc: device.l3.enc, epoch: device.l3.id}];
    keys = await wrapFor(raw, targets);
    epochs = Object.fromEntries(targets.map(target => [target.id, target.epoch]));
  } else {
    keys = await wrapFor(raw, [...recipients, {id: device.id, enc: device.encSpki}]);
  }
  raw.fill(0);
  const iv64 = toBase64(iv);
  const ct64 = toBase64(ct);
  const signature = await crypto.subtle.sign(PSS, device.sig.privateKey,
    signedBytes(scope, level, id, author, device.id, iv64, ct64));
  return {v: VERSION, level, device: device.id, iv: iv64, ct: ct64, keys, ...(epochs ? {epochs} : {}),
    sig: toBase64(signature)};
}

// Returns {state: 'e2e' | 'locked' | 'retired' | 'invalid', text?, raw?}. 'locked': no key for this
// device (sent before it existed, or on Level 3 not verified by the sender). 'retired': a Level 3 key
// wrapped for a short-lived key this device has already deleted.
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
    let privateKey = device.enc.privateKey;
    if (box.level === 3) {
      if (!device.l3 || box.epochs?.[device.id] !== device.l3.id) return {state: 'retired'};
      privateKey = device.l3.pair.privateKey;
    }
    const raw = new Uint8Array(await crypto.subtle.decrypt({name: 'RSA-OAEP'}, privateKey, fromBase64(wrapped)));
    if (raw.length !== keyBytes(box.level)) return {state: 'invalid'};
    const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
    const plain = await crypto.subtle.decrypt({name: 'AES-GCM', iv: fromBase64(box.iv),
      additionalData: aad(scope, box.level, message.id, message.author, box.device)}, key, fromBase64(box.ct));
    return {state: 'e2e', text: JSON.parse(decoder.decode(plain)).message, raw};
  } catch {
    return {state: 'invalid'};
  }
}
