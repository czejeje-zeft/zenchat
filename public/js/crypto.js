/**
 * ZenChat E2EE Cryptographic Engine
 *
 * Uses native hardware-accelerated Web Crypto API (crypto.subtle) whenever available
 * (HTTPS / localhost), and automatically falls back to our 100% byte-for-byte
 * interoperable pure-JS engine (crypto_fallback.js) on plain HTTP LAN IPs (e.g.
 * http://192.168.1.100/zenchat on mobile browsers).
 */

import * as fb from './crypto_fallback.js';

const enc = new TextEncoder();
const dec = new TextDecoder();

const PBKDF2_ITERATIONS = 210000;
const IDB_NAME = 'zenchat_e2ee_v2';
const IDB_STORE = 'keys';

const SAFETY_EMOJIS = [
  '🔐', '🛡️', '🔑', '🧭', '🌊', '🌿', '⚡', '🔥',
  '🌙', '⭐', '💎', '🛰️', '🦋', '🐬', '🦊', '🦉',
  '🍀', '🎯', '🏔️', '⚓', '🔔', '🧩', '🪐', '🌈',
  '🪶', '🐚', '🌺', '🍒', '🍋', '🥥', '🧊', '🪁',
];

function hasSubtle() {
  return Boolean(typeof window !== 'undefined' && window.crypto && window.crypto.subtle);
}

function isFallbackKey(k) {
  return Boolean(k && typeof k === 'object' && k.__zenFallback);
}

export function bytesToBase64(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < arr.length; i += chunkSize) {
    bin += String.fromCharCode(...arr.subarray(i, i + chunkSize));
  }
  return btoa(bin);
}

export function base64ToBytes(b64) {
  const bin = atob(b64);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    arr[i] = bin.charCodeAt(i);
  }
  return arr;
}

export function randomBytes(len) {
  const arr = new Uint8Array(len);
  crypto.getRandomValues(arr);
  return arr;
}

// --- IndexedDB storage for identity private key ---
function openKeyDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(IDB_STORE)) {
        req.result.createObjectStore(IDB_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export async function savePrivateKeyLocally(userId, privateKey) {
  const db = await openKeyDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readwrite');
    tx.objectStore(IDB_STORE).put(privateKey, `priv_${userId}`);
    tx.oncomplete = () => { db.close(); resolve(); };
    tx.onerror = () => { db.close(); reject(tx.error); };
  });
}

export async function loadPrivateKeyLocally(userId) {
  const db = await openKeyDb();
  const stored = await new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readonly');
    const req = tx.objectStore(IDB_STORE).get(`priv_${userId}`);
    req.onsuccess = () => { db.close(); resolve(req.result || null); };
    req.onerror = () => { db.close(); reject(req.error); };
  });
  if (!stored) return null;

  // If browser switched between HTTP fallback & HTTPS native subtle on same origin:
  if (hasSubtle() && isFallbackKey(stored)) {
    const pkcs8 = fb.p256BuildPkcs8FromD(base64ToBytes(stored.dB64));
    return crypto.subtle.importKey(
      'pkcs8',
      pkcs8,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      ['deriveBits']
    );
  }
  if (!hasSubtle() && !isFallbackKey(stored)) {
    // Stored native CryptoKey cannot be used without crypto.subtle; require re-login to unwrap
    return null;
  }
  return stored;
}

export async function clearPrivateKeyLocally(userId) {
  try {
    const db = await openKeyDb();
    await new Promise((resolve) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      if (userId) {
        tx.objectStore(IDB_STORE).delete(`priv_${userId}`);
      } else {
        tx.objectStore(IDB_STORE).clear();
      }
      tx.oncomplete = () => { db.close(); resolve(); };
      tx.onerror = () => { db.close(); resolve(); };
    });
  } catch {
    // ignore storage cleanup errors
  }
}

// --- Password KDF -> authSecret + keyWrapKey ---
export async function derivePasswordSecrets(password, kdfSaltB64) {
  const saltBytes = base64ToBytes(kdfSaltB64);
  const pwBytes = enc.encode(password);

  if (!hasSubtle()) {
    // Yield a frame so loading spinner renders smoothly before sync KDF
    await new Promise((r) => setTimeout(r, 15));
    const masterBits = fb.pbkdf2Sha256(pwBytes, saltBytes, PBKDF2_ITERATIONS, 32);
    const authBits = fb.hkdfSha256(masterBits, saltBytes, enc.encode('zenchat-auth-v1'), 32);
    const wrapRaw = fb.hkdfSha256(masterBits, saltBytes, enc.encode('zenchat-keywrap-v1'), 32);
    return {
      authSecret: bytesToBase64(authBits),
      keyWrapKey: { __zenFallback: true, raw: wrapRaw },
    };
  }

  const pwKey = await crypto.subtle.importKey('raw', pwBytes, 'PBKDF2', false, ['deriveBits']);
  const masterBits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltBytes, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    pwKey,
    256
  );
  const hkdfKey = await crypto.subtle.importKey('raw', masterBits, 'HKDF', false, ['deriveBits', 'deriveKey']);
  const authBits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: saltBytes, info: enc.encode('zenchat-auth-v1') },
    hkdfKey,
    256
  );
  const keyWrapKey = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: saltBytes, info: enc.encode('zenchat-keywrap-v1') },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  return {
    authSecret: bytesToBase64(new Uint8Array(authBits)),
    keyWrapKey,
  };
}

// --- Identity Key Generation & Encrypted Backup ---
export async function generateIdentityKeyPair(keyWrapKey) {
  if (!hasSubtle() || isFallbackKey(keyWrapKey)) {
    const { dBytes, pkcs8, publicKeyJwk } = fb.p256GenerateKeyPair();
    const iv = randomBytes(12);
    const encrypted = fb.aes256GcmEncrypt(keyWrapKey.raw, iv, pkcs8, null);
    return {
      publicKeyJwk,
      encryptedPrivateKey: {
        iv: bytesToBase64(iv),
        ct: bytesToBase64(encrypted),
      },
      privateKey: { __zenFallback: true, dB64: bytesToBase64(dBytes) },
    };
  }

  const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const publicKeyJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const pkcs8 = await crypto.subtle.exportKey('pkcs8', pair.privateKey);

  const iv = randomBytes(12);
  const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, keyWrapKey, pkcs8);

  const runtimePrivateKey = await crypto.subtle.importKey(
    'pkcs8',
    pkcs8,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits']
  );

  return {
    publicKeyJwk: {
      kty: publicKeyJwk.kty,
      crv: publicKeyJwk.crv,
      x: publicKeyJwk.x,
      y: publicKeyJwk.y,
    },
    encryptedPrivateKey: {
      iv: bytesToBase64(iv),
      ct: bytesToBase64(new Uint8Array(encrypted)),
    },
    privateKey: runtimePrivateKey,
  };
}

export async function unwrapIdentityPrivateKey(encryptedPrivateKey, keyWrapKey) {
  const iv = base64ToBytes(encryptedPrivateKey.iv);
  const ct = base64ToBytes(encryptedPrivateKey.ct);

  if (!hasSubtle() || isFallbackKey(keyWrapKey)) {
    const pkcs8 = fb.aes256GcmDecrypt(keyWrapKey.raw, iv, ct, null);
    const dBytes = fb.p256ParsePkcs8(pkcs8);
    return { __zenFallback: true, dB64: bytesToBase64(dBytes) };
  }

  const pkcs8 = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, keyWrapKey, ct);
  return crypto.subtle.importKey(
    'pkcs8',
    pkcs8,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits']
  );
}

// --- Per-Conversation Shared Key (ECDH P-256 + HKDF-SHA256 -> AES-256-GCM) ---
const chatKeyCache = new Map();
const roomKeyCache = new Map();

export function clearChatKeyCache() {
  chatKeyCache.clear();
  roomKeyCache.clear();
}

export async function getConversationKey(myUserId, myPrivateKey, peerUserId, peerPublicKeyJwk) {
  const cacheKey = `${myUserId}:${peerUserId}:${peerPublicKeyJwk.x}`;
  if (chatKeyCache.has(cacheKey)) {
    return chatKeyCache.get(cacheKey);
  }

  const low = Math.min(myUserId, peerUserId);
  const high = Math.max(myUserId, peerUserId);
  const salt = enc.encode(`zenchat-chat-v1:${low}:${high}`);

  if (!hasSubtle() || isFallbackKey(myPrivateKey)) {
    const dBytes = base64ToBytes(myPrivateKey.dB64);
    const sharedBits = fb.p256SharedSecret(dBytes, peerPublicKeyJwk);
    const rawAes = fb.hkdfSha256(sharedBits, salt, enc.encode('zenchat-aes-256-gcm'), 32);
    const aesKey = { __zenFallback: true, raw: rawAes };
    chatKeyCache.set(cacheKey, aesKey);
    return aesKey;
  }

  const peerPubKey = await crypto.subtle.importKey(
    'jwk',
    {
      kty: peerPublicKeyJwk.kty,
      crv: peerPublicKeyJwk.crv,
      x: peerPublicKeyJwk.x,
      y: peerPublicKeyJwk.y,
    },
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );

  const sharedBits = await crypto.subtle.deriveBits({ name: 'ECDH', public: peerPubKey }, myPrivateKey, 256);
  const hkdfBase = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
  const aesKey = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('zenchat-aes-256-gcm') },
    hkdfBase,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  chatKeyCache.set(cacheKey, aesKey);
  return aesKey;
}

// --- DM Payload Encryption / Decryption ---
export async function encryptMessagePayload(chatKey, senderId, recipientId, payloadObj) {
  const iv = randomBytes(12);
  const plaintext = enc.encode(JSON.stringify(payloadObj));
  const aad = enc.encode(`zenchat-msg:${senderId}:${recipientId}`);

  if (!hasSubtle() || isFallbackKey(chatKey)) {
    const encrypted = fb.aes256GcmEncrypt(chatKey.raw, iv, plaintext, aad);
    return { iv: bytesToBase64(iv), ciphertext: bytesToBase64(encrypted) };
  }

  const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, chatKey, plaintext);
  return { iv: bytesToBase64(iv), ciphertext: bytesToBase64(new Uint8Array(encrypted)) };
}

export async function decryptMessagePayload(chatKey, senderId, recipientId, ivB64, ciphertextB64) {
  const iv = base64ToBytes(ivB64);
  const ct = base64ToBytes(ciphertextB64);
  const aad = enc.encode(`zenchat-msg:${senderId}:${recipientId}`);

  if (!hasSubtle() || isFallbackKey(chatKey)) {
    const decrypted = fb.aes256GcmDecrypt(chatKey.raw, iv, ct, aad);
    return JSON.parse(dec.decode(decrypted));
  }

  const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, chatKey, ct);
  return JSON.parse(dec.decode(decrypted));
}

// --- Group & Channel Room Key Management ---
export async function generateRoomKey() {
  const rawBytes = randomBytes(32);
  const rawKeyB64 = bytesToBase64(rawBytes);
  const cryptoKey = await importRoomKey(rawKeyB64);
  return { rawKeyB64, cryptoKey };
}

export async function importRoomKey(rawKeyB64) {
  const rawBytes = base64ToBytes(rawKeyB64);
  if (!hasSubtle()) {
    return { __zenFallback: true, raw: rawBytes };
  }
  return crypto.subtle.importKey('raw', rawBytes, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export async function wrapRoomKeyForUser(rawKeyB64, myUserId, myPrivateKey, targetUserId, targetPublicKeyJwk) {
  const pairKey = await getConversationKey(myUserId, myPrivateKey, targetUserId, targetPublicKeyJwk);
  const iv = randomBytes(12);
  const plain = base64ToBytes(rawKeyB64);

  if (!hasSubtle() || isFallbackKey(pairKey)) {
    const ct = fb.aes256GcmEncrypt(pairKey.raw, iv, plain, null);
    return { iv: bytesToBase64(iv), ct: bytesToBase64(ct) };
  }

  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, pairKey, plain);
  return { iv: bytesToBase64(iv), ct: bytesToBase64(new Uint8Array(ct)) };
}

export async function resolveRoomKey(room, myUser, myPrivateKey) {
  if (roomKeyCache.has(room.id)) {
    return roomKeyCache.get(room.id);
  }

  let rawKeyB64 = null;
  if (room.publicRoomKey) {
    rawKeyB64 = room.publicRoomKey;
  } else if (room.encryptedRoomKey && room.keySenderId && room.keySenderPublicKeyJwk) {
    const pairKey = await getConversationKey(
      myUser.id,
      myPrivateKey,
      room.keySenderId,
      room.keySenderPublicKeyJwk
    );
    const iv = base64ToBytes(room.encryptedRoomKey.iv);
    const ct = base64ToBytes(room.encryptedRoomKey.ct);
    const plain = !hasSubtle() || isFallbackKey(pairKey)
      ? fb.aes256GcmDecrypt(pairKey.raw, iv, ct, null)
      : new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, pairKey, ct));
    rawKeyB64 = bytesToBase64(plain);
  }

  if (!rawKeyB64) {
    throw new Error('Kunci enkripsi grup/channel tidak tersedia.');
  }

  const cryptoKey = await importRoomKey(rawKeyB64);
  const entry = { rawKeyB64, cryptoKey };
  roomKeyCache.set(room.id, entry);
  return entry;
}

export async function encryptRoomPayload(roomCryptoKey, roomId, senderId, payloadObj) {
  const iv = randomBytes(12);
  const plaintext = enc.encode(JSON.stringify(payloadObj));
  const aad = enc.encode(`zenchat-room:${roomId}:${senderId}`);

  if (!hasSubtle() || isFallbackKey(roomCryptoKey)) {
    const encrypted = fb.aes256GcmEncrypt(roomCryptoKey.raw, iv, plaintext, aad);
    return { iv: bytesToBase64(iv), ciphertext: bytesToBase64(encrypted) };
  }

  const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, roomCryptoKey, plaintext);
  return { iv: bytesToBase64(iv), ciphertext: bytesToBase64(new Uint8Array(encrypted)) };
}

export async function decryptRoomPayload(roomCryptoKey, roomId, senderId, ivB64, ciphertextB64) {
  const iv = base64ToBytes(ivB64);
  const ct = base64ToBytes(ciphertextB64);
  const aad = enc.encode(`zenchat-room:${roomId}:${senderId}`);

  if (!hasSubtle() || isFallbackKey(roomCryptoKey)) {
    const decrypted = fb.aes256GcmDecrypt(roomCryptoKey.raw, iv, ct, aad);
    return JSON.parse(dec.decode(decrypted));
  }

  const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad }, roomCryptoKey, ct);
  return JSON.parse(dec.decode(decrypted));
}

// --- Any-File Encryption / Decryption (<= 10MB) ---
export async function encryptMediaFile(file) {
  const rawBuffer = await file.arrayBuffer();
  const iv = randomBytes(12);

  if (!hasSubtle()) {
    const rawKeyBytes = randomBytes(32);
    const encrypted = fb.aes256GcmEncrypt(rawKeyBytes, iv, new Uint8Array(rawBuffer), null);
    return {
      encryptedBlob: new Blob([encrypted], { type: 'application/octet-stream' }),
      mediaKeyB64: bytesToBase64(rawKeyBytes),
      mediaIvB64: bytesToBase64(iv),
    };
  }

  const mediaKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const encryptedBuffer = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, mediaKey, rawBuffer);
  const rawKeyBytes = await crypto.subtle.exportKey('raw', mediaKey);

  return {
    encryptedBlob: new Blob([encryptedBuffer], { type: 'application/octet-stream' }),
    mediaKeyB64: bytesToBase64(new Uint8Array(rawKeyBytes)),
    mediaIvB64: bytesToBase64(iv),
  };
}

export async function decryptMediaBytes(encryptedArrayBuffer, mediaKeyB64, mediaIvB64, mimeType) {
  const rawKey = base64ToBytes(mediaKeyB64);
  const iv = base64ToBytes(mediaIvB64);

  if (!hasSubtle()) {
    const plain = fb.aes256GcmDecrypt(rawKey, iv, new Uint8Array(encryptedArrayBuffer), null);
    return new Blob([plain], { type: mimeType || 'application/octet-stream' });
  }

  const mediaKey = await crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  const plainBuffer = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, mediaKey, encryptedArrayBuffer);
  return new Blob([plainBuffer], { type: mimeType || 'application/octet-stream' });
}

// --- Verifiable Safety Number / Emoji Fingerprint ---
export async function computeSafetyNumber(myUser, peerUser) {
  const entries = [
    { id: myUser.id, x: myUser.publicKeyJwk.x, y: myUser.publicKeyJwk.y },
    { id: peerUser.id, x: peerUser.publicKeyJwk.x, y: peerUser.publicKeyJwk.y },
  ].sort((a, b) => a.id - b.id);

  const canonicalBytes = enc.encode(JSON.stringify(entries));
  const bytes = hasSubtle()
    ? new Uint8Array(await crypto.subtle.digest('SHA-256', canonicalBytes))
    : fb.sha256(canonicalBytes);

  const emojis = [];
  for (let i = 0; i < 6; i++) {
    emojis.push(SAFETY_EMOJIS[bytes[i] % SAFETY_EMOJIS.length]);
  }

  const hexGroups = [];
  for (let i = 0; i < 24; i += 2) {
    const g =
      bytes[i].toString(16).padStart(2, '0') +
      bytes[i + 1].toString(16).padStart(2, '0');
    hexGroups.push(g.toUpperCase());
  }

  return {
    emojis: emojis.join(' '),
    hex: hexGroups.join(' '),
  };
}
