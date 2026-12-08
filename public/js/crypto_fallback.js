/**
 * ZenChat Pure-JS Interoperable Cryptographic Fallback
 *
 * Used automatically when window.crypto.subtle is unavailable (e.g. plain HTTP
 * on a LAN IP like http://192.168.1.100/zenchat on mobile browsers).
 * Implements 100% bit-for-bit interoperable:
 *   - SHA-256 (FIPS 180-4)
 *   - HMAC-SHA256, PBKDF2-SHA256 (fast prehashed midstate), HKDF-SHA256
 *   - ECDH P-256 (NIST secp256r1 over BigInt Jacobian coordinates) + PKCS#8/JWK
 *   - AES-256-GCM (FIPS 197 + NIST SP 800-38D CTR & GHASH with constant-time tag check)
 */

// ==================== SHA-256 ====================
const SHA_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SHA_W = new Uint32Array(64);

function sha256Compress(state, block, offset) {
  for (let i = 0; i < 16; i++) {
    const j = offset + i * 4;
    SHA_W[i] = ((block[j] << 24) | (block[j + 1] << 16) | (block[j + 2] << 8) | block[j + 3]) >>> 0;
  }
  for (let i = 16; i < 64; i++) {
    const w15 = SHA_W[i - 15];
    const w2 = SHA_W[i - 2];
    const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
    const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
    SHA_W[i] = (SHA_W[i - 16] + s0 + SHA_W[i - 7] + s1) >>> 0;
  }

  let a = state[0], b = state[1], c = state[2], d = state[3];
  let e = state[4], f = state[5], g = state[6], h = state[7];

  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const ch = (e & f) ^ (~e & g);
    const t1 = (h + S1 + ch + SHA_K[i] + SHA_W[i]) >>> 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const t2 = (S0 + maj) >>> 0;

    h = g; g = f; f = e; e = (d + t1) >>> 0;
    d = c; c = b; b = a; a = (t1 + t2) >>> 0;
  }

  state[0] = (state[0] + a) >>> 0;
  state[1] = (state[1] + b) >>> 0;
  state[2] = (state[2] + c) >>> 0;
  state[3] = (state[3] + d) >>> 0;
  state[4] = (state[4] + e) >>> 0;
  state[5] = (state[5] + f) >>> 0;
  state[6] = (state[6] + g) >>> 0;
  state[7] = (state[7] + h) >>> 0;
}

function sha256InitState() {
  return new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
}

function sha256FinishFromState(initState, baseLenBytes, data, outBuf) {
  const state = new Uint32Array(initState);
  const len = data.length;
  let pos = 0;
  while (pos + 64 <= len) {
    sha256Compress(state, data, pos);
    pos += 64;
  }
  const rem = len - pos;
  const padLen = rem < 56 ? 64 : 128;
  const tail = new Uint8Array(padLen);
  tail.set(data.subarray(pos), 0);
  tail[rem] = 0x80;
  const totalBits = (baseLenBytes + len) * 8;
  const hi = Math.floor(totalBits / 0x100000000);
  const lo = totalBits >>> 0;
  const dv = new DataView(tail.buffer);
  dv.setUint32(padLen - 8, hi, false);
  dv.setUint32(padLen - 4, lo, false);
  for (let i = 0; i < padLen; i += 64) {
    sha256Compress(state, tail, i);
  }
  const out = outBuf || new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    const v = state[i];
    out[i * 4] = (v >>> 24) & 0xff;
    out[i * 4 + 1] = (v >>> 16) & 0xff;
    out[i * 4 + 2] = (v >>> 8) & 0xff;
    out[i * 4 + 3] = v & 0xff;
  }
  return out;
}

export function sha256(data) {
  return sha256FinishFromState(sha256InitState(), 0, data instanceof Uint8Array ? data : new Uint8Array(data));
}

function makeHmacCtx(keyBytes) {
  const k = keyBytes.length > 64 ? sha256(keyBytes) : keyBytes;
  const ipad = new Uint8Array(64);
  const opad = new Uint8Array(64);
  for (let i = 0; i < 64; i++) {
    const b = i < k.length ? k[i] : 0;
    ipad[i] = b ^ 0x36;
    opad[i] = b ^ 0x5c;
  }
  const innerState = sha256InitState();
  sha256Compress(innerState, ipad, 0);
  const outerState = sha256InitState();
  sha256Compress(outerState, opad, 0);
  return { innerState, outerState };
}

export function hmacSha256(keyBytes, dataBytes) {
  const ctx = makeHmacCtx(keyBytes);
  const inner = sha256FinishFromState(ctx.innerState, 64, dataBytes);
  return sha256FinishFromState(ctx.outerState, 64, inner);
}

// Fast PBKDF2-HMAC-SHA256 using precomputed ipad/opad midstates & reusable buffers
export function pbkdf2Sha256(passwordBytes, saltBytes, iterations, keyLen) {
  const ctx = makeHmacCtx(passwordBytes);
  const numBlocks = Math.ceil(keyLen / 32);
  const dk = new Uint8Array(numBlocks * 32);
  const blockBuf = new Uint8Array(saltBytes.length + 4);
  blockBuf.set(saltBytes, 0);

  // Reusable 64-byte padded buffer for 32-byte U_i compression (total len = 64 + 32 = 96 bytes = 768 bits)
  const padded32 = new Uint8Array(64);
  padded32[32] = 0x80;
  padded32[62] = 0x03; // 768 = 0x0300 bits
  padded32[63] = 0x00;

  const tmpState = new Uint32Array(8);
  const uBytes = new Uint8Array(32);

  function fastHmac32(in32, out32) {
    padded32.set(in32, 0);
    tmpState.set(ctx.innerState);
    sha256Compress(tmpState, padded32, 0);
    for (let i = 0; i < 8; i++) {
      const v = tmpState[i];
      padded32[i * 4] = (v >>> 24) & 0xff;
      padded32[i * 4 + 1] = (v >>> 16) & 0xff;
      padded32[i * 4 + 2] = (v >>> 8) & 0xff;
      padded32[i * 4 + 3] = v & 0xff;
    }
    tmpState.set(ctx.outerState);
    sha256Compress(tmpState, padded32, 0);
    for (let i = 0; i < 8; i++) {
      const v = tmpState[i];
      out32[i * 4] = (v >>> 24) & 0xff;
      out32[i * 4 + 1] = (v >>> 16) & 0xff;
      out32[i * 4 + 2] = (v >>> 8) & 0xff;
      out32[i * 4 + 3] = v & 0xff;
    }
  }

  for (let b = 1; b <= numBlocks; b++) {
    blockBuf[saltBytes.length] = (b >>> 24) & 0xff;
    blockBuf[saltBytes.length + 1] = (b >>> 16) & 0xff;
    blockBuf[saltBytes.length + 2] = (b >>> 8) & 0xff;
    blockBuf[saltBytes.length + 3] = b & 0xff;

    const inner1 = sha256FinishFromState(ctx.innerState, 64, blockBuf);
    sha256FinishFromState(ctx.outerState, 64, inner1, uBytes);

    const outOffset = (b - 1) * 32;
    dk.set(uBytes, outOffset);

    for (let iter = 1; iter < iterations; iter++) {
      fastHmac32(uBytes, uBytes);
      for (let j = 0; j < 32; j++) {
        dk[outOffset + j] ^= uBytes[j];
      }
    }
  }
  return dk.subarray(0, keyLen);
}

export function hkdfSha256(ikm, salt, info, length) {
  const actualSalt = salt && salt.length ? salt : new Uint8Array(32);
  const prk = hmacSha256(actualSalt, ikm);
  const n = Math.ceil(length / 32);
  const okm = new Uint8Array(n * 32);
  let prev = new Uint8Array(0);
  for (let i = 1; i <= n; i++) {
    const input = new Uint8Array(prev.length + info.length + 1);
    input.set(prev, 0);
    input.set(info, prev.length);
    input[input.length - 1] = i;
    prev = hmacSha256(prk, input);
    okm.set(prev, (i - 1) * 32);
  }
  return okm.subarray(0, length);
}

// ==================== ECDH P-256 (secp256r1) ====================
const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n;
const P256_GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n;

function mod(a, m = P256_P) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modInv(a, m = P256_P) {
  let t = 0n, newT = 1n;
  let r = m, newR = mod(a, m);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  return t < 0n ? t + m : t;
}

function jacDouble(X1, Y1, Z1) {
  if (Z1 === 0n || Y1 === 0n) return [0n, 1n, 0n];
  const delta = mod(Z1 * Z1);
  const gamma = mod(Y1 * Y1);
  const beta = mod(X1 * gamma);
  const alpha = mod(3n * mod(X1 - delta) * mod(X1 + delta));
  const X3 = mod(alpha * alpha - 8n * beta);
  const Z3 = mod(mod(Y1 + Z1) * mod(Y1 + Z1) - gamma - delta);
  const Y3 = mod(alpha * mod(4n * beta - X3) - 8n * mod(gamma * gamma));
  return [X3, Y3, Z3];
}

function jacAddAffine(X1, Y1, Z1, x2, y2) {
  if (Z1 === 0n) return [x2, y2, 1n];
  const Z1Z1 = mod(Z1 * Z1);
  const U2 = mod(x2 * Z1Z1);
  const S2 = mod(y2 * Z1 * Z1Z1);
  const H = mod(U2 - X1);
  const r = mod(S2 - Y1);
  if (H === 0n) {
    return r === 0n ? jacDouble(X1, Y1, Z1) : [0n, 1n, 0n];
  }
  const HH = mod(H * H);
  const HHH = mod(H * HH);
  const V = mod(X1 * HH);
  const X3 = mod(r * r - HHH - 2n * V);
  const Y3 = mod(r * mod(V - X3) - Y1 * HHH);
  const Z3 = mod(Z1 * H);
  return [X3, Y3, Z3];
}

function ecMul(k, px, py) {
  let X = 0n, Y = 1n, Z = 0n;
  for (let bit = 255; bit >= 0; bit--) {
    [X, Y, Z] = jacDouble(X, Y, Z);
    if ((k >> BigInt(bit)) & 1n) {
      [X, Y, Z] = jacAddAffine(X, Y, Z, px, py);
    }
  }
  if (Z === 0n) throw new Error('Invalid ECDH point');
  const zInv = modInv(Z);
  const zInv2 = mod(zInv * zInv);
  const zInv3 = mod(zInv2 * zInv);
  return [mod(X * zInv2), mod(Y * zInv3)];
}

function bytesToBigInt(bytes) {
  let n = 0n;
  for (let i = 0; i < bytes.length; i++) {
    n = (n << 8n) | BigInt(bytes[i]);
  }
  return n;
}

function bigIntToBytes32(n) {
  const out = new Uint8Array(32);
  let v = n;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function bytesToBase64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlToBytes(str) {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const PKCS8_P256_PREFIX = new Uint8Array([
  0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
  0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
  0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20,
]);
const PKCS8_P256_PUB_HDR = new Uint8Array([0xa1, 0x44, 0x03, 0x42, 0x00, 0x04]);

export function p256GenerateKeyPair() {
  let d = 0n;
  while (d <= 1n || d >= P256_N - 1n) {
    const rnd = new Uint8Array(32);
    crypto.getRandomValues(rnd);
    d = bytesToBigInt(rnd);
  }
  const [qx, qy] = ecMul(d, P256_GX, P256_GY);
  const dBytes = bigIntToBytes32(d);
  const xBytes = bigIntToBytes32(qx);
  const yBytes = bigIntToBytes32(qy);

  const pkcs8 = new Uint8Array(138);
  pkcs8.set(PKCS8_P256_PREFIX, 0);
  pkcs8.set(dBytes, 36);
  pkcs8.set(PKCS8_P256_PUB_HDR, 68);
  pkcs8.set(xBytes, 74);
  pkcs8.set(yBytes, 106);

  return {
    dBytes,
    pkcs8,
    publicKeyJwk: {
      kty: 'EC',
      crv: 'P-256',
      x: bytesToBase64Url(xBytes),
      y: bytesToBase64Url(yBytes),
    },
  };
}

export function p256ParsePkcs8(pkcs8Bytes) {
  const arr = pkcs8Bytes instanceof Uint8Array ? pkcs8Bytes : new Uint8Array(pkcs8Bytes);
  // Locate ECPrivateKey version=1 + OCTET STRING(32): 02 01 01 04 20
  for (let i = 0; i <= arr.length - 37; i++) {
    if (
      arr[i] === 0x02 &&
      arr[i + 1] === 0x01 &&
      arr[i + 2] === 0x01 &&
      arr[i + 3] === 0x04 &&
      arr[i + 4] === 0x20
    ) {
      return arr.slice(i + 5, i + 37);
    }
  }
  throw new Error('Format kunci privat PKCS#8 P-256 tidak valid.');
}

export function p256BuildPkcs8FromD(dBytes) {
  const d = bytesToBigInt(dBytes);
  const [qx, qy] = ecMul(d, P256_GX, P256_GY);
  const pkcs8 = new Uint8Array(138);
  pkcs8.set(PKCS8_P256_PREFIX, 0);
  pkcs8.set(dBytes, 36);
  pkcs8.set(PKCS8_P256_PUB_HDR, 68);
  pkcs8.set(bigIntToBytes32(qx), 74);
  pkcs8.set(bigIntToBytes32(qy), 106);
  return pkcs8;
}

export function p256SharedSecret(dBytes, peerPubJwk) {
  const d = bytesToBigInt(dBytes);
  const px = bytesToBigInt(base64UrlToBytes(peerPubJwk.x));
  const py = bytesToBigInt(base64UrlToBytes(peerPubJwk.y));
  // Verify peer point lies on P-256 curve: y^2 == x^3 - 3x + b (mod p)
  const lhs = mod(py * py);
  const rhs = mod(mod(mod(px * px) * px) - 3n * px + P256_B);
  if (lhs !== rhs) throw new Error('Kunci publik ECDH P-256 tidak valid.');
  const [sx] = ecMul(d, px, py);
  return bigIntToBytes32(sx);
}

// ==================== AES-256-GCM (FIPS 197 + SP 800-38D) ====================
const SBOX = new Uint8Array([
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]);

const RCON = new Uint8Array([0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]);

function xtime(x) {
  return ((x << 1) ^ ((x & 0x80) ? 0x1b : 0)) & 0xff;
}

function aes256ExpandKey(key32) {
  const rk = new Uint8Array(240); // 15 round keys * 16 bytes
  rk.set(key32, 0);
  let bytesGen = 32;
  let rconIdx = 0;
  const t = new Uint8Array(4);
  while (bytesGen < 240) {
    t[0] = rk[bytesGen - 4];
    t[1] = rk[bytesGen - 3];
    t[2] = rk[bytesGen - 2];
    t[3] = rk[bytesGen - 1];
    if (bytesGen % 32 === 0) {
      const tmp = t[0];
      t[0] = SBOX[t[1]] ^ RCON[rconIdx++];
      t[1] = SBOX[t[2]];
      t[2] = SBOX[t[3]];
      t[3] = SBOX[tmp];
    } else if (bytesGen % 32 === 16) {
      t[0] = SBOX[t[0]];
      t[1] = SBOX[t[1]];
      t[2] = SBOX[t[2]];
      t[3] = SBOX[t[3]];
    }
    for (let i = 0; i < 4; i++) {
      rk[bytesGen] = rk[bytesGen - 32] ^ t[i];
      bytesGen++;
    }
  }
  return rk;
}

function aes256EncryptBlock(rk, input, out) {
  const s = new Uint8Array(16);
  for (let i = 0; i < 16; i++) s[i] = input[i] ^ rk[i];

  for (let round = 1; round <= 14; round++) {
    // SubBytes + ShiftRows
    const t0 = SBOX[s[0]], t1 = SBOX[s[5]], t2 = SBOX[s[10]], t3 = SBOX[s[15]];
    const t4 = SBOX[s[4]], t5 = SBOX[s[9]], t6 = SBOX[s[14]], t7 = SBOX[s[3]];
    const t8 = SBOX[s[8]], t9 = SBOX[s[13]], t10 = SBOX[s[2]], t11 = SBOX[s[7]];
    const t12 = SBOX[s[12]], t13 = SBOX[s[1]], t14 = SBOX[s[6]], t15 = SBOX[s[11]];

    const off = round * 16;
    if (round < 14) {
      const mix = (a, b, c, d, idx) => {
        const u = a ^ b ^ c ^ d;
        s[idx] = a ^ xtime(a ^ b) ^ u ^ rk[off + idx];
        s[idx + 1] = b ^ xtime(b ^ c) ^ u ^ rk[off + idx + 1];
        s[idx + 2] = c ^ xtime(c ^ d) ^ u ^ rk[off + idx + 2];
        s[idx + 3] = d ^ xtime(d ^ a) ^ u ^ rk[off + idx + 3];
      };
      mix(t0, t1, t2, t3, 0);
      mix(t4, t5, t6, t7, 4);
      mix(t8, t9, t10, t11, 8);
      mix(t12, t13, t14, t15, 12);
    } else {
      out[0] = t0 ^ rk[off]; out[1] = t1 ^ rk[off + 1]; out[2] = t2 ^ rk[off + 2]; out[3] = t3 ^ rk[off + 3];
      out[4] = t4 ^ rk[off + 4]; out[5] = t5 ^ rk[off + 5]; out[6] = t6 ^ rk[off + 6]; out[7] = t7 ^ rk[off + 7];
      out[8] = t8 ^ rk[off + 8]; out[9] = t9 ^ rk[off + 9]; out[10] = t10 ^ rk[off + 10]; out[11] = t11 ^ rk[off + 11];
      out[12] = t12 ^ rk[off + 12]; out[13] = t13 ^ rk[off + 13]; out[14] = t14 ^ rk[off + 14]; out[15] = t15 ^ rk[off + 15];
    }
  }
}

function gfMul(x, h) {
  let z0 = 0, z1 = 0, z2 = 0, z3 = 0;
  let v0 = (h[0] << 24 | h[1] << 16 | h[2] << 8 | h[3]) >>> 0;
  let v1 = (h[4] << 24 | h[5] << 16 | h[6] << 8 | h[7]) >>> 0;
  let v2 = (h[8] << 24 | h[9] << 16 | h[10] << 8 | h[11]) >>> 0;
  let v3 = (h[12] << 24 | h[13] << 16 | h[14] << 8 | h[15]) >>> 0;

  for (let i = 0; i < 16; i++) {
    const byte = x[i];
    for (let bit = 7; bit >= 0; bit--) {
      if ((byte >>> bit) & 1) {
        z0 = (z0 ^ v0) >>> 0;
        z1 = (z1 ^ v1) >>> 0;
        z2 = (z2 ^ v2) >>> 0;
        z3 = (z3 ^ v3) >>> 0;
      }
      const lsb = v3 & 1;
      v3 = ((v3 >>> 1) | ((v2 & 1) << 31)) >>> 0;
      v2 = ((v2 >>> 1) | ((v1 & 1) << 31)) >>> 0;
      v1 = ((v1 >>> 1) | ((v0 & 1) << 31)) >>> 0;
      v0 = (v0 >>> 1) >>> 0;
      if (lsb) v0 = (v0 ^ 0xe1000000) >>> 0;
    }
  }
  const out = new Uint8Array(16);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, z0, false);
  dv.setUint32(4, z1, false);
  dv.setUint32(8, z2, false);
  dv.setUint32(12, z3, false);
  return out;
}

function ghash(H, aad, ciphertext) {
  let Y = new Uint8Array(16);
  const feed = (buf) => {
    for (let i = 0; i < buf.length; i += 16) {
      const end = Math.min(16, buf.length - i);
      for (let j = 0; j < end; j++) Y[j] ^= buf[i + j];
      Y = gfMul(Y, H);
    }
  };
  if (aad && aad.length) feed(aad);
  if (ciphertext && ciphertext.length) feed(ciphertext);

  const lenBlock = new Uint8Array(16);
  const dv = new DataView(lenBlock.buffer);
  const aadBits = (aad ? aad.length : 0) * 8;
  const ctBits = ciphertext.length * 8;
  dv.setUint32(0, Math.floor(aadBits / 0x100000000), false);
  dv.setUint32(4, aadBits >>> 0, false);
  dv.setUint32(8, Math.floor(ctBits / 0x100000000), false);
  dv.setUint32(12, ctBits >>> 0, false);
  for (let j = 0; j < 16; j++) Y[j] ^= lenBlock[j];
  return gfMul(Y, H);
}

function gcmCtrXor(rk, j0, data) {
  const out = new Uint8Array(data.length);
  const ctr = new Uint8Array(j0);
  const ks = new Uint8Array(16);
  let counter = ((ctr[12] << 24) | (ctr[13] << 16) | (ctr[14] << 8) | ctr[15]) >>> 0;

  for (let i = 0; i < data.length; i += 16) {
    counter = (counter + 1) >>> 0;
    ctr[12] = (counter >>> 24) & 0xff;
    ctr[13] = (counter >>> 16) & 0xff;
    ctr[14] = (counter >>> 8) & 0xff;
    ctr[15] = counter & 0xff;
    aes256EncryptBlock(rk, ctr, ks);
    const end = Math.min(16, data.length - i);
    for (let j = 0; j < end; j++) {
      out[i + j] = data[i + j] ^ ks[j];
    }
  }
  return out;
}

export function aes256GcmEncrypt(key32, iv12, plaintext, aad = null) {
  const rk = aes256ExpandKey(key32);
  const H = new Uint8Array(16);
  aes256EncryptBlock(rk, new Uint8Array(16), H);

  const j0 = new Uint8Array(16);
  j0.set(iv12, 0);
  j0[15] = 1;

  const ct = gcmCtrXor(rk, j0, plaintext);
  const S = ghash(H, aad, ct);
  const eJ0 = new Uint8Array(16);
  aes256EncryptBlock(rk, j0, eJ0);

  const out = new Uint8Array(ct.length + 16);
  out.set(ct, 0);
  for (let i = 0; i < 16; i++) out[ct.length + i] = S[i] ^ eJ0[i];
  return out;
}

export function aes256GcmDecrypt(key32, iv12, ciphertextWithTag, aad = null) {
  if (ciphertextWithTag.length < 16) {
    throw new Error('Ciphertext AES-GCM tidak valid.');
  }
  const rk = aes256ExpandKey(key32);
  const H = new Uint8Array(16);
  aes256EncryptBlock(rk, new Uint8Array(16), H);

  const j0 = new Uint8Array(16);
  j0.set(iv12, 0);
  j0[15] = 1;

  const ct = ciphertextWithTag.subarray(0, ciphertextWithTag.length - 16);
  const tag = ciphertextWithTag.subarray(ciphertextWithTag.length - 16);
  const S = ghash(H, aad, ct);
  const eJ0 = new Uint8Array(16);
  aes256EncryptBlock(rk, j0, eJ0);

  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= (S[i] ^ eJ0[i]) ^ tag[i];
  if (diff !== 0) {
    throw new Error('Autentikasi AES-GCM gagal (kunci atau data tidak cocok).');
  }
  return gcmCtrXor(rk, j0, ct);
}
