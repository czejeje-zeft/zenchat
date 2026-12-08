const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const DATA_DIR = path.join(__dirname, '..', 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const SECRET_FILE = path.join(DATA_DIR, '.server_secret');

function loadOrCreateSecret() {
  const envSecret = process.env.ZENCHAT_SECRET || process.env.LITEGRAM_SECRET;
  if (envSecret) {
    return Buffer.from(envSecret, 'utf8');
  }
  try {
    if (fs.existsSync(SECRET_FILE)) {
      return Buffer.from(fs.readFileSync(SECRET_FILE, 'utf8').trim(), 'hex');
    }
  } catch {
    // fallback to generating a new secret
  }
  const secret = crypto.randomBytes(32);
  fs.writeFileSync(SECRET_FILE, secret.toString('hex'), { mode: 0o600 });
  return secret;
}

const SERVER_SECRET = loadOrCreateSecret();
const TOKEN_TTL_MS = 14 * 24 * 60 * 60 * 1000; // 14 days

const AVATAR_PALETTE = [
  '#0EA5E9',
  '#14B8A6',
  '#229ED9',
  '#10B981',
  '#F59E0B',
  '#E57373',
  '#3B82F6',
  '#EC4899',
  '#06B6D4',
  '#D97706',
];

function pickAvatarColor(seed) {
  let hash = 0;
  const s = String(seed || 'zen');
  for (let i = 0; i < s.length; i++) {
    hash = (hash * 31 + s.charCodeAt(i)) >>> 0;
  }
  return AVATAR_PALETTE[hash % AVATAR_PALETTE.length];
}

function validateUsername(raw) {
  if (typeof raw !== 'string') return null;
  const cleaned = raw.trim().replace(/^@+/, '').toLowerCase();
  if (!/^[a-z0-9_]{3,24}$/.test(cleaned)) return null;
  return cleaned;
}

function validateHandle(raw) {
  if (typeof raw !== 'string') return null;
  const cleaned = raw.trim().replace(/^@+/, '').toLowerCase();
  if (!/^[a-z0-9_]{3,28}$/.test(cleaned)) return null;
  return cleaned;
}

function hashAuthSecret(authSecret) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(authSecret, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyAuthSecret(authSecret, storedHash) {
  const parts = String(storedHash || '').split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  const actual = crypto.scryptSync(authSecret, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function dummySaltForUsername(username) {
  const digest = crypto
    .createHmac('sha256', SERVER_SECRET)
    .update(`dummy-salt:${String(username || '').toLowerCase()}`)
    .digest();
  return digest.subarray(0, 16).toString('base64');
}

function createToken(user) {
  const payload = {
    uid: user.id,
    u: user.username,
    exp: Date.now() + TOKEN_TTL_MS,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', SERVER_SECRET)
    .update(encoded)
    .digest('base64url');
  return `${encoded}.${sig}`;
}

function verifyToken(token) {
  if (typeof token !== 'string' || !token.includes('.')) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SERVER_SECRET)
    .update(encoded)
    .digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

  try {
    const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
    if (!payload.uid || !payload.exp || Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

function extractBearerToken(req) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) {
    return auth.slice(7).trim();
  }
  return null;
}

module.exports = {
  pickAvatarColor,
  validateUsername,
  validateHandle,
  hashAuthSecret,
  verifyAuthSecret,
  dummySaltForUsername,
  createToken,
  verifyToken,
  extractBearerToken,
};
