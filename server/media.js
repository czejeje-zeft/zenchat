const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { stmts } = require('./db');

const UPLOADS_DIR = path.join(__dirname, '..', 'uploads');
const AVATARS_DIR = path.join(UPLOADS_DIR, 'avatars');
fs.mkdirSync(UPLOADS_DIR, { recursive: true });
fs.mkdirSync(AVATARS_DIR, { recursive: true });

// 10 MB plaintext limit + 4 KB headroom for AES-GCM auth tag & overhead
const MAX_PLAINTEXT_BYTES = 10 * 1024 * 1024;
const MAX_ENCRYPTED_BYTES = MAX_PLAINTEXT_BYTES + 4096;
const MAX_AVATAR_BYTES = 2 * 1024 * 1024; // 2 MB profile photo limit

const AVATAR_MIME_EXT = {
  'image/jpeg': '.jpg',
  'image/png': '.png',
  'image/webp': '.webp',
  'image/gif': '.gif',
};

const STORY_MIME_ALLOWED = new Set([
  'image/jpeg',
  'image/png',
  'image/webp',
  'image/gif',
  'video/mp4',
  'video/webm',
  'video/quicktime',
]);

function mediaFilePath(mediaId) {
  if (!/^[a-f0-9-]{36}$/.test(mediaId)) return null;
  return path.join(UPLOADS_DIR, `${mediaId}.enc`);
}

function handleMediaUpload(req, res, userId, scope = 'dm', mimeType = null) {
  const validScope = scope === 'room' || scope === 'story' ? scope : 'dm';
  if (validScope === 'story' && mimeType && !STORY_MIME_ALLOWED.has(mimeType)) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Format media Status harus foto atau video (JPG/PNG/WebP/GIF/MP4/WebM/MOV).' }));
    req.resume();
    return;
  }

  const contentLength = Number(req.headers['content-length'] || 0);
  if (contentLength > MAX_ENCRYPTED_BYTES) {
    res.writeHead(413, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Ukuran file melebihi batas maksimal 10 MB.' }));
    req.resume();
    return;
  }

  const mediaId = crypto.randomUUID();
  const targetPath = mediaFilePath(mediaId);
  const tmpPath = `${targetPath}.tmp`;
  const writeStream = fs.createWriteStream(tmpPath, { mode: 0o600 });

  let totalBytes = 0;
  let aborted = false;

  const cleanup = () => {
    try { writeStream.destroy(); } catch {}
    try { if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath); } catch {}
  };

  req.on('data', (chunk) => {
    if (aborted) return;
    totalBytes += chunk.length;
    if (totalBytes > MAX_ENCRYPTED_BYTES) {
      aborted = true;
      cleanup();
      res.writeHead(413, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Ukuran file melebihi batas maksimal 10 MB.' }));
      req.resume();
      return;
    }
    if (!writeStream.write(chunk)) {
      req.pause();
      writeStream.once('drain', () => req.resume());
    }
  });

  req.on('error', () => {
    if (aborted) return;
    aborted = true;
    cleanup();
  });

  req.on('end', () => {
    if (aborted) return;
    const minBytes = validScope === 'story' ? 1 : 17;
    if (totalBytes < minBytes) {
      aborted = true;
      cleanup();
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Data media tidak valid atau kosong.' }));
      return;
    }
    writeStream.end(() => {
      try {
        fs.renameSync(tmpPath, targetPath);
        stmts.insertMedia.run(
          mediaId,
          userId,
          totalBytes,
          validScope,
          validScope === 'story' ? (mimeType || 'application/octet-stream') : null,
          Date.now()
        );
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ mediaId, sizeBytes: totalBytes }));
      } catch {
        cleanup();
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Gagal menyimpan file media.' }));
      }
    });
  });
}

function handleMediaDownload(req, res, mediaId, userId) {
  const filePath = mediaFilePath(mediaId);
  if (!filePath) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'ID media tidak valid.' }));
    return;
  }

  const now = Date.now();
  const allowed = stmts.canUserAccessMedia.get(
    mediaId, userId,
    mediaId, userId, userId,
    mediaId, userId,
    mediaId, now
  );
  if (!allowed) {
    res.writeHead(403, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Akses media ditolak.' }));
    return;
  }

  if (!fs.existsSync(filePath)) {
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'File media tidak ditemukan.' }));
    return;
  }

  const row = stmts.getMediaById.get(mediaId);
  const stat = fs.statSync(filePath);
  const contentType = row && row.scope === 'story' && row.mime_type
    ? row.mime_type
    : 'application/octet-stream';

  res.writeHead(200, {
    'Content-Type': contentType,
    'Content-Length': stat.size,
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'private, max-age=31536000, immutable',
  });
  fs.createReadStream(filePath).pipe(res);
}

function handleAvatarUpload(req, res, userId) {
  const mime = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  const ext = AVATAR_MIME_EXT[mime];
  if (!ext) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Format foto profil harus JPG, PNG, WebP, atau GIF.' }));
    req.resume();
    return;
  }

  const contentLength = Number(req.headers['content-length'] || 0);
  if (contentLength > MAX_AVATAR_BYTES) {
    res.writeHead(413, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Ukuran foto profil maksimal 2 MB.' }));
    req.resume();
    return;
  }

  const chunks = [];
  let total = 0;
  let aborted = false;

  req.on('data', (chunk) => {
    if (aborted) return;
    total += chunk.length;
    if (total > MAX_AVATAR_BYTES) {
      aborted = true;
      res.writeHead(413, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Ukuran foto profil maksimal 2 MB.' }));
      req.resume();
      return;
    }
    chunks.push(chunk);
  });

  req.on('end', () => {
    if (aborted) return;
    if (total < 16) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Foto profil tidak valid.' }));
      return;
    }
    const fileName = `u${userId}_${Date.now()}${ext}`;
    const fullPath = path.join(AVATARS_DIR, fileName);
    fs.writeFileSync(fullPath, Buffer.concat(chunks), { mode: 0o600 });
    const avatarUrl = `/api/avatars/${fileName}`;
    stmts.updateAvatarUrl.run(avatarUrl, userId);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ avatarUrl }));
  });
}

function handleAvatarDownload(req, res, fileName) {
  if (!/^u\d+_\d+\.(jpg|png|webp|gif)$/.test(fileName)) {
    res.writeHead(400);
    res.end('Bad Request');
    return;
  }
  const fullPath = path.join(AVATARS_DIR, fileName);
  if (!fs.existsSync(fullPath)) {
    res.writeHead(404);
    res.end('Not Found');
    return;
  }
  const ext = path.extname(fileName).toLowerCase();
  const mime = ext === '.jpg' ? 'image/jpeg'
    : ext === '.png' ? 'image/png'
    : ext === '.webp' ? 'image/webp'
    : 'image/gif';
  const stat = fs.statSync(fullPath);
  res.writeHead(200, {
    'Content-Type': mime,
    'Content-Length': stat.size,
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'public, max-age=86400',
  });
  fs.createReadStream(fullPath).pipe(res);
}

module.exports = {
  MAX_PLAINTEXT_BYTES,
  handleMediaUpload,
  handleMediaDownload,
  handleAvatarUpload,
  handleAvatarDownload,
};
