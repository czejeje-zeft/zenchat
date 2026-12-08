const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');
const { WebSocketServer } = require('ws');

const { stmts, sanitizeUser, sanitizeMessage, sanitizeRoomMessage } = require('./db');
const {
  pickAvatarColor,
  validateUsername,
  validateHandle,
  hashAuthSecret,
  verifyAuthSecret,
  dummySaltForUsername,
  createToken,
  verifyToken,
  extractBearerToken,
} = require('./auth');
const {
  handleMediaUpload,
  handleMediaDownload,
  handleAvatarUpload,
  handleAvatarDownload,
} = require('./media');

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const MAX_JSON_BYTES = 128 * 1024;
const STORY_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.webp': 'image/webp',
};

// Active WebSocket connections keyed by userId -> Set<WebSocket>
const onlineSockets = new Map();

function isUserOnline(userId) {
  const set = onlineSockets.get(userId);
  return Boolean(set && set.size > 0);
}

function sendToUser(userId, eventObj) {
  const set = onlineSockets.get(userId);
  if (!set || set.size === 0) return false;
  const payload = JSON.stringify(eventObj);
  let sent = false;
  for (const ws of set) {
    if (ws.readyState === 1) {
      ws.send(payload);
      sent = true;
    }
  }
  return sent;
}

function broadcastAll(eventObj, excludeUserId = null) {
  const payload = JSON.stringify(eventObj);
  for (const [uid, set] of onlineSockets.entries()) {
    if (excludeUserId && uid === excludeUserId) continue;
    for (const ws of set) {
      if (ws.readyState === 1) {
        ws.send(payload);
      }
    }
  }
}

function broadcastToRoom(roomId, eventObj, excludeUserId = null) {
  const members = stmts.getRoomMemberIds.all(roomId);
  const payload = JSON.stringify(eventObj);
  for (const m of members) {
    if (excludeUserId && m.user_id === excludeUserId) continue;
    const set = onlineSockets.get(m.user_id);
    if (!set) continue;
    for (const ws of set) {
      if (ws.readyState === 1) {
        ws.send(payload);
      }
    }
  }
}

function broadcastPresence(userId, online, lastSeen) {
  broadcastAll({ type: 'presence', userId, online, lastSeen }, userId);
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_JSON_BYTES) {
        reject(Object.assign(new Error('Payload terlalu besar'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(Object.assign(new Error('JSON tidak valid'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function requireAuth(req, res, url = null) {
  let token = extractBearerToken(req);
  if (!token && url) {
    token = url.searchParams.get('token');
  }
  const payload = verifyToken(token);
  if (!payload) {
    sendJson(res, 401, { error: 'Sesi berakhir. Silakan masuk kembali.' });
    return null;
  }
  const user = stmts.findSelfById.get(payload.uid);
  if (!user) {
    sendJson(res, 401, { error: 'Akun tidak ditemukan.' });
    return null;
  }
  return user;
}

function formatSelfUser(row) {
  return {
    id: row.id,
    username: row.username,
    displayName: row.display_name,
    avatarColor: row.avatar_color,
    avatarUrl: row.avatar_url || null,
    bio: row.bio || '',
    kdfSalt: row.kdf_salt,
    publicKeyJwk: JSON.parse(row.public_key_jwk),
    encryptedPrivateKey: JSON.parse(row.encrypted_private_key),
    lastSeen: row.last_seen,
  };
}

function isValidPublicKeyJwk(jwk) {
  return (
    jwk &&
    typeof jwk === 'object' &&
    jwk.kty === 'EC' &&
    jwk.crv === 'P-256' &&
    typeof jwk.x === 'string' &&
    typeof jwk.y === 'string' &&
    !jwk.d
  );
}

function formatRoomSummary(r) {
  return {
    id: r.id,
    type: r.type,
    handle: r.handle,
    name: r.name,
    description: r.description || '',
    avatarColor: r.avatar_color,
    isPublic: Boolean(r.is_public),
    publicRoomKey: r.public_room_key || null,
    creatorId: r.creator_id,
    createdAt: r.created_at,
    myRole: r.my_role || null,
    encryptedRoomKey: r.encrypted_room_key ? JSON.parse(r.encrypted_room_key) : null,
    keySenderId: r.key_sender_id || null,
    keySenderPublicKeyJwk: r.key_sender_public_key_jwk
      ? JSON.parse(r.key_sender_public_key_jwk)
      : null,
    memberCount: Number(r.member_count || 0),
    unreadCount: Number(r.unread_count || 0),
    lastMessage: r.last_msg_id
      ? {
          id: r.last_msg_id,
          roomId: r.id,
          senderId: r.last_msg_sender_id,
          ciphertext: r.last_msg_ciphertext,
          iv: r.last_msg_iv,
          mediaId: r.last_msg_media_id || null,
          createdAt: r.last_msg_created_at,
          senderUsername: r.last_msg_sender_username || '',
          senderDisplayName: r.last_msg_sender_display_name || '',
        }
      : null,
  };
}

function serveStatic(req, res, pathname) {
  let reqPath = pathname === '/' ? '/index.html' : pathname;
  try {
    reqPath = decodeURIComponent(reqPath);
  } catch {
    res.writeHead(400);
    res.end('Bad Request');
    return;
  }
  const normalized = path.normalize(reqPath).replace(/^(\.\.(\/|\\|$))+/, '');
  const fullPath = path.join(PUBLIC_DIR, normalized);
  if (!fullPath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  let target = fullPath;
  if (!fs.existsSync(target) || fs.statSync(target).isDirectory()) {
    target = path.join(PUBLIC_DIR, 'index.html');
  }

  const ext = path.extname(target).toLowerCase();
  const mime = MIME_TYPES[ext] || 'application/octet-stream';
  const stat = fs.statSync(target);
  res.writeHead(200, {
    'Content-Type': mime,
    'Content-Length': stat.size,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'SAMEORIGIN',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-cache',
  });
  fs.createReadStream(target).pipe(res);
}

async function handleApi(req, res, url) {
  const pathname = url.pathname;
  const method = req.method;

  if (method === 'GET' && pathname === '/api/health') {
    return sendJson(res, 200, { ok: true, app: 'ZenChat', onlineUsers: onlineSockets.size });
  }

  // Public avatar files
  const avatarGetMatch = pathname.match(/^\/api\/avatars\/([^/]+)$/);
  if (method === 'GET' && avatarGetMatch) {
    return handleAvatarDownload(req, res, avatarGetMatch[1]);
  }

  // --- Auth endpoints ---
  if (method === 'POST' && pathname === '/api/auth/salt') {
    const body = await readJsonBody(req);
    const username = validateUsername(body.username);
    if (!username) {
      return sendJson(res, 200, { kdfSalt: dummySaltForUsername(body.username || '') });
    }
    const row = stmts.findUserByUsername.get(username);
    return sendJson(res, 200, {
      kdfSalt: row ? row.kdf_salt : dummySaltForUsername(username),
    });
  }

  if (method === 'POST' && pathname === '/api/auth/register') {
    const body = await readJsonBody(req);
    const username = validateUsername(body.username);
    if (!username) {
      return sendJson(res, 400, {
        error: 'Username harus 3–24 karakter (huruf kecil, angka, atau underscore _).',
      });
    }
    const displayName = String(body.displayName || username).trim().slice(0, 40);
    if (!displayName) {
      return sendJson(res, 400, { error: 'Nama tampilan tidak boleh kosong.' });
    }
    if (typeof body.kdfSalt !== 'string' || body.kdfSalt.length < 16 || body.kdfSalt.length > 64) {
      return sendJson(res, 400, { error: 'Parameter enkripsi tidak valid.' });
    }
    if (typeof body.authSecret !== 'string' || body.authSecret.length < 24 || body.authSecret.length > 128) {
      return sendJson(res, 400, { error: 'Kredensial autentikasi tidak valid.' });
    }
    if (!isValidPublicKeyJwk(body.publicKeyJwk)) {
      return sendJson(res, 400, { error: 'Kunci publik E2EE (ECDH P-256) tidak valid.' });
    }
    if (
      !body.encryptedPrivateKey ||
      typeof body.encryptedPrivateKey.iv !== 'string' ||
      typeof body.encryptedPrivateKey.ct !== 'string'
    ) {
      return sendJson(res, 400, { error: 'Kunci privat terenkripsi tidak valid.' });
    }

    const existing = stmts.findUserByUsername.get(username);
    if (existing) {
      return sendJson(res, 409, { error: `Username @${username} sudah digunakan.` });
    }

    const now = Date.now();
    const avatarColor = pickAvatarColor(username);
    const passwordHash = hashAuthSecret(body.authSecret);
    const result = stmts.createUser.run(
      username,
      displayName,
      avatarColor,
      body.kdfSalt,
      passwordHash,
      JSON.stringify(body.publicKeyJwk),
      JSON.stringify({
        iv: body.encryptedPrivateKey.iv,
        ct: body.encryptedPrivateKey.ct,
      }),
      now,
      now
    );

    const userRow = stmts.findSelfById.get(Number(result.lastInsertRowid));
    const token = createToken(userRow);
    return sendJson(res, 201, { token, user: formatSelfUser(userRow) });
  }

  if (method === 'POST' && pathname === '/api/auth/login') {
    const body = await readJsonBody(req);
    const username = validateUsername(body.username);
    const authSecret = typeof body.authSecret === 'string' ? body.authSecret : '';
    if (!username || !authSecret) {
      return sendJson(res, 401, { error: 'Username atau kata sandi salah.' });
    }

    const row = stmts.findUserByUsername.get(username);
    if (!row || !verifyAuthSecret(authSecret, row.password_hash)) {
      return sendJson(res, 401, { error: 'Username atau kata sandi salah.' });
    }

    const now = Date.now();
    stmts.updateLastSeen.run(now, row.id);
    const token = createToken(row);
    const refreshed = stmts.findSelfById.get(row.id);
    return sendJson(res, 200, { token, user: formatSelfUser(refreshed) });
  }

  // --- Authenticated endpoints ---
  const me = requireAuth(req, res, url);
  if (!me) return;

  if (method === 'GET' && pathname === '/api/auth/me') {
    return sendJson(res, 200, { user: formatSelfUser(me) });
  }

  // Profile update & avatar upload
  if (method === 'PUT' && pathname === '/api/profile') {
    const body = await readJsonBody(req);
    const displayName = String(body.displayName || '').trim().slice(0, 40);
    const bio = String(body.bio || '').trim().slice(0, 140);
    if (!displayName) {
      return sendJson(res, 400, { error: 'Nama tampilan tidak boleh kosong.' });
    }
    stmts.updateProfile.run(displayName, bio, me.id);
    const updated = stmts.findSelfById.get(me.id);
    return sendJson(res, 200, { user: formatSelfUser(updated) });
  }

  if (method === 'POST' && pathname === '/api/profile/avatar') {
    return handleAvatarUpload(req, res, me.id);
  }

  // Unified search: users (@username) + public groups & channels (@handle)
  if (method === 'GET' && pathname === '/api/users/search') {
    const rawQ = (url.searchParams.get('q') || '').trim().replace(/^@+/, '');
    if (!rawQ) {
      return sendJson(res, 200, { users: [], rooms: [] });
    }
    const like = `%${rawQ}%`;
    const prefix = `${rawQ}%`;
    const userRows = stmts.searchUsers.all(me.id, like, like, rawQ, prefix);
    const users = userRows.map((row) => ({
      ...sanitizeUser(row),
      online: isUserOnline(row.id),
    }));

    const roomRows = stmts.searchPublicRooms.all(me.id, like, like, rawQ, prefix);
    const rooms = roomRows.map((r) => ({
      id: r.id,
      type: r.type,
      handle: r.handle,
      name: r.name,
      description: r.description || '',
      avatarColor: r.avatar_color,
      isPublic: Boolean(r.is_public),
      memberCount: Number(r.member_count || 0),
      isMember: Boolean(r.is_member),
    }));

    return sendJson(res, 200, { users, rooms });
  }

  const userMatch = pathname.match(/^\/api\/users\/(\d+)$/);
  if (method === 'GET' && userMatch) {
    const targetId = Number(userMatch[1]);
    const row = stmts.findUserById.get(targetId);
    if (!row) {
      return sendJson(res, 404, { error: 'Pengguna tidak ditemukan.' });
    }
    return sendJson(res, 200, {
      user: {
        ...sanitizeUser(row),
        online: isUserOnline(row.id),
      },
    });
  }

  // --- Direct Messages ---
  if (method === 'GET' && pathname === '/api/conversations') {
    const rows = stmts.getConversations.all(me.id, me.id, me.id, me.id);
    const conversations = rows.map((r) => ({
      peer: {
        id: r.peer_id,
        username: r.username,
        displayName: r.display_name,
        avatarColor: r.avatar_color,
        avatarUrl: r.avatar_url || null,
        bio: r.bio || '',
        publicKeyJwk: JSON.parse(r.public_key_jwk),
        lastSeen: r.last_seen,
        online: isUserOnline(r.peer_id),
      },
      unreadCount: Number(r.unread_count || 0),
      lastMessage: {
        id: r.last_msg_id,
        senderId: r.last_msg_sender_id,
        recipientId: r.last_msg_recipient_id,
        ciphertext: r.last_msg_ciphertext,
        iv: r.last_msg_iv,
        mediaId: r.last_msg_media_id || null,
        createdAt: r.last_msg_created_at,
        readAt: r.last_msg_read_at || null,
      },
    }));
    return sendJson(res, 200, { conversations });
  }

  const msgReadMatch = pathname.match(/^\/api\/messages\/(\d+)\/read$/);
  if (method === 'POST' && msgReadMatch) {
    const peerId = Number(msgReadMatch[1]);
    const now = Date.now();
    const resUpdate = stmts.markMessagesRead.run(now, peerId, me.id);
    if (resUpdate.changes > 0) {
      sendToUser(peerId, { type: 'read', readerId: me.id, readAt: now });
    }
    return sendJson(res, 200, { ok: true, readAt: now, count: Number(resUpdate.changes || 0) });
  }

  const msgListMatch = pathname.match(/^\/api\/messages\/(\d+)$/);
  if (method === 'GET' && msgListMatch) {
    const peerId = Number(msgListMatch[1]);
    const peer = stmts.findUserById.get(peerId);
    if (!peer) {
      return sendJson(res, 404, { error: 'Kontak tidak ditemukan.' });
    }
    const limit = Math.min(Math.max(Number(url.searchParams.get('limit') || 60), 1), 150);
    const before = Number(url.searchParams.get('before') || 0);
    const rows = before
      ? stmts.getConversationMessagesBefore.all(me.id, peerId, peerId, me.id, before, limit)
      : stmts.getConversationMessages.all(me.id, peerId, peerId, me.id, limit);

    rows.reverse();
    return sendJson(res, 200, {
      peer: {
        ...sanitizeUser(peer),
        online: isUserOnline(peer.id),
      },
      messages: rows.map(sanitizeMessage),
      hasMore: rows.length === limit,
    });
  }

  if (method === 'POST' && pathname === '/api/messages') {
    const body = await readJsonBody(req);
    const recipientId = Number(body.recipientId);
    if (!Number.isInteger(recipientId) || recipientId === me.id) {
      return sendJson(res, 400, { error: 'Penerima tidak valid.' });
    }
    const recipient = stmts.findUserById.get(recipientId);
    if (!recipient) {
      return sendJson(res, 404, { error: 'Penerima tidak ditemukan.' });
    }
    if (typeof body.ciphertext !== 'string' || body.ciphertext.length < 16 || body.ciphertext.length > 48000) {
      return sendJson(res, 400, { error: 'Ciphertext pesan tidak valid.' });
    }
    if (typeof body.iv !== 'string' || body.iv.length < 12 || body.iv.length > 32) {
      return sendJson(res, 400, { error: 'IV enkripsi tidak valid.' });
    }

    let mediaId = null;
    if (body.mediaId) {
      const mediaRow = stmts.getMediaById.get(String(body.mediaId));
      if (!mediaRow || mediaRow.uploader_id !== me.id) {
        return sendJson(res, 400, { error: 'Lampiran file tidak valid.' });
      }
      mediaId = mediaRow.id;
    }

    const clientMsgId = typeof body.clientMsgId === 'string' ? body.clientMsgId.slice(0, 64) : null;
    const now = Date.now();
    const result = stmts.insertMessage.run(
      clientMsgId,
      me.id,
      recipientId,
      body.ciphertext,
      body.iv,
      mediaId,
      now
    );

    const saved = sanitizeMessage(stmts.getMessageById.get(Number(result.lastInsertRowid)));
    const senderInfo = { ...sanitizeUser(me), online: true };

    sendToUser(recipientId, { type: 'message', message: saved, peer: senderInfo });
    sendToUser(me.id, {
      type: 'message',
      message: saved,
      peer: { ...sanitizeUser(recipient), online: isUserOnline(recipient.id) },
    });

    return sendJson(res, 201, { message: saved });
  }

  // --- Rooms (Groups & Channels) ---
  if (method === 'GET' && pathname === '/api/rooms') {
    const rows = stmts.getMyRooms.all(me.id, me.id);
    return sendJson(res, 200, { rooms: rows.map(formatRoomSummary) });
  }

  if (method === 'POST' && pathname === '/api/rooms') {
    const body = await readJsonBody(req);
    const type = body.type === 'channel' ? 'channel' : 'group';
    const name = String(body.name || '').trim().slice(0, 50);
    if (!name) {
      return sendJson(res, 400, { error: `Nama ${type === 'channel' ? 'channel' : 'grup'} tidak boleh kosong.` });
    }
    const rawHandle = body.handle || `${name.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '').slice(0, 18)}_${Date.now().toString().slice(-4)}`;
    const handle = validateHandle(rawHandle);
    if (!handle) {
      return sendJson(res, 400, {
        error: 'Handle harus 3–28 karakter (huruf kecil, angka, atau underscore _).',
      });
    }
    const existing = stmts.findRoomByHandle.get(handle);
    if (existing) {
      return sendJson(res, 409, { error: `Handle @${handle} sudah digunakan.` });
    }

    const description = String(body.description || '').trim().slice(0, 200);
    const isPublic = body.isPublic !== false;
    const publicRoomKey = isPublic ? String(body.publicRoomKey || '') : null;
    if (isPublic && publicRoomKey.length < 32) {
      return sendJson(res, 400, { error: 'Kunci enkripsi ruang tidak valid.' });
    }
    if (
      !body.encryptedRoomKey ||
      typeof body.encryptedRoomKey.iv !== 'string' ||
      typeof body.encryptedRoomKey.ct !== 'string'
    ) {
      return sendJson(res, 400, { error: 'Kunci ruang terenkripsi tidak valid.' });
    }

    const now = Date.now();
    const avatarColor = pickAvatarColor(`${type}:${handle}`);
    const created = stmts.createRoom.run(
      type,
      handle,
      name,
      description,
      avatarColor,
      isPublic ? 1 : 0,
      publicRoomKey,
      me.id,
      now
    );
    const roomId = Number(created.lastInsertRowid);

    stmts.addRoomMember.run(
      roomId,
      me.id,
      'owner',
      JSON.stringify({ iv: body.encryptedRoomKey.iv, ct: body.encryptedRoomKey.ct }),
      me.id,
      now
    );

    const myRooms = stmts.getMyRooms.all(me.id, me.id);
    const room = myRooms.find((r) => r.id === roomId);
    return sendJson(res, 201, { room: formatRoomSummary(room) });
  }

  const roomJoinMatch = pathname.match(/^\/api\/rooms\/(\d+)\/join$/);
  if (method === 'POST' && roomJoinMatch) {
    const roomId = Number(roomJoinMatch[1]);
    const room = stmts.findRoomById.get(roomId);
    if (!room) {
      return sendJson(res, 404, { error: 'Grup atau channel tidak ditemukan.' });
    }
    if (!room.is_public) {
      return sendJson(res, 403, { error: 'Ruang ini bersifat privat dan hanya bisa dimasuki lewat undangan.' });
    }
    const existingMem = stmts.getRoomMembership.get(roomId, me.id);
    if (!existingMem) {
      stmts.addRoomMember.run(roomId, me.id, 'member', null, null, Date.now());
      broadcastToRoom(roomId, {
        type: 'room:member_joined',
        roomId,
        user: { ...sanitizeUser(me), online: true },
        memberCount: Number(stmts.getRoomMemberCount.get(roomId).cnt),
      }, me.id);
    }
    const myRooms = stmts.getMyRooms.all(me.id, me.id);
    const hydrated = myRooms.find((r) => r.id === roomId);
    return sendJson(res, 200, { room: formatRoomSummary(hydrated) });
  }

  const roomLeaveMatch = pathname.match(/^\/api\/rooms\/(\d+)\/leave$/);
  if (method === 'POST' && roomLeaveMatch) {
    const roomId = Number(roomLeaveMatch[1]);
    const mem = stmts.getRoomMembership.get(roomId, me.id);
    if (!mem) {
      return sendJson(res, 404, { error: 'Kamu bukan anggota ruang ini.' });
    }
    stmts.removeRoomMember.run(roomId, me.id);
    broadcastToRoom(roomId, {
      type: 'room:member_left',
      roomId,
      userId: me.id,
      memberCount: Number(stmts.getRoomMemberCount.get(roomId).cnt),
    });
    return sendJson(res, 200, { ok: true });
  }

  const roomMembersMatch = pathname.match(/^\/api\/rooms\/(\d+)\/members$/);
  if (method === 'POST' && roomMembersMatch) {
    const roomId = Number(roomMembersMatch[1]);
    const room = stmts.findRoomById.get(roomId);
    if (!room) {
      return sendJson(res, 404, { error: 'Grup atau channel tidak ditemukan.' });
    }
    const myMem = stmts.getRoomMembership.get(roomId, me.id);
    if (!myMem) {
      return sendJson(res, 403, { error: 'Kamu bukan anggota ruang ini.' });
    }
    if (room.type === 'channel' && myMem.role === 'member') {
      return sendJson(res, 403, { error: 'Hanya admin channel yang dapat menambahkan anggota.' });
    }

    const body = await readJsonBody(req);
    let targetUser = null;
    if (body.userId) {
      targetUser = stmts.findUserById.get(Number(body.userId));
    } else if (body.username) {
      const uname = validateUsername(body.username);
      if (uname) targetUser = stmts.findUserByUsername.get(uname);
    }
    if (!targetUser) {
      return sendJson(res, 404, { error: 'Pengguna tidak ditemukan.' });
    }

    const already = stmts.getRoomMembership.get(roomId, targetUser.id);
    if (already) {
      return sendJson(res, 409, { error: `@${targetUser.username} sudah menjadi anggota.` });
    }

    let encKeyStr = null;
    let keySenderId = null;
    if (!room.is_public) {
      if (
        !body.encryptedRoomKey ||
        typeof body.encryptedRoomKey.iv !== 'string' ||
        typeof body.encryptedRoomKey.ct !== 'string'
      ) {
        return sendJson(res, 400, { error: 'Kunci ruang terenkripsi untuk anggota baru diperlukan.' });
      }
      encKeyStr = JSON.stringify({ iv: body.encryptedRoomKey.iv, ct: body.encryptedRoomKey.ct });
      keySenderId = me.id;
    }

    stmts.addRoomMember.run(roomId, targetUser.id, 'member', encKeyStr, keySenderId, Date.now());
    const memberCount = Number(stmts.getRoomMemberCount.get(roomId).cnt);

    // Notify new member & existing room members
    const targetRooms = stmts.getMyRooms.all(targetUser.id, targetUser.id);
    const hydratedForTarget = targetRooms.find((r) => r.id === roomId);
    if (hydratedForTarget) {
      sendToUser(targetUser.id, {
        type: 'room:added',
        room: formatRoomSummary(hydratedForTarget),
      });
    }
    broadcastToRoom(roomId, {
      type: 'room:member_joined',
      roomId,
      user: { ...sanitizeUser(targetUser), online: isUserOnline(targetUser.id) },
      memberCount,
    });

    return sendJson(res, 201, {
      ok: true,
      member: { ...sanitizeUser(targetUser), role: 'member', online: isUserOnline(targetUser.id) },
      memberCount,
    });
  }

  const roomReadMatch = pathname.match(/^\/api\/rooms\/(\d+)\/read$/);
  if (method === 'POST' && roomReadMatch) {
    const roomId = Number(roomReadMatch[1]);
    const body = await readJsonBody(req);
    const lastMsgId = Number(body.lastMsgId || 0);
    if (lastMsgId > 0) {
      stmts.updateRoomLastRead.run(lastMsgId, roomId, me.id);
    }
    return sendJson(res, 200, { ok: true });
  }

  const roomMsgMatch = pathname.match(/^\/api\/rooms\/(\d+)\/messages$/);
  if (roomMsgMatch) {
    const roomId = Number(roomMsgMatch[1]);
    const room = stmts.findRoomById.get(roomId);
    if (!room) {
      return sendJson(res, 404, { error: 'Grup atau channel tidak ditemukan.' });
    }
    const mem = stmts.getRoomMembership.get(roomId, me.id);
    if (!mem) {
      return sendJson(res, 403, { error: 'Gabung terlebih dahulu untuk melihat isi ruang ini.' });
    }

    if (method === 'GET') {
      const limit = Math.min(Math.max(Number(url.searchParams.get('limit') || 60), 1), 150);
      const before = Number(url.searchParams.get('before') || 0);
      const rows = before
        ? stmts.getRoomMessagesBefore.all(roomId, before, limit)
        : stmts.getRoomMessages.all(roomId, limit);
      rows.reverse();
      const messages = rows.map((r) => sanitizeRoomMessage(r, isUserOnline));
      if (messages.length > 0) {
        stmts.updateRoomLastRead.run(messages[messages.length - 1].id, roomId, me.id);
      }
      return sendJson(res, 200, {
        messages,
        hasMore: rows.length === limit,
      });
    }

    if (method === 'POST') {
      if (room.type === 'channel' && mem.role !== 'owner' && mem.role !== 'admin') {
        return sendJson(res, 403, { error: 'Hanya admin channel yang dapat mengirim kiriman di channel ini.' });
      }
      const body = await readJsonBody(req);
      if (typeof body.ciphertext !== 'string' || body.ciphertext.length < 16 || body.ciphertext.length > 48000) {
        return sendJson(res, 400, { error: 'Ciphertext pesan tidak valid.' });
      }
      if (typeof body.iv !== 'string' || body.iv.length < 12 || body.iv.length > 32) {
        return sendJson(res, 400, { error: 'IV enkripsi tidak valid.' });
      }

      let mediaId = null;
      if (body.mediaId) {
        const mediaRow = stmts.getMediaById.get(String(body.mediaId));
        if (!mediaRow || mediaRow.uploader_id !== me.id) {
          return sendJson(res, 400, { error: 'Lampiran file tidak valid.' });
        }
        mediaId = mediaRow.id;
      }

      const clientMsgId = typeof body.clientMsgId === 'string' ? body.clientMsgId.slice(0, 64) : null;
      const now = Date.now();
      const result = stmts.insertRoomMessage.run(
        clientMsgId,
        roomId,
        me.id,
        body.ciphertext,
        body.iv,
        mediaId,
        now
      );
      const msgId = Number(result.lastInsertRowid);
      stmts.updateRoomLastRead.run(msgId, roomId, me.id);

      const savedRow = stmts.getRoomMessageById.get(msgId);
      const saved = sanitizeRoomMessage(savedRow, isUserOnline);
      broadcastToRoom(roomId, {
        type: 'room:message',
        roomId,
        message: saved,
      });

      return sendJson(res, 201, { message: saved });
    }
  }

  const roomDetailMatch = pathname.match(/^\/api\/rooms\/(\d+)$/);
  if (method === 'GET' && roomDetailMatch) {
    const roomId = Number(roomDetailMatch[1]);
    const room = stmts.findRoomById.get(roomId);
    if (!room) {
      return sendJson(res, 404, { error: 'Grup atau channel tidak ditemukan.' });
    }
    const mem = stmts.getRoomMembership.get(roomId, me.id);
    if (!mem && !room.is_public) {
      return sendJson(res, 403, { error: 'Akses ditolak.' });
    }
    const members = stmts.getRoomMembers.all(roomId).map((m) => ({
      id: m.id,
      username: m.username,
      displayName: m.display_name,
      avatarColor: m.avatar_color,
      avatarUrl: m.avatar_url || null,
      bio: m.bio || '',
      publicKeyJwk: JSON.parse(m.public_key_jwk),
      lastSeen: m.last_seen,
      role: m.role,
      joinedAt: m.joined_at,
      online: isUserOnline(m.id),
    }));
    const myRooms = stmts.getMyRooms.all(me.id, me.id);
    const hydrated = myRooms.find((r) => r.id === roomId);

    return sendJson(res, 200, {
      room: hydrated
        ? formatRoomSummary(hydrated)
        : {
            id: room.id,
            type: room.type,
            handle: room.handle,
            name: room.name,
            description: room.description || '',
            avatarColor: room.avatar_color,
            isPublic: Boolean(room.is_public),
            memberCount: members.length,
            myRole: null,
          },
      members,
    });
  }

  // --- Stories (WhatsApp / IG Status) ---
  if (method === 'GET' && pathname === '/api/stories') {
    const now = Date.now();
    const rows = stmts.getActiveStories.all(me.id, now);
    const grouped = new Map();

    for (const r of rows) {
      if (!grouped.has(r.user_id)) {
        grouped.set(r.user_id, {
          user: {
            id: r.user_id,
            username: r.username,
            displayName: r.display_name,
            avatarColor: r.avatar_color,
            avatarUrl: r.avatar_url || null,
            publicKeyJwk: JSON.parse(r.public_key_jwk),
            lastSeen: r.last_seen,
            online: isUserOnline(r.user_id),
          },
          hasUnseen: false,
          latestAt: 0,
          stories: [],
        });
      }
      const bucket = grouped.get(r.user_id);
      const viewed = Boolean(r.viewed_by_me) || r.user_id === me.id;
      if (!viewed) bucket.hasUnseen = true;
      if (r.created_at > bucket.latestAt) bucket.latestAt = r.created_at;
      bucket.stories.push({
        id: r.id,
        userId: r.user_id,
        kind: r.kind,
        textContent: r.text_content || '',
        bgColor: r.bg_color || '#0f766e',
        mediaId: r.media_id || null,
        mimeType: r.mime_type || null,
        caption: r.caption || '',
        createdAt: r.created_at,
        expiresAt: r.expires_at,
        viewedByMe: viewed,
        viewCount: Number(r.view_count || 0),
      });
    }

    const groups = Array.from(grouped.values()).sort((a, b) => {
      if (a.user.id === me.id) return -1;
      if (b.user.id === me.id) return 1;
      if (a.hasUnseen !== b.hasUnseen) return a.hasUnseen ? -1 : 1;
      return b.latestAt - a.latestAt;
    });

    return sendJson(res, 200, { groups });
  }

  if (method === 'POST' && pathname === '/api/stories') {
    const body = await readJsonBody(req);
    const kind = body.kind === 'image' || body.kind === 'video' ? body.kind : 'text';
    const textContent = String(body.textContent || '').trim().slice(0, 500);
    const caption = String(body.caption || '').trim().slice(0, 300);
    const bgColor = /^#[0-9a-fA-F]{6}$/.test(String(body.bgColor || ''))
      ? body.bgColor
      : '#0f766e';

    let mediaId = null;
    let mimeType = null;

    if (kind === 'text') {
      if (!textContent) {
        return sendJson(res, 400, { error: 'Teks status tidak boleh kosong.' });
      }
    } else {
      const mRow = stmts.getMediaById.get(String(body.mediaId || ''));
      if (!mRow || mRow.uploader_id !== me.id || mRow.scope !== 'story') {
        return sendJson(res, 400, { error: 'Media status tidak valid.' });
      }
      mediaId = mRow.id;
      mimeType = mRow.mime_type || (kind === 'video' ? 'video/mp4' : 'image/jpeg');
    }

    const now = Date.now();
    const expiresAt = now + STORY_TTL_MS;
    const resIns = stmts.createStory.run(
      me.id,
      kind,
      textContent,
      bgColor,
      mediaId,
      mimeType,
      caption,
      now,
      expiresAt
    );

    const story = {
      id: Number(resIns.lastInsertRowid),
      userId: me.id,
      kind,
      textContent,
      bgColor,
      mediaId,
      mimeType,
      caption,
      createdAt: now,
      expiresAt,
      viewedByMe: true,
      viewCount: 0,
    };

    broadcastAll({
      type: 'story:new',
      userId: me.id,
      storyId: story.id,
    });

    return sendJson(res, 201, { story });
  }

  const storyViewMatch = pathname.match(/^\/api\/stories\/(\d+)\/view$/);
  if (method === 'POST' && storyViewMatch) {
    const storyId = Number(storyViewMatch[1]);
    const story = stmts.getStoryById.get(storyId);
    if (!story) {
      return sendJson(res, 404, { error: 'Status tidak ditemukan.' });
    }
    if (story.user_id !== me.id) {
      stmts.markStoryViewed.run(storyId, me.id, Date.now());
    }
    return sendJson(res, 200, { ok: true });
  }

  const storyViewersMatch = pathname.match(/^\/api\/stories\/(\d+)\/viewers$/);
  if (method === 'GET' && storyViewersMatch) {
    const storyId = Number(storyViewersMatch[1]);
    const story = stmts.getStoryById.get(storyId);
    if (!story || story.user_id !== me.id) {
      return sendJson(res, 403, { error: 'Hanya pemilik status yang dapat melihat daftar penonton.' });
    }
    const viewers = stmts.getStoryViewers.all(storyId).map((v) => ({
      id: v.id,
      username: v.username,
      displayName: v.display_name,
      avatarColor: v.avatar_color,
      avatarUrl: v.avatar_url || null,
      viewedAt: v.viewed_at,
    }));
    return sendJson(res, 200, { viewers });
  }

  const storyDelMatch = pathname.match(/^\/api\/stories\/(\d+)$/);
  if (method === 'DELETE' && storyDelMatch) {
    const storyId = Number(storyDelMatch[1]);
    stmts.deleteStory.run(storyId, me.id);
    return sendJson(res, 200, { ok: true });
  }

  // --- Media Upload / Download ---
  if (method === 'POST' && pathname === '/api/media') {
    const scope = url.searchParams.get('scope') || 'dm';
    const mime = req.headers['x-media-mime'] || null;
    return handleMediaUpload(req, res, me.id, scope, mime);
  }

  const mediaDownloadMatch = pathname.match(/^\/api\/media\/([a-f0-9-]{36})$/);
  if (method === 'GET' && mediaDownloadMatch) {
    return handleMediaDownload(req, res, mediaDownloadMatch[1], me.id);
  }

  return sendJson(res, 404, { error: 'Endpoint tidak ditemukan.' });
}

const MOUNT_PREFIX = (process.env.BASE_PATH || '/zenchat').replace(/\/+$/, '');

function stripMountPrefix(pathname) {
  if (!MOUNT_PREFIX) return pathname;
  const lower = pathname.toLowerCase();
  const prefixLower = MOUNT_PREFIX.toLowerCase();
  if (lower === prefixLower) return '';
  if (lower.startsWith(`${prefixLower}/`)) {
    return pathname.slice(MOUNT_PREFIX.length);
  }
  return pathname;
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    if (MOUNT_PREFIX && url.pathname.toLowerCase() === MOUNT_PREFIX.toLowerCase()) {
      res.writeHead(301, { Location: `${url.pathname}/${url.search}` });
      res.end();
      return;
    }
    url.pathname = stripMountPrefix(url.pathname) || '/';
    if (url.pathname.startsWith('/api/')) {
      await handleApi(req, res, url);
    } else {
      serveStatic(req, res, url.pathname);
    }
  } catch (err) {
    const status = err && err.status ? err.status : 500;
    if (!res.headersSent) {
      sendJson(res, status, { error: err.message || 'Terjadi kesalahan server.' });
    }
  }
});

// WebSocket Server
const wss = new WebSocketServer({ noServer: true });

server.on('upgrade', (req, socket, head) => {
  try {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const wsPath = stripMountPrefix(url.pathname);
    if (wsPath !== '/ws') {
      socket.destroy();
      return;
    }
    const token = url.searchParams.get('token');
    const payload = verifyToken(token);
    if (!payload) {
      socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
      socket.destroy();
      return;
    }
    const user = stmts.findUserById.get(payload.uid);
    if (!user) {
      socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
      socket.destroy();
      return;
    }

    wss.handleUpgrade(req, socket, head, (ws) => {
      wss.emit('connection', ws, req, user);
    });
  } catch {
    socket.destroy();
  }
});

wss.on('connection', (ws, _req, user) => {
  ws.userId = user.id;
  ws.isAlive = true;

  let set = onlineSockets.get(user.id);
  const wasOffline = !set || set.size === 0;
  if (!set) {
    set = new Set();
    onlineSockets.set(user.id, set);
  }
  set.add(ws);

  const now = Date.now();
  stmts.updateLastSeen.run(now, user.id);

  if (wasOffline) {
    broadcastPresence(user.id, true, now);
  }

  ws.send(JSON.stringify({ type: 'connected', userId: user.id }));

  ws.on('pong', () => {
    ws.isAlive = true;
  });

  ws.on('message', (raw) => {
    try {
      const msg = JSON.parse(raw.toString('utf8'));

      if (msg.type === 'typing' && Number.isInteger(msg.to)) {
        sendToUser(msg.to, {
          type: 'typing',
          from: user.id,
          isTyping: Boolean(msg.isTyping),
        });
      } else if (msg.type === 'room:typing' && Number.isInteger(msg.roomId)) {
        const mem = stmts.getRoomMembership.get(msg.roomId, user.id);
        if (mem) {
          broadcastToRoom(msg.roomId, {
            type: 'room:typing',
            roomId: msg.roomId,
            from: user.id,
            displayName: user.display_name,
            isTyping: Boolean(msg.isTyping),
          }, user.id);
        }
      } else if (msg.type === 'read' && Number.isInteger(msg.peerId)) {
        const readAt = Date.now();
        const resUpdate = stmts.markMessagesRead.run(readAt, msg.peerId, user.id);
        if (resUpdate.changes > 0) {
          sendToUser(msg.peerId, { type: 'read', readerId: user.id, readAt });
        }
      } else if (msg.type === 'call:offer' && Number.isInteger(msg.to) && msg.sdp) {
        const callerRow = stmts.findUserById.get(user.id);
        const delivered = sendToUser(msg.to, {
          type: 'call:offer',
          from: { ...sanitizeUser(callerRow), online: true },
          callType: msg.callType === 'video' ? 'video' : 'audio',
          sdp: msg.sdp,
        });
        if (!delivered) {
          ws.send(JSON.stringify({
            type: 'call:offline',
            to: msg.to,
          }));
        }
      } else if (msg.type === 'call:answer' && Number.isInteger(msg.to) && msg.sdp) {
        sendToUser(msg.to, {
          type: 'call:answer',
          from: user.id,
          sdp: msg.sdp,
        });
      } else if (msg.type === 'call:ice' && Number.isInteger(msg.to) && msg.candidate) {
        sendToUser(msg.to, {
          type: 'call:ice',
          from: user.id,
          candidate: msg.candidate,
        });
      } else if (msg.type === 'call:reject' && Number.isInteger(msg.to)) {
        sendToUser(msg.to, {
          type: 'call:reject',
          from: user.id,
          reason: String(msg.reason || 'declined'),
        });
      } else if (msg.type === 'call:hangup' && Number.isInteger(msg.to)) {
        sendToUser(msg.to, {
          type: 'call:hangup',
          from: user.id,
        });
      }
    } catch {
      // ignore malformed frames
    }
  });

  ws.on('close', () => {
    const userSet = onlineSockets.get(user.id);
    if (userSet) {
      userSet.delete(ws);
      if (userSet.size === 0) {
        onlineSockets.delete(user.id);
        const lastSeen = Date.now();
        stmts.updateLastSeen.run(lastSeen, user.id);
        broadcastPresence(user.id, false, lastSeen);
      }
    }
  });
});

// Keepalive ping every 25s
const heartbeat = setInterval(() => {
  for (const ws of wss.clients) {
    if (!ws.isAlive) {
      ws.terminate();
      continue;
    }
    ws.isAlive = false;
    ws.ping();
  }
}, 25000);

wss.on('close', () => clearInterval(heartbeat));

server.listen(PORT, HOST, () => {
  const displayHost = HOST === '0.0.0.0' ? 'localhost' : HOST;
  console.log(`ZenChat E2EE server running at http://${displayHost}:${PORT}`);
});
