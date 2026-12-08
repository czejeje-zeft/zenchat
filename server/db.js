const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const DATA_DIR = path.join(__dirname, '..', 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });

const DB_PATH = process.env.ZENCHAT_DB || process.env.LITEGRAM_DB || path.join(DATA_DIR, 'zenchat.db');
const db = new DatabaseSync(DB_PATH);

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    display_name TEXT NOT NULL,
    avatar_color TEXT NOT NULL,
    avatar_url TEXT,
    bio TEXT DEFAULT '',
    kdf_salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    public_key_jwk TEXT NOT NULL,
    encrypted_private_key TEXT NOT NULL,
    last_seen INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS media (
    id TEXT PRIMARY KEY,
    uploader_id INTEGER NOT NULL,
    size_bytes INTEGER NOT NULL,
    scope TEXT NOT NULL DEFAULT 'dm',
    mime_type TEXT,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (uploader_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_msg_id TEXT,
    sender_id INTEGER NOT NULL,
    recipient_id INTEGER NOT NULL,
    ciphertext TEXT NOT NULL,
    iv TEXT NOT NULL,
    media_id TEXT,
    created_at INTEGER NOT NULL,
    read_at INTEGER,
    FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (recipient_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (media_id) REFERENCES media(id) ON DELETE SET NULL
  );

  CREATE TABLE IF NOT EXISTS rooms (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL CHECK(type IN ('group', 'channel')),
    handle TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    avatar_color TEXT NOT NULL,
    is_public INTEGER NOT NULL DEFAULT 1,
    public_room_key TEXT,
    creator_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (creator_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS room_members (
    room_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('owner', 'admin', 'member')),
    encrypted_room_key TEXT,
    key_sender_id INTEGER,
    last_read_msg_id INTEGER NOT NULL DEFAULT 0,
    joined_at INTEGER NOT NULL,
    PRIMARY KEY (room_id, user_id),
    FOREIGN KEY (room_id) REFERENCES rooms(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS room_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_msg_id TEXT,
    room_id INTEGER NOT NULL,
    sender_id INTEGER NOT NULL,
    ciphertext TEXT NOT NULL,
    iv TEXT NOT NULL,
    media_id TEXT,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (room_id) REFERENCES rooms(id) ON DELETE CASCADE,
    FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (media_id) REFERENCES media(id) ON DELETE SET NULL
  );

  CREATE TABLE IF NOT EXISTS stories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('text', 'image', 'video')),
    text_content TEXT DEFAULT '',
    bg_color TEXT DEFAULT '#0f766e',
    media_id TEXT,
    mime_type TEXT,
    caption TEXT DEFAULT '',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (media_id) REFERENCES media(id) ON DELETE SET NULL
  );

  CREATE TABLE IF NOT EXISTS story_views (
    story_id INTEGER NOT NULL,
    viewer_id INTEGER NOT NULL,
    viewed_at INTEGER NOT NULL,
    PRIMARY KEY (story_id, viewer_id),
    FOREIGN KEY (story_id) REFERENCES stories(id) ON DELETE CASCADE,
    FOREIGN KEY (viewer_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE INDEX IF NOT EXISTS idx_messages_pair
    ON messages(sender_id, recipient_id, created_at);
  CREATE INDEX IF NOT EXISTS idx_messages_recipient_unread
    ON messages(recipient_id, sender_id, read_at);
  CREATE INDEX IF NOT EXISTS idx_messages_media
    ON messages(media_id);
  CREATE INDEX IF NOT EXISTS idx_room_messages_room
    ON room_messages(room_id, id);
  CREATE INDEX IF NOT EXISTS idx_room_messages_media
    ON room_messages(media_id);
  CREATE INDEX IF NOT EXISTS idx_room_members_user
    ON room_members(user_id);
  CREATE INDEX IF NOT EXISTS idx_stories_expires
    ON stories(expires_at, created_at);
`);

const stmts = {
  // --- Users ---
  createUser: db.prepare(`
    INSERT INTO users (
      username, display_name, avatar_color, kdf_salt,
      password_hash, public_key_jwk, encrypted_private_key, last_seen, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `),

  findUserByUsername: db.prepare(`
    SELECT * FROM users WHERE lower(username) = lower(?)
  `),

  findUserById: db.prepare(`
    SELECT id, username, display_name, avatar_color, avatar_url, bio, public_key_jwk, last_seen, created_at
    FROM users WHERE id = ?
  `),

  findSelfById: db.prepare(`
    SELECT id, username, display_name, avatar_color, avatar_url, bio, kdf_salt,
           public_key_jwk, encrypted_private_key, last_seen, created_at
    FROM users WHERE id = ?
  `),

  updateProfile: db.prepare(`
    UPDATE users SET display_name = ?, bio = ? WHERE id = ?
  `),

  updateAvatarUrl: db.prepare(`
    UPDATE users SET avatar_url = ? WHERE id = ?
  `),

  searchUsers: db.prepare(`
    SELECT id, username, display_name, avatar_color, avatar_url, bio, public_key_jwk, last_seen
    FROM users
    WHERE id != ?
      AND (lower(username) LIKE lower(?) OR lower(display_name) LIKE lower(?))
    ORDER BY
      CASE WHEN lower(username) = lower(?) THEN 0
           WHEN lower(username) LIKE lower(?) THEN 1
           ELSE 2 END,
      username ASC
    LIMIT 25
  `),

  updateLastSeen: db.prepare(`
    UPDATE users SET last_seen = ? WHERE id = ?
  `),

  // --- Media ---
  insertMedia: db.prepare(`
    INSERT INTO media (id, uploader_id, size_bytes, scope, mime_type, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `),

  getMediaById: db.prepare(`
    SELECT * FROM media WHERE id = ?
  `),

  canUserAccessMedia: db.prepare(`
    SELECT 1 AS allowed FROM media WHERE id = ? AND uploader_id = ?
    UNION
    SELECT 1 AS allowed FROM messages WHERE media_id = ? AND (sender_id = ? OR recipient_id = ?)
    UNION
    SELECT 1 AS allowed
      FROM room_messages rm
      JOIN room_members mem ON mem.room_id = rm.room_id
      WHERE rm.media_id = ? AND mem.user_id = ?
    UNION
    SELECT 1 AS allowed FROM stories WHERE media_id = ? AND expires_at > ?
    LIMIT 1
  `),

  // --- Direct Messages ---
  insertMessage: db.prepare(`
    INSERT INTO messages (
      client_msg_id, sender_id, recipient_id, ciphertext, iv, media_id, created_at, read_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
  `),

  getMessageById: db.prepare(`
    SELECT * FROM messages WHERE id = ?
  `),

  getConversationMessages: db.prepare(`
    SELECT id, client_msg_id, sender_id, recipient_id, ciphertext, iv, media_id, created_at, read_at
    FROM messages
    WHERE (sender_id = ? AND recipient_id = ?)
       OR (sender_id = ? AND recipient_id = ?)
    ORDER BY id DESC
    LIMIT ?
  `),

  getConversationMessagesBefore: db.prepare(`
    SELECT id, client_msg_id, sender_id, recipient_id, ciphertext, iv, media_id, created_at, read_at
    FROM messages
    WHERE ((sender_id = ? AND recipient_id = ?)
       OR (sender_id = ? AND recipient_id = ?))
      AND id < ?
    ORDER BY id DESC
    LIMIT ?
  `),

  markMessagesRead: db.prepare(`
    UPDATE messages
    SET read_at = ?
    WHERE sender_id = ? AND recipient_id = ? AND read_at IS NULL
  `),

  getConversations: db.prepare(`
    WITH peer_msgs AS (
      SELECT
        CASE WHEN sender_id = ? THEN recipient_id ELSE sender_id END AS peer_id,
        MAX(id) AS last_msg_id,
        SUM(CASE WHEN recipient_id = ? AND read_at IS NULL THEN 1 ELSE 0 END) AS unread_count
      FROM messages
      WHERE sender_id = ? OR recipient_id = ?
      GROUP BY peer_id
    )
    SELECT
      u.id AS peer_id,
      u.username,
      u.display_name,
      u.avatar_color,
      u.avatar_url,
      u.bio,
      u.public_key_jwk,
      u.last_seen,
      pm.unread_count,
      m.id AS last_msg_id,
      m.sender_id AS last_msg_sender_id,
      m.recipient_id AS last_msg_recipient_id,
      m.ciphertext AS last_msg_ciphertext,
      m.iv AS last_msg_iv,
      m.media_id AS last_msg_media_id,
      m.created_at AS last_msg_created_at,
      m.read_at AS last_msg_read_at
    FROM peer_msgs pm
    JOIN users u ON u.id = pm.peer_id
    JOIN messages m ON m.id = pm.last_msg_id
    ORDER BY m.created_at DESC, m.id DESC
  `),

  // --- Rooms (Groups & Channels) ---
  createRoom: db.prepare(`
    INSERT INTO rooms (
      type, handle, name, description, avatar_color, is_public, public_room_key, creator_id, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `),

  findRoomById: db.prepare(`
    SELECT * FROM rooms WHERE id = ?
  `),

  findRoomByHandle: db.prepare(`
    SELECT * FROM rooms WHERE lower(handle) = lower(?)
  `),

  addRoomMember: db.prepare(`
    INSERT OR IGNORE INTO room_members (
      room_id, user_id, role, encrypted_room_key, key_sender_id, last_read_msg_id, joined_at
    ) VALUES (?, ?, ?, ?, ?, 0, ?)
  `),

  removeRoomMember: db.prepare(`
    DELETE FROM room_members WHERE room_id = ? AND user_id = ?
  `),

  getRoomMembership: db.prepare(`
    SELECT * FROM room_members WHERE room_id = ? AND user_id = ?
  `),

  getRoomMemberIds: db.prepare(`
    SELECT user_id FROM room_members WHERE room_id = ?
  `),

  getRoomMemberCount: db.prepare(`
    SELECT COUNT(*) AS cnt FROM room_members WHERE room_id = ?
  `),

  getRoomMembers: db.prepare(`
    SELECT
      rm.role,
      rm.joined_at,
      u.id,
      u.username,
      u.display_name,
      u.avatar_color,
      u.avatar_url,
      u.bio,
      u.public_key_jwk,
      u.last_seen
    FROM room_members rm
    JOIN users u ON u.id = rm.user_id
    WHERE rm.room_id = ?
    ORDER BY
      CASE rm.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END,
      u.display_name ASC
  `),

  updateRoomLastRead: db.prepare(`
    UPDATE room_members
    SET last_read_msg_id = MAX(last_read_msg_id, ?)
    WHERE room_id = ? AND user_id = ?
  `),

  searchPublicRooms: db.prepare(`
    SELECT
      r.*,
      (SELECT COUNT(*) FROM room_members rm WHERE rm.room_id = r.id) AS member_count,
      EXISTS(SELECT 1 FROM room_members rm WHERE rm.room_id = r.id AND rm.user_id = ?) AS is_member
    FROM rooms r
    WHERE r.is_public = 1
      AND (lower(r.handle) LIKE lower(?) OR lower(r.name) LIKE lower(?))
    ORDER BY
      CASE WHEN lower(r.handle) = lower(?) THEN 0
           WHEN lower(r.handle) LIKE lower(?) THEN 1
           ELSE 2 END,
      member_count DESC
    LIMIT 20
  `),

  getMyRooms: db.prepare(`
    SELECT
      r.*,
      rm.role AS my_role,
      rm.encrypted_room_key,
      rm.key_sender_id,
      rm.last_read_msg_id,
      ks.public_key_jwk AS key_sender_public_key_jwk,
      (SELECT COUNT(*) FROM room_members m2 WHERE m2.room_id = r.id) AS member_count,
      (SELECT COUNT(*) FROM room_messages msg
        WHERE msg.room_id = r.id AND msg.id > rm.last_read_msg_id AND msg.sender_id != ?) AS unread_count,
      lm.id AS last_msg_id,
      lm.sender_id AS last_msg_sender_id,
      lm.ciphertext AS last_msg_ciphertext,
      lm.iv AS last_msg_iv,
      lm.media_id AS last_msg_media_id,
      lm.created_at AS last_msg_created_at,
      su.username AS last_msg_sender_username,
      su.display_name AS last_msg_sender_display_name
    FROM room_members rm
    JOIN rooms r ON r.id = rm.room_id
    LEFT JOIN users ks ON ks.id = rm.key_sender_id
    LEFT JOIN room_messages lm ON lm.id = (
      SELECT MAX(id) FROM room_messages WHERE room_id = r.id
    )
    LEFT JOIN users su ON su.id = lm.sender_id
    WHERE rm.user_id = ?
    ORDER BY COALESCE(lm.created_at, r.created_at) DESC
  `),

  insertRoomMessage: db.prepare(`
    INSERT INTO room_messages (
      client_msg_id, room_id, sender_id, ciphertext, iv, media_id, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?)
  `),

  getRoomMessageById: db.prepare(`
    SELECT
      rm.id, rm.client_msg_id, rm.room_id, rm.sender_id, rm.ciphertext, rm.iv, rm.media_id, rm.created_at,
      u.username AS sender_username,
      u.display_name AS sender_display_name,
      u.avatar_color AS sender_avatar_color,
      u.avatar_url AS sender_avatar_url,
      u.public_key_jwk AS sender_public_key_jwk,
      u.last_seen AS sender_last_seen
    FROM room_messages rm
    JOIN users u ON u.id = rm.sender_id
    WHERE rm.id = ?
  `),

  getRoomMessages: db.prepare(`
    SELECT
      rm.id, rm.client_msg_id, rm.room_id, rm.sender_id, rm.ciphertext, rm.iv, rm.media_id, rm.created_at,
      u.username AS sender_username,
      u.display_name AS sender_display_name,
      u.avatar_color AS sender_avatar_color,
      u.avatar_url AS sender_avatar_url,
      u.public_key_jwk AS sender_public_key_jwk,
      u.last_seen AS sender_last_seen
    FROM room_messages rm
    JOIN users u ON u.id = rm.sender_id
    WHERE rm.room_id = ?
    ORDER BY rm.id DESC
    LIMIT ?
  `),

  getRoomMessagesBefore: db.prepare(`
    SELECT
      rm.id, rm.client_msg_id, rm.room_id, rm.sender_id, rm.ciphertext, rm.iv, rm.media_id, rm.created_at,
      u.username AS sender_username,
      u.display_name AS sender_display_name,
      u.avatar_color AS sender_avatar_color,
      u.avatar_url AS sender_avatar_url,
      u.public_key_jwk AS sender_public_key_jwk,
      u.last_seen AS sender_last_seen
    FROM room_messages rm
    JOIN users u ON u.id = rm.sender_id
    WHERE rm.room_id = ? AND rm.id < ?
    ORDER BY rm.id DESC
    LIMIT ?
  `),

  // --- Stories (Status) ---
  createStory: db.prepare(`
    INSERT INTO stories (
      user_id, kind, text_content, bg_color, media_id, mime_type, caption, created_at, expires_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `),

  getStoryById: db.prepare(`
    SELECT * FROM stories WHERE id = ?
  `),

  deleteStory: db.prepare(`
    DELETE FROM stories WHERE id = ? AND user_id = ?
  `),

  getActiveStories: db.prepare(`
    SELECT
      s.id, s.user_id, s.kind, s.text_content, s.bg_color, s.media_id, s.mime_type, s.caption, s.created_at, s.expires_at,
      u.username, u.display_name, u.avatar_color, u.avatar_url, u.public_key_jwk, u.last_seen,
      EXISTS(SELECT 1 FROM story_views sv WHERE sv.story_id = s.id AND sv.viewer_id = ?) AS viewed_by_me,
      (SELECT COUNT(*) FROM story_views sv WHERE sv.story_id = s.id) AS view_count
    FROM stories s
    JOIN users u ON u.id = s.user_id
    WHERE s.expires_at > ?
    ORDER BY s.created_at ASC
  `),

  markStoryViewed: db.prepare(`
    INSERT OR IGNORE INTO story_views (story_id, viewer_id, viewed_at)
    VALUES (?, ?, ?)
  `),

  getStoryViewers: db.prepare(`
    SELECT
      u.id, u.username, u.display_name, u.avatar_color, u.avatar_url, sv.viewed_at
    FROM story_views sv
    JOIN users u ON u.id = sv.viewer_id
    WHERE sv.story_id = ?
    ORDER BY sv.viewed_at DESC
  `),
};

function sanitizeUser(row) {
  if (!row) return null;
  return {
    id: row.id,
    username: row.username,
    displayName: row.display_name,
    avatarColor: row.avatar_color,
    avatarUrl: row.avatar_url || null,
    bio: row.bio || '',
    publicKeyJwk: typeof row.public_key_jwk === 'string'
      ? JSON.parse(row.public_key_jwk)
      : row.public_key_jwk,
    lastSeen: row.last_seen,
  };
}

function sanitizeMessage(row) {
  return {
    id: row.id,
    clientMsgId: row.client_msg_id || null,
    senderId: row.sender_id,
    recipientId: row.recipient_id,
    ciphertext: row.ciphertext,
    iv: row.iv,
    mediaId: row.media_id || null,
    createdAt: row.created_at,
    readAt: row.read_at || null,
  };
}

function sanitizeRoomMessage(row, isOnlineFn) {
  return {
    id: row.id,
    clientMsgId: row.client_msg_id || null,
    roomId: row.room_id,
    senderId: row.sender_id,
    ciphertext: row.ciphertext,
    iv: row.iv,
    mediaId: row.media_id || null,
    createdAt: row.created_at,
    sender: {
      id: row.sender_id,
      username: row.sender_username,
      displayName: row.sender_display_name,
      avatarColor: row.sender_avatar_color,
      avatarUrl: row.sender_avatar_url || null,
      publicKeyJwk: JSON.parse(row.sender_public_key_jwk),
      lastSeen: row.sender_last_seen,
      online: isOnlineFn ? isOnlineFn(row.sender_id) : false,
    },
  };
}

module.exports = {
  db,
  stmts,
  sanitizeUser,
  sanitizeMessage,
  sanitizeRoomMessage,
};
