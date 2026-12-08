# ZenChat — Lightweight E2EE Chat, Voice/Video Calls, Groups, Channels & Stories

**ZenChat** is a lightweight, self-hosted, Telegram-inspired web communication platform built with **zero frontend frameworks**, **zero external database servers**, and **zero third-party cryptography libraries**. All direct messages, group/channel messages, and **files of any format (up to 10 MB)** are encrypted client-side using the browser's native **Web Crypto API**, while **Voice & Video Calls** run peer-to-peer over **WebRTC (DTLS-SRTP)**.

---

## Table of Contents

1. [Core Features](#1-core-features)
2. [Tech Stack & Architecture](#2-tech-stack--architecture)
3. [End-to-End Encryption (E2EE) Deep Dive](#3-end-to-end-encryption-e2ee-deep-dive)
4. [Groups & Channels](#4-groups--channels)
5. [Status / Stories (24-Hour Feed)](#5-status--stories-24-hour-feed)
6. [Voice & Video Calls (WebRTC)](#6-voice--video-calls-webrtc)
7. [All-Format Encrypted File Sharing](#7-all-format-encrypted-file-sharing)
8. [Database Schema (SQLite WAL)](#8-database-schema-sqlite-wal)
9. [REST API Reference](#9-rest-api-reference)
10. [Real-Time WebSocket Protocol](#10-real-time-websocket-protocol)
11. [Local Setup & Production Deployment](#11-local-setup--production-deployment)

---

## 1. Core Features

- **1-on-1 End-to-End Encrypted DMs**: Zero-knowledge `ECDH P-256 + HKDF-SHA256 + AES-256-GCM` encryption with verifiable **Safety Numbers** (6 emojis + 12 hex blocks).
- **Voice Call & Video Call (WebRTC)**: Peer-to-peer DTLS-SRTP encrypted voice & video calling with incoming call screen, mute/unmute, camera toggle, live duration timer, and graceful fallback when camera is unavailable.
- **Status / Stories (WhatsApp & IG style)**: 24-hour expiring Text (custom Zen color swatches), Photo, and Video statuses with unseen gradient rings, segmented auto-advancing progress viewer, view count & viewers list, and **"Balas lewat DM"** shortcut.
- **Groups & Channels (Telegram style)**:
  - Create **Public** (searchable via `@handle`) or **Private** (invite-only E2EE) Groups and Channels.
  - Inside every Group & Channel message, ZenChat displays the sender's **profile picture**, **display name**, **`@username`**, and an instant **`DM` shortcut** (click avatar, `@username`, or `DM` button to jump straight into an E2EE private chat).
  - Channels enforce admin-only broadcasting while subscribers read posts cleanly.
- **Send ANY File Format (Max 10 MB)**: Photos (inline + lightbox), Videos (inline player), Audio (inline player), and **all document/archive/code formats** (`PDF`, `DOCX`, `ZIP`, `TXT`, `JSON`, etc.) rendered as encrypted attachment cards with one-click decrypt & download.
- **Custom Profile Pictures & Bio**: Upload a profile photo (up to 2 MB) or use crisp auto-colored initials across DMs, Groups, Channels, Stories, and Calls.
- **Ultra-Lightweight**: Pure Node.js 22 (`node:sqlite` + 1 package `ws`) + Vanilla HTML5/CSS3/ES Modules, Light & Dark themes, and responsive mobile layout.

---

## 2. Tech Stack & Architecture

```text
+----------------------------------------+        +----------------------------------------+
|           Browser (User A)             |        |           Browser (User B)             |
| - Web Crypto API (ECDH + AES-256-GCM)  |        | - Web Crypto API (ECDH + AES-256-GCM)  |
| - IndexedDB (non-extractable priv key) |        | - IndexedDB (non-extractable priv key) |
| - WebRTC PeerConnection (Voice/Video)  |<======>| - WebRTC PeerConnection (Voice/Video)  |
+-------------------+--------------------+  P2P   +-------------------+--------------------+
                    |                   (DTLS-SRTP)                   |
         HTTPS / WSS| (Ciphertext + Signaling)             HTTPS / WSS|
                    v                                                 v
         +-----------------------------------------------------------------------+
         |                    ZenChat Node.js Server (server/)                   |
         | - HTTP Static & REST API (index.js, auth.js, media.js)                |
         | - WebSocket Hub (DM, Group/Channel, Stories, Presence, WebRTC signal) |
         | - SQLite WAL (data/zenchat.db) & Encrypted Blobs (uploads/)           |
         +-----------------------------------------------------------------------+
```

### Directory Structure
```text
zenchat/
├── package.json              # Scripts & single dependency ("ws")
├── .gitignore
├── README.md
├── server/
│   ├── index.js              # HTTP static + REST router + WebSocket hub & call signaling
│   ├── db.js                 # SQLite WAL schema (users, messages, rooms, room_members, room_messages, stories, story_views, media)
│   ├── auth.js               # Username/handle validation, scrypt hashing, HMAC-SHA256 tokens
│   └── media.js              # Streaming encrypted media (<= 10 MB), story media, and profile avatar storage
├── public/
│   ├── index.html            # Auth + Two-pane shell + Stories strip + Modals + WebRTC Call overlay
│   ├── css/style.css         # ZenChat Light & Dark design system + responsive layout
│   └── js/
│       ├── crypto.js         # PBKDF2, HKDF, ECDH P-256, AES-256-GCM (DM, Room keys, Any-file encryption, Safety Numbers)
│       ├── api.js            # REST client, XHR upload progress, auto-reconnecting WebSocket
│       ├── call.js           # WebRTC Voice & Video Call Manager (SDP, ICE trickle, mute/cam, timer)
│       └── app.js            # Main UI controller (DMs, Groups, Channels, Stories, Profile, Any-file attachments)
├── data/                     # Auto-created: zenchat.db + .server_secret
└── uploads/                  # Auto-created: <uuid>.enc encrypted blobs + avatars/
```

---

## 3. End-to-End Encryption (E2EE) Deep Dive

Implemented with zero external dependencies in [`public/js/crypto.js`](public/js/crypto.js):

1. **Password KDF & Domain Separation**:
   - Browser derives `masterBits` via **PBKDF2-SHA256 (210,000 iterations)** using per-user `kdfSalt`.
   - **HKDF-SHA256** expands `masterBits` into `authSecret` (`zenchat-auth-v1`, hashed again on server with `scrypt`) and `keyWrapKey` (`zenchat-keywrap-v1`, AES-256-GCM key that never leaves the browser).
   - Non-existent usernames on `POST /api/auth/salt` receive deterministic HMAC dummy salts to prevent username enumeration.
2. **Identity Key Pair**:
   - Each user owns an **ECDH P-256** key pair. The private key is encrypted with `keyWrapKey` (`AES-256-GCM`) for server backup and stored locally in **IndexedDB** (`zenchat_e2ee_v2`) as a **non-extractable `CryptoKey`**.
3. **1-on-1 DM Encryption**:
   - `ECDH(myPriv, peerPub)` → `HKDF-SHA256` (salt `zenchat-chat-v1:<min>:<max>`) → 256-bit **AES-256-GCM** key.
   - Each message uses a fresh 96-bit random IV and AAD `zenchat-msg:<senderId>:<recipientId>`.
4. **Group & Channel Encryption**:
   - Each room has a random 256-bit **AES-256-GCM** key (`AAD = zenchat-room:<roomId>:<senderId>`).
   - **Private rooms** wrap the room key per-member with `ECDH(inviterPriv, memberPub)` so the server never possesses the room key.
   - **Public rooms** allow instant self-join via `@handle` search and deliver the room key to newly joined members while keeping all stored messages and files encrypted.
5. **All-File Encryption**:
   - Every uploaded file (photo, video, audio, PDF, ZIP, DOCX, etc.) gets a fresh random 256-bit `AES-256-GCM` key + 96-bit IV in the browser. Only ciphertext is uploaded (`uploads/<uuid>.enc`), while the key, IV, filename, MIME type, and caption travel inside the E2EE message payload.

---

## 4. Groups & Channels

- Click **`+`** in the sidebar header to create a **Grup Diskusi** (`type = 'group'`) or **Channel Siaran** (`type = 'channel'`).
- Both support optional `@handle`, description, and Public/Private visibility.
- **Public Groups & Channels** appear in the sidebar search bar alongside `@username` contacts so any user can join with one click.
- **Sender Identity & Telegram-Style DM Shortcut**: Every message inside a Group or Channel renders the sender's **profile picture**, **display name**, **`@username`**, and a **`DM`** shortcut pill. Clicking the avatar, `@username`, `DM` button, or any member in the **Info & Anggota** modal immediately opens an E2EE 1-on-1 chat with that person.
- **Channel Permissions**: Only `owner` and `admin` roles can publish posts/files in a Channel; regular subscribers see a clean read-only channel footer.

---

## 5. Status / Stories (24-Hour Feed)

- Displayed as a horizontal ring strip at the top of the sidebar (`#storiesBar`).
- Click **`Status +`** to post:
  - **Text Status** with curated background colors and live preview.
  - **Photo or Video Status** (up to 10 MB) with optional caption.
- Statuses expire automatically after **24 hours**.
- Clicking any user's ring opens the full-screen Story Viewer with segmented progress bars, tap left/right & arrow-key navigation, **Balas lewat DM** (for others' stories), and **👁 view count / viewers list** + **Hapus** (for your own stories).

---

## 6. Voice & Video Calls (WebRTC)

- Implemented in [`public/js/call.js`](public/js/call.js) using `RTCPeerConnection` with STUN servers and WebSocket signaling (`/ws`).
- Inside any 1-on-1 DM header, click the **Phone** icon (Voice Call) or **Camera** icon (Video Call).
- Full signaling lifecycle: `call:offer` → `call:answer` → `call:ice` trickle → `call:hangup` / `call:reject` / `call:offline`.
- Supports Mute/Unmute microphone, Camera on/off toggle, local PiP preview, live duration timer, and graceful audio-only fallback when no webcam is present.

---

## 7. All-Format Encrypted File Sharing

- The attachment button (`📎`), drag-and-drop overlay, and clipboard paste (`Ctrl+V`) accept **any file format up to 10 MB** in DMs, Groups, and Channels.
- Rendering adapts automatically after client-side AES-256-GCM decryption:
  - **Images** (`JPG`, `PNG`, `WebP`, `GIF`): inline preview + full-screen lightbox.
  - **Videos** (`MP4`, `WebM`, `MOV`): inline HTML5 video player.
  - **Audio** (`MP3`, `OGG`, `WAV`, `AAC`, `M4A`): inline audio player + download.
  - **All Other Files** (`PDF`, `DOCX`, `XLSX`, `ZIP`, `TXT`, `JSON`, etc.): document card with extension badge, file size, and one-click **Unduh** button.

---

## 8. Database Schema (SQLite WAL)

Managed in [`server/db.js`](server/db.js) (`data/zenchat.db`):
- `users`: credentials (`kdf_salt`, `password_hash`), E2EE keys (`public_key_jwk`, `encrypted_private_key`), profile (`display_name`, `avatar_color`, `avatar_url`, `bio`, `last_seen`).
- `messages`: 1-on-1 encrypted DM records (`sender_id`, `recipient_id`, `ciphertext`, `iv`, `media_id`, `created_at`, `read_at`).
- `rooms`: Groups & Channels (`type`, `handle`, `name`, `description`, `is_public`, `public_room_key`, `creator_id`).
- `room_members`: Membership, role (`owner`/`admin`/`member`), per-member `encrypted_room_key`, `key_sender_id`, `last_read_msg_id`.
- `room_messages`: Encrypted group/channel messages (`room_id`, `sender_id`, `ciphertext`, `iv`, `media_id`, `created_at`).
- `stories` & `story_views`: 24-hour status posts (`kind`, `text_content`, `bg_color`, `media_id`, `caption`, `expires_at`) and viewer tracking.
- `media`: Uploaded file metadata (`id`, `uploader_id`, `size_bytes`, `scope`, `mime_type`).

---

## 9. REST API Reference

All authenticated routes accept `Authorization: Bearer <token>`.

- **Auth & Profile**: `POST /api/auth/salt`, `POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me`, `PUT /api/profile`, `POST /api/profile/avatar`, `GET /api/avatars/:fileName`
- **Search**: `GET /api/users/search?q=...` (returns both matching `users` and public `rooms`)
- **DMs**: `GET /api/conversations`, `GET /api/messages/:peerId`, `POST /api/messages`, `POST /api/messages/:peerId/read`
- **Groups & Channels**: `GET /api/rooms`, `POST /api/rooms`, `GET /api/rooms/:id`, `POST /api/rooms/:id/join`, `POST /api/rooms/:id/leave`, `POST /api/rooms/:id/members`, `GET /api/rooms/:id/messages`, `POST /api/rooms/:id/messages`, `POST /api/rooms/:id/read`
- **Stories**: `GET /api/stories`, `POST /api/stories`, `POST /api/stories/:id/view`, `GET /api/stories/:id/viewers`, `DELETE /api/stories/:id`
- **Media**: `POST /api/media?scope=dm|room|story` (max 10 MB), `GET /api/media/:mediaId` (authorized participants/viewers only)

---

## 10. Real-Time WebSocket Protocol

Connect via `ws://<host>/ws?token=<token>` (or `wss://` in production):
- **Messaging & Presence**: `connected`, `message`, `presence`, `typing`, `read`
- **Groups & Channels**: `room:message`, `room:added`, `room:member_joined`, `room:member_left`, `room:typing`
- **Stories**: `story:new`
- **WebRTC Signaling**: `call:offer`, `call:answer`, `call:ice`, `call:reject`, `call:hangup`, `call:offline`

---

## 11. Local Setup & Production Deployment

### Local Run (Requires Node.js 22.5+)
```bash
cd zenchat
npm install
npm start
```
Open `http://localhost:3000` (use a second Incognito window to test real-time DMs, Groups, Channels, Stories, and Voice/Video Calls between two accounts).

### Environment Variables
| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `3000` | Server port |
| `HOST` | `0.0.0.0` | Bind address |
| `ZENCHAT_SECRET` | Auto-generated in `data/.server_secret` | HMAC signing secret |
| `ZENCHAT_DB` | `./data/zenchat.db` | Custom SQLite DB path |

### Production Note (HTTPS / WSS)
Both **Web Crypto API** (`crypto.subtle`) and **WebRTC camera/microphone access** (`getUserMedia`) require a **Secure Context** (`https://` or `http://localhost`). When deploying behind Nginx/Caddy, enable TLS + WebSocket `/ws` upgrade and set `client_max_body_size 12m;` for 10 MB encrypted file uploads.
