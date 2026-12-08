import {
  randomBytes,
  bytesToBase64,
  derivePasswordSecrets,
  generateIdentityKeyPair,
  unwrapIdentityPrivateKey,
  savePrivateKeyLocally,
  loadPrivateKeyLocally,
  clearPrivateKeyLocally,
  clearChatKeyCache,
  getConversationKey,
  encryptMessagePayload,
  decryptMessagePayload,
  generateRoomKey,
  wrapRoomKeyForUser,
  resolveRoomKey,
  encryptRoomPayload,
  decryptRoomPayload,
  encryptMediaFile,
  decryptMediaBytes,
  computeSafetyNumber,
} from './crypto.js';

import {
  api,
  withBase,
  RealtimeSocket,
  getSavedToken,
  saveToken,
  clearToken,
} from './api.js';

import { CallManager } from './call.js';

const MAX_FILE_BYTES = 10 * 1024 * 1024; // 10 MB for any file
const INLINE_IMAGE_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp', 'image/gif']);
const INLINE_VIDEO_TYPES = new Set(['video/mp4', 'video/webm', 'video/quicktime']);
const INLINE_AUDIO_TYPES = new Set(['audio/mpeg', 'audio/mp3', 'audio/ogg', 'audio/wav', 'audio/webm', 'audio/mp4', 'audio/aac']);

const STORY_COLORS = ['#0f766e', '#0369a1', '#1d4ed8', '#047857', '#b45309', '#be123c', '#334155'];

// --- Global App State ---
const state = {
  authMode: 'login',
  me: null,
  privateKey: null,
  socket: null,
  callManager: null,

  filter: 'all', // 'all' | 'dm' | 'group' | 'channel'
  activeTarget: null, // { kind: 'dm', id: peerId } | { kind: 'room', id: roomId }

  // Direct Messages
  conversations: new Map(), // peerId -> { peer, unreadCount, lastMessage, lastPreview }
  messagesByPeer: new Map(), // peerId -> Array<decryptedMsg>
  typingPeers: new Map(), // peerId -> timeoutId

  // Groups & Channels
  rooms: new Map(), // roomId -> roomSummary + lastPreview
  messagesByRoom: new Map(), // roomId -> Array<decryptedRoomMsg>
  roomTyping: new Map(), // roomId -> { name, timer }

  // Stories
  storyGroups: [], // Array<{ user, hasUnseen, latestAt, stories }>
  storyCreateTab: 'text',
  storyBgColor: STORY_COLORS[0],
  storyPendingFile: null,
  storyViewer: {
    open: false,
    groupIdx: 0,
    storyIdx: 0,
    timer: null,
    progressInterval: null,
    startedAt: 0,
    durationMs: 5500,
  },

  // Search
  searchQuery: '',
  searchUsers: [],
  searchRooms: [],

  // Create room modal
  newRoomType: 'group',

  // Composer attachment
  pendingFile: null, // { file, mediaType: 'image'|'video'|'audio'|'file', previewUrl }
  sending: false,

  // Decrypted media URL cache
  mediaUrlCache: new Map(), // mediaId -> objectUrl
  mediaInflight: new Map(), // mediaId -> Promise<string>

  // Typing throttle
  lastTypingSentAt: 0,
  stopTypingTimer: null,
};

const $ = (id) => document.getElementById(id);

const els = {
  authScreen: $('authScreen'),
  tabLogin: $('tabLogin'),
  tabRegister: $('tabRegister'),
  authForm: $('authForm'),
  authUsername: $('authUsername'),
  displayNameGroup: $('displayNameGroup'),
  authDisplayName: $('authDisplayName'),
  authPassword: $('authPassword'),
  authPasswordClear: $('authPasswordClear'),
  authPasswordToggle: $('authPasswordToggle'),
  pwEyeOpen: $('pwEyeOpen'),
  pwEyeClosed: $('pwEyeClosed'),
  passwordHint: $('passwordHint'),
  authError: $('authError'),
  authSubmitBtn: $('authSubmitBtn'),
  authSubmitText: $('authSubmitText'),

  appShell: $('appShell'),
  profileOpenBtn: $('profileOpenBtn'),
  meAvatar: $('meAvatar'),
  meDisplayName: $('meDisplayName'),
  meUsername: $('meUsername'),
  createRoomOpenBtn: $('createRoomOpenBtn'),
  themeToggleBtn: $('themeToggleBtn'),
  themeIconMoon: $('themeIconMoon'),
  themeIconSun: $('themeIconSun'),
  logoutBtn: $('logoutBtn'),

  storiesBar: $('storiesBar'),
  userSearchInput: $('userSearchInput'),
  searchClearBtn: $('searchClearBtn'),
  sidebarList: $('sidebarList'),
  wsStatusStrip: $('wsStatusStrip'),

  chatPane: $('chatPane'),
  chatEmptyState: $('chatEmptyState'),
  chatActive: $('chatActive'),
  mobileBackBtn: $('mobileBackBtn'),
  chatHeaderInfoBtn: $('chatHeaderInfoBtn'),
  peerAvatar: $('peerAvatar'),
  peerDisplayName: $('peerDisplayName'),
  peerStatus: $('peerStatus'),
  voiceCallBtn: $('voiceCallBtn'),
  videoCallBtn: $('videoCallBtn'),
  roomInfoBtn: $('roomInfoBtn'),
  e2eeInfoBtn: $('e2eeInfoBtn'),
  e2eePillText: $('e2eePillText'),
  messagesContainer: $('messagesContainer'),
  messagesInner: $('messagesInner'),

  readonlyFooter: $('readonlyFooter'),
  composerInner: $('composerInner'),
  attachmentBar: $('attachmentBar'),
  attachmentImgPreview: $('attachmentImgPreview'),
  attachmentVideoPreview: $('attachmentVideoPreview'),
  attachmentDocPreview: $('attachmentDocPreview'),
  attachmentName: $('attachmentName'),
  attachmentSize: $('attachmentSize'),
  uploadProgress: $('uploadProgress'),
  uploadProgressFill: $('uploadProgressFill'),
  attachmentRemoveBtn: $('attachmentRemoveBtn'),

  mediaFileInput: $('mediaFileInput'),
  attachBtn: $('attachBtn'),
  messageInput: $('messageInput'),
  sendBtn: $('sendBtn'),
  dropOverlay: $('dropOverlay'),

  // Create Room Modal
  createRoomModal: $('createRoomModal'),
  createRoomClose: $('createRoomClose'),
  roomTypeGroupBtn: $('roomTypeGroupBtn'),
  roomTypeChannelBtn: $('roomTypeChannelBtn'),
  createRoomForm: $('createRoomForm'),
  roomNameInput: $('roomNameInput'),
  roomHandleInput: $('roomHandleInput'),
  roomDescInput: $('roomDescInput'),
  roomPublicCheckbox: $('roomPublicCheckbox'),
  createRoomSubmitBtn: $('createRoomSubmitBtn'),

  // Room Info & Members Modal
  roomInfoModal: $('roomInfoModal'),
  roomInfoClose: $('roomInfoClose'),
  roomInfoTitle: $('roomInfoTitle'),
  roomInfoAvatar: $('roomInfoAvatar'),
  roomInfoName: $('roomInfoName'),
  roomInfoHandle: $('roomInfoHandle'),
  roomInfoDesc: $('roomInfoDesc'),
  roomAddMemberWrap: $('roomAddMemberWrap'),
  roomAddMemberInput: $('roomAddMemberInput'),
  roomAddMemberBtn: $('roomAddMemberBtn'),
  roomMembersCountLabel: $('roomMembersCountLabel'),
  roomMembersList: $('roomMembersList'),
  roomLeaveBtn: $('roomLeaveBtn'),

  // Story Creator Modal
  storyCreateModal: $('storyCreateModal'),
  storyCreateClose: $('storyCreateClose'),
  storyTabText: $('storyTabText'),
  storyTabMedia: $('storyTabMedia'),
  storyPreviewBox: $('storyPreviewBox'),
  storyPreviewText: $('storyPreviewText'),
  storyTextControls: $('storyTextControls'),
  storySwatches: $('storySwatches'),
  storyTextInput: $('storyTextInput'),
  storyMediaControls: $('storyMediaControls'),
  storyMediaInput: $('storyMediaInput'),
  storyPickMediaBtn: $('storyPickMediaBtn'),
  storyCaptionInput: $('storyCaptionInput'),
  storyPublishBtn: $('storyPublishBtn'),

  // Story Viewer Modal
  storyViewerModal: $('storyViewerModal'),
  storyViewerFrame: $('storyViewerFrame'),
  storyProgressBars: $('storyProgressBars'),
  storyAuthorAvatar: $('storyAuthorAvatar'),
  storyAuthorName: $('storyAuthorName'),
  storyAuthorMeta: $('storyAuthorMeta'),
  storyViewerClose: $('storyViewerClose'),
  storyViewerBody: $('storyViewerBody'),
  storyPrevHit: $('storyPrevHit'),
  storyNextHit: $('storyNextHit'),
  storyViewerContent: $('storyViewerContent'),
  storyViewerCaption: $('storyViewerCaption'),
  storyReplyDmBtn: $('storyReplyDmBtn'),
  storyViewersBtn: $('storyViewersBtn'),
  storyDeleteBtn: $('storyDeleteBtn'),

  // Profile Modal
  profileModal: $('profileModal'),
  profileModalClose: $('profileModalClose'),
  profileAvatarPreview: $('profileAvatarPreview'),
  profileAvatarInput: $('profileAvatarInput'),
  profileAvatarBtn: $('profileAvatarBtn'),
  profileForm: $('profileForm'),
  profileDisplayNameInput: $('profileDisplayNameInput'),
  profileBioInput: $('profileBioInput'),

  // Call Overlay
  callOverlay: $('callOverlay'),
  remoteVideo: $('remoteVideo'),
  remoteAudio: $('remoteAudio'),
  localVideo: $('localVideo'),
  callInfoCenter: $('callInfoCenter'),
  callPeerAvatar: $('callPeerAvatar'),
  callPeerName: $('callPeerName'),
  callStatusText: $('callStatusText'),
  callAcceptBtn: $('callAcceptBtn'),
  callMuteBtn: $('callMuteBtn'),
  callCamBtn: $('callCamBtn'),
  callHangupBtn: $('callHangupBtn'),

  // E2EE & Lightbox
  e2eeModal: $('e2eeModal'),
  e2eeModalClose: $('e2eeModalClose'),
  e2eeModalDesc: $('e2eeModalDesc'),
  safetyEmojis: $('safetyEmojis'),
  safetyHex: $('safetyHex'),

  lightboxModal: $('lightboxModal'),
  lightboxImg: $('lightboxImg'),
  lightboxDownload: $('lightboxDownload'),
  lightboxClose: $('lightboxClose'),

  toast: $('toast'),
};

// ==================== UTILITIES ====================
let toastTimer = null;
function showToast(msg, isError = false) {
  els.toast.textContent = msg;
  els.toast.classList.toggle('error', isError);
  els.toast.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => els.toast.classList.add('hidden'), 3600);
}

function initialsOf(name) {
  const cleaned = String(name || '?').trim();
  const parts = cleaned.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return cleaned.slice(0, 2).toUpperCase();
}

function fileExtOf(filename) {
  const name = String(filename || '');
  const idx = name.lastIndexOf('.');
  if (idx === -1 || idx === name.length - 1) return 'FILE';
  return name.slice(idx + 1, idx + 6).toUpperCase();
}

function classifyMediaType(file) {
  const mime = (file.type || '').toLowerCase();
  if (INLINE_IMAGE_TYPES.has(mime)) return 'image';
  if (INLINE_VIDEO_TYPES.has(mime)) return 'video';
  if (INLINE_AUDIO_TYPES.has(mime)) return 'audio';
  return 'file';
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatTime(ts) {
  return new Date(ts).toLocaleTimeString('id-ID', { hour: '2-digit', minute: '2-digit', hour12: false });
}

function formatDateLabel(ts) {
  const d = new Date(ts);
  const now = new Date();
  const dayStart = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const diffDays = Math.round((dayStart(now) - dayStart(d)) / 86400000);
  if (diffDays === 0) return 'Hari ini';
  if (diffDays === 1) return 'Kemarin';
  return d.toLocaleDateString('id-ID', { day: 'numeric', month: 'short', year: 'numeric' });
}

function formatSidebarTime(ts) {
  if (!ts) return '';
  const d = new Date(ts);
  if (d.toDateString() === new Date().toDateString()) return formatTime(ts);
  return d.toLocaleDateString('id-ID', { day: 'numeric', month: 'short' });
}

function formatRelativeTime(ts) {
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 60) return 'baru saja';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} menit lalu`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} jam lalu`;
  return formatDateLabel(ts);
}

function formatDuration(sec) {
  const m = String(Math.floor(sec / 60)).padStart(2, '0');
  const s = String(sec % 60).padStart(2, '0');
  return `${m}:${s}`;
}

function formatLastSeen(peer) {
  if (state.typingPeers.has(peer.id)) return 'sedang mengetik...';
  if (peer.online) return 'online';
  if (!peer.lastSeen) return `@${peer.username}`;
  return `terakhir dilihat ${formatRelativeTime(peer.lastSeen)}`;
}

function renderAvatar(el, entity, showOnline = false) {
  el.innerHTML = '';
  el.style.background = entity.avatarColor || '#0ea5e9';
  const label = entity.displayName || entity.name || entity.username || '?';
  if (entity.avatarUrl) {
    const img = document.createElement('img');
    img.className = 'avatar-img';
    img.src = withBase(entity.avatarUrl);
    img.alt = label;
    img.onerror = () => {
      img.remove();
      const span = document.createElement('span');
      span.textContent = initialsOf(label);
      el.prepend(span);
    };
    el.appendChild(img);
  } else {
    el.textContent = initialsOf(label);
  }
  if (showOnline && entity.online) {
    const dot = document.createElement('span');
    dot.className = 'online-dot';
    el.appendChild(dot);
  }
}

function previewTextFromPayload(payload, prefix = '') {
  if (!payload) return '🔒 Pesan terenkripsi';
  if (payload.kind === 'media') {
    const icon = payload.mediaType === 'video' ? '🎬 Video'
      : payload.mediaType === 'image' ? '📷 Foto'
      : payload.mediaType === 'audio' ? '🎵 Audio'
      : `📎 ${payload.fileName || 'File'}`;
    return payload.caption ? `${prefix}${icon} — ${payload.caption}` : `${prefix}${icon}`;
  }
  return `${prefix}${payload.text || ''}`;
}

// ==================== THEME ====================
function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  localStorage.setItem('zenchat_theme', theme);
  const isDark = theme === 'dark';
  els.themeIconMoon.classList.toggle('hidden', isDark);
  els.themeIconSun.classList.toggle('hidden', !isDark);
}

function initTheme() {
  const saved = localStorage.getItem('zenchat_theme');
  if (saved === 'dark' || saved === 'light') {
    applyTheme(saved);
  } else {
    const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    applyTheme(prefersDark ? 'dark' : 'light');
  }
}

// ==================== AUTH ====================
function setAuthMode(mode) {
  state.authMode = mode;
  const isReg = mode === 'register';
  els.tabLogin.classList.toggle('active', !isReg);
  els.tabRegister.classList.toggle('active', isReg);
  els.tabLogin.setAttribute('aria-selected', String(!isReg));
  els.tabRegister.setAttribute('aria-selected', String(isReg));
  els.displayNameGroup.classList.toggle('hidden', !isReg);
  els.passwordHint.classList.toggle('hidden', !isReg);
  els.authPassword.setAttribute('autocomplete', 'off');
  const submitLabel = $('authSubmitText');
  if (submitLabel) {
    submitLabel.textContent = isReg ? 'Buat Akun & Kunci E2EE' : 'Masuk ke ZenChat';
  }
  els.authError.classList.add('hidden');
}

function setAuthLoading(loading, label) {
  els.authSubmitBtn.disabled = loading;
  if (loading) {
    els.authSubmitBtn.innerHTML = `<span class="spinner" aria-hidden="true"></span><span>${label}</span>`;
  } else {
    const text = state.authMode === 'register' ? 'Buat Akun & Kunci E2EE' : 'Masuk ke ZenChat';
    els.authSubmitBtn.innerHTML = `<span id="authSubmitText">${text}</span>`;
  }
}

function showAuthError(msg) {
  els.authError.textContent = msg;
  els.authError.classList.remove('hidden');
}

async function handleAuthSubmit(ev) {
  ev.preventDefault();
  els.authError.classList.add('hidden');

  const rawUsername = els.authUsername.value.trim().replace(/^@+/, '').toLowerCase();
  const password = els.authPassword.value;
  const displayName = els.authDisplayName.value.trim();

  if (!/^[a-z0-9_]{3,24}$/.test(rawUsername)) {
    showAuthError('Username harus 3–24 karakter (huruf kecil, angka, atau underscore _).');
    return;
  }
  if (password.length < 6) {
    showAuthError('Kata sandi minimal 6 karakter.');
    return;
  }

  try {
    if (state.authMode === 'register') {
      setAuthLoading(true, 'Membuat kunci enkripsi E2EE...');
      const kdfSalt = bytesToBase64(randomBytes(16));
      const { authSecret, keyWrapKey } = await derivePasswordSecrets(password, kdfSalt);
      const { publicKeyJwk, encryptedPrivateKey, privateKey } =
        await generateIdentityKeyPair(keyWrapKey);

      setAuthLoading(true, 'Mendaftarkan akun ZenChat...');
      const res = await api.register({
        username: rawUsername,
        displayName: displayName || rawUsername,
        kdfSalt,
        authSecret,
        publicKeyJwk,
        encryptedPrivateKey,
      });

      saveToken(res.token);
      await savePrivateKeyLocally(res.user.id, privateKey);
      await enterApp(res.user, privateKey);
    } else {
      setAuthLoading(true, 'Menurunkan kunci enkripsi...');
      const { kdfSalt } = await api.getSalt(rawUsername);
      const { authSecret, keyWrapKey } = await derivePasswordSecrets(password, kdfSalt);

      setAuthLoading(true, 'Membuka kunci privat E2EE...');
      const res = await api.login({ username: rawUsername, authSecret });
      const privateKey = await unwrapIdentityPrivateKey(res.user.encryptedPrivateKey, keyWrapKey);

      saveToken(res.token);
      await savePrivateKeyLocally(res.user.id, privateKey);
      await enterApp(res.user, privateKey);
    }
  } catch (err) {
    showAuthError(err.message || 'Gagal autentikasi. Silakan coba lagi.');
  } finally {
    setAuthLoading(false);
  }
}

// ==================== ENTER / LEAVE APP ====================
function refreshMyHeader() {
  if (!state.me) return;
  renderAvatar(els.meAvatar, state.me);
  els.meDisplayName.textContent = state.me.displayName;
  els.meUsername.textContent = `@${state.me.username}`;
}

async function enterApp(user, privateKey) {
  state.me = user;
  state.privateKey = privateKey;
  state.conversations.clear();
  state.messagesByPeer.clear();
  state.rooms.clear();
  state.messagesByRoom.clear();
  state.storyGroups = [];
  state.activeTarget = null;

  els.authPassword.value = '';
  els.authScreen.classList.add('hidden');
  els.appShell.classList.remove('hidden');

  refreshMyHeader();

  els.chatEmptyState.classList.remove('hidden');
  els.chatActive.classList.add('hidden');
  els.appShell.classList.remove('mobile-chat-open');

  state.callManager = new CallManager({
    sendSignal: (obj) => state.socket && state.socket.send(obj),
    onStateChange: renderCallOverlay,
    onToast: showToast,
  });

  await Promise.all([loadConversations(), loadRooms(), loadStories()]);
  renderSidebar();
  connectSocket();
}

async function logout() {
  if (state.callManager) {
    state.callManager.hangup();
    state.callManager = null;
  }
  if (state.socket) {
    state.socket.disconnect();
    state.socket = null;
  }
  if (state.me) {
    await clearPrivateKeyLocally(state.me.id);
  }
  clearToken();
  clearChatKeyCache();

  for (const url of state.mediaUrlCache.values()) {
    URL.revokeObjectURL(url);
  }
  state.mediaUrlCache.clear();
  state.mediaInflight.clear();
  clearPendingFile();

  state.me = null;
  state.privateKey = null;
  state.activeTarget = null;
  state.conversations.clear();
  state.messagesByPeer.clear();
  state.rooms.clear();
  state.messagesByRoom.clear();
  state.storyGroups = [];
  state.searchQuery = '';
  state.searchUsers = [];
  state.searchRooms = [];
  els.userSearchInput.value = '';

  els.appShell.classList.add('hidden');
  els.authScreen.classList.remove('hidden');
  setAuthMode('login');
}

// ==================== CRYPTO DECRYPTION HELPERS ====================
async function decryptDmMessage(rawMsg, peer) {
  try {
    const chatKey = await getConversationKey(
      state.me.id,
      state.privateKey,
      peer.id,
      peer.publicKeyJwk
    );
    const payload = await decryptMessagePayload(
      chatKey,
      rawMsg.senderId,
      rawMsg.recipientId,
      rawMsg.iv,
      rawMsg.ciphertext
    );
    return { ...rawMsg, payload, decryptError: false };
  } catch {
    return { ...rawMsg, payload: null, decryptError: true };
  }
}

async function decryptRoomMessage(rawMsg, room) {
  try {
    const { cryptoKey } = await resolveRoomKey(room, state.me, state.privateKey);
    const payload = await decryptRoomPayload(
      cryptoKey,
      room.id,
      rawMsg.senderId,
      rawMsg.iv,
      rawMsg.ciphertext
    );
    return { ...rawMsg, payload, decryptError: false };
  } catch {
    return { ...rawMsg, payload: null, decryptError: true };
  }
}

async function getDecryptedMediaUrl(payload) {
  const mediaId = payload.mediaId;
  if (state.mediaUrlCache.has(mediaId)) {
    return state.mediaUrlCache.get(mediaId);
  }
  if (state.mediaInflight.has(mediaId)) {
    return state.mediaInflight.get(mediaId);
  }

  const p = (async () => {
    const encBytes = await api.downloadEncryptedMedia(mediaId);
    const blob = await decryptMediaBytes(
      encBytes,
      payload.mediaKeyB64,
      payload.mediaIvB64,
      payload.mimeType
    );
    const url = URL.createObjectURL(blob);
    state.mediaUrlCache.set(mediaId, url);
    state.mediaInflight.delete(mediaId);
    return url;
  })().catch((err) => {
    state.mediaInflight.delete(mediaId);
    throw err;
  });

  state.mediaInflight.set(mediaId, p);
  return p;
}

// ==================== LOAD DATA (DMs, ROOMS, STORIES) ====================
async function loadConversations() {
  const { conversations } = await api.getConversations();
  state.conversations.clear();
  for (const conv of conversations) {
    const decrypted = await decryptDmMessage(conv.lastMessage, conv.peer);
    const prefix = conv.lastMessage.senderId === state.me.id ? 'Anda: ' : '';
    state.conversations.set(conv.peer.id, {
      peer: conv.peer,
      unreadCount: conv.unreadCount,
      lastMessage: decrypted,
      lastPreview: previewTextFromPayload(decrypted.payload, prefix),
    });
  }
}

async function loadRooms() {
  const { rooms } = await api.getRooms();
  state.rooms.clear();
  for (const r of rooms) {
    let lastPreview = r.description || `@${r.handle}`;
    if (r.lastMessage) {
      const dec = await decryptRoomMessage(r.lastMessage, r);
      const prefix = r.type === 'channel'
        ? ''
        : r.lastMessage.senderId === state.me.id
        ? 'Anda: '
        : `${r.lastMessage.senderDisplayName || '@' + r.lastMessage.senderUsername}: `;
      lastPreview = previewTextFromPayload(dec.payload, prefix);
      r.lastMessage = dec;
    }
    state.rooms.set(r.id, { ...r, lastPreview });
  }
}

async function loadStories() {
  try {
    const { groups } = await api.getStories();
    state.storyGroups = groups || [];
    renderStoriesBar();
  } catch {
    // non-fatal
  }
}

// ==================== STORIES / STATUS UI ====================
function renderStoriesBar() {
  els.storiesBar.innerHTML = '';

  // "+ Status" add chip
  const myGroupIdx = state.storyGroups.findIndex((g) => g.user.id === state.me.id);
  const addChip = document.createElement('button');
  addChip.type = 'button';
  addChip.id = 'addStoryBtn';
  addChip.className = 'story-chip';
  addChip.title = 'Buat status baru (24 jam)';

  const ring = document.createElement('div');
  ring.className = 'story-ring add-ring';
  const inner = document.createElement('div');
  inner.className = 'story-ring-inner';
  const av = document.createElement('div');
  av.className = 'avatar';
  av.style.width = '100%';
  av.style.height = '100%';
  renderAvatar(av, state.me);
  inner.appendChild(av);
  ring.appendChild(inner);

  const plus = document.createElement('span');
  plus.className = 'story-add-badge';
  plus.textContent = '+';
  ring.appendChild(plus);

  const lbl = document.createElement('span');
  lbl.className = 'story-label';
  lbl.textContent = 'Status +';

  addChip.append(ring, lbl);
  addChip.addEventListener('click', openStoryCreator);
  els.storiesBar.appendChild(addChip);

  // Active stories from self & others
  state.storyGroups.forEach((group, idx) => {
    const chip = document.createElement('button');
    chip.type = 'button';
    chip.className = 'story-chip';
    chip.dataset.storyUserId = String(group.user.id);

    const sRing = document.createElement('div');
    sRing.className = `story-ring${group.hasUnseen ? ' unseen' : ''}`;
    const sInner = document.createElement('div');
    sInner.className = 'story-ring-inner';
    const sAv = document.createElement('div');
    sAv.className = 'avatar';
    sAv.style.width = '100%';
    sAv.style.height = '100%';
    renderAvatar(sAv, group.user);
    sInner.appendChild(sAv);
    sRing.appendChild(sInner);

    const sLbl = document.createElement('span');
    sLbl.className = 'story-label';
    sLbl.textContent = group.user.id === state.me.id ? 'Status Saya' : group.user.displayName;

    chip.append(sRing, sLbl);
    chip.addEventListener('click', () => openStoryViewer(idx, 0));
    els.storiesBar.appendChild(chip);
  });

  // Subtle hint if nobody posted yet
  if (myGroupIdx === -1 && state.storyGroups.length === 0) {
    const hint = document.createElement('div');
    hint.style.cssText = 'font-size:0.78rem;color:var(--text-muted);align-self:center;padding-left:4px;';
    hint.textContent = 'Bagikan status teks, foto, atau video (hilang otomatis dalam 24 jam).';
    els.storiesBar.appendChild(hint);
  }
}

function initStorySwatches() {
  els.storySwatches.innerHTML = '';
  for (const hex of STORY_COLORS) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `color-swatch${hex === state.storyBgColor ? ' active' : ''}`;
    btn.style.background = hex;
    btn.addEventListener('click', () => {
      state.storyBgColor = hex;
      els.storyPreviewBox.style.background = hex;
      for (const el of els.storySwatches.children) el.classList.remove('active');
      btn.classList.add('active');
    });
    els.storySwatches.appendChild(btn);
  }
}

function setStoryCreateTab(tab) {
  state.storyCreateTab = tab;
  const isText = tab === 'text';
  els.storyTabText.classList.toggle('active', isText);
  els.storyTabMedia.classList.toggle('active', !isText);
  els.storyTextControls.classList.toggle('hidden', !isText);
  els.storyMediaControls.classList.toggle('hidden', isText);
  updateStoryPreview();
}

function updateStoryPreview() {
  els.storyPreviewBox.innerHTML = '';
  if (state.storyCreateTab === 'text') {
    els.storyPreviewBox.style.background = state.storyBgColor;
    const span = document.createElement('span');
    span.textContent = els.storyTextInput.value.trim() || 'Apa yang sedang kamu pikirkan?';
    els.storyPreviewBox.appendChild(span);
  } else if (state.storyPendingFile) {
    els.storyPreviewBox.style.background = '#0f172a';
    const { mediaType, previewUrl } = state.storyPendingFile;
    if (mediaType === 'video') {
      const v = document.createElement('video');
      v.src = previewUrl;
      v.controls = true;
      v.muted = true;
      v.playsInline = true;
      els.storyPreviewBox.appendChild(v);
    } else {
      const img = document.createElement('img');
      img.src = previewUrl;
      img.alt = 'Pratinjau status';
      els.storyPreviewBox.appendChild(img);
    }
  } else {
    els.storyPreviewBox.style.background = '#1e293b';
    const span = document.createElement('span');
    span.style.fontSize = '0.92rem';
    span.style.fontWeight = '500';
    span.textContent = 'Belum ada foto/video dipilih';
    els.storyPreviewBox.appendChild(span);
  }
}

function openStoryCreator() {
  els.storyTextInput.value = '';
  els.storyCaptionInput.value = '';
  if (state.storyPendingFile) {
    URL.revokeObjectURL(state.storyPendingFile.previewUrl);
    state.storyPendingFile = null;
  }
  els.storyMediaInput.value = '';
  setStoryCreateTab('text');
  els.storyCreateModal.classList.remove('hidden');
}

function closeStoryCreator() {
  els.storyCreateModal.classList.add('hidden');
  if (state.storyPendingFile) {
    URL.revokeObjectURL(state.storyPendingFile.previewUrl);
    state.storyPendingFile = null;
  }
}

async function publishStory() {
  els.storyPublishBtn.disabled = true;
  try {
    if (state.storyCreateTab === 'text') {
      const textContent = els.storyTextInput.value.trim();
      if (!textContent) {
        showToast('Tulis teks status terlebih dahulu.', true);
        return;
      }
      await api.createStory({
        kind: 'text',
        textContent,
        bgColor: state.storyBgColor,
      });
    } else {
      if (!state.storyPendingFile) {
        showToast('Pilih foto atau video terlebih dahulu.', true);
        return;
      }
      const { file, mediaType } = state.storyPendingFile;
      const uploaded = await api.uploadStoryMedia(file);
      await api.createStory({
        kind: mediaType,
        mediaId: uploaded.mediaId,
        caption: els.storyCaptionInput.value.trim(),
      });
    }
    closeStoryCreator();
    await loadStories();
    showToast('Status berhasil dibagikan!');
  } catch (err) {
    showToast(err.message || 'Gagal membagikan status.', true);
  } finally {
    els.storyPublishBtn.disabled = false;
  }
}

// Story Viewer
function stopStoryTimer() {
  clearTimeout(state.storyViewer.timer);
  clearInterval(state.storyViewer.progressInterval);
  state.storyViewer.timer = null;
  state.storyViewer.progressInterval = null;
}

function openStoryViewer(groupIdx, storyIdx = 0) {
  if (!state.storyGroups[groupIdx]) return;
  state.storyViewer.open = true;
  state.storyViewer.groupIdx = groupIdx;
  state.storyViewer.storyIdx = storyIdx;
  els.storyViewerModal.classList.remove('hidden');
  renderActiveStory();
}

function closeStoryViewer() {
  stopStoryTimer();
  state.storyViewer.open = false;
  els.storyViewerModal.classList.add('hidden');
  els.storyViewerContent.innerHTML = '';
  renderStoriesBar();
}

function renderActiveStory() {
  stopStoryTimer();
  const group = state.storyGroups[state.storyViewer.groupIdx];
  if (!group) return closeStoryViewer();
  const story = group.stories[state.storyViewer.storyIdx];
  if (!story) return closeStoryViewer();

  // Progress bars
  els.storyProgressBars.innerHTML = '';
  group.stories.forEach((_, idx) => {
    const seg = document.createElement('div');
    seg.className = 'story-progress-seg';
    const fill = document.createElement('div');
    fill.className = 'story-progress-fill';
    fill.id = `storyProg_${idx}`;
    fill.style.width = idx < state.storyViewer.storyIdx ? '100%' : '0%';
    seg.appendChild(fill);
    els.storyProgressBars.appendChild(seg);
  });

  renderAvatar(els.storyAuthorAvatar, group.user);
  els.storyAuthorName.textContent = group.user.displayName;
  els.storyAuthorMeta.textContent = `@${group.user.username} • ${formatRelativeTime(story.createdAt)}`;

  els.storyViewerContent.innerHTML = '';
  els.storyViewerFrame.style.background = story.kind === 'text' ? story.bgColor : '#0b1220';

  if (story.kind === 'text') {
    const div = document.createElement('div');
    div.className = 'story-viewer-text';
    div.textContent = story.textContent;
    els.storyViewerContent.appendChild(div);
    startStoryProgress(5500);
  } else if (story.kind === 'image') {
    const img = document.createElement('img');
    img.className = 'story-viewer-media';
    img.src = api.storyMediaUrl(story.mediaId);
    img.alt = story.caption || 'Status foto';
    els.storyViewerContent.appendChild(img);
    startStoryProgress(6000);
  } else if (story.kind === 'video') {
    const v = document.createElement('video');
    v.className = 'story-viewer-media';
    v.src = api.storyMediaUrl(story.mediaId);
    v.autoplay = true;
    v.controls = true;
    v.playsInline = true;
    v.onended = () => nextStory();
    els.storyViewerContent.appendChild(v);
    startStoryProgress(15000);
  }

  if (story.caption) {
    els.storyViewerCaption.textContent = story.caption;
    els.storyViewerCaption.classList.remove('hidden');
  } else {
    els.storyViewerCaption.classList.add('hidden');
  }

  const isMine = group.user.id === state.me.id;
  els.storyReplyDmBtn.classList.toggle('hidden', isMine);
  els.storyViewersBtn.classList.toggle('hidden', !isMine);
  els.storyDeleteBtn.classList.toggle('hidden', !isMine);
  if (isMine) {
    els.storyViewersBtn.textContent = `👁 ${story.viewCount} dilihat`;
  }

  // Mark viewed
  if (!story.viewedByMe) {
    story.viewedByMe = true;
    group.hasUnseen = group.stories.some((s) => !s.viewedByMe);
    api.markStoryViewed(story.id).catch(() => {});
  }
}

function startStoryProgress(durationMs) {
  const idx = state.storyViewer.storyIdx;
  const fill = $(`storyProg_${idx}`);
  const startedAt = Date.now();
  state.storyViewer.progressInterval = setInterval(() => {
    const pct = Math.min(100, ((Date.now() - startedAt) / durationMs) * 100);
    if (fill) fill.style.width = `${pct}%`;
  }, 60);
  state.storyViewer.timer = setTimeout(() => nextStory(), durationMs);
}

function nextStory() {
  const group = state.storyGroups[state.storyViewer.groupIdx];
  if (!group) return closeStoryViewer();
  if (state.storyViewer.storyIdx + 1 < group.stories.length) {
    state.storyViewer.storyIdx++;
    renderActiveStory();
  } else if (state.storyViewer.groupIdx + 1 < state.storyGroups.length) {
    state.storyViewer.groupIdx++;
    state.storyViewer.storyIdx = 0;
    renderActiveStory();
  } else {
    closeStoryViewer();
  }
}

function prevStory() {
  if (state.storyViewer.storyIdx > 0) {
    state.storyViewer.storyIdx--;
    renderActiveStory();
  } else if (state.storyViewer.groupIdx > 0) {
    state.storyViewer.groupIdx--;
    const prevG = state.storyGroups[state.storyViewer.groupIdx];
    state.storyViewer.storyIdx = Math.max(0, prevG.stories.length - 1);
    renderActiveStory();
  }
}

// ==================== SIDEBAR SEARCH & CONVERSATION LIST ====================
let searchDebounce = null;
function handleSearchInput() {
  const q = els.userSearchInput.value.trim();
  state.searchQuery = q;
  els.searchClearBtn.classList.toggle('hidden', !q);

  clearTimeout(searchDebounce);
  if (!q) {
    state.searchUsers = [];
    state.searchRooms = [];
    renderSidebar();
    return;
  }

  searchDebounce = setTimeout(async () => {
    try {
      const res = await api.search(q);
      if (state.searchQuery !== q) return;
      state.searchUsers = res.users || [];
      state.searchRooms = res.rooms || [];
      renderSidebar();
    } catch {
      // ignore transient search errors
    }
  }, 160);
}

function isTargetActive(kind, id) {
  return Boolean(state.activeTarget && state.activeTarget.kind === kind && state.activeTarget.id === id);
}

function renderSidebar() {
  els.sidebarList.innerHTML = '';

  // 1) Live Search Mode (Users + Public Groups & Channels)
  if (state.searchQuery) {
    const hasUsers = state.searchUsers.length > 0;
    const hasRooms = state.searchRooms.length > 0;

    if (!hasUsers && !hasRooms) {
      const empty = document.createElement('div');
      empty.className = 'sidebar-empty';
      empty.innerHTML = `<strong>Tidak ditemukan</strong>Coba cari @username teman atau @handle grup/channel lain.`;
      els.sidebarList.appendChild(empty);
      return;
    }

    if (hasUsers) {
      const label = document.createElement('div');
      label.className = 'list-section-label';
      label.textContent = 'Pengguna (@username)';
      els.sidebarList.appendChild(label);
      for (const user of state.searchUsers) {
        els.sidebarList.appendChild(createSearchUserItem(user));
      }
    }

    if (hasRooms) {
      const label = document.createElement('div');
      label.className = 'list-section-label';
      label.textContent = 'Grup & Channel Publik';
      els.sidebarList.appendChild(label);
      for (const room of state.searchRooms) {
        els.sidebarList.appendChild(createSearchRoomItem(room));
      }
    }
    return;
  }

  // 2) Unified Conversation List filtered by All / DM / Group / Channel
  const entries = [];
  if (state.filter === 'all' || state.filter === 'dm') {
    for (const conv of state.conversations.values()) {
      entries.push({
        kind: 'dm',
        sortTs: conv.lastMessage ? conv.lastMessage.createdAt : 0,
        data: conv,
      });
    }
  }
  if (state.filter === 'all' || state.filter === 'group' || state.filter === 'channel') {
    for (const room of state.rooms.values()) {
      if (state.filter === 'group' && room.type !== 'group') continue;
      if (state.filter === 'channel' && room.type !== 'channel') continue;
      entries.push({
        kind: 'room',
        sortTs: room.lastMessage ? room.lastMessage.createdAt : room.createdAt,
        data: room,
      });
    }
  }

  entries.sort((a, b) => b.sortTs - a.sortTs);

  if (entries.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'sidebar-empty';
    empty.innerHTML = `<strong>Belum ada percakapan</strong>Cari <code>@username</code> teman di kolom pencarian, atau klik tombol <strong>+</strong> di atas untuk membuat Grup / Channel baru.`;
    els.sidebarList.appendChild(empty);
    return;
  }

  for (const item of entries) {
    if (item.kind === 'dm') {
      els.sidebarList.appendChild(createDmSidebarItem(item.data));
    } else {
      els.sidebarList.appendChild(createRoomSidebarItem(item.data));
    }
  }
}

function clearSearchUi() {
  els.userSearchInput.value = '';
  state.searchQuery = '';
  state.searchUsers = [];
  state.searchRooms = [];
  els.searchClearBtn.classList.add('hidden');
}

function createSearchUserItem(user) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = `chat-item${isTargetActive('dm', user.id) ? ' active' : ''}`;
  btn.dataset.userId = String(user.id);

  const av = document.createElement('div');
  av.className = 'avatar';
  renderAvatar(av, user, true);

  const body = document.createElement('div');
  body.className = 'chat-item-body';
  body.innerHTML = `
    <div class="chat-item-top">
      <span class="chat-item-name"></span>
      <span class="chat-item-time">${user.online ? 'online' : ''}</span>
    </div>
    <div class="chat-item-bottom">
      <span class="chat-item-sub"></span>
    </div>
  `;
  body.querySelector('.chat-item-name').textContent = user.displayName;
  body.querySelector('.chat-item-sub').textContent = `@${user.username}`;

  btn.append(av, body);
  btn.addEventListener('click', () => {
    clearSearchUi();
    openDmChat(user);
  });
  return btn;
}

function createSearchRoomItem(room) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = `chat-item${isTargetActive('room', room.id) ? ' active' : ''}`;
  btn.dataset.roomId = String(room.id);

  const av = document.createElement('div');
  av.className = 'avatar';
  renderAvatar(av, room);

  const badge = room.type === 'channel' ? 'Channel' : 'Grup';
  const body = document.createElement('div');
  body.className = 'chat-item-body';
  body.innerHTML = `
    <div class="chat-item-top">
      <span class="chat-item-name"><span class="room-type-badge ${room.type}">${badge}</span><span class="rn"></span></span>
      ${room.isMember ? '<span class="chat-item-time">Bergabung</span>' : '<span class="join-mini-pill">Gabung</span>'}
    </div>
    <div class="chat-item-bottom">
      <span class="chat-item-sub"></span>
    </div>
  `;
  body.querySelector('.rn').textContent = room.name;
  body.querySelector('.chat-item-sub').textContent = `@${room.handle} • ${room.memberCount} anggota`;

  btn.append(av, body);
  btn.addEventListener('click', async () => {
    clearSearchUi();
    try {
      let targetRoom = state.rooms.get(room.id);
      if (!room.isMember || !targetRoom) {
        const res = await api.joinRoom(room.id);
        targetRoom = { ...res.room, lastPreview: res.room.description || `@${res.room.handle}` };
        state.rooms.set(targetRoom.id, targetRoom);
        showToast(`Berhasil bergabung ke ${targetRoom.name}!`);
      }
      openRoomChat(targetRoom);
    } catch (err) {
      showToast(err.message || 'Gagal bergabung.', true);
    }
  });
  return btn;
}

function createDmSidebarItem(conv) {
  const { peer, unreadCount, lastMessage, lastPreview } = conv;
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = `chat-item${isTargetActive('dm', peer.id) ? ' active' : ''}`;
  btn.dataset.peerId = String(peer.id);

  const av = document.createElement('div');
  av.className = 'avatar';
  renderAvatar(av, peer, true);

  const isTyping = state.typingPeers.has(peer.id);
  const subText = isTyping ? 'sedang mengetik...' : lastPreview || `@${peer.username}`;

  const body = document.createElement('div');
  body.className = 'chat-item-body';
  body.innerHTML = `
    <div class="chat-item-top">
      <span class="chat-item-name"></span>
      <span class="chat-item-time">${lastMessage ? formatSidebarTime(lastMessage.createdAt) : ''}</span>
    </div>
    <div class="chat-item-bottom">
      <span class="chat-item-sub${isTyping ? ' typing-accent' : ''}"></span>
      ${unreadCount > 0 ? `<span class="unread-badge">${unreadCount > 99 ? '99+' : unreadCount}</span>` : ''}
    </div>
  `;
  body.querySelector('.chat-item-name').textContent = peer.displayName;
  body.querySelector('.chat-item-sub').textContent = subText;

  btn.append(av, body);
  btn.addEventListener('click', () => openDmChat(peer));
  return btn;
}

function createRoomSidebarItem(room) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = `chat-item${isTargetActive('room', room.id) ? ' active' : ''}`;
  btn.dataset.roomId = String(room.id);

  const av = document.createElement('div');
  av.className = 'avatar';
  renderAvatar(av, room);

  const typing = state.roomTyping.get(room.id);
  const subText = typing ? `${typing.name} sedang mengetik...` : room.lastPreview || `@${room.handle}`;
  const badgeLabel = room.type === 'channel' ? 'Channel' : 'Grup';

  const body = document.createElement('div');
  body.className = 'chat-item-body';
  body.innerHTML = `
    <div class="chat-item-top">
      <span class="chat-item-name"><span class="room-type-badge ${room.type}">${badgeLabel}</span><span class="rn"></span></span>
      <span class="chat-item-time">${room.lastMessage ? formatSidebarTime(room.lastMessage.createdAt) : ''}</span>
    </div>
    <div class="chat-item-bottom">
      <span class="chat-item-sub${typing ? ' typing-accent' : ''}"></span>
      ${room.unreadCount > 0 ? `<span class="unread-badge">${room.unreadCount > 99 ? '99+' : room.unreadCount}</span>` : ''}
    </div>
  `;
  body.querySelector('.rn').textContent = room.name;
  body.querySelector('.chat-item-sub').textContent = subText;

  btn.append(av, body);
  btn.addEventListener('click', () => openRoomChat(room));
  return btn;
}

// ==================== OPEN DM OR GROUP/CHANNEL ====================
async function openDmChat(peer) {
  clearPendingFile();
  state.activeTarget = { kind: 'dm', id: peer.id };

  if (!state.conversations.has(peer.id)) {
    state.conversations.set(peer.id, {
      peer,
      unreadCount: 0,
      lastMessage: null,
      lastPreview: `@${peer.username}`,
    });
  } else {
    state.conversations.get(peer.id).peer = {
      ...state.conversations.get(peer.id).peer,
      ...peer,
    };
  }

  els.chatEmptyState.classList.add('hidden');
  els.chatActive.classList.remove('hidden');
  els.appShell.classList.add('mobile-chat-open');

  updateActiveHeader();
  renderSidebar();

  els.messagesInner.innerHTML = `<div class="e2ee-banner">Memuat &amp; mendekripsi percakapan...</div>`;

  try {
    const res = await api.getMessages(peer.id);
    const conv = state.conversations.get(peer.id);
    if (conv) {
      conv.peer = res.peer;
      conv.unreadCount = 0;
    }

    const decryptedList = [];
    for (const raw of res.messages) {
      decryptedList.push(await decryptDmMessage(raw, res.peer));
    }
    state.messagesByPeer.set(peer.id, decryptedList);

    if (isTargetActive('dm', peer.id)) {
      updateActiveHeader();
      renderActiveMessages(true);
      markPeerRead(peer.id);
      renderSidebar();
      els.messageInput.focus();
    }
  } catch (err) {
    showToast(err.message || 'Gagal memuat pesan.', true);
  }
}

async function openRoomChat(room) {
  clearPendingFile();
  state.activeTarget = { kind: 'room', id: room.id };

  if (!state.rooms.has(room.id)) {
    state.rooms.set(room.id, room);
  }

  els.chatEmptyState.classList.add('hidden');
  els.chatActive.classList.remove('hidden');
  els.appShell.classList.add('mobile-chat-open');

  updateActiveHeader();
  renderSidebar();

  els.messagesInner.innerHTML = `<div class="e2ee-banner">Memuat pesan ${room.type === 'channel' ? 'channel' : 'grup'}...</div>`;

  try {
    const res = await api.getRoomMessages(room.id);
    const currentRoom = state.rooms.get(room.id) || room;
    currentRoom.unreadCount = 0;

    const decryptedList = [];
    for (const raw of res.messages) {
      decryptedList.push(await decryptRoomMessage(raw, currentRoom));
    }
    state.messagesByRoom.set(room.id, decryptedList);

    if (isTargetActive('room', room.id)) {
      updateActiveHeader();
      renderActiveMessages(true);
      renderSidebar();
      if (canPostInRoom(currentRoom)) {
        els.messageInput.focus();
      }
    }
  } catch (err) {
    showToast(err.message || 'Gagal memuat pesan ruang.', true);
  }
}

function canPostInRoom(room) {
  if (!room) return false;
  if (room.type === 'group') return true;
  return room.myRole === 'owner' || room.myRole === 'admin';
}

function getActiveDmPeer() {
  if (!state.activeTarget || state.activeTarget.kind !== 'dm') return null;
  const conv = state.conversations.get(state.activeTarget.id);
  return conv ? conv.peer : null;
}

function getActiveRoom() {
  if (!state.activeTarget || state.activeTarget.kind !== 'room') return null;
  return state.rooms.get(state.activeTarget.id) || null;
}

function updateActiveHeader() {
  if (!state.activeTarget) return;

  if (state.activeTarget.kind === 'dm') {
    const peer = getActiveDmPeer();
    if (!peer) return;
    renderAvatar(els.peerAvatar, peer, true);
    els.peerDisplayName.textContent = peer.displayName;
    const isTyping = state.typingPeers.has(peer.id);
    els.peerStatus.textContent = `@${peer.username} • ${formatLastSeen(peer)}`;
    els.peerStatus.classList.toggle('online', peer.online || isTyping);

    els.voiceCallBtn.classList.remove('hidden');
    els.videoCallBtn.classList.remove('hidden');
    els.roomInfoBtn.classList.add('hidden');
    els.e2eeInfoBtn.classList.remove('hidden');
    els.e2eePillText.textContent = 'E2EE Aktif';

    els.readonlyFooter.classList.add('hidden');
    els.composerInner.classList.remove('hidden');
  } else {
    const room = getActiveRoom();
    if (!room) return;
    renderAvatar(els.peerAvatar, room);
    els.peerDisplayName.textContent = room.name;
    const typing = state.roomTyping.get(room.id);
    const noun = room.type === 'channel' ? 'subscriber' : 'anggota';
    els.peerStatus.textContent = typing
      ? `${typing.name} sedang mengetik...`
      : `@${room.handle} • ${room.memberCount} ${noun}`;
    els.peerStatus.classList.toggle('online', Boolean(typing));

    els.voiceCallBtn.classList.add('hidden');
    els.videoCallBtn.classList.add('hidden');
    els.roomInfoBtn.classList.remove('hidden');
    els.e2eeInfoBtn.classList.add('hidden');

    if (canPostInRoom(room)) {
      els.readonlyFooter.classList.add('hidden');
      els.composerInner.classList.remove('hidden');
    } else {
      els.composerInner.classList.add('hidden');
      els.readonlyFooter.classList.remove('hidden');
      els.readonlyFooter.innerHTML = `<span>📢 Channel siaran • Hanya admin yang dapat mengirim pesan.</span>`;
    }
  }
}

function markPeerRead(peerId) {
  const conv = state.conversations.get(peerId);
  if (conv) conv.unreadCount = 0;
  if (state.socket) {
    state.socket.send({ type: 'read', peerId });
  } else {
    api.markRead(peerId).catch(() => {});
  }
}

// ==================== MESSAGE RENDERING (DM + GROUP/CHANNEL + ALL FILES) ====================
function renderActiveMessages(scrollToBottom = false) {
  if (!state.activeTarget) return;
  els.messagesInner.innerHTML = '';

  const isDm = state.activeTarget.kind === 'dm';
  const peer = isDm ? getActiveDmPeer() : null;
  const room = isDm ? null : getActiveRoom();
  const list = isDm
    ? (state.messagesByPeer.get(state.activeTarget.id) || [])
    : (state.messagesByRoom.get(state.activeTarget.id) || []);

  const banner = document.createElement('div');
  banner.className = 'e2ee-banner';
  if (isDm && peer) {
    banner.innerHTML = `🔒 Pesan, foto, video, dan semua file di chat ini dilindungi <strong>Enkripsi End-to-End</strong> antara kamu dan <strong></strong>.`;
    banner.querySelectorAll('strong')[1].textContent = `@${peer.username}`;
  } else if (room) {
    const kindLabel = room.type === 'channel' ? 'Channel' : 'Grup';
    banner.innerHTML = `🔐 <strong></strong> (${kindLabel} <strong></strong>) menggunakan enkripsi AES-256-GCM. Klik foto profil atau <strong>@username</strong> anggota untuk langsung mengirim pesan pribadi (DM).`;
    banner.querySelectorAll('strong')[0].textContent = room.name;
    banner.querySelectorAll('strong')[1].textContent = `@${room.handle}`;
  }
  els.messagesInner.appendChild(banner);

  let lastDateKey = '';
  for (const msg of list) {
    const dateKey = new Date(msg.createdAt).toDateString();
    if (dateKey !== lastDateKey) {
      lastDateKey = dateKey;
      const divider = document.createElement('div');
      divider.className = 'date-divider';
      divider.textContent = formatDateLabel(msg.createdAt);
      els.messagesInner.appendChild(divider);
    }
    els.messagesInner.appendChild(buildMessageElement(msg, !isDm));
  }

  if (isDm && peer && state.typingPeers.has(peer.id)) {
    const typingRow = document.createElement('div');
    typingRow.className = 'msg-row in';
    typingRow.innerHTML = `
      <div class="typing-indicator" aria-label="Sedang mengetik">
        <span class="typing-dot"></span>
        <span class="typing-dot"></span>
        <span class="typing-dot"></span>
      </div>
    `;
    els.messagesInner.appendChild(typingRow);
  }

  if (scrollToBottom) {
    requestAnimationFrame(() => {
      els.messagesContainer.scrollTop = els.messagesContainer.scrollHeight;
    });
  }
}

function buildMessageElement(msg, isRoomMsg) {
  const isOut = msg.senderId === state.me.id;
  const row = document.createElement('div');
  row.className = `msg-row ${isOut ? 'out' : 'in'}`;
  row.dataset.msgId = String(msg.id);

  // In Group or Channel: show sender's profile picture next to every message!
  if (isRoomMsg && msg.sender && !isOut) {
    const avBtn = document.createElement('button');
    avBtn.type = 'button';
    avBtn.className = 'msg-sender-avatar-btn';
    avBtn.title = `Kirim pesan pribadi ke @${msg.sender.username}`;
    const av = document.createElement('div');
    av.className = 'avatar avatar-xs';
    renderAvatar(av, msg.sender);
    avBtn.appendChild(av);
    avBtn.addEventListener('click', () => openDmChat(msg.sender));
    row.appendChild(avBtn);
  }

  const bubble = document.createElement('div');
  bubble.className = 'msg-bubble';

  // In Group or Channel: display sender name, @username, and instant DM shortcut!
  if (isRoomMsg && msg.sender) {
    const header = document.createElement('div');
    header.className = 'msg-sender-header';

    const senderBtn = document.createElement('button');
    senderBtn.type = 'button';
    senderBtn.className = 'msg-sender-link';
    senderBtn.innerHTML = `<span class="msg-sender-name"></span><span class="msg-sender-handle"></span>`;
    const nameEl = senderBtn.querySelector('.msg-sender-name');
    nameEl.textContent = msg.sender.displayName;
    nameEl.style.color = msg.sender.avatarColor || 'var(--accent)';
    senderBtn.querySelector('.msg-sender-handle').textContent = `@${msg.sender.username}`;

    if (!isOut) {
      senderBtn.title = `Buka chat pribadi dengan @${msg.sender.username}`;
      senderBtn.addEventListener('click', () => openDmChat(msg.sender));
      header.appendChild(senderBtn);

      const dmBtn = document.createElement('button');
      dmBtn.type = 'button';
      dmBtn.className = 'msg-dm-shortcut';
      dmBtn.textContent = 'DM';
      dmBtn.title = `Pesan pribadi ke @${msg.sender.username}`;
      dmBtn.addEventListener('click', () => openDmChat(msg.sender));
      header.appendChild(dmBtn);
    } else {
      senderBtn.style.cursor = 'default';
      header.appendChild(senderBtn);
    }
    bubble.appendChild(header);
  }

  if (msg.decryptError || !msg.payload) {
    const errEl = document.createElement('div');
    errEl.className = 'msg-decrypt-err';
    errEl.textContent = 'Tidak dapat mendekripsi pesan ini.';
    bubble.appendChild(errEl);
  } else if (msg.payload.kind === 'media') {
    bubble.classList.add('has-media');
    const mediaWrap = document.createElement('div');
    mediaWrap.className = 'msg-media-wrap';
    mediaWrap.innerHTML = `
      <div class="msg-media-loading">
        <div class="spinner spinner-dark"></div>
        <span>Mendekripsi file...</span>
      </div>
    `;
    bubble.appendChild(mediaWrap);

    hydrateMediaWrap(mediaWrap, msg.payload);

    if (msg.payload.caption) {
      const cap = document.createElement('div');
      cap.className = 'msg-text';
      cap.textContent = msg.payload.caption;
      bubble.appendChild(cap);
    }

    if (msg.payload.mediaType === 'image' || msg.payload.mediaType === 'video') {
      const filebar = document.createElement('div');
      filebar.className = 'msg-media-filebar';
      const nameSpan = document.createElement('span');
      nameSpan.textContent = `${msg.payload.fileName || 'media'} • ${formatBytes(msg.payload.fileSize || 0)}`;
      filebar.appendChild(nameSpan);
      bubble.appendChild(filebar);
    }
  } else {
    const textEl = document.createElement('div');
    textEl.className = 'msg-text';
    textEl.textContent = msg.payload.text || '';
    bubble.appendChild(textEl);
  }

  const meta = document.createElement('div');
  meta.className = 'msg-meta';
  const timeSpan = document.createElement('span');
  timeSpan.textContent = formatTime(msg.createdAt);
  meta.appendChild(timeSpan);

  if (isOut) {
    const check = document.createElement('span');
    check.className = `msg-check${!isRoomMsg && msg.readAt ? ' read' : ''}`;
    check.title = !isRoomMsg && msg.readAt ? 'Dibaca' : 'Terkirim';
    check.innerHTML = !isRoomMsg && msg.readAt
      ? `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><polyline points="1 13 6 18 17 7"/><polyline points="7 13 12 18 23 7"/></svg>`
      : `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><polyline points="4 13 9 18 20 7"/></svg>`;
    meta.appendChild(check);
  }

  bubble.appendChild(meta);
  row.appendChild(bubble);

  // Also show own profile picture in Group/Channel on the right for full visual attribution
  if (isRoomMsg && isOut) {
    const selfAv = document.createElement('div');
    selfAv.className = 'avatar avatar-xs';
    renderAvatar(selfAv, state.me);
    row.appendChild(selfAv);
  }

  return row;
}

async function hydrateMediaWrap(container, payload) {
  try {
    const url = await getDecryptedMediaUrl(payload);
    container.innerHTML = '';
    container.style.minHeight = '0';
    container.style.background = 'transparent';

    if (payload.mediaType === 'video') {
      const video = document.createElement('video');
      video.className = 'msg-media-video';
      video.src = url;
      video.controls = true;
      video.playsInline = true;
      video.preload = 'metadata';
      container.appendChild(video);
    } else if (payload.mediaType === 'image') {
      const img = document.createElement('img');
      img.className = 'msg-media-img';
      img.src = url;
      img.alt = payload.caption || payload.fileName || 'Foto terenkripsi';
      img.loading = 'lazy';
      img.addEventListener('click', () => openLightbox(url, payload.fileName || 'foto.jpg'));
      container.appendChild(img);
    } else if (payload.mediaType === 'audio') {
      const wrap = document.createElement('div');
      wrap.style.cssText = 'display:flex;flex-direction:column;gap:4px;padding:4px;';
      const audio = document.createElement('audio');
      audio.className = 'msg-media-audio';
      audio.src = url;
      audio.controls = true;
      const link = document.createElement('a');
      link.href = url;
      link.download = payload.fileName || 'audio';
      link.className = 'doc-meta';
      link.textContent = `⬇ ${payload.fileName || 'audio'} (${formatBytes(payload.fileSize || 0)})`;
      wrap.append(audio, link);
      container.appendChild(wrap);
    } else {
      // Document / Any other file format card
      const card = document.createElement('div');
      card.className = 'msg-doc-card';

      const badge = document.createElement('div');
      badge.className = 'doc-ext-badge';
      badge.textContent = fileExtOf(payload.fileName);

      const info = document.createElement('div');
      info.className = 'doc-info';
      const nameEl = document.createElement('div');
      nameEl.className = 'doc-name';
      nameEl.textContent = payload.fileName || 'file';
      const metaEl = document.createElement('div');
      metaEl.className = 'doc-meta';
      metaEl.textContent = `${formatBytes(payload.fileSize || 0)} • Terenkripsi E2EE`;
      info.append(nameEl, metaEl);

      const dl = document.createElement('a');
      dl.className = 'doc-download-btn';
      dl.href = url;
      dl.download = payload.fileName || 'file';
      dl.textContent = 'Unduh';

      card.append(badge, info, dl);
      container.appendChild(card);
    }
  } catch {
    container.innerHTML = `<div class="msg-media-loading"><span class="msg-decrypt-err">Gagal mendekripsi lampiran</span></div>`;
  }
}

// ==================== ATTACH ANY FILE (<= 10 MB) ====================
function selectAttachmentFile(file) {
  if (!file) return;
  if (file.size > MAX_FILE_BYTES) {
    showToast(`Ukuran file ${formatBytes(file.size)} melebihi batas maksimal 10 MB.`, true);
    return;
  }

  clearPendingFile();
  const mediaType = classifyMediaType(file);
  const previewUrl = URL.createObjectURL(file);
  state.pendingFile = { file, mediaType, previewUrl };

  els.attachmentBar.classList.remove('hidden');
  els.attachmentName.textContent = file.name;
  const typeLabel = mediaType === 'image' ? 'Foto'
    : mediaType === 'video' ? 'Video'
    : mediaType === 'audio' ? 'Audio'
    : `File ${fileExtOf(file.name)}`;
  els.attachmentSize.textContent = `${typeLabel} • ${formatBytes(file.size)} • Siap dienkripsi`;
  els.uploadProgress.classList.add('hidden');
  els.uploadProgressFill.style.width = '0%';

  els.attachmentImgPreview.classList.add('hidden');
  els.attachmentVideoPreview.classList.add('hidden');
  els.attachmentDocPreview.classList.add('hidden');

  if (mediaType === 'image') {
    els.attachmentImgPreview.src = previewUrl;
    els.attachmentImgPreview.classList.remove('hidden');
  } else if (mediaType === 'video') {
    els.attachmentVideoPreview.src = previewUrl;
    els.attachmentVideoPreview.classList.remove('hidden');
  } else {
    els.attachmentDocPreview.textContent = fileExtOf(file.name);
    els.attachmentDocPreview.classList.remove('hidden');
  }

  els.messageInput.placeholder = 'Tambah keterangan (opsional)...';
  els.messageInput.focus();
}

function clearPendingFile(keepPreviewUrl = false) {
  if (state.pendingFile && !keepPreviewUrl) {
    URL.revokeObjectURL(state.pendingFile.previewUrl);
  }
  state.pendingFile = null;
  els.mediaFileInput.value = '';
  els.attachmentBar.classList.add('hidden');
  els.attachmentImgPreview.src = '';
  els.attachmentVideoPreview.src = '';
  els.uploadProgress.classList.add('hidden');
  els.uploadProgressFill.style.width = '0%';
  els.messageInput.placeholder = 'Tulis pesan terenkripsi...';
}

// ==================== SEND MESSAGE (DM OR GROUP/CHANNEL) ====================
async function handleSendMessage() {
  if (state.sending || !state.activeTarget) return;

  const text = els.messageInput.value.trim();
  const pending = state.pendingFile;
  if (!text && !pending) return;

  state.sending = true;
  els.sendBtn.disabled = true;

  try {
    const isDm = state.activeTarget.kind === 'dm';
    const scope = isDm ? 'dm' : 'room';
    let payload;
    let mediaId = null;

    if (pending) {
      els.attachmentSize.textContent = 'Mengenkripsi file di browser...';
      els.uploadProgress.classList.remove('hidden');
      els.uploadProgressFill.style.width = '12%';

      const { encryptedBlob, mediaKeyB64, mediaIvB64 } = await encryptMediaFile(pending.file);

      els.attachmentSize.textContent = 'Mengunggah ciphertext terenkripsi...';
      const uploaded = await api.uploadEncryptedMedia(encryptedBlob, scope, (pct) => {
        els.uploadProgressFill.style.width = `${Math.max(15, pct)}%`;
      });
      mediaId = uploaded.mediaId;
      state.mediaUrlCache.set(mediaId, pending.previewUrl);

      payload = {
        kind: 'media',
        mediaType: pending.mediaType,
        mediaId,
        mimeType: pending.file.type || 'application/octet-stream',
        fileName: pending.file.name,
        fileSize: pending.file.size,
        caption: text,
        mediaKeyB64,
        mediaIvB64,
      };
    } else {
      payload = { kind: 'text', text };
    }

    const clientMsgId = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

    if (isDm) {
      const peer = getActiveDmPeer();
      const chatKey = await getConversationKey(
        state.me.id,
        state.privateKey,
        peer.id,
        peer.publicKeyJwk
      );
      const { iv, ciphertext } = await encryptMessagePayload(chatKey, state.me.id, peer.id, payload);
      const { message } = await api.sendMessage({
        recipientId: peer.id,
        ciphertext,
        iv,
        mediaId,
        clientMsgId,
      });

      els.messageInput.value = '';
      autoResizeTextarea();
      if (pending) clearPendingFile(true);
      sendTypingState(false);

      await ingestDmMessage(message, peer, payload);
    } else {
      const room = getActiveRoom();
      const { cryptoKey } = await resolveRoomKey(room, state.me, state.privateKey);
      const { iv, ciphertext } = await encryptRoomPayload(cryptoKey, room.id, state.me.id, payload);
      const { message } = await api.sendRoomMessage(room.id, {
        ciphertext,
        iv,
        mediaId,
        clientMsgId,
      });

      els.messageInput.value = '';
      autoResizeTextarea();
      if (pending) clearPendingFile(true);
      sendTypingState(false);

      await ingestRoomMessage(room.id, message, payload);
    }
  } catch (err) {
    showToast(err.message || 'Gagal mengirim pesan.', true);
  } finally {
    state.sending = false;
    els.sendBtn.disabled = false;
    els.messageInput.focus();
  }
}

async function ingestDmMessage(rawMsg, peerInfo, preDecryptedPayload = null) {
  const peerId = rawMsg.senderId === state.me.id ? rawMsg.recipientId : rawMsg.senderId;

  let peer = peerInfo;
  if (!peer) {
    const existingConv = state.conversations.get(peerId);
    peer = existingConv ? existingConv.peer : (await api.getUser(peerId)).user;
  }

  const decrypted = preDecryptedPayload
    ? { ...rawMsg, payload: preDecryptedPayload, decryptError: false }
    : await decryptDmMessage(rawMsg, peer);

  const list = state.messagesByPeer.get(peerId);
  if (list) {
    if (list.some((m) => m.id === decrypted.id)) return;
    list.push(decrypted);
  }

  const isOwn = rawMsg.senderId === state.me.id;
  const isActive = isTargetActive('dm', peerId);
  const prevConv = state.conversations.get(peerId);
  const unreadCount = isOwn || isActive ? 0 : ((prevConv && prevConv.unreadCount) || 0) + 1;

  state.conversations.set(peerId, {
    peer: prevConv ? { ...prevConv.peer, ...peer } : peer,
    unreadCount,
    lastMessage: decrypted,
    lastPreview: previewTextFromPayload(decrypted.payload, isOwn ? 'Anda: ' : ''),
  });

  if (!isOwn && state.typingPeers.has(peerId)) {
    clearTimeout(state.typingPeers.get(peerId));
    state.typingPeers.delete(peerId);
  }

  renderSidebar();
  if (isActive) {
    updateActiveHeader();
    renderActiveMessages(true);
    if (!isOwn && document.visibilityState === 'visible') {
      markPeerRead(peerId);
    }
  }
}

async function ingestRoomMessage(roomId, rawMsg, preDecryptedPayload = null) {
  let room = state.rooms.get(roomId);
  if (!room) {
    await loadRooms();
    room = state.rooms.get(roomId);
    if (!room) return;
  }

  const decrypted = preDecryptedPayload
    ? { ...rawMsg, payload: preDecryptedPayload, decryptError: false }
    : await decryptRoomMessage(rawMsg, room);

  const list = state.messagesByRoom.get(roomId);
  if (list) {
    if (list.some((m) => m.id === decrypted.id)) return;
    list.push(decrypted);
  }

  const isOwn = rawMsg.senderId === state.me.id;
  const isActive = isTargetActive('room', roomId);
  const prefix = room.type === 'channel'
    ? ''
    : isOwn
    ? 'Anda: '
    : `${(rawMsg.sender && (rawMsg.sender.displayName || '@' + rawMsg.sender.username)) || 'Anggota'}: `;

  room.lastMessage = decrypted;
  room.lastPreview = previewTextFromPayload(decrypted.payload, prefix);
  if (!isOwn && !isActive) {
    room.unreadCount = (room.unreadCount || 0) + 1;
  } else if (isActive) {
    room.unreadCount = 0;
    api.markRoomRead(roomId, decrypted.id).catch(() => {});
  }

  renderSidebar();
  if (isActive) {
    updateActiveHeader();
    renderActiveMessages(true);
  }
}

// ==================== CREATE GROUP / CHANNEL & ROOM INFO ====================
function setNewRoomType(type) {
  state.newRoomType = type;
  const isGroup = type === 'group';
  els.roomTypeGroupBtn.classList.toggle('active', isGroup);
  els.roomTypeChannelBtn.classList.toggle('active', !isGroup);
  els.createRoomSubmitBtn.textContent = isGroup ? 'Buat Grup' : 'Buat Channel';
  els.roomNameInput.placeholder = isGroup ? 'misal: Komunitas Developer' : 'misal: Berita Teknologi';
}

function openCreateRoomModal() {
  els.roomNameInput.value = '';
  els.roomHandleInput.value = '';
  els.roomDescInput.value = '';
  els.roomPublicCheckbox.checked = true;
  setNewRoomType('group');
  els.createRoomModal.classList.remove('hidden');
  els.roomNameInput.focus();
}

async function handleCreateRoomSubmit(ev) {
  ev.preventDefault();
  const name = els.roomNameInput.value.trim();
  const handle = els.roomHandleInput.value.trim().replace(/^@+/, '').toLowerCase();
  const description = els.roomDescInput.value.trim();
  const isPublic = els.roomPublicCheckbox.checked;

  if (!name) return showToast('Nama tidak boleh kosong.', true);

  els.createRoomSubmitBtn.disabled = true;
  try {
    const { rawKeyB64 } = await generateRoomKey();
    const encryptedRoomKey = await wrapRoomKeyForUser(
      rawKeyB64,
      state.me.id,
      state.privateKey,
      state.me.id,
      state.me.publicKeyJwk
    );

    const res = await api.createRoom({
      type: state.newRoomType,
      name,
      handle: handle || undefined,
      description,
      isPublic,
      publicRoomKey: isPublic ? rawKeyB64 : null,
      encryptedRoomKey,
    });

    const room = { ...res.room, lastPreview: res.room.description || `@${res.room.handle}` };
    state.rooms.set(room.id, room);
    els.createRoomModal.classList.add('hidden');
    renderSidebar();
    openRoomChat(room);
    showToast(`${room.type === 'channel' ? 'Channel' : 'Grup'} "${room.name}" berhasil dibuat!`);
  } catch (err) {
    showToast(err.message || 'Gagal membuat ruang.', true);
  } finally {
    els.createRoomSubmitBtn.disabled = false;
  }
}

async function openRoomInfoModal() {
  const room = getActiveRoom();
  if (!room) return;

  try {
    const res = await api.getRoom(room.id);
    const fullRoom = res.room;
    const members = res.members || [];

    const existing = state.rooms.get(room.id);
    if (existing) existing.memberCount = members.length;

    els.roomInfoTitle.textContent = fullRoom.type === 'channel' ? 'Info Channel' : 'Info Grup';
    renderAvatar(els.roomInfoAvatar, fullRoom);
    els.roomInfoName.textContent = fullRoom.name;
    els.roomInfoHandle.textContent = `@${fullRoom.handle} • ${fullRoom.isPublic ? 'Publik' : 'Privat E2EE'}`;
    els.roomInfoDesc.textContent = fullRoom.description || 'Belum ada deskripsi.';

    const canAdd = fullRoom.type === 'group' || fullRoom.myRole === 'owner' || fullRoom.myRole === 'admin';
    els.roomAddMemberWrap.classList.toggle('hidden', !canAdd);
    els.roomAddMemberInput.value = '';

    els.roomMembersCountLabel.textContent = `${members.length} ${fullRoom.type === 'channel' ? 'Subscriber' : 'Anggota'}`;
    els.roomMembersList.innerHTML = '';

    for (const m of members) {
      const row = document.createElement('div');
      row.className = 'member-row';

      const left = document.createElement('div');
      left.className = 'member-row-left';

      const av = document.createElement('div');
      av.className = 'avatar avatar-xs';
      renderAvatar(av, m, true);

      const txt = document.createElement('div');
      txt.style.minWidth = '0';
      txt.innerHTML = `
        <div style="font-weight:600;font-size:0.86rem;display:flex;align-items:center;gap:6px;">
          <span class="mn"></span>
          ${m.role !== 'member' ? `<span class="member-role-pill">${m.role === 'owner' ? 'Owner' : 'Admin'}</span>` : ''}
        </div>
        <div style="font-size:0.75rem;color:var(--text-secondary);">@${m.username}${m.online ? ' • online' : ''}</div>
      `;
      txt.querySelector('.mn').textContent = m.displayName;
      left.append(av, txt);
      row.appendChild(left);

      if (m.id !== state.me.id) {
        const dmBtn = document.createElement('button');
        dmBtn.type = 'button';
        dmBtn.className = 'msg-dm-shortcut';
        dmBtn.textContent = 'Pesan Pribadi';
        dmBtn.addEventListener('click', () => {
          els.roomInfoModal.classList.add('hidden');
          openDmChat(m);
        });
        row.appendChild(dmBtn);
      }

      els.roomMembersList.appendChild(row);
    }

    els.roomInfoModal.classList.remove('hidden');
  } catch (err) {
    showToast(err.message || 'Gagal memuat info ruang.', true);
  }
}

async function handleAddRoomMember() {
  const room = getActiveRoom();
  if (!room) return;
  const rawU = els.roomAddMemberInput.value.trim().replace(/^@+/, '').toLowerCase();
  if (!rawU) return;

  els.roomAddMemberBtn.disabled = true;
  try {
    const searchRes = await api.search(rawU);
    const target = (searchRes.users || []).find((u) => u.username.toLowerCase() === rawU);
    if (!target) {
      showToast(`Pengguna @${rawU} tidak ditemukan.`, true);
      return;
    }

    let encryptedRoomKey = null;
    if (!room.isPublic) {
      const { rawKeyB64 } = await resolveRoomKey(room, state.me, state.privateKey);
      encryptedRoomKey = await wrapRoomKeyForUser(
        rawKeyB64,
        state.me.id,
        state.privateKey,
        target.id,
        target.publicKeyJwk
      );
    }

    await api.addRoomMember(room.id, { userId: target.id, encryptedRoomKey });
    showToast(`@${target.username} berhasil ditambahkan!`);
    await openRoomInfoModal();
    updateActiveHeader();
  } catch (err) {
    showToast(err.message || 'Gagal menambahkan anggota.', true);
  } finally {
    els.roomAddMemberBtn.disabled = false;
  }
}

async function handleLeaveRoom() {
  const room = getActiveRoom();
  if (!room) return;
  try {
    await api.leaveRoom(room.id);
    state.rooms.delete(room.id);
    state.messagesByRoom.delete(room.id);
    state.activeTarget = null;
    els.roomInfoModal.classList.add('hidden');
    els.chatActive.classList.add('hidden');
    els.chatEmptyState.classList.remove('hidden');
    els.appShell.classList.remove('mobile-chat-open');
    renderSidebar();
    showToast(`Kamu keluar dari ${room.name}.`);
  } catch (err) {
    showToast(err.message || 'Gagal keluar dari ruang.', true);
  }
}

// ==================== PROFILE SETTINGS ====================
function openProfileModal() {
  if (!state.me) return;
  renderAvatar(els.profileAvatarPreview, state.me);
  els.profileDisplayNameInput.value = state.me.displayName || '';
  els.profileBioInput.value = state.me.bio || '';
  els.profileModal.classList.remove('hidden');
}

async function handleProfileAvatarUpload(file) {
  if (!file) return;
  if (file.size > 2 * 1024 * 1024) {
    showToast('Foto profil maksimal 2 MB.', true);
    return;
  }
  try {
    const { avatarUrl } = await api.uploadAvatar(file);
    state.me.avatarUrl = avatarUrl;
    renderAvatar(els.profileAvatarPreview, state.me);
    refreshMyHeader();
    renderStoriesBar();
    showToast('Foto profil diperbarui!');
  } catch (err) {
    showToast(err.message || 'Gagal mengunggah foto profil.', true);
  }
}

async function handleProfileSave(ev) {
  ev.preventDefault();
  try {
    const { user } = await api.updateProfile({
      displayName: els.profileDisplayNameInput.value.trim(),
      bio: els.profileBioInput.value.trim(),
    });
    state.me = user;
    refreshMyHeader();
    renderStoriesBar();
    els.profileModal.classList.add('hidden');
    showToast('Profil berhasil disimpan!');
  } catch (err) {
    showToast(err.message || 'Gagal menyimpan profil.', true);
  }
}

// ==================== WEBRTC VOICE & VIDEO CALL UI ====================
function renderCallOverlay(snap) {
  if (!snap || snap.status === 'idle') {
    els.callOverlay.classList.add('hidden');
    els.remoteVideo.srcObject = null;
    els.remoteAudio.srcObject = null;
    els.localVideo.srcObject = null;
    return;
  }

  els.callOverlay.classList.remove('hidden');
  const peer = snap.peer || { displayName: 'Pengguna', username: '' };
  renderAvatar(els.callPeerAvatar, peer);
  els.callPeerName.textContent = `${peer.displayName} (@${peer.username})`;

  const isVideo = snap.callType === 'video';
  if (snap.status === 'calling') {
    els.callStatusText.textContent = isVideo ? 'Memanggil video...' : 'Memanggil suara...';
  } else if (snap.status === 'ringing') {
    els.callStatusText.textContent = isVideo ? 'Panggilan video masuk...' : 'Panggilan suara masuk...';
  } else if (snap.status === 'connected') {
    els.callStatusText.textContent = formatDuration(snap.elapsedSec);
  }

  const isRinging = snap.status === 'ringing';
  els.callAcceptBtn.classList.toggle('hidden', !isRinging);
  els.callMuteBtn.classList.toggle('hidden', isRinging);
  els.callCamBtn.classList.toggle('hidden', isRinging || !isVideo);
  els.callMuteBtn.classList.toggle('active-off', snap.micMuted);
  els.callCamBtn.classList.toggle('active-off', snap.camOff);

  if (snap.localStream && isVideo && !snap.camOff) {
    if (els.localVideo.srcObject !== snap.localStream) {
      els.localVideo.srcObject = snap.localStream;
    }
    els.localVideo.classList.remove('hidden');
  } else {
    els.localVideo.classList.add('hidden');
  }

  const hasRemoteVideo = Boolean(
    snap.remoteStream && snap.remoteStream.getVideoTracks().length > 0 && isVideo && snap.status === 'connected'
  );
  if (snap.remoteStream) {
    if (els.remoteAudio.srcObject !== snap.remoteStream) {
      els.remoteAudio.srcObject = snap.remoteStream;
    }
    if (hasRemoteVideo) {
      if (els.remoteVideo.srcObject !== snap.remoteStream) {
        els.remoteVideo.srcObject = snap.remoteStream;
      }
      els.remoteVideo.classList.remove('hidden');
      els.callInfoCenter.style.opacity = '0.25';
    } else {
      els.remoteVideo.classList.add('hidden');
      els.callInfoCenter.style.opacity = '1';
    }
  } else {
    els.remoteVideo.classList.add('hidden');
    els.callInfoCenter.style.opacity = '1';
  }
}

// ==================== WEBSOCKET EVENTS ====================
function connectSocket() {
  if (state.socket) state.socket.disconnect();

  state.socket = new RealtimeSocket({
    onStatus(status) {
      els.wsStatusStrip.classList.toggle('hidden', status === 'connected');
    },
    async onEvent(ev) {
      if (ev.type === 'message' && ev.message) {
        await ingestDmMessage(ev.message, ev.peer);
      } else if (ev.type === 'room:message' && ev.message) {
        await ingestRoomMessage(ev.roomId, ev.message);
      } else if (ev.type === 'room:added' && ev.room) {
        state.rooms.set(ev.room.id, {
          ...ev.room,
          lastPreview: ev.room.description || `@${ev.room.handle}`,
        });
        renderSidebar();
        showToast(`Kamu ditambahkan ke ${ev.room.type === 'channel' ? 'channel' : 'grup'} "${ev.room.name}"!`);
      } else if (ev.type === 'room:member_joined' || ev.type === 'room:member_left') {
        const r = state.rooms.get(ev.roomId);
        if (r && typeof ev.memberCount === 'number') {
          r.memberCount = ev.memberCount;
          if (isTargetActive('room', ev.roomId)) updateActiveHeader();
        }
      } else if (ev.type === 'story:new') {
        await loadStories();
      } else if (ev.type === 'presence') {
        const conv = state.conversations.get(ev.userId);
        if (conv) {
          conv.peer.online = ev.online;
          conv.peer.lastSeen = ev.lastSeen;
          renderSidebar();
          if (isTargetActive('dm', ev.userId)) updateActiveHeader();
        }
      } else if (ev.type === 'typing') {
        const fromId = ev.from;
        if (state.typingPeers.has(fromId)) {
          clearTimeout(state.typingPeers.get(fromId));
          state.typingPeers.delete(fromId);
        }
        if (ev.isTyping) {
          const t = setTimeout(() => {
            state.typingPeers.delete(fromId);
            renderSidebar();
            if (isTargetActive('dm', fromId)) {
              updateActiveHeader();
              renderActiveMessages(false);
            }
          }, 4200);
          state.typingPeers.set(fromId, t);
        }
        renderSidebar();
        if (isTargetActive('dm', fromId)) {
          updateActiveHeader();
          renderActiveMessages(true);
        }
      } else if (ev.type === 'room:typing') {
        const existing = state.roomTyping.get(ev.roomId);
        if (existing) clearTimeout(existing.timer);
        if (ev.isTyping) {
          const timer = setTimeout(() => {
            state.roomTyping.delete(ev.roomId);
            renderSidebar();
            if (isTargetActive('room', ev.roomId)) updateActiveHeader();
          }, 3500);
          state.roomTyping.set(ev.roomId, { name: ev.displayName || 'Seseorang', timer });
        } else {
          state.roomTyping.delete(ev.roomId);
        }
        renderSidebar();
        if (isTargetActive('room', ev.roomId)) updateActiveHeader();
      } else if (ev.type === 'read') {
        const list = state.messagesByPeer.get(ev.readerId);
        if (list) {
          for (const m of list) {
            if (m.senderId === state.me.id && !m.readAt) m.readAt = ev.readAt;
          }
          if (isTargetActive('dm', ev.readerId)) renderActiveMessages(false);
        }
      } else if (state.callManager) {
        if (ev.type === 'call:offer') {
          state.callManager.handleIncomingOffer(ev.from, ev.callType, ev.sdp);
        } else if (ev.type === 'call:answer') {
          state.callManager.handleAnswer(ev.from, ev.sdp);
        } else if (ev.type === 'call:ice') {
          state.callManager.handleIceCandidate(ev.from, ev.candidate);
        } else if (ev.type === 'call:reject') {
          state.callManager.handleRemoteReject(ev.from, ev.reason);
        } else if (ev.type === 'call:hangup') {
          state.callManager.handleRemoteHangup(ev.from);
        } else if (ev.type === 'call:offline') {
          state.callManager.handleRemoteOffline(ev.to);
        }
      }
    },
  });

  state.socket.connect();
}

function sendTypingState(isTyping) {
  if (!state.socket || !state.activeTarget) return;
  if (state.activeTarget.kind === 'dm') {
    state.socket.send({ type: 'typing', to: state.activeTarget.id, isTyping });
  } else {
    state.socket.send({ type: 'room:typing', roomId: state.activeTarget.id, isTyping });
  }
}

function handleComposerTyping() {
  autoResizeTextarea();
  if (!state.activeTarget) return;
  const now = Date.now();
  if (now - state.lastTypingSentAt > 2000) {
    state.lastTypingSentAt = now;
    sendTypingState(true);
  }
  clearTimeout(state.stopTypingTimer);
  state.stopTypingTimer = setTimeout(() => sendTypingState(false), 2600);
}

function autoResizeTextarea() {
  const ta = els.messageInput;
  ta.style.height = 'auto';
  ta.style.height = `${Math.min(ta.scrollHeight, 130)}px`;
}

// ==================== E2EE & LIGHTBOX MODALS ====================
async function openE2eeModal() {
  const peer = getActiveDmPeer();
  if (!peer || !state.me) return;
  const { emojis, hex } = await computeSafetyNumber(state.me, peer);
  els.e2eeModalDesc.textContent = `Bandingkan kode verifikasi berikut dengan @${peer.username}. Jika sama persis, komunikasi kalian terjamin aman dari penyadapan.`;
  els.safetyEmojis.textContent = emojis;
  els.safetyHex.textContent = hex;
  els.e2eeModal.classList.remove('hidden');
}

function openLightbox(url, filename) {
  els.lightboxImg.src = url;
  els.lightboxDownload.href = url;
  els.lightboxDownload.download = filename;
  els.lightboxModal.classList.remove('hidden');
}

function closeLightbox() {
  els.lightboxModal.classList.add('hidden');
  els.lightboxImg.src = '';
}

// ==================== DRAG-AND-DROP & PASTE ====================
let dragDepth = 0;
function setupDropAndPaste() {
  els.chatPane.addEventListener('dragenter', (ev) => {
    if (!state.activeTarget) return;
    ev.preventDefault();
    dragDepth++;
    els.dropOverlay.classList.remove('hidden');
  });
  els.chatPane.addEventListener('dragover', (ev) => {
    if (!state.activeTarget) return;
    ev.preventDefault();
  });
  els.chatPane.addEventListener('dragleave', (ev) => {
    if (!state.activeTarget) return;
    ev.preventDefault();
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0) els.dropOverlay.classList.add('hidden');
  });
  els.chatPane.addEventListener('drop', (ev) => {
    if (!state.activeTarget) return;
    ev.preventDefault();
    dragDepth = 0;
    els.dropOverlay.classList.add('hidden');
    const file = ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0];
    if (file) selectAttachmentFile(file);
  });

  els.messageInput.addEventListener('paste', (ev) => {
    const items = ev.clipboardData && ev.clipboardData.items;
    if (!items) return;
    for (const item of items) {
      if (item.kind === 'file') {
        const file = item.getAsFile();
        if (file) {
          ev.preventDefault();
          selectAttachmentFile(file);
          return;
        }
      }
    }
  });
}

// ==================== BIND EVENTS ====================
function bindEvents() {
  els.tabLogin.addEventListener('click', () => setAuthMode('login'));
  els.tabRegister.addEventListener('click', () => setAuthMode('register'));
  els.authForm.addEventListener('submit', handleAuthSubmit);

  const syncPasswordClear = () => {
    if (els.authPasswordClear) {
      els.authPasswordClear.classList.toggle('hidden', !els.authPassword.value);
    }
  };
  els.authPassword.addEventListener('input', syncPasswordClear);
  if (els.authPasswordClear) {
    els.authPasswordClear.addEventListener('click', () => {
      els.authPassword.value = '';
      syncPasswordClear();
      els.authPassword.focus();
    });
  }
  if (els.authPasswordToggle) {
    els.authPasswordToggle.addEventListener('click', () => {
      const showing = els.authPassword.type === 'text';
      els.authPassword.type = showing ? 'password' : 'text';
      els.pwEyeOpen.classList.toggle('hidden', !showing);
      els.pwEyeClosed.classList.toggle('hidden', showing);
      els.authPassword.focus();
    });
  }

  els.themeToggleBtn.addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme');
    applyTheme(cur === 'dark' ? 'light' : 'dark');
  });

  els.logoutBtn.addEventListener('click', logout);
  els.profileOpenBtn.addEventListener('click', openProfileModal);
  els.profileModalClose.addEventListener('click', () => els.profileModal.classList.add('hidden'));
  els.profileAvatarBtn.addEventListener('click', () => els.profileAvatarInput.click());
  els.profileAvatarInput.addEventListener('change', (ev) => {
    const f = ev.target.files && ev.target.files[0];
    if (f) handleProfileAvatarUpload(f);
  });
  els.profileForm.addEventListener('submit', handleProfileSave);

  // Filter tabs
  document.querySelectorAll('.filter-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.filter = btn.dataset.filter || 'all';
      document.querySelectorAll('.filter-tab').forEach((b) => b.classList.toggle('active', b === btn));
      renderSidebar();
    });
  });

  // Search
  els.userSearchInput.addEventListener('input', handleSearchInput);
  els.searchClearBtn.addEventListener('click', () => {
    clearSearchUi();
    renderSidebar();
    els.userSearchInput.focus();
  });

  // Mobile back
  els.mobileBackBtn.addEventListener('click', () => {
    els.appShell.classList.remove('mobile-chat-open');
    state.activeTarget = null;
    renderSidebar();
  });

  // Header info click
  els.chatHeaderInfoBtn.addEventListener('click', () => {
    if (state.activeTarget && state.activeTarget.kind === 'room') {
      openRoomInfoModal();
    } else if (state.activeTarget && state.activeTarget.kind === 'dm') {
      openE2eeModal();
    }
  });

  // Voice & Video Calls
  els.voiceCallBtn.addEventListener('click', () => {
    const peer = getActiveDmPeer();
    if (peer && state.callManager) state.callManager.startCall(peer, 'audio');
  });
  els.videoCallBtn.addEventListener('click', () => {
    const peer = getActiveDmPeer();
    if (peer && state.callManager) state.callManager.startCall(peer, 'video');
  });
  els.callAcceptBtn.addEventListener('click', () => state.callManager && state.callManager.acceptCall());
  els.callMuteBtn.addEventListener('click', () => state.callManager && state.callManager.toggleMute());
  els.callCamBtn.addEventListener('click', () => state.callManager && state.callManager.toggleCamera());
  els.callHangupBtn.addEventListener('click', () => {
    if (!state.callManager) return;
    if (state.callManager.status === 'ringing') {
      state.callManager.rejectCall('declined');
    } else {
      state.callManager.hangup();
    }
  });

  // Create Group / Channel
  els.createRoomOpenBtn.addEventListener('click', openCreateRoomModal);
  els.createRoomClose.addEventListener('click', () => els.createRoomModal.classList.add('hidden'));
  els.roomTypeGroupBtn.addEventListener('click', () => setNewRoomType('group'));
  els.roomTypeChannelBtn.addEventListener('click', () => setNewRoomType('channel'));
  els.createRoomForm.addEventListener('submit', handleCreateRoomSubmit);

  // Room Info & Members
  els.roomInfoBtn.addEventListener('click', openRoomInfoModal);
  els.roomInfoClose.addEventListener('click', () => els.roomInfoModal.classList.add('hidden'));
  els.roomAddMemberBtn.addEventListener('click', handleAddRoomMember);
  els.roomLeaveBtn.addEventListener('click', handleLeaveRoom);

  // Story Creator
  initStorySwatches();
  els.storyCreateClose.addEventListener('click', closeStoryCreator);
  els.storyTabText.addEventListener('click', () => setStoryCreateTab('text'));
  els.storyTabMedia.addEventListener('click', () => setStoryCreateTab('media'));
  els.storyTextInput.addEventListener('input', updateStoryPreview);
  els.storyPickMediaBtn.addEventListener('click', () => els.storyMediaInput.click());
  els.storyMediaInput.addEventListener('change', (ev) => {
    const f = ev.target.files && ev.target.files[0];
    if (!f) return;
    const mt = classifyMediaType(f);
    if (mt !== 'image' && mt !== 'video') {
      showToast('Status media hanya mendukung foto atau video.', true);
      return;
    }
    if (f.size > MAX_FILE_BYTES) {
      showToast('Ukuran media status maksimal 10 MB.', true);
      return;
    }
    if (state.storyPendingFile) URL.revokeObjectURL(state.storyPendingFile.previewUrl);
    state.storyPendingFile = { file: f, mediaType: mt, previewUrl: URL.createObjectURL(f) };
    updateStoryPreview();
  });
  els.storyPublishBtn.addEventListener('click', publishStory);

  // Story Viewer
  els.storyViewerClose.addEventListener('click', closeStoryViewer);
  els.storyPrevHit.addEventListener('click', prevStory);
  els.storyNextHit.addEventListener('click', nextStory);
  els.storyReplyDmBtn.addEventListener('click', () => {
    const group = state.storyGroups[state.storyViewer.groupIdx];
    if (!group) return;
    closeStoryViewer();
    openDmChat(group.user);
  });
  els.storyViewersBtn.addEventListener('click', async () => {
    const group = state.storyGroups[state.storyViewer.groupIdx];
    const story = group && group.stories[state.storyViewer.storyIdx];
    if (!story) return;
    try {
      const { viewers } = await api.getStoryViewers(story.id);
      if (viewers.length === 0) {
        showToast('Belum ada yang melihat status ini.');
      } else {
        showToast(`Dilihat oleh: ${viewers.map((v) => '@' + v.username).join(', ')}`);
      }
    } catch {}
  });
  els.storyDeleteBtn.addEventListener('click', async () => {
    const group = state.storyGroups[state.storyViewer.groupIdx];
    const story = group && group.stories[state.storyViewer.storyIdx];
    if (!story) return;
    try {
      await api.deleteStory(story.id);
      closeStoryViewer();
      await loadStories();
      showToast('Status dihapus.');
    } catch (err) {
      showToast(err.message || 'Gagal menghapus status.', true);
    }
  });

  // Composer & Attachments
  els.attachBtn.addEventListener('click', () => els.mediaFileInput.click());
  els.mediaFileInput.addEventListener('change', (ev) => {
    const file = ev.target.files && ev.target.files[0];
    if (file) selectAttachmentFile(file);
  });
  els.attachmentRemoveBtn.addEventListener('click', () => clearPendingFile());

  els.messageInput.addEventListener('input', handleComposerTyping);
  els.messageInput.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter' && !ev.shiftKey) {
      ev.preventDefault();
      handleSendMessage();
    }
  });
  els.sendBtn.addEventListener('click', handleSendMessage);

  // E2EE & Lightbox
  els.e2eeInfoBtn.addEventListener('click', openE2eeModal);
  els.e2eeModalClose.addEventListener('click', () => els.e2eeModal.classList.add('hidden'));
  els.lightboxClose.addEventListener('click', closeLightbox);

  // Backdrop click & Escape key
  [
    [els.createRoomModal, () => els.createRoomModal.classList.add('hidden')],
    [els.roomInfoModal, () => els.roomInfoModal.classList.add('hidden')],
    [els.storyCreateModal, closeStoryCreator],
    [els.storyViewerModal, closeStoryViewer],
    [els.profileModal, () => els.profileModal.classList.add('hidden')],
    [els.e2eeModal, () => els.e2eeModal.classList.add('hidden')],
    [els.lightboxModal, closeLightbox],
  ].forEach(([modal, closeFn]) => {
    modal.addEventListener('click', (ev) => {
      if (ev.target === modal) closeFn();
    });
  });

  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') {
      els.createRoomModal.classList.add('hidden');
      els.roomInfoModal.classList.add('hidden');
      closeStoryCreator();
      if (state.storyViewer.open) closeStoryViewer();
      els.profileModal.classList.add('hidden');
      els.e2eeModal.classList.add('hidden');
      closeLightbox();
    } else if (state.storyViewer.open && ev.key === 'ArrowRight') {
      nextStory();
    } else if (state.storyViewer.open && ev.key === 'ArrowLeft') {
      prevStory();
    }
  });

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && state.activeTarget && state.activeTarget.kind === 'dm') {
      markPeerRead(state.activeTarget.id);
    }
  });

  setupDropAndPaste();
}

// ==================== BOOT ====================
async function init() {
  initTheme();
  bindEvents();

  const token = getSavedToken();
  if (!token) return;

  try {
    const { user } = await api.me();
    const privateKey = await loadPrivateKeyLocally(user.id);
    if (!privateKey) {
      clearToken();
      return;
    }
    await enterApp(user, privateKey);
  } catch {
    clearToken();
  }
}

init();
