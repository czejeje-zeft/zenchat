/**
 * ZenChat REST API & Auto-Reconnecting WebSocket Client
 * Automatically supports both root (/) and subpath deployments (e.g. /zenchat/).
 */

const TOKEN_STORAGE_KEY = 'zenchat_token_v2';

export const BASE_PATH = (() => {
  let p = location.pathname || '/';
  if (p.endsWith('/index.html')) p = p.slice(0, -'/index.html'.length);
  if (p.endsWith('/')) p = p.slice(0, -1);
  return p;
})();

export function withBase(relPath) {
  if (!relPath) return BASE_PATH || '/';
  if (/^https?:\/\//i.test(relPath) || relPath.startsWith('blob:') || relPath.startsWith('data:')) {
    return relPath;
  }
  const normalized = relPath.startsWith('/') ? relPath : `/${relPath}`;
  if (BASE_PATH && normalized.startsWith(`${BASE_PATH}/`)) {
    return normalized;
  }
  return `${BASE_PATH}${normalized}`;
}

export function getSavedToken() {
  return localStorage.getItem(TOKEN_STORAGE_KEY);
}

export function saveToken(token) {
  localStorage.setItem(TOKEN_STORAGE_KEY, token);
}

export function clearToken() {
  localStorage.removeItem(TOKEN_STORAGE_KEY);
}

async function apiFetch(path, options = {}) {
  const token = getSavedToken();
  const headers = { ...(options.headers || {}) };
  if (token && !headers.Authorization) {
    headers.Authorization = `Bearer ${token}`;
  }
  if (options.body && typeof options.body === 'object' && !(options.body instanceof Blob)) {
    headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(options.body);
  }

  const res = await fetch(withBase(path), { ...options, headers });
  const contentType = res.headers.get('content-type') || '';
  const data = contentType.includes('application/json') ? await res.json() : null;

  if (!res.ok) {
    const err = new Error((data && data.error) || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return data;
}

function xhrUpload(url, blob, extraHeaders, onProgress) {
  return new Promise((resolve, reject) => {
    const token = getSavedToken();
    const xhr = new XMLHttpRequest();
    xhr.open('POST', withBase(url), true);
    if (token) {
      xhr.setRequestHeader('Authorization', `Bearer ${token}`);
    }
    for (const [k, v] of Object.entries(extraHeaders || {})) {
      if (v != null) xhr.setRequestHeader(k, v);
    }

    xhr.upload.onprogress = (ev) => {
      if (ev.lengthComputable && typeof onProgress === 'function') {
        onProgress(Math.round((ev.loaded / ev.total) * 100));
      }
    };

    xhr.onload = () => {
      try {
        const data = JSON.parse(xhr.responseText || '{}');
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(data);
        } else {
          reject(new Error(data.error || `Gagal mengunggah file (${xhr.status})`));
        }
      } catch {
        reject(new Error('Respon server tidak valid saat mengunggah.'));
      }
    };

    xhr.onerror = () => reject(new Error('Koneksi terputus saat mengunggah file.'));
    xhr.send(blob);
  });
}

export const api = {
  // Auth & Profile
  getSalt(username) {
    return apiFetch('/api/auth/salt', { method: 'POST', body: { username } });
  },
  register(payload) {
    return apiFetch('/api/auth/register', { method: 'POST', body: payload });
  },
  login(payload) {
    return apiFetch('/api/auth/login', { method: 'POST', body: payload });
  },
  me() {
    return apiFetch('/api/auth/me');
  },
  updateProfile(payload) {
    return apiFetch('/api/profile', { method: 'PUT', body: payload });
  },
  uploadAvatar(file) {
    return xhrUpload('/api/profile/avatar', file, { 'Content-Type': file.type || 'image/jpeg' });
  },

  // Search & Users
  search(q) {
    return apiFetch(`/api/users/search?q=${encodeURIComponent(q)}`);
  },
  getUser(id) {
    return apiFetch(`/api/users/${id}`);
  },

  // Direct Messages
  getConversations() {
    return apiFetch('/api/conversations');
  },
  getMessages(peerId, before = 0) {
    const qs = before ? `?before=${before}&limit=60` : '?limit=60';
    return apiFetch(`/api/messages/${peerId}${qs}`);
  },
  sendMessage(payload) {
    return apiFetch('/api/messages', { method: 'POST', body: payload });
  },
  markRead(peerId) {
    return apiFetch(`/api/messages/${peerId}/read`, { method: 'POST' });
  },

  // Rooms (Groups & Channels)
  getRooms() {
    return apiFetch('/api/rooms');
  },
  createRoom(payload) {
    return apiFetch('/api/rooms', { method: 'POST', body: payload });
  },
  getRoom(roomId) {
    return apiFetch(`/api/rooms/${roomId}`);
  },
  joinRoom(roomId) {
    return apiFetch(`/api/rooms/${roomId}/join`, { method: 'POST' });
  },
  leaveRoom(roomId) {
    return apiFetch(`/api/rooms/${roomId}/leave`, { method: 'POST' });
  },
  addRoomMember(roomId, payload) {
    return apiFetch(`/api/rooms/${roomId}/members`, { method: 'POST', body: payload });
  },
  getRoomMessages(roomId, before = 0) {
    const qs = before ? `?before=${before}&limit=60` : '?limit=60';
    return apiFetch(`/api/rooms/${roomId}/messages${qs}`);
  },
  sendRoomMessage(roomId, payload) {
    return apiFetch(`/api/rooms/${roomId}/messages`, { method: 'POST', body: payload });
  },
  markRoomRead(roomId, lastMsgId) {
    return apiFetch(`/api/rooms/${roomId}/read`, { method: 'POST', body: { lastMsgId } });
  },

  // Stories (Status)
  getStories() {
    return apiFetch('/api/stories');
  },
  createStory(payload) {
    return apiFetch('/api/stories', { method: 'POST', body: payload });
  },
  markStoryViewed(storyId) {
    return apiFetch(`/api/stories/${storyId}/view`, { method: 'POST' });
  },
  getStoryViewers(storyId) {
    return apiFetch(`/api/stories/${storyId}/viewers`);
  },
  deleteStory(storyId) {
    return apiFetch(`/api/stories/${storyId}`, { method: 'DELETE' });
  },
  uploadStoryMedia(file, onProgress) {
    return xhrUpload(
      '/api/media?scope=story',
      file,
      {
        'Content-Type': 'application/octet-stream',
        'X-Media-Mime': file.type || 'image/jpeg',
      },
      onProgress
    );
  },
  storyMediaUrl(mediaId) {
    const token = getSavedToken() || '';
    return withBase(`/api/media/${encodeURIComponent(mediaId)}?token=${encodeURIComponent(token)}`);
  },

  // Encrypted Media (Any File <= 10 MB)
  uploadEncryptedMedia(encryptedBlob, scope = 'dm', onProgress) {
    return xhrUpload(
      `/api/media?scope=${encodeURIComponent(scope)}`,
      encryptedBlob,
      { 'Content-Type': 'application/octet-stream' },
      onProgress
    );
  },
  async downloadEncryptedMedia(mediaId) {
    const token = getSavedToken();
    const res = await fetch(withBase(`/api/media/${encodeURIComponent(mediaId)}`), {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      throw new Error(`Gagal memuat file (${res.status})`);
    }
    return res.arrayBuffer();
  },
};

export class RealtimeSocket {
  constructor(handlers) {
    this.handlers = handlers;
    this.ws = null;
    this.closedIntentionally = false;
    this.retryDelay = 1000;
    this.reconnectTimer = null;
  }

  connect() {
    const token = getSavedToken();
    if (!token) return;
    this.closedIntentionally = false;
    this._open(token);
  }

  _open(token) {
    if (this.ws && (this.ws.readyState === WebSocket.OPEN || this.ws.readyState === WebSocket.CONNECTING)) {
      return;
    }
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsPath = withBase('/ws');
    const url = `${proto}//${location.host}${wsPath}?token=${encodeURIComponent(token)}`;
    const ws = new WebSocket(url);
    this.ws = ws;

    ws.onopen = () => {
      this.retryDelay = 1000;
      if (this.handlers.onStatus) this.handlers.onStatus('connected');
    };

    ws.onmessage = (ev) => {
      try {
        const data = JSON.parse(ev.data);
        if (this.handlers.onEvent) this.handlers.onEvent(data);
      } catch {
        // ignore malformed frames
      }
    };

    ws.onclose = () => {
      this.ws = null;
      if (this.closedIntentionally) return;
      if (this.handlers.onStatus) this.handlers.onStatus('reconnecting');
      const delay = this.retryDelay;
      this.retryDelay = Math.min(this.retryDelay * 1.8, 12000);
      this.reconnectTimer = setTimeout(() => {
        const latestToken = getSavedToken();
        if (latestToken && !this.closedIntentionally) {
          this._open(latestToken);
        }
      }, delay);
    };

    ws.onerror = () => {
      try { ws.close(); } catch {}
    };
  }

  send(obj) {
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(obj));
    }
  }

  disconnect() {
    this.closedIntentionally = true;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.ws) {
      try { this.ws.close(); } catch {}
      this.ws = null;
    }
  }
}
