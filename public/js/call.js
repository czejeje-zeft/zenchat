/**
 * ZenChat WebRTC Voice & Video Call Manager
 * Peer-to-peer DTLS-SRTP encrypted voice & video calls signaled over ZenChat WebSocket.
 */

const ICE_CONFIG = {
  iceServers: [
    { urls: 'stun:stun.l.google.com:19302' },
    { urls: 'stun:stun1.l.google.com:19302' },
  ],
};

export class CallManager {
  constructor({ sendSignal, onStateChange, onToast }) {
    this.sendSignal = sendSignal;
    this.onStateChange = onStateChange;
    this.onToast = onToast;

    this.pc = null;
    this.localStream = null;
    this.remoteStream = null;
    this.pendingOffer = null;
    this.pendingCandidates = [];

    this.status = 'idle'; // 'idle' | 'calling' | 'ringing' | 'connected'
    this.callType = 'audio'; // 'audio' | 'video'
    this.peer = null;
    this.micMuted = false;
    this.camOff = false;
    this.startedAt = 0;
    this.timerInterval = null;
  }

  isBusy() {
    return this.status !== 'idle';
  }

  getSnapshot() {
    return {
      status: this.status,
      callType: this.callType,
      peer: this.peer,
      micMuted: this.micMuted,
      camOff: this.camOff,
      localStream: this.localStream,
      remoteStream: this.remoteStream,
      elapsedSec: this.startedAt ? Math.floor((Date.now() - this.startedAt) / 1000) : 0,
    };
  }

  _emit() {
    if (this.onStateChange) this.onStateChange(this.getSnapshot());
  }

  async _acquireMedia(callType) {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      throw new Error('Browser tidak mendukung akses kamera/mikrofon (memerlukan HTTPS atau localhost).');
    }
    const wantVideo = callType === 'video';
    try {
      return await navigator.mediaDevices.getUserMedia({
        audio: true,
        video: wantVideo ? { width: { ideal: 1280 }, height: { ideal: 720 }, facingMode: 'user' } : false,
      });
    } catch (err) {
      if (wantVideo) {
        // Fallback to audio-only if no camera is attached
        try {
          const audioOnly = await navigator.mediaDevices.getUserMedia({ audio: true, video: false });
          this.onToast('Kamera tidak tersedia — melanjutkan dengan panggilan suara.');
          this.camOff = true;
          return audioOnly;
        } catch {
          // continue to friendly error below
        }
      }
      if (err && (err.name === 'NotAllowedError' || err.name === 'PermissionDeniedError')) {
        throw new Error('Izin mikrofon/kamera ditolak oleh browser.');
      }
      throw new Error('Mikrofon atau kamera tidak ditemukan di perangkat ini.');
    }
  }

  _createPeerConnection(targetUserId) {
    const pc = new RTCPeerConnection(ICE_CONFIG);
    this.remoteStream = new MediaStream();

    pc.onicecandidate = (ev) => {
      if (ev.candidate) {
        this.sendSignal({
          type: 'call:ice',
          to: targetUserId,
          candidate: ev.candidate,
        });
      }
    };

    pc.ontrack = (ev) => {
      for (const track of ev.streams[0] ? ev.streams[0].getTracks() : [ev.track]) {
        if (!this.remoteStream.getTrackById(track.id)) {
          this.remoteStream.addTrack(track);
        }
      }
      this._emit();
    };

    pc.onconnectionstatechange = () => {
      if (!this.pc) return;
      if (pc.connectionState === 'connected') {
        if (this.status !== 'connected') {
          this.status = 'connected';
          this.startedAt = Date.now();
          this._startTimer();
          this._emit();
        }
      } else if (pc.connectionState === 'failed' || pc.connectionState === 'disconnected' || pc.connectionState === 'closed') {
        if (this.status !== 'idle') {
          this.onToast('Panggilan berakhir.');
          this.cleanup();
        }
      }
    };

    if (this.localStream) {
      for (const track of this.localStream.getTracks()) {
        pc.addTrack(track, this.localStream);
      }
    }

    this.pc = pc;
    return pc;
  }

  _startTimer() {
    clearInterval(this.timerInterval);
    this.timerInterval = setInterval(() => {
      if (this.status === 'connected') {
        this._emit();
      }
    }, 1000);
  }

  async startCall(peer, callType = 'audio') {
    if (this.isBusy()) {
      this.onToast('Sedang dalam panggilan lain.', true);
      return;
    }

    this.peer = peer;
    this.callType = callType === 'video' ? 'video' : 'audio';
    this.micMuted = false;
    this.camOff = this.callType !== 'video';
    this.pendingCandidates = [];

    try {
      this.localStream = await this._acquireMedia(this.callType);
      this.status = 'calling';
      this._emit();

      const pc = this._createPeerConnection(peer.id);
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);

      this.sendSignal({
        type: 'call:offer',
        to: peer.id,
        callType: this.callType,
        sdp: pc.localDescription,
      });
    } catch (err) {
      this.onToast(err.message || 'Gagal memulai panggilan.', true);
      this.cleanup();
    }
  }

  handleIncomingOffer(fromPeer, callType, sdp) {
    if (this.isBusy()) {
      this.sendSignal({ type: 'call:reject', to: fromPeer.id, reason: 'busy' });
      return;
    }
    this.peer = fromPeer;
    this.callType = callType === 'video' ? 'video' : 'audio';
    this.pendingOffer = sdp;
    this.pendingCandidates = [];
    this.status = 'ringing';
    this._emit();
  }

  async acceptCall() {
    if (this.status !== 'ringing' || !this.peer || !this.pendingOffer) return;

    this.micMuted = false;
    this.camOff = this.callType !== 'video';

    try {
      this.localStream = await this._acquireMedia(this.callType);
      const pc = this._createPeerConnection(this.peer.id);

      await pc.setRemoteDescription(new RTCSessionDescription(this.pendingOffer));
      for (const c of this.pendingCandidates) {
        try { await pc.addIceCandidate(new RTCIceCandidate(c)); } catch {}
      }
      this.pendingCandidates = [];

      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);

      this.sendSignal({
        type: 'call:answer',
        to: this.peer.id,
        sdp: pc.localDescription,
      });

      this.status = 'connected';
      this.startedAt = Date.now();
      this._startTimer();
      this._emit();
    } catch (err) {
      this.onToast(err.message || 'Gagal menerima panggilan.', true);
      this.rejectCall('device_error');
    }
  }

  rejectCall(reason = 'declined') {
    if (this.peer) {
      this.sendSignal({ type: 'call:reject', to: this.peer.id, reason });
    }
    this.cleanup();
  }

  hangup() {
    if (this.peer && this.status !== 'idle') {
      this.sendSignal({ type: 'call:hangup', to: this.peer.id });
    }
    this.cleanup();
  }

  async handleAnswer(fromUserId, sdp) {
    if (!this.pc || !this.peer || this.peer.id !== fromUserId) return;
    try {
      await this.pc.setRemoteDescription(new RTCSessionDescription(sdp));
      for (const c of this.pendingCandidates) {
        try { await this.pc.addIceCandidate(new RTCIceCandidate(c)); } catch {}
      }
      this.pendingCandidates = [];
      this.status = 'connected';
      this.startedAt = Date.now();
      this._startTimer();
      this._emit();
    } catch {
      this.onToast('Gagal menyambungkan panggilan.', true);
      this.cleanup();
    }
  }

  async handleIceCandidate(fromUserId, candidate) {
    if (!this.peer || this.peer.id !== fromUserId) return;
    if (this.pc && this.pc.remoteDescription) {
      try {
        await this.pc.addIceCandidate(new RTCIceCandidate(candidate));
      } catch {}
    } else {
      this.pendingCandidates.push(candidate);
    }
  }

  handleRemoteReject(fromUserId, reason) {
    if (!this.peer || this.peer.id !== fromUserId) return;
    const msg = reason === 'busy'
      ? `@${this.peer.username} sedang dalam panggilan lain.`
      : `@${this.peer.username} menolak panggilan.`;
    this.onToast(msg);
    this.cleanup();
  }

  handleRemoteHangup(fromUserId) {
    if (!this.peer || this.peer.id !== fromUserId) return;
    this.onToast(`Panggilan dengan @${this.peer.username} selesai.`);
    this.cleanup();
  }

  handleRemoteOffline(targetUserId) {
    if (!this.peer || this.peer.id !== targetUserId) return;
    this.onToast(`@${this.peer.username} sedang offline dan tidak dapat dihubungi.`, true);
    this.cleanup();
  }

  toggleMute() {
    if (!this.localStream) return;
    this.micMuted = !this.micMuted;
    for (const track of this.localStream.getAudioTracks()) {
      track.enabled = !this.micMuted;
    }
    this._emit();
  }

  toggleCamera() {
    if (!this.localStream) return;
    const videoTracks = this.localStream.getVideoTracks();
    if (videoTracks.length === 0) {
      this.onToast('Kamera tidak tersedia pada panggilan ini.');
      return;
    }
    this.camOff = !this.camOff;
    for (const track of videoTracks) {
      track.enabled = !this.camOff;
    }
    this._emit();
  }

  cleanup() {
    clearInterval(this.timerInterval);
    this.timerInterval = null;

    if (this.pc) {
      try { this.pc.onconnectionstatechange = null; this.pc.close(); } catch {}
      this.pc = null;
    }
    if (this.localStream) {
      for (const t of this.localStream.getTracks()) {
        try { t.stop(); } catch {}
      }
      this.localStream = null;
    }
    this.remoteStream = null;
    this.pendingOffer = null;
    this.pendingCandidates = [];
    this.status = 'idle';
    this.peer = null;
    this.micMuted = false;
    this.camOff = false;
    this.startedAt = 0;
    this._emit();
  }
}
