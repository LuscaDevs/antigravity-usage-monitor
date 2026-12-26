/**
 * @fileoverview CloudCode proxy outbound upload progress tracker, bounded completion
 * history, conversation/subagent live overlay, and per-step request-size attribution.
 */

const CC_UPLOAD_MAX_ACTIVE = 16;
const CC_UPLOAD_MAX_RECENT = 200;
const CC_UPLOAD_SNIFF_LIMIT_BYTES = 16 * 1024;
const CC_UPLOAD_SPEED_WINDOW_MS = 1500;
const CC_UPLOAD_STALE_MS = 10 * 60_000;
const CC_UPLOAD_RECENT_UNBOUND_TTL_MS = 10 * 60_000;
const CC_UPLOAD_STEP_PRE_WINDOW_MS = 45_000;
const CC_UPLOAD_STEP_POST_WINDOW_MS = 20_000;
const CC_UPLOAD_STEP_MAX_SPAN_MS = 180_000;

const CC_UPLOAD_UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CC_UPLOAD_BODY_UUID_RE =
  /"(?:cascade_id|cascadeId|session_id|sessionId)"\s*:\s*"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"/i;
const CC_UPLOAD_BODY_MODEL_RE = /"model"\s*:\s*"(?:models\/)?([a-z0-9._:/-]+)"/i;
const CC_UPLOAD_AUX_HINT_RE =
  /\b(?:severe_internal_risks_agy|sir_flash_lite|LLM Monitor|agy_tool_safety)\b/i;

function ccUploadApplyHeadText(entry, text) {
  if (!entry || !text) return;
  if (!entry.cascadeId) {
    const mCid = CC_UPLOAD_BODY_UUID_RE.exec(text);
    if (mCid && mCid[1]) entry.cascadeId = mCid[1].toLowerCase();
  }
  if (!entry.model) {
    const mMod = CC_UPLOAD_BODY_MODEL_RE.exec(text);
    if (mMod && mMod[1]) entry.model = mMod[1].trim().toLowerCase();
  }
  if (!entry.isAuxiliary && CC_UPLOAD_AUX_HINT_RE.test(text)) {
    entry.isAuxiliary = true;
  }
}

function ccUploadReadHeaderCascadeId(headers) {
  if (!headers || typeof headers !== 'object') return '';
  const keys = ['x-cascade-id', 'x-session-id', 'x-goog-session-id', 'x-antigravity-cascade-id'];
  for (const key of keys) {
    const raw = String(headers[key] || '').trim();
    if (raw && CC_UPLOAD_UUID_RE.test(raw)) {
      return raw.toLowerCase();
    }
  }
  return '';
}

export function formatCloudCodeUploadBytes(rawBytes) {
  const bytes = Math.max(0, Number(rawBytes || 0));
  if (!Number.isFinite(bytes) || bytes < 1024) {
    return `${Math.round(bytes)} B`;
  }
  if (bytes < 1024 * 1024) {
    const kb = bytes / 1024;
    return `${kb >= 100 ? Math.round(kb) : kb.toFixed(1)} KB`;
  }
  if (bytes < 1024 * 1024 * 1024) {
    const mb = bytes / (1024 * 1024);
    return `${mb >= 100 ? Math.round(mb) : mb.toFixed(mb >= 10 ? 1 : 2)} MB`;
  }
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function toLatestUploadView(upload, nowMs = Date.now()) {
  if (!upload || typeof upload !== 'object') return null;
  const phase =
    upload.phase === 'uploading'
      ? 'uploading'
      : upload.phase === 'ttft'
        ? 'ttft'
        : 'done';
  const uploadedBytes = Math.max(0, Math.floor(Number(upload.uploadedBytes || 0)));
  const rawTotal =
    upload.totalBytes != null && Number.isFinite(Number(upload.totalBytes)) && Number(upload.totalBytes) > 0
      ? Math.floor(Number(upload.totalBytes))
      : phase === 'done'
        ? uploadedBytes
        : null;
  if (!(uploadedBytes > 0) && !(rawTotal > 0)) return null;
  const startedAtMs = Math.max(0, Math.floor(Number(upload.startedAtMs || 0)));
  const uploadDoneAtMs = Math.max(0, Math.floor(Number(upload.uploadDoneAtMs || 0)));
  const completedAtMs = Math.max(0, Math.floor(Number(upload.completedAtMs || uploadDoneAtMs || 0)));
  const durationMs =
    upload.durationMs != null && Number.isFinite(Number(upload.durationMs))
      ? Math.max(0, Math.floor(Number(upload.durationMs)))
      : phase === 'uploading'
        ? startedAtMs > 0
          ? Math.max(0, nowMs - startedAtMs)
          : 0
        : startedAtMs > 0 && uploadDoneAtMs >= startedAtMs
          ? uploadDoneAtMs - startedAtMs
          : 0;
  const percent =
    phase === 'done' || phase === 'ttft'
      ? 100
      : rawTotal != null && rawTotal > 0
        ? Math.min(99, Math.max(0, Math.floor((uploadedBytes / rawTotal) * 100)))
        : null;
  const speedBytesPerSec = Math.max(0, Math.round(Number(upload.speedBytesPerSec || 0)));
  return {
    id: String(upload.id || ''),
    phase,
    uploadedBytes: phase === 'done' ? rawTotal || uploadedBytes : uploadedBytes,
    totalBytes: rawTotal,
    percent,
    speedBytesPerSec,
    durationMs,
    startedAtMs,
    completedAtMs,
  };
}

export function createCloudCodeUploadTracker({
  sampleIntervalMs = 250,
  staleTimeoutMs = CC_UPLOAD_STALE_MS,
  maxRecent = CC_UPLOAD_MAX_RECENT,
  nowFn = () => Date.now(),
  setIntervalFn = typeof setInterval === 'function' ? setInterval : null,
  clearIntervalFn = typeof clearInterval === 'function' ? clearInterval : null,
} = {}) {
  const activeMap = new Map();
  const recentCompleted = [];
  const recentLimit = Math.max(1, Math.floor(Number(maxRecent || CC_UPLOAD_MAX_RECENT)));
  let seq = 0;
  let sampleTimer = null;

  function stopTimerIfIdle() {
    if (activeMap.size === 0 && sampleTimer) {
      if (typeof clearIntervalFn === 'function') {
        clearIntervalFn(sampleTimer);
      }
      sampleTimer = null;
    }
  }

  function recordCompletedEntry(entry, now) {
    if (!entry || entry.isAuxiliary) return;
    const finalBytes = Math.max(
      0,
      Math.floor(Number(entry.totalBytes || entry.inboundBytes || entry.uploadedBytes || 0))
    );
    if (!(finalBytes > 0)) return;
    const doneAtMs = entry.uploadDoneAtMs || entry.upReqFinishedAtMs || now;
    const durationMs = Math.max(0, doneAtMs - entry.startedAtMs);
    const avgSpeedBytesPerSec =
      durationMs >= 10
        ? Math.max(0, Math.round((finalBytes * 1000) / durationMs))
        : Math.max(0, Math.round(Number(entry.peakSpeedBytesPerSec || 0)));
    const cid = String(entry.cascadeId || entry.boundCascadeId || '').trim().toLowerCase();
    const record = {
      id: entry.id,
      endpoint: entry.endpoint,
      phase: 'done',
      uploadedBytes: finalBytes,
      totalBytes: finalBytes,
      percent: 100,
      speedBytesPerSec: avgSpeedBytesPerSec,
      durationMs,
      startedAtMs: entry.startedAtMs,
      uploadDoneAtMs: doneAtMs,
      completedAtMs: now,
      ...(entry.model ? { model: entry.model } : {}),
      ...(cid ? { cascadeId: cid } : {}),
    };
    recentCompleted.push(record);
    while (recentCompleted.length > recentLimit) {
      recentCompleted.shift();
    }
  }

  function sampleEntry(entry, now) {
    if (!entry || entry.finished) return;
    if (entry.phase !== 'uploading') return;
    const sock = entry.socket;
    if (!sock) return;

    if (!entry.headerBytes && typeof entry.upReq?._header === 'string' && entry.upReq._header) {
      entry.headerBytes = Buffer.byteLength(entry.upReq._header, 'utf8');
    }
    const rawWritten = Math.max(
      0,
      Number(sock.bytesWritten || 0) - entry.socketStartBytesWritten
    );
    const parentQueued =
      sock._parent && sock._parent !== sock
        ? Math.max(0, Number(sock._parent.writableLength || 0))
        : 0;
    const pendingQueue =
      Math.max(0, Number(sock.writableLength || 0)) +
      parentQueued +
      Math.max(0, Number(entry.upReq?.writableLength || 0));
    const flushed = Math.max(0, rawWritten - entry.headerBytes - pendingQueue);
    const capped = entry.totalBytes != null ? Math.min(entry.totalBytes, flushed) : flushed;
    entry.uploadedBytes = Math.max(entry.uploadedBytes, capped);

    const lastSample = entry.samples[entry.samples.length - 1];
    if (!lastSample || now > lastSample.ts) {
      entry.samples.push({ ts: now, bytes: entry.uploadedBytes });
    } else {
      lastSample.bytes = entry.uploadedBytes;
    }
    const cutoff = now - CC_UPLOAD_SPEED_WINDOW_MS;
    while (entry.samples.length > 2 && entry.samples[1].ts <= cutoff) {
      entry.samples.shift();
    }
    const anchor = entry.samples[0];
    const dtSec = anchor ? (now - anchor.ts) / 1000 : 0;
    if (dtSec >= 0.15) {
      entry.speedBytesPerSec = Math.max(
        0,
        Math.round((entry.uploadedBytes - anchor.bytes) / dtSec)
      );
      if (entry.speedBytesPerSec > entry.peakSpeedBytesPerSec) {
        entry.peakSpeedBytesPerSec = entry.speedBytesPerSec;
      }
    }

    if (entry.upReqFinished && pendingQueue === 0 && (entry.inboundEnded || entry.totalBytes != null)) {
      if (entry.totalBytes != null) {
        entry.uploadedBytes = entry.totalBytes;
      } else if (entry.inboundBytes > 0) {
        entry.totalBytes = entry.inboundBytes;
        entry.uploadedBytes = entry.inboundBytes;
      }
      entry.phase = 'ttft';
      entry.uploadDoneAtMs = now;
      entry.speedBytesPerSec = 0;
    }
  }

  function cleanupEntry(entry, { recordCompleted = false, completedAtMs = null } = {}) {
    if (!entry || entry.finished) return;
    entry.finished = true;
    const shouldArchive =
      recordCompleted && !entry.responseError;
    if (shouldArchive) {
      recordCompletedEntry(entry, completedAtMs ?? nowFn());
    }
    if (entry.socket && entry.onSocketDrain) {
      try {
        entry.socket.off?.('drain', entry.onSocketDrain);
      } catch {}
    }
    entry.onSocketDrain = null;
    entry.socket = null;
    entry.upReq = null;
    entry.sniffedHead = '';
    entry.gzChunks = null;
    activeMap.delete(entry.id);
    stopTimerIfIdle();
  }

  function sampleAll(now = nowFn()) {
    for (const entry of Array.from(activeMap.values())) {
      if (now - entry.startedAtMs > staleTimeoutMs) {
        cleanupEntry(entry, { recordCompleted: false });
        continue;
      }
      sampleEntry(entry, now);
    }
  }

  function ensureTimerStarted() {
    if (
      sampleTimer ||
      activeMap.size === 0 ||
      !(sampleIntervalMs > 0) ||
      typeof setIntervalFn !== 'function'
    ) {
      return;
    }
    sampleTimer = setIntervalFn(() => {
      sampleAll(nowFn());
    }, sampleIntervalMs);
    sampleTimer?.unref?.();
  }

  function bindCascadeId(uploadId, cascadeId) {
    const id = String(uploadId || '').trim();
    const cid = String(cascadeId || '').trim().toLowerCase();
    if (!id || !cid) return false;
    const active = activeMap.get(id);
    if (active) {
      if (!active.cascadeId && !active.boundCascadeId) {
        active.boundCascadeId = cid;
        return true;
      }
      return false;
    }
    for (let i = recentCompleted.length - 1; i >= 0; i -= 1) {
      const rec = recentCompleted[i];
      if (rec.id === id) {
        if (!rec.cascadeId) {
          rec.cascadeId = cid;
          return true;
        }
        return false;
      }
    }
    return false;
  }

  function startUpload({
    endpointName = 'streamGenerateContent',
    contentLength = null,
    headers = null,
    zlib = null,
  } = {}) {
    const startMs = nowFn();
    while (activeMap.size >= CC_UPLOAD_MAX_ACTIVE) {
      const oldest = activeMap.values().next().value;
      if (!oldest) break;
      cleanupEntry(oldest, { recordCompleted: false });
    }
    const parsedTotal = Number(contentLength);
    const totalBytes = Number.isFinite(parsedTotal) && parsedTotal > 0 ? Math.floor(parsedTotal) : null;
    const reqEncoding = String(headers?.['content-encoding'] || '').trim().toLowerCase();
    const isGz = reqEncoding.includes('gzip') || reqEncoding.includes('deflate');
    const canGzSniff = isGz && Boolean(zlib && (zlib.gunzipSync || zlib.inflateSync));
    const initialCid = ccUploadReadHeaderCascadeId(headers);
    const id = `up_${++seq}`;
    const entry = {
      id,
      endpoint: String(endpointName || 'streamGenerateContent'),
      phase: 'uploading',
      startedAtMs: startMs,
      uploadDoneAtMs: 0,
      upReqFinishedAtMs: 0,
      totalBytes,
      inboundBytes: 0,
      inboundEnded: false,
      uploadedBytes: 0,
      speedBytesPerSec: 0,
      peakSpeedBytesPerSec: 0,
      cascadeId: initialCid,
      boundCascadeId: '',
      model: '',
      isAuxiliary: false,
      sniffedHead: '',
      sniffDone: !canGzSniff && Boolean(reqEncoding && reqEncoding !== 'identity'),
      gzSniffing: canGzSniff,
      gzChunks: canGzSniff ? [] : null,
      gzBytes: 0,
      socket: null,
      upReq: null,
      onSocketDrain: null,
      socketStartBytesWritten: 0,
      headerBytes: 0,
      upReqFinished: false,
      responseOk: false,
      responseError: false,
      samples: [{ ts: startMs, bytes: 0 }],
      finished: false,
    };
    activeMap.set(id, entry);
    ensureTimerStarted();

    function runCompressedHeadSniff() {
      if (!entry.gzSniffing || entry.sniffDone || !entry.gzChunks?.length) return;
      entry.sniffDone = true;
      const raw = Buffer.concat(entry.gzChunks);
      entry.gzChunks = null;
      const prefix = raw.length > 4096 ? raw.subarray(0, 4096) : raw;
      try {
        const fn = reqEncoding.includes('deflate') ? zlib.inflateSync : zlib.gunzipSync;
        if (typeof fn !== 'function') return;
        const decoded = fn(prefix, {
          finishFlush: zlib.constants?.Z_SYNC_FLUSH,
          maxOutputLength: 512 * 1024,
        });
        ccUploadApplyHeadText(entry, decoded.toString('utf8', 0, Math.min(decoded.length, 4096)));
      } catch {
        // 忽略截断流或极端压缩比解码异常，不影响主转发链路
      }
    }

    return {
      id,
      onInboundChunk(chunk) {
        if (entry.finished || !chunk) return;
        const len = Buffer.isBuffer(chunk) ? chunk.length : Buffer.byteLength(String(chunk), 'utf8');
        entry.inboundBytes += len;
        if (entry.sniffDone) return;
        if (entry.gzSniffing && entry.gzChunks) {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
          const room = CC_UPLOAD_SNIFF_LIMIT_BYTES - entry.gzBytes;
          if (room > 0) {
            entry.gzChunks.push(buf.length > room ? buf.subarray(0, room) : buf);
            entry.gzBytes += Math.min(buf.length, room);
          }
          if (entry.gzBytes >= 4096) runCompressedHeadSniff();
          return;
        }
        const remaining = CC_UPLOAD_SNIFF_LIMIT_BYTES - entry.sniffedHead.length;
        if (remaining > 0) {
          const text = Buffer.isBuffer(chunk)
            ? chunk.subarray(0, remaining).toString('utf8')
            : String(chunk).slice(0, remaining);
          entry.sniffedHead += text;
        }
        ccUploadApplyHeadText(entry, entry.sniffedHead);
        if (
          (entry.cascadeId && entry.model) ||
          entry.isAuxiliary ||
          entry.sniffedHead.length >= CC_UPLOAD_SNIFF_LIMIT_BYTES ||
          entry.inboundBytes >= CC_UPLOAD_SNIFF_LIMIT_BYTES
        ) {
          entry.sniffDone = true;
          entry.sniffedHead = '';
        }
      },
      onInboundEnd() {
        if (entry.finished) return;
        entry.inboundEnded = true;
        if (entry.gzSniffing && !entry.sniffDone) runCompressedHeadSniff();
        entry.sniffDone = true;
        entry.sniffedHead = '';
        if (entry.totalBytes == null && entry.inboundBytes > 0) {
          entry.totalBytes = entry.inboundBytes;
        }
        sampleEntry(entry, nowFn());
      },
      attachUpstreamSocket(sock, upReq) {
        if (entry.finished || !sock) return;
        if (entry.socket && entry.onSocketDrain) {
          try {
            entry.socket.off?.('drain', entry.onSocketDrain);
          } catch {}
        }
        entry.socket = sock;
        entry.upReq = upReq || entry.upReq;
        entry.socketStartBytesWritten = Math.max(0, Number(sock.bytesWritten || 0));
        entry.onSocketDrain = () => sampleEntry(entry, nowFn());
        sock.on?.('drain', entry.onSocketDrain);
        sampleEntry(entry, nowFn());
      },
      onUpstreamFinish() {
        if (entry.finished) return;
        entry.upReqFinished = true;
        if (!entry.upReqFinishedAtMs) entry.upReqFinishedAtMs = nowFn();
        sampleEntry(entry, nowFn());
      },
      onUpstreamResponseHeaders(statusCode = 200) {
        if (entry.finished) return;
        if (Number(statusCode || 0) >= 400) {
          entry.responseError = true;
          cleanupEntry(entry, { recordCompleted: false });
          return;
        }
        entry.responseOk = true;
        entry.upReqFinished = true;
        if (entry.totalBytes != null) {
          entry.uploadedBytes = entry.totalBytes;
        } else if (entry.inboundBytes > 0) {
          entry.totalBytes = entry.inboundBytes;
          entry.uploadedBytes = entry.inboundBytes;
        }
        entry.phase = 'ttft';
        if (!entry.uploadDoneAtMs) entry.uploadDoneAtMs = entry.upReqFinishedAtMs || nowFn();
        entry.speedBytesPerSec = 0;
      },
      onFirstResponseChunk() {
        cleanupEntry(entry, { recordCompleted: true });
      },
      finish() {
        const completed =
          !entry.responseError &&
          (entry.responseOk ||
            entry.phase === 'ttft' ||
            (entry.upReqFinished && entry.inboundEnded));
        cleanupEntry(entry, { recordCompleted: completed });
      },
    };
  }

  function getSnapshot(now = nowFn()) {
    sampleAll(now);
    const list = [];
    for (const entry of activeMap.values()) {
      if (entry.isAuxiliary) continue;
      const percent =
        entry.phase === 'ttft'
          ? 100
          : entry.totalBytes != null && entry.totalBytes > 0
            ? Math.min(99, Math.max(0, Math.floor((entry.uploadedBytes / entry.totalBytes) * 100)))
            : null;
      const cid = entry.cascadeId || entry.boundCascadeId || '';
      const doneMs = entry.uploadDoneAtMs || 0;
      const durationMs =
        entry.phase === 'ttft' && doneMs >= entry.startedAtMs
          ? doneMs - entry.startedAtMs
          : Math.max(0, now - entry.startedAtMs);
      list.push({
        id: entry.id,
        endpoint: entry.endpoint,
        phase: entry.phase,
        uploadedBytes: entry.uploadedBytes,
        totalBytes: entry.totalBytes,
        percent,
        speedBytesPerSec: entry.phase === 'uploading' ? entry.speedBytesPerSec : 0,
        durationMs,
        startedAtMs: entry.startedAtMs,
        uploadDoneAtMs: doneMs,
        ...(entry.model ? { model: entry.model } : {}),
        ...(cid ? { cascadeId: cid } : {}),
      });
    }
    list.sort((a, b) => a.startedAtMs - b.startedAtMs);
    return list;
  }

  function getRecentCompleted() {
    return recentCompleted.map((rec) => ({ ...rec }));
  }

  function getHistory(now = nowFn()) {
    return {
      active: getSnapshot(now),
      recent: getRecentCompleted(),
      bindCascadeId,
    };
  }

  function clear() {
    for (const entry of Array.from(activeMap.values())) {
      cleanupEntry(entry, { recordCompleted: false });
    }
    recentCompleted.length = 0;
    stopTimerIfIdle();
  }

  return {
    startUpload,
    sampleAll,
    bindCascadeId,
    getSnapshot,
    getRecentCompleted,
    getHistory,
    clear,
  };
}

function ccUploadCanOverlayActivity(act) {
  if (!act || typeof act !== 'object') return true;
  if (act.phase === 'tool' || act.phase === 'waiting' || act.phase === 'compacting') {
    return false;
  }
  const sig = String(act.signature || '');
  if (sig.startsWith('responding:')) return false;
  if (sig.startsWith('thinking:') && String(act.detail || '').trim().length > 0) {
    return false;
  }
  return true;
}

export function buildUploadProgressLiveActivity(upload, prevActivity = null) {
  if (!upload || typeof upload !== 'object') return prevActivity;
  const taskSteps =
    prevActivity?.taskSteps && Number(prevActivity.taskSteps.total) > 0
      ? prevActivity.taskSteps
      : null;
  const uploadedBytes = Math.max(0, Number(upload.uploadedBytes || 0));
  const totalBytes =
    upload.totalBytes != null && Number.isFinite(Number(upload.totalBytes)) && Number(upload.totalBytes) > 0
      ? Math.floor(Number(upload.totalBytes))
      : null;
  const speedBps = Math.max(0, Number(upload.speedBytesPerSec || 0));
  const percent =
    upload.phase === 'ttft'
      ? 100
      : totalBytes != null
        ? Math.min(99, Math.max(0, Math.floor((uploadedBytes / totalBytes) * 100)))
        : null;
  const uploadProgress = {
    phase: upload.phase === 'ttft' ? 'ttft' : 'uploading',
    uploadedBytes,
    totalBytes,
    percent,
    speedBytesPerSec: upload.phase === 'ttft' ? 0 : speedBps,
  };
  const startedAtMs = Math.floor(Number(upload.startedAtMs || prevActivity?.startedAtMs || 0));

  if (upload.phase === 'ttft') {
    const doneBytes = totalBytes || uploadedBytes;
    const base = {
      phase: 'thinking',
      actionKey: 'waiting_response',
      waitingApproval: false,
      detailKey: doneBytes > 0 ? 'upload_completed' : '',
      label: '等待响应',
      detail: doneBytes > 0 ? `已传 ${formatCloudCodeUploadBytes(doneBytes)}` : '',
      stepProgress: '',
      startedAtMs,
      uploadProgress,
      signature: `upload-ttft:${upload.id}:${doneBytes}`,
    };
    return taskSteps ? { ...base, taskSteps } : base;
  }

  const sizePart =
    totalBytes != null
      ? `${formatCloudCodeUploadBytes(uploadedBytes)} / ${formatCloudCodeUploadBytes(totalBytes)}`
      : formatCloudCodeUploadBytes(uploadedBytes);
  const speedPart = speedBps > 0 ? ` · ${formatCloudCodeUploadBytes(speedBps)}/s` : '';
  const bytesBucket = Math.floor(uploadedBytes / 16384);
  const speedBucket = Math.floor(speedBps / 4096);
  const base = {
    phase: 'thinking',
    actionKey: 'uploading',
    waitingApproval: false,
    detailKey: '',
    label: '上传中',
    detail: `${sizePart}${speedPart}`,
    stepProgress: percent != null ? `${percent}%` : '',
    startedAtMs,
    uploadProgress,
    signature: `uploading:${upload.id}:${percent ?? 'u'}:${bytesBucket}:${speedBucket}`,
  };
  return taskSteps ? { ...base, taskSteps } : base;
}

const CC_UPLOAD_AGG_META_KEYS = [
  'agentId', 'agentKind', 'agentOrdinal', 'agentBadge', 'agentShortLabel',
  'agentRole', 'agentIndex', 'isMain', 'isSideQuestion', 'sideIndex', 'parallelCount',
];

function correlateUploadsToSteps(activeConversation, uploadRecords) {
  if (!activeConversation || !Array.isArray(uploadRecords) || uploadRecords.length === 0) {
    return null;
  }
  const usableUploads = uploadRecords.filter(
    (u) => u && Number(u.totalBytes || u.uploadedBytes || 0) > 0 && Number(u.startedAtMs || 0) > 0
  );
  if (usableUploads.length === 0) return null;

  const mainCidLower = String(activeConversation.cascadeId || '').trim().toLowerCase();
  const stepEntries = [];
  const seenStepRefs = new Set();
  const collectList = (list, fallbackCidLower) => {
    if (!Array.isArray(list) || list.length === 0) return;
    for (let i = 0; i < list.length; i += 1) {
      const st = list[i];
      if (!st || typeof st !== 'object' || seenStepRefs.has(st)) continue;
      const createdAtMs = Number(st.createdAtMs || 0);
      if (!(createdAtMs > 0)) continue;
      seenStepRefs.add(st);
      const cidLower = String(st.agentCascadeId || fallbackCidLower || '').trim().toLowerCase();
      const durMs = Math.min(
        CC_UPLOAD_STEP_MAX_SPAN_MS,
        Math.max(0, Number(st.totalDurationSec || st.streamDurationSec || 0) * 1000)
      );
      const spanStartMs = Math.max(0, createdAtMs - durMs);
      stepEntries.push({ step: st, cidLower, createdAtMs, spanStartMs });
    }
  };
  collectList(activeConversation.recentSteps, mainCidLower);
  const agents = Array.isArray(activeConversation.agents) ? activeConversation.agents : [];
  for (let i = 0; i < agents.length; i += 1) {
    const ag = agents[i];
    if (!ag || !Array.isArray(ag.recentSteps)) continue;
    collectList(ag.recentSteps, String(ag.cascadeId || (ag.isMain ? mainCidLower : '')).trim().toLowerCase());
  }
  if (stepEntries.length === 0) return null;

  const matchedByStep = new Map();
  const usedUploadIdx = new Set();
  const matchPass = (requireExactCid) => {
    const candidates = [];
    for (let uIdx = 0; uIdx < usableUploads.length; uIdx += 1) {
      if (usedUploadIdx.has(uIdx)) continue;
      const u = usableUploads[uIdx];
      const uCid = String(u.cascadeId || '').trim().toLowerCase();
      if (requireExactCid ? !uCid : Boolean(uCid)) continue;
      const uStart = Number(u.startedAtMs || 0);
      for (let sIdx = 0; sIdx < stepEntries.length; sIdx += 1) {
        const entry = stepEntries[sIdx];
        if (matchedByStep.has(entry.step)) continue;
        if (requireExactCid && entry.cidLower !== uCid) continue;
        if (
          uStart < entry.spanStartMs - CC_UPLOAD_STEP_PRE_WINDOW_MS ||
          uStart > entry.createdAtMs + CC_UPLOAD_STEP_POST_WINDOW_MS
        ) {
          continue;
        }
        const dist = Math.min(
          Math.abs(uStart - entry.createdAtMs),
          Math.abs(uStart - entry.spanStartMs)
        );
        candidates.push({ uIdx, sIdx, dist });
      }
    }
    candidates.sort((a, b) => a.dist - b.dist);
    for (let i = 0; i < candidates.length; i += 1) {
      const { uIdx, sIdx } = candidates[i];
      if (usedUploadIdx.has(uIdx)) continue;
      const st = stepEntries[sIdx].step;
      if (matchedByStep.has(st)) continue;
      usedUploadIdx.add(uIdx);
      matchedByStep.set(st, usableUploads[uIdx]);
    }
  };

  matchPass(true);
  matchPass(false);
  return matchedByStep.size > 0 ? matchedByStep : null;
}

function ccUploadCloneActiveConversationWithOverlays(
  activeConversation,
  overlaidByCidLower,
  latestUploadByCidLower,
  matchedStepsMap,
  fallbackActiveUpload = null
) {
  if (!activeConversation || typeof activeConversation !== 'object') {
    return activeConversation;
  }
  const activeMainCidLower = String(activeConversation.cascadeId || '').trim().toLowerCase();
  const nextMainAct = activeMainCidLower ? overlaidByCidLower.get(activeMainCidLower) : undefined;
  let activeChanged = nextMainAct !== undefined;
  const nextTopLiveActivity = nextMainAct !== undefined ? nextMainAct : activeConversation.liveActivity;

  const mapStepList = (list) => {
    if (!matchedStepsMap || !Array.isArray(list) || list.length === 0) return list;
    let changed = false;
    const next = list.map((st) => {
      const hit = matchedStepsMap.get(st);
      if (!hit) return st;
      const uploadBytes = Math.max(0, Math.floor(Number(hit.totalBytes || hit.uploadedBytes || 0)));
      if (!(uploadBytes > 0)) return st;
      changed = true;
      const durationMs = Math.max(0, Math.floor(Number(hit.durationMs || 0)));
      const speedBps = Math.max(0, Math.round(Number(hit.speedBytesPerSec || 0)));
      return {
        ...st,
        uploadBytes,
        ...(durationMs > 0 ? { uploadDurationMs: durationMs } : {}),
        ...(speedBps > 0 ? { uploadSpeedBps: speedBps } : {}),
      };
    });
    return changed ? next : list;
  };

  const origMainSteps = activeConversation.recentSteps;
  const nextMainSteps = mapStepList(origMainSteps);
  if (nextMainSteps !== origMainSteps) activeChanged = true;

  let agentsChanged = false;
  let nextMainAgent = null;
  let newestMatchedUpload = null;
  const pickNewer = (cur, cand) => {
    if (!cand) return cur;
    if (!cur) return cand;
    return Number(cand.startedAtMs || 0) >= Number(cur.startedAtMs || 0) ? cand : cur;
  };

  const origAgents = Array.isArray(activeConversation.agents) ? activeConversation.agents : null;
  let nextAgents = origAgents;
  if (origAgents && origAgents.length > 0) {
    nextAgents = origAgents.map((ag) => {
      if (!ag || typeof ag !== 'object') return ag;
      const agCidLower = String(ag.cascadeId || (ag.isMain ? activeMainCidLower : '')).trim().toLowerCase();
      const overlayAct = agCidLower ? overlaidByCidLower.get(agCidLower) : undefined;
      const agUpload = agCidLower ? latestUploadByCidLower.get(agCidLower) : null;
      const agSteps =
        ag.recentSteps === origMainSteps ? nextMainSteps : mapStepList(ag.recentSteps);
      if (agUpload) newestMatchedUpload = pickNewer(newestMatchedUpload, agUpload);
      if (overlayAct === undefined && !agUpload && agSteps === ag.recentSteps) return ag;
      agentsChanged = true;
      const cloned = {
        ...ag,
        ...(overlayAct !== undefined ? { liveActivity: overlayAct } : {}),
        ...(agUpload ? { latestUpload: agUpload } : {}),
        ...(agSteps !== ag.recentSteps ? { recentSteps: agSteps } : {}),
      };
      if (ag.isMain) nextMainAgent = cloned;
      return cloned;
    });
    if (agentsChanged) activeChanged = true;
    else nextAgents = origAgents;
  }

  let topLatestUpload =
    (activeMainCidLower ? latestUploadByCidLower.get(activeMainCidLower) : null) ||
    newestMatchedUpload ||
    fallbackActiveUpload ||
    null;
  if (!topLatestUpload && matchedStepsMap && Array.isArray(origMainSteps) && origMainSteps.length > 0) {
    const newestStepHit = matchedStepsMap.get(origMainSteps[0]);
    if (newestStepHit) topLatestUpload = toLatestUploadView(newestStepHit);
  }
  if (topLatestUpload) activeChanged = true;

  let nextAggregated = activeConversation.aggregated;
  const agg = activeConversation.aggregated;
  if (agg && typeof agg === 'object') {
    const origMainAgent = origAgents ? origAgents.find((ag) => ag?.isMain) : null;
    if (origMainAgent && agg === origMainAgent) {
      if (nextMainAgent) {
        nextAggregated = nextMainAgent;
        activeChanged = true;
      }
    } else if (agg.isMain === true || agg.agentId === 'main') {
      if (nextMainAct !== undefined || topLatestUpload) {
        nextAggregated = {
          ...agg,
          ...(nextMainAct !== undefined ? { liveActivity: nextMainAct } : {}),
          ...(topLatestUpload ? { latestUpload: topLatestUpload } : {}),
        };
        activeChanged = true;
      }
    } else {
      const aggAct = agg.liveActivity && typeof agg.liveActivity === 'object' ? agg.liveActivity : null;
      let aggTargetCidLower = activeMainCidLower;
      if (aggAct?.agentId) {
        const aggAgentId = String(aggAct.agentId);
        if (aggAgentId !== 'main' && aggAct.isMain !== true) {
          const matchedAg = origAgents?.find(
            (ag) =>
              ag &&
              (String(ag.agentId || '') === aggAgentId ||
                String(ag.cascadeId || '').toLowerCase() === aggAgentId.toLowerCase())
          );
          aggTargetCidLower = String(matchedAg?.cascadeId || aggAgentId).trim().toLowerCase();
        }
      }
      const aggOverlayAct = aggTargetCidLower ? overlaidByCidLower.get(aggTargetCidLower) : undefined;
      const aggUpload =
        (aggTargetCidLower ? latestUploadByCidLower.get(aggTargetCidLower) : null) ||
        topLatestUpload;
      if (aggOverlayAct !== undefined || aggUpload) {
        let wrappedAggAct = aggAct;
        if (aggOverlayAct !== undefined) {
          wrappedAggAct = { ...aggOverlayAct };
          if (aggAct) {
            for (const key of CC_UPLOAD_AGG_META_KEYS) {
              if (aggAct[key] !== undefined) wrappedAggAct[key] = aggAct[key];
            }
          }
        }
        nextAggregated = {
          ...agg,
          ...(aggOverlayAct !== undefined ? { liveActivity: wrappedAggAct } : {}),
          ...(aggUpload ? { latestUpload: aggUpload } : {}),
        };
        activeChanged = true;
      }
    }
  }

  if (!activeChanged) return activeConversation;
  return {
    ...activeConversation,
    liveActivity: nextTopLiveActivity,
    ...(topLatestUpload ? { latestUpload: topLatestUpload } : {}),
    ...(nextMainSteps !== origMainSteps ? { recentSteps: nextMainSteps } : {}),
    ...(origAgents ? { agents: nextAgents } : {}),
    ...(agg !== undefined ? { aggregated: nextAggregated } : {}),
  };
}

export function applyActiveUploadsToRunningViews(
  runningConversations,
  activeUploadsOrHistory,
  activeConversation = null
) {
  const isHistoryObj =
    activeUploadsOrHistory &&
    typeof activeUploadsOrHistory === 'object' &&
    !Array.isArray(activeUploadsOrHistory);
  const activeUploads = isHistoryObj
    ? Array.isArray(activeUploadsOrHistory.active)
      ? activeUploadsOrHistory.active
      : []
    : Array.isArray(activeUploadsOrHistory)
      ? activeUploadsOrHistory
      : [];
  const recentUploads = isHistoryObj && Array.isArray(activeUploadsOrHistory.recent)
    ? activeUploadsOrHistory.recent
    : [];
  const bindCascadeId =
    isHistoryObj && typeof activeUploadsOrHistory.bindCascadeId === 'function'
      ? activeUploadsOrHistory.bindCascadeId
      : null;

  if (activeUploads.length === 0 && recentUploads.length === 0) {
    return activeConversation;
  }

  const nowMs = Date.now();
  const targets = [];
  const targetsByLower = new Map();
  const knownConversationIds = new Set();
  const registerKnownId = (rawId) => {
    const lower = String(rawId || '').trim().toLowerCase();
    if (lower) knownConversationIds.add(lower);
    return lower;
  };
  if (activeConversation && typeof activeConversation === 'object') {
    registerKnownId(activeConversation.cascadeId);
    for (const ag of activeConversation.agents || []) registerKnownId(ag?.cascadeId);
  }

  const overlaidByCidLower = new Map();
  const latestUploadByCidLower = new Map();
  const runningList = Array.isArray(runningConversations) ? runningConversations : [];
  for (const conv of runningList) {
    if (!conv) continue;
    const cidLower = registerKnownId(conv.cascadeId);
    if (conv.isMainRunning) {
      const target = {
        cidLower,
        model: String(conv.model || '').trim().toLowerCase(),
        isSelected: Boolean(conv.isCurrentSelected),
        lastModifiedMs: Number(conv.lastModifiedMs || 0),
        getAct: () => conv.mainActivity,
        setAct: (next) => {
          conv.mainActivity = next;
          if (cidLower) overlaidByCidLower.set(cidLower, next);
        },
        setLatestUpload: (uView) => {
          if (!uView) return;
          conv.latestUpload = uView;
          target.currentUpload = uView;
          if (cidLower) latestUploadByCidLower.set(cidLower, uView);
        },
        matched: false,
        hasUpload: false,
        hasActiveUpload: false,
        currentUpload: null,
      };
      targets.push(target);
      if (cidLower) targetsByLower.set(cidLower, target);
    }
    for (const sub of conv.subagents || []) {
      if (!sub) continue;
      const subLower = registerKnownId(sub.cascadeId);
      if (!sub.isRunning) continue;
      const target = {
        cidLower: subLower,
        model: String(sub.model || '').trim().toLowerCase(),
        isSelected: false,
        lastModifiedMs: Number(sub.lastModifiedMs || 0),
        getAct: () => sub.liveActivity,
        setAct: (next) => {
          sub.liveActivity = next;
          if (subLower) overlaidByCidLower.set(subLower, next);
        },
        setLatestUpload: (uView) => {
          if (!uView) return;
          sub.latestUpload = uView;
          target.currentUpload = uView;
          if (subLower) latestUploadByCidLower.set(subLower, uView);
        },
        matched: false,
        hasUpload: false,
        hasActiveUpload: false,
        currentUpload: null,
      };
      targets.push(target);
      if (subLower) targetsByLower.set(subLower, target);
    }
  }

  // 1. Seed latestUploadByCidLower from completed recentUploads with explicit cascadeId
  for (let i = 0; i < recentUploads.length; i += 1) {
    const rec = recentUploads[i];
    const cidLower = String(rec?.cascadeId || '').trim().toLowerCase();
    if (!cidLower) continue;
    const view = toLatestUploadView(rec, nowMs);
    if (!view) continue;
    const prev = latestUploadByCidLower.get(cidLower);
    if (!prev || view.startedAtMs >= prev.startedAtMs) {
      latestUploadByCidLower.set(cidLower, view);
    }
  }

  // 2. Active uploads: overlay liveActivity + bind cascadeId + take priority as latestUpload
  const remainingUploads = [];
  for (const upload of activeUploads) {
    const cidLower = String(upload?.cascadeId || '').trim().toLowerCase();
    const uView = toLatestUploadView(upload, nowMs);
    if (cidLower && uView) {
      latestUploadByCidLower.set(cidLower, uView);
    }
    const exact = cidLower ? targetsByLower.get(cidLower) : null;
    if (exact) {
      if (uView) {
        exact.setLatestUpload(uView);
        exact.hasUpload = true;
        exact.hasActiveUpload = true;
      }
      if (!exact.matched && ccUploadCanOverlayActivity(exact.getAct())) {
        exact.matched = true;
        exact.setAct(buildUploadProgressLiveActivity(upload, exact.getAct()));
      }
      continue;
    }
    if (cidLower && knownConversationIds.has(cidLower)) continue;
    remainingUploads.push(upload);
  }

  if (remainingUploads.length > 0 && targets.length > 0) {
    const eligibleTargets = targets
      .filter((t) => !t.matched && ccUploadCanOverlayActivity(t.getAct()))
      .sort((a, b) => {
        const aWait = String(a.getAct()?.signature || '').startsWith('waiting-ttft:') ? 0 : 1;
        const bWait = String(b.getAct()?.signature || '').startsWith('waiting-ttft:') ? 0 : 1;
        if (aWait !== bWait) return aWait - bWait;
        if (a.isSelected !== b.isSelected) return a.isSelected ? -1 : 1;
        return b.lastModifiedMs - a.lastModifiedMs;
      });
    const pairCount = Math.min(remainingUploads.length, eligibleTargets.length);
    for (let i = 0; i < pairCount; i += 1) {
      const target = eligibleTargets[i];
      const up = remainingUploads[i];
      target.matched = true;
      target.setAct(buildUploadProgressLiveActivity(up, target.getAct()));
      if (target.cidLower && up?.id) {
        bindCascadeId?.(up.id, target.cidLower);
      }
      const uView = toLatestUploadView(up, nowMs);
      if (uView) {
        target.setLatestUpload(uView);
        target.hasUpload = true;
        target.hasActiveUpload = true;
      }
    }
    // Any remaining unbound active upload (when running targets are in tool/responding phase)
    // still updates latestUpload + binds cascadeId without overwriting liveActivity
    if (pairCount < remainingUploads.length) {
      const fallbackActiveTargets = targets
        .filter((t) => !t.hasActiveUpload)
        .sort((a, b) => {
          if (a.isSelected !== b.isSelected) return a.isSelected ? -1 : 1;
          return b.lastModifiedMs - a.lastModifiedMs;
        });
      const extraPairs = Math.min(remainingUploads.length - pairCount, fallbackActiveTargets.length);
      for (let i = 0; i < extraPairs; i += 1) {
        const target = fallbackActiveTargets[i];
        const up = remainingUploads[pairCount + i];
        if (target.cidLower && up?.id) {
          bindCascadeId?.(up.id, target.cidLower);
        }
        const uView = toLatestUploadView(up, nowMs);
        if (uView) {
          target.setLatestUpload(uView);
          target.hasUpload = true;
          target.hasActiveUpload = true;
        }
      }
    }
  }

  // 3. Persistent latestUpload on running conversations/subagents during thinking / responding / tool phases
  for (const target of targets) {
    if (target.hasUpload || !target.cidLower) continue;
    const knownView = latestUploadByCidLower.get(target.cidLower);
    if (knownView) {
      target.setLatestUpload(knownView);
      target.hasUpload = true;
    }
  }

  // Bind fresh unbound completed uploads (e.g. compressed requests without header UUID)
  // across ALL eligible running targets AND refresh existing targets when a strictly newer
  // unbound upload arrives on subsequent turns/steps.
  const unboundFreshRecent = [];
  for (let i = recentUploads.length - 1; i >= 0; i -= 1) {
    const rec = recentUploads[i];
    if (!rec || rec.cascadeId) continue;
    const completedAt = Number(rec.completedAtMs || rec.startedAtMs || 0);
    if (completedAt > 0 && nowMs - completedAt <= CC_UPLOAD_RECENT_UNBOUND_TTL_MS) {
      unboundFreshRecent.push(rec);
    }
  }
  const consumedUnboundIds = new Set();
  if (unboundFreshRecent.length > 0 && targets.length > 0) {
    const boundTargetsThisPass = new Set();
    for (let uIdx = 0; uIdx < unboundFreshRecent.length; uIdx += 1) {
      const rec = unboundFreshRecent[uIdx];
      const uStart = Number(rec.startedAtMs || 0);
      const uDone = Number(rec.completedAtMs || uStart);
      const recModel = String(rec.model || '').trim().toLowerCase();
      const candidates = targets.filter((t) => {
        if (t.hasActiveUpload || boundTargetsThisPass.has(t)) return false;
        if (recModel && t.model && recModel.includes('flash-lite') && !t.model.includes('flash-lite')) {
          return false;
        }
        const prevStart = Number(t.currentUpload?.startedAtMs || 0);
        if (t.currentUpload && !(uStart > prevStart)) return false;
        const refTs = Math.max(Number(t.getAct?.()?.startedAtMs || 0), t.lastModifiedMs);
        if (refTs > 0) {
          const dist = Math.min(Math.abs(uStart - refTs), Math.abs(uDone - refTs));
          if (dist > CC_UPLOAD_STEP_MAX_SPAN_MS) return false;
        }
        return true;
      });
      if (candidates.length === 0) continue;
      candidates.sort((a, b) => {
        if (recModel) {
          const aMatch = a.model && (a.model === recModel || a.model.includes(recModel) || recModel.includes(a.model)) ? 0 : 1;
          const bMatch = b.model && (b.model === recModel || b.model.includes(recModel) || recModel.includes(b.model)) ? 0 : 1;
          if (aMatch !== bMatch) return aMatch - bMatch;
        }
        const aRef = Math.max(Number(a.getAct?.()?.startedAtMs || 0), a.lastModifiedMs);
        const bRef = Math.max(Number(b.getAct?.()?.startedAtMs || 0), b.lastModifiedMs);
        const aDist =
          aRef > 0
            ? Math.min(Math.abs(uStart - aRef), Math.abs(uDone - aRef))
            : Number.MAX_SAFE_INTEGER;
        const bDist =
          bRef > 0
            ? Math.min(Math.abs(uStart - bRef), Math.abs(uDone - bRef))
            : Number.MAX_SAFE_INTEGER;
        if (Math.abs(aDist - bDist) > 3000) return aDist - bDist;
        const aMissing = a.currentUpload ? 1 : 0;
        const bMissing = b.currentUpload ? 1 : 0;
        if (aMissing !== bMissing) return aMissing - bMissing;
        if (a.isSelected !== b.isSelected) return a.isSelected ? -1 : 1;
        return b.lastModifiedMs - a.lastModifiedMs;
      });
      const chosen = candidates[0];
      const uView = toLatestUploadView(rec, nowMs);
      if (uView) {
        if (chosen.cidLower && rec.id) {
          bindCascadeId?.(rec.id, chosen.cidLower);
          consumedUnboundIds.add(rec.id);
        }
        chosen.setLatestUpload(uView);
        chosen.hasUpload = true;
        boundTargetsThisPass.add(chosen);
      }
    }
  }

  // 4. Correlate completed/known uploads to activeConversation steps for the Step Table column
  const allStepUploadCandidates = [
    ...recentUploads,
    ...activeUploads.filter((u) => Number(u?.totalBytes || 0) > 0),
  ];
  const matchedStepsMap = correlateUploadsToSteps(activeConversation, allStepUploadCandidates);

  // Fallback idle latestUpload for activeConversation ONLY if timestamp aligns with this conversation
  // (also upgrades an older bound upload when a strictly newer unbound upload aligns with the newest step)
  let fallbackActiveUpload = null;
  const activeCidLower = String(activeConversation?.cascadeId || '').trim().toLowerCase();
  const existingActiveUpload = activeCidLower ? latestUploadByCidLower.get(activeCidLower) : null;
  const unconsumedUnbound = unboundFreshRecent.find((r) => !consumedUnboundIds.has(r.id));
  if (activeConversation && unconsumedUnbound) {
    const cand = unconsumedUnbound;
    const candStart = Number(cand.startedAtMs || 0);
    const existingStart = Number(existingActiveUpload?.startedAtMs || 0);
    if (!existingActiveUpload || (existingActiveUpload.phase === 'done' && candStart > existingStart)) {
      const newestStepTs = Number(activeConversation.recentSteps?.[0]?.createdAtMs || 0);
      const convModTs = Number(activeConversation.lastModifiedMs || 0);
      const refTs = Math.max(newestStepTs, convModTs);
      if (
        activeConversation.isRunning ||
        (refTs > 0 && Math.abs(candStart - refTs) <= 180_000)
      ) {
        fallbackActiveUpload = toLatestUploadView(cand, nowMs);
        if (fallbackActiveUpload && activeCidLower && cand.id) {
          bindCascadeId?.(cand.id, activeCidLower);
          latestUploadByCidLower.set(activeCidLower, fallbackActiveUpload);
        }
      }
    }
  }

  return ccUploadCloneActiveConversationWithOverlays(
    activeConversation,
    overlaidByCidLower,
    latestUploadByCidLower,
    matchedStepsMap,
    fallbackActiveUpload
  );
}
