// ==================== CRYPTOGRAPHY HELPERS (WEB CRYPTO AES-256-GCM) ====================
const enc = new TextEncoder();
const dec = new TextDecoder();

async function deriveKey(password, salt) {
  const keyMaterial = await crypto.subtle.importKey(
    'raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 120000, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

// Encrypts Uint8Array -> [16B salt][12B iv][ciphertext+tag]
async function encryptBytes(plainBytes, password) {
  if (!password) throw new Error('Password is required.');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt);
  const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plainBytes);
  const cipherBytes = new Uint8Array(cipherBuf);
  const out = new Uint8Array(28 + cipherBytes.length);
  out.set(salt, 0);
  out.set(iv, 16);
  out.set(cipherBytes, 28);
  return out;
}

async function decryptBytes(packedBytes, password) {
  if (!password) throw new Error('Password is required.');
  if (packedBytes.length < 44) throw new Error('Corrupted or invalid encrypted payload.'); // 16 salt + 12 iv + 16 GCM tag
  const salt = packedBytes.slice(0, 16);
  const iv = packedBytes.slice(16, 28);
  const cipher = packedBytes.slice(28);
  const key = await deriveKey(password, salt);
  try {
    const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipher);
    return new Uint8Array(plainBuf);
  } catch {
    throw new Error('Decryption failed: Wrong password, wrong PRNG setting, or no hidden data.');
  }
}

// ==================== PASSWORD-SEEDED PRNG (PIXEL SCATTERING) ====================
async function createSeededOrder(totalSlots, password, usePrng) {
  const order = new Uint32Array(totalSlots);
  for (let i = 0; i < totalSlots; i++) order[i] = i;
  if (!usePrng) return order;

  const hashBuf = await crypto.subtle.digest('SHA-256', enc.encode(password || 'default'));
  const view = new DataView(hashBuf);
  let seed = view.getUint32(0) ^ view.getUint32(4) ^ view.getUint32(8) ^ view.getUint32(12);

  // Mulberry32 PRNG + Fisher-Yates shuffle
  function rand() {
    seed |= 0;
    seed = (seed + 0x6D2B79F5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }
  for (let i = totalSlots - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1));
    const tmp = order[i];
    order[i] = order[j];
    order[j] = tmp;
  }
  return order;
}

// ==================== PAYLOAD FRAMING (MAGIC + TYPE + LENGTH + DATA) ====================
// Magic: "STG2" (4 bytes), Type: 0=text, 1=file (1 byte), NameLen (2 bytes), Name, DataLen (4 bytes), Data
function packPayload(type, name, dataBytes) {
  let nameBytes = enc.encode(name || '');
  if (nameBytes.length > 255) nameBytes = nameBytes.slice(0, 255);
  const total = 4 + 1 + 2 + nameBytes.length + 4 + dataBytes.length;
  const buf = new Uint8Array(total);
  const view = new DataView(buf.buffer);
  buf.set(enc.encode('STG2'), 0);
  buf[4] = type;
  view.setUint16(5, nameBytes.length);
  buf.set(nameBytes, 7);
  const dataOffset = 7 + nameBytes.length;
  view.setUint32(dataOffset, dataBytes.length);
  buf.set(dataBytes, dataOffset + 4);
  return buf;
}

function unpackPayload(buf) {
  if (buf.length < 11 || dec.decode(buf.slice(0, 4)) !== 'STG2') {
    throw new Error('Invalid payload header.');
  }
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const type = buf[4];
  const nameLen = view.getUint16(5);
  const dataOffset = 7 + nameLen;
  if (dataOffset + 4 > buf.length) throw new Error('Corrupted payload (bad filename length).');
  const name = dec.decode(buf.slice(7, dataOffset));
  const dataLen = view.getUint32(dataOffset);
  if (dataOffset + 4 + dataLen > buf.length) throw new Error('Corrupted payload (bad data length).');
  const data = buf.slice(dataOffset + 4, dataOffset + 4 + dataLen);
  return { type, name, data };
}

// ==================== UI NAVIGATION & DROPZONES ====================
document.querySelectorAll('.tab-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById(btn.dataset.tab).classList.add('active');
  });
});

document.querySelectorAll('.sub-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.sub-btn').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.sub-panel').forEach(p => p.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById(btn.dataset.sub).classList.add('active');
  });
});

function setupDropzone(zoneId, inputId, onFile) {
  const zone = document.getElementById(zoneId);
  const input = document.getElementById(inputId);
  zone.addEventListener('click', e => { if (e.target !== input) input.click(); });
  zone.addEventListener('dragover', e => { e.preventDefault(); zone.classList.add('dragover'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('dragover'));
  zone.addEventListener('drop', e => {
    e.preventDefault();
    zone.classList.remove('dragover');
    if (e.dataTransfer.files[0]) onFile(e.dataTransfer.files[0]);
  });
  input.addEventListener('change', () => {
    if (input.files[0]) onFile(input.files[0]);
    input.value = ''; // allow re-selecting the same file
  });
}

// Run an async action with the button disabled (PBKDF2 + shuffle can take seconds on big images)
async function withBusy(btnId, statusId, label, fn) {
  const btn = document.getElementById(btnId);
  btn.disabled = true;
  setStatus(statusId, label, true);
  try { await fn(); }
  catch (err) { setStatus(statusId, err.message || String(err), false); }
  finally { btn.disabled = false; }
}

function canvasToBlob(canvas, type = 'image/png') {
  return new Promise((resolve, reject) => {
    canvas.toBlob(b => b ? resolve(b) : reject(new Error('Could not export image (it may be too large for this browser).')), type);
  });
}

function loadImageFile(file) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    const url = URL.createObjectURL(file);
    img.onload = () => resolve({ img, url });
    img.onerror = () => { URL.revokeObjectURL(url); reject(new Error('Could not read this file as an image.')); };
    img.src = url;
  });
}

function setStatus(id, msg, ok = true) {
  const el = document.getElementById(id);
  el.textContent = msg;
  el.className = 'status ' + (ok ? 'ok' : 'err');
}

function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.style.display = 'none';
  document.body.appendChild(a); // required by Safari / older Firefox
  a.click();
  setTimeout(() => { a.remove(); URL.revokeObjectURL(url); }, 5000);
}

// ==================== TAB 1: IMAGE STEGANOGRAPHY (TEXT + FILE + PRNG) ====================
let coverImg = null;
let coverCapacityBytes = 0;
let secretAttachment = null;
let decImg = null;
let decResultUrl = null;

// Payload overhead on top of the raw secret: 4 (length prefix) + 44 (salt+iv+GCM tag) + 11 (STG2 header) = 59 bytes
const PAYLOAD_OVERHEAD = 59;

document.querySelectorAll('input[name="img-payload-type"]').forEach(r => {
  r.addEventListener('change', () => {
    const isFile = r.value === 'file';
    document.getElementById('img-secret-text-wrap').style.display = isFile ? 'none' : 'block';
    document.getElementById('img-secret-file-wrap').style.display = isFile ? 'block' : 'none';
    updateCapacityUI();
  });
});

setupDropzone('img-enc-drop', 'img-enc-file', async file => {
  try {
    const { img, url } = await loadImageFile(file);
    coverImg = img;
    // 3 RGB channels per pixel, 1 bit per channel
    coverCapacityBytes = Math.floor((img.width * img.height * 3) / 8);
    document.getElementById('img-enc-meta').textContent = `${file.name} (${img.width}×${img.height} px)`;
    document.getElementById('img-enc-preview').src = url;
    document.getElementById('img-enc-preview-wrap').style.display = 'block';
    updateCapacityUI();
  } catch (err) {
    setStatus('img-enc-status', err.message, false);
  }
});

setupDropzone('secret-file-drop', 'secret-file-input', async file => {
  const buf = new Uint8Array(await file.arrayBuffer());
  secretAttachment = { name: file.name, bytes: buf };
  document.getElementById('secret-file-meta').textContent = `Selected: ${file.name} (${buf.length.toLocaleString()} bytes)`;
  updateCapacityUI();
});

document.getElementById('img-secret-text').addEventListener('input', updateCapacityUI);

function updateCapacityUI() {
  if (!coverCapacityBytes) return;
  const isFile = document.querySelector('input[name="img-payload-type"]:checked').value === 'file';
  const used = isFile
    ? (secretAttachment ? secretAttachment.bytes.length + Math.min(enc.encode(secretAttachment.name).length, 255) + PAYLOAD_OVERHEAD : 0)
    : enc.encode(document.getElementById('img-secret-text').value).length + PAYLOAD_OVERHEAD;
  const pct = Math.min(100, (used / coverCapacityBytes) * 100);
  document.getElementById('img-cap-text').textContent = `${used.toLocaleString()} / ${coverCapacityBytes.toLocaleString()} bytes`;
  const bar = document.getElementById('img-cap-bar');
  bar.style.width = pct + '%';
  bar.style.background = used > coverCapacityBytes ? '#ff5c77' : '#00e5a8';
}

document.getElementById('btn-img-encode').addEventListener('click', () =>
  withBusy('btn-img-encode', 'img-enc-status', 'Encrypting and embedding…', async () => {
    if (!coverImg) throw new Error('Please upload a cover image first.');
    const password = document.getElementById('img-enc-pass').value;
    if (!password) throw new Error('Password is required.');
    const usePrng = document.getElementById('img-prng-toggle').checked;
    const isFile = document.querySelector('input[name="img-payload-type"]:checked').value === 'file';

    let rawPayload;
    if (isFile) {
      if (!secretAttachment) throw new Error('Please choose a secret file to hide.');
      rawPayload = packPayload(1, secretAttachment.name, secretAttachment.bytes);
    } else {
      const txt = document.getElementById('img-secret-text').value;
      if (!txt) throw new Error('Please enter a secret message.');
      rawPayload = packPayload(0, '', enc.encode(txt));
    }

    const encrypted = await encryptBytes(rawPayload, password);
    // Prefix 4-byte byteLength so decoder knows exact bit count
    const packet = new Uint8Array(4 + encrypted.length);
    new DataView(packet.buffer).setUint32(0, encrypted.length);
    packet.set(encrypted, 4);

    const totalBits = packet.length * 8;
    const totalSlots = coverImg.width * coverImg.height * 3;
    if (totalBits > totalSlots) {
      throw new Error(`Payload too large (${packet.length.toLocaleString()} bytes; this image holds ~${Math.floor(totalSlots / 8).toLocaleString()}). Use a higher-resolution cover image.`);
    }

    const canvas = document.getElementById('work-canvas');
    canvas.width = coverImg.width;
    canvas.height = coverImg.height;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });

    // FIX: canvas stores premultiplied alpha, so any pixel with alpha < 255 silently loses its LSBs.
    // Detect transparency, then flatten onto white so every pixel is fully opaque and bit-exact.
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(coverImg, 0, 0);
    const probe = ctx.getImageData(0, 0, canvas.width, canvas.height).data;
    let hadAlpha = false;
    for (let i = 3; i < probe.length; i += 4) { if (probe[i] !== 255) { hadAlpha = true; break; } }
    ctx.globalCompositeOperation = 'source-over';
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(coverImg, 0, 0);

    const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const pixels = imgData.data;

    const order = await createSeededOrder(totalSlots, password, usePrng);

    for (let bitIdx = 0; bitIdx < totalBits; bitIdx++) {
      const byteVal = packet[bitIdx >> 3];
      const bit = (byteVal >> (7 - (bitIdx & 7))) & 1;
      const slot = order[bitIdx];
      const pixelIdx = Math.floor(slot / 3) * 4 + (slot % 3);
      pixels[pixelIdx] = (pixels[pixelIdx] & 0xFE) | bit;
    }

    ctx.putImageData(imgData, 0, 0);
    const blob = await canvasToBlob(canvas, 'image/png');
    triggerDownload(blob, 'stegovault-protected.png');
    setStatus('img-enc-status',
      `Success! Embedded ${packet.length.toLocaleString()} encrypted bytes into lossless PNG.` +
      (hadAlpha ? ' Note: transparent areas were flattened onto white (transparency cannot hold hidden data).' : '') +
      ' Do NOT re-save, resize or compress the result (JPEG/WhatsApp/social media destroy the data).');
  })
);

setupDropzone('img-dec-drop', 'img-dec-file', async file => {
  try {
    const { img } = await loadImageFile(file);
    decImg = img;
    document.getElementById('img-dec-meta').textContent = `${file.name} (${img.width}×${img.height} px)`;
  } catch (err) {
    decImg = null;
    setStatus('img-dec-status', err.message, false);
  }
});

document.getElementById('btn-img-decode').addEventListener('click', () =>
  withBusy('btn-img-decode', 'img-dec-status', 'Extracting and decrypting…', async () => {
    // FIX: always clear previous result so a failed decode never leaves stale output on screen
    const resWrap = document.getElementById('img-dec-result-wrap');
    const outArea = document.getElementById('img-dec-output');
    const dlLink = document.getElementById('img-dec-file-dl');
    resWrap.style.display = 'none';
    outArea.value = '';
    dlLink.style.display = 'none';
    if (decResultUrl) { URL.revokeObjectURL(decResultUrl); decResultUrl = null; }

    if (!decImg) throw new Error('Please upload a stego PNG image.');
    const password = document.getElementById('img-dec-pass').value;
    if (!password) throw new Error('Password is required.');
    const usePrng = document.getElementById('img-dec-prng').checked;

    const canvas = document.getElementById('work-canvas');
    canvas.width = decImg.width;
    canvas.height = decImg.height;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(decImg, 0, 0);
    const pixels = ctx.getImageData(0, 0, canvas.width, canvas.height).data;

    const totalSlots = decImg.width * decImg.height * 3;
    if (totalSlots < 32 + 8 * 44) throw new Error('Image too small to contain a payload.');
    const order = await createSeededOrder(totalSlots, password, usePrng);

    function readBytes(startByte, count) {
      const out = new Uint8Array(count);
      for (let b = 0; b < count; b++) {
        let val = 0;
        for (let bit = 0; bit < 8; bit++) {
          const slot = order[(startByte + b) * 8 + bit];
          const pixelIdx = Math.floor(slot / 3) * 4 + (slot % 3);
          val = (val << 1) | (pixels[pixelIdx] & 1);
        }
        out[b] = val;
      }
      return out;
    }

    const lenBytes = readBytes(0, 4);
    const encLen = new DataView(lenBytes.buffer).getUint32(0);
    if (encLen < 44 + 11 || (encLen + 4) * 8 > totalSlots) {
      throw new Error('No valid StegoVault payload detected (or wrong password/PRNG setting).');
    }

    const encrypted = readBytes(4, encLen);
    const plainBytes = await decryptBytes(encrypted, password);
    const payload = unpackPayload(plainBytes);

    resWrap.style.display = 'block';
    if (payload.type === 1) {
      outArea.value = `[Hidden File Extracted]\nFilename: ${payload.name}\nSize: ${payload.data.length.toLocaleString()} bytes`;
      decResultUrl = URL.createObjectURL(new Blob([payload.data]));
      dlLink.href = decResultUrl;
      dlLink.download = (payload.name || 'extracted-secret.bin').replace(/[\\/:*?"<>|]/g, '_');
      dlLink.style.display = 'inline-block';
    } else {
      outArea.value = dec.decode(payload.data);
    }
    setStatus('img-dec-status', 'Payload decrypted successfully!');
  })
);

// ==================== TAB 2: AUDIO STEGANOGRAPHY (.WAV PCM) ====================
// FIX: proper RIFF parsing — validates the fmt chunk (PCM only), honours the RIFF rule that chunks
// are padded to an even size (LIST/INFO chunks previously broke parsing), and clamps a bogus/streamed
// data-chunk size to the real file length.
function parseWav(buffer) {
  if (buffer.byteLength < 44) throw new Error('Not a valid WAV file.');
  const view = new DataView(buffer);
  const tag = (o) => dec.decode(new Uint8Array(buffer, o, 4));
  if (tag(0) !== 'RIFF' || tag(8) !== 'WAVE') throw new Error('Not a valid WAV file.');

  let offset = 12;
  let fmt = null;
  while (offset + 8 <= buffer.byteLength) {
    const id = tag(offset);
    const size = view.getUint32(offset + 4, true);
    const body = offset + 8;
    if (id === 'fmt ' && body + 16 <= buffer.byteLength) {
      let format = view.getUint16(body, true);
      if (format === 0xFFFE && size >= 26) format = view.getUint16(body + 24, true); // WAVE_FORMAT_EXTENSIBLE sub-format
      fmt = { format, channels: view.getUint16(body + 2, true), bits: view.getUint16(body + 14, true) };
    } else if (id === 'data') {
      if (!fmt) throw new Error('WAV "fmt " chunk missing or after data.');
      if (fmt.format !== 1) throw new Error('Only uncompressed PCM WAV files are supported (this file is compressed or floating-point).');
      if (![8, 16, 24, 32].includes(fmt.bits)) throw new Error(`Unsupported WAV bit depth (${fmt.bits}-bit).`);
      const bytesPerSample = fmt.bits / 8;
      const avail = Math.min(size, buffer.byteLength - body); // data size may be 0 / 0xFFFFFFFF when streamed
      return { offset: body, size: avail, bytesPerSample, maxSamples: Math.floor(avail / bytesPerSample) };
    }
    offset = body + size + (size & 1); // chunks are word-aligned
  }
  throw new Error('WAV data chunk not found.');
}

document.getElementById('btn-wav-encode').addEventListener('click', () =>
  withBusy('btn-wav-encode', 'wav-enc-status', 'Encrypting and embedding…', async () => {
    const file = document.getElementById('wav-enc-file').files[0];
    if (!file) throw new Error('Please upload a .wav audio file.');
    const msg = document.getElementById('wav-secret-text').value;
    if (!msg) throw new Error('Enter a secret message.');
    const pass = document.getElementById('wav-enc-pass').value;

    const buf = await file.arrayBuffer();
    const { offset, bytesPerSample, maxSamples } = parseWav(buf);
    const encrypted = await encryptBytes(enc.encode(msg), pass);

    const packet = new Uint8Array(4 + encrypted.length);
    new DataView(packet.buffer).setUint32(0, encrypted.length);
    packet.set(encrypted, 4);

    if (packet.length * 8 > maxSamples) {
      throw new Error(`WAV file is too short: needs ${(packet.length * 8).toLocaleString()} samples, has ${maxSamples.toLocaleString()}.`);
    }

    // Little-endian PCM: the first byte of every sample holds its least significant bits
    const wavBytes = new Uint8Array(buf);
    for (let bitIdx = 0; bitIdx < packet.length * 8; bitIdx++) {
      const bit = (packet[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1;
      const idx = offset + bitIdx * bytesPerSample;
      wavBytes[idx] = (wavBytes[idx] & 0xFE) | bit;
    }

    triggerDownload(new Blob([wavBytes], { type: 'audio/wav' }), 'stego-audio.wav');
    setStatus('wav-enc-status', `Embedded ${packet.length} encrypted bytes into WAV audio! Keep it as .wav — MP3/AAC conversion destroys the data.`);
  })
);

document.getElementById('btn-wav-decode').addEventListener('click', () =>
  withBusy('btn-wav-decode', 'wav-dec-status', 'Extracting and decrypting…', async () => {
    document.getElementById('wav-dec-output').value = '';
    const file = document.getElementById('wav-dec-file').files[0];
    if (!file) throw new Error('Please upload a stego .wav file.');
    const pass = document.getElementById('wav-dec-pass').value;

    const buf = await file.arrayBuffer();
    const { offset, bytesPerSample, maxSamples } = parseWav(buf);
    const wavBytes = new Uint8Array(buf);
    if (maxSamples < 32 + 8 * 55) throw new Error('No hidden payload found in WAV.');

    function readWavBytes(startByte, count) {
      const out = new Uint8Array(count);
      for (let b = 0; b < count; b++) {
        let val = 0;
        for (let bit = 0; bit < 8; bit++) {
          const sampleIdx = (startByte + b) * 8 + bit;
          val = (val << 1) | (wavBytes[offset + sampleIdx * bytesPerSample] & 1);
        }
        out[b] = val;
      }
      return out;
    }

    const encLen = new DataView(readWavBytes(0, 4).buffer).getUint32(0);
    if (encLen < 44 || (encLen + 4) * 8 > maxSamples) throw new Error('No hidden payload found in WAV.');
    const plain = await decryptBytes(readWavBytes(4, encLen), pass);
    document.getElementById('wav-dec-output').value = dec.decode(plain);
    setStatus('wav-dec-status', 'Audio message decrypted!');
  })
);

// ==================== TAB 3: ZERO-WIDTH UNICODE TEXT STEGANOGRAPHY ====================
const ZW_ZERO = '\u200B'; // Zero-width space
const ZW_ONE  = '\u200C'; // Zero-width non-joiner
const ZW_MARK = '\u200D'; // Zero-width joiner delimiter

// FIX: split the cover on a *grapheme* boundary. The old cover.slice(0, 1) cut surrogate pairs
// (emoji / non-BMP characters) in half and corrupted the visible cover text.
function splitFirstGrapheme(text) {
  if (typeof Intl !== 'undefined' && Intl.Segmenter) {
    const it = new Intl.Segmenter(undefined, { granularity: 'grapheme' }).segment(text)[Symbol.iterator]();
    const first = it.next();
    if (!first.done) return [first.value.segment, text.slice(first.value.segment.length)];
  }
  const chars = Array.from(text);
  return [chars[0] || '', chars.slice(1).join('')];
}

document.getElementById('btn-zw-encode').addEventListener('click', () =>
  withBusy('btn-zw-encode', 'zw-enc-status', 'Encrypting…', async () => {
    const cover = document.getElementById('zw-cover-text').value || 'Hello there!';
    const secret = document.getElementById('zw-secret-text').value;
    if (!secret) throw new Error('Enter a secret message.');
    const pass = document.getElementById('zw-enc-pass').value;

    const encrypted = await encryptBytes(enc.encode(secret), pass);
    let hiddenBits = ZW_MARK;
    for (const byte of encrypted) {
      for (let b = 7; b >= 0; b--) {
        hiddenBits += ((byte >> b) & 1) ? ZW_ONE : ZW_ZERO;
      }
    }
    hiddenBits += ZW_MARK;

    // Insert invisible payload right after the first visible character (grapheme) of the cover text
    const [first, rest] = splitFirstGrapheme(cover);
    document.getElementById('zw-output-text').value = first + hiddenBits + rest;
    setStatus('zw-enc-status', `Done — ${encrypted.length * 8} invisible characters added. Note: some apps (e.g. certain chat/social platforms) strip zero-width characters.`);
  })
);

document.getElementById('btn-zw-copy').addEventListener('click', async () => {
  const txt = document.getElementById('zw-output-text').value;
  if (!txt) { setStatus('zw-enc-status', 'Nothing to copy yet — generate cloaked text first.', false); return; }
  try {
    await navigator.clipboard.writeText(txt);
    setStatus('zw-enc-status', 'Copied to clipboard.');
  } catch {
    const ta = document.getElementById('zw-output-text');
    ta.focus(); ta.select();
    setStatus('zw-enc-status', 'Clipboard blocked by the browser — text selected, press Ctrl/Cmd+C.', false);
  }
});

document.getElementById('btn-zw-decode').addEventListener('click', () =>
  withBusy('btn-zw-decode', 'zw-status', 'Decrypting…', async () => {
    document.getElementById('zw-dec-output').value = '';
    const input = document.getElementById('zw-dec-input').value;
    const pass = document.getElementById('zw-dec-pass').value;

    // FIX: match a delimiter-framed run made ONLY of zero/one characters. The old indexOf/lastIndexOf
    // approach broke whenever the cover text itself contained U+200D (every emoji ZWJ sequence does).
    const re = /\u200D([\u200B\u200C]{8,})\u200D/g;
    let best = null, m;
    while ((m = re.exec(input)) !== null) {
      if (!best || m[1].length > best.length) best = m[1];
      re.lastIndex = m.index + 1; // allow overlapping candidates
    }
    if (!best) throw new Error('No zero-width hidden payload found in text.');
    if (best.length % 8 !== 0) throw new Error('Corrupted zero-width stream (some invisible characters were stripped).');

    const bytes = new Uint8Array(best.length / 8);
    for (let i = 0; i < bytes.length; i++) {
      let val = 0;
      for (let b = 0; b < 8; b++) val = (val << 1) | (best[i * 8 + b] === ZW_ONE ? 1 : 0);
      bytes[i] = val;
    }

    const plain = await decryptBytes(bytes, pass);
    document.getElementById('zw-dec-output').value = dec.decode(plain);
    setStatus('zw-status', 'Zero-width secret revealed!');
  })
);

// ==================== TAB 4: STEGANALYSIS & EXIF METADATA SCRUBBER ====================
let forensicImg = null;
let forensicRawBytes = null;

setupDropzone('for-drop', 'for-file', async file => {
  try {
    forensicRawBytes = new Uint8Array(await file.arrayBuffer());
    const { img } = await loadImageFile(file);
    forensicImg = img;
    document.getElementById('for-meta').textContent = `${file.name} • ${(file.size / 1024).toFixed(1)} KB • ${img.width}×${img.height} px`;
    document.getElementById('for-results').style.display = 'block';
    renderLsbPlane('all');
    runChiSquareAnalysis();
    inspectMetadata(file, forensicRawBytes);
  } catch (err) {
    document.getElementById('for-meta').textContent = err.message;
  }
});

document.querySelectorAll('[data-plane]').forEach(btn => {
  btn.addEventListener('click', () => {
    if (forensicImg) renderLsbPlane(btn.dataset.plane);
  });
});

function renderLsbPlane(mode) {
  const canvas = document.getElementById('lsb-canvas');
  canvas.width = forensicImg.width;
  canvas.height = forensicImg.height;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  ctx.drawImage(forensicImg, 0, 0);
  const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
  const d = imgData.data;

  for (let i = 0; i < d.length; i += 4) {
    const r = (d[i] & 1) * 255;
    const g = (d[i + 1] & 1) * 255;
    const b = (d[i + 2] & 1) * 255;
    if (mode === 'r') { d[i] = r; d[i + 1] = 0; d[i + 2] = 0; }
    else if (mode === 'g') { d[i] = 0; d[i + 1] = g; d[i + 2] = 0; }
    else if (mode === 'b') { d[i] = 0; d[i + 1] = 0; d[i + 2] = b; }
    else { d[i] = r; d[i + 1] = g; d[i + 2] = b; }
    d[i + 3] = 255;
  }
  ctx.putImageData(imgData, 0, 0);
}

// Westfeld–Pfitzmann pairs-of-values test. For each pair (2k, 2k+1): expected = (even+odd)/2.
// ratio = chi² / degrees-of-freedom. ≈1.0 when the pairs are equalised (LSB-embedded data), and
// clearly >1 for most natural, un-embedded images.
// FIX: the old code (a) only looked at the top 25 % of the image, (b) used a fixed "< 1.35 = HIGH
// SUSPICION" threshold that ordinary noisy photos (ratio ≈ 0.8–1.2) fall under, producing false
// alarms, and (c) never mentioned that PRNG-scattered, low-fill data is largely invisible to this test.
function pairRatio(hist) {
  let chi = 0, pairs = 0;
  for (let k = 0; k < 128; k++) {
    const e = hist[2 * k], o = hist[2 * k + 1];
    const exp = (e + o) / 2;
    if (exp >= 5) { chi += ((e - exp) ** 2) / exp; pairs++; }
  }
  return pairs >= 20 ? chi / (pairs - 1) : null;
}

function runChiSquareAnalysis() {
  const canvas = document.getElementById('work-canvas');
  canvas.width = forensicImg.width;
  canvas.height = forensicImg.height;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  ctx.drawImage(forensicImg, 0, 0);
  const d = ctx.getImageData(0, 0, canvas.width, canvas.height).data;

  const nPix = canvas.width * canvas.height;
  const fractions = [0.10, 0.25, 0.50, 1.0];
  const cutoffs = fractions.map(f => Math.max(1, Math.floor(nPix * f)));
  const hist = new Uint32Array(256);
  let ones = 0, total = 0, w = 0;
  const rows = [];

  for (let p = 0; p < nPix; p++) {
    const idx = p * 4;
    for (let c = 0; c < 3; c++) {
      const v = d[idx + c];
      hist[v]++;
      ones += v & 1;
      total++;
    }
    if (p + 1 === cutoffs[w]) {
      const ratio = (total >= 30000) ? pairRatio(hist) : null; // too few samples = meaningless
      rows.push({ label: `First ${Math.round(fractions[w] * 100)}% of pixels`, ratio });
      w++;
    }
  }

  const lsbRatio = (ones / total) * 100;
  const valid = rows.filter(r => r.ratio !== null);
  let verdict;
  if (!valid.length) {
    verdict = 'INCONCLUSIVE — image too small / too few distinct values for a reliable statistical test.';
  } else {
    const minRatio = Math.min(...valid.map(r => r.ratio));
    if (minRatio < 0.65) {
      verdict = 'HIGH SUSPICION — LSB pairs are unusually equalised (consistent with LSB embedding of encrypted data).';
    } else if (minRatio < 0.80) {
      verdict = 'MODERATE — slightly equalised LSB pairs; could be embedded data or just a noisy / heavily processed image.';
    } else {
      verdict = 'LOW RISK — no strong pair-of-values equalisation found.';
    }
    verdict += '\nCaveat: this is a heuristic. Small payloads spread by PRNG scattering across a large image are statistically very hard to detect.';
  }

  const lines = rows.map(r =>
    `${r.label.padEnd(24)} χ²/df = ${r.ratio === null ? 'n/a (too few samples)' : r.ratio.toFixed(3)}`);
  document.getElementById('stats-report').textContent =
    `LSB 1-Bit Ratio (whole image): ${lsbRatio.toFixed(2)}% (random/encrypted data ≈ 50.00%)\n` +
    `Pairs-of-values test (≈1.0 equalised, ≫1 natural):\n${lines.join('\n')}\n` +
    `Verdict: ${verdict}`;
}

// ---------- Real metadata parsing (replaces header string-grepping) ----------
// The old inspector decoded the first 64 KB as text and searched for substrings such as "GPS" or "tEXt",
// which produced false positives on random bytes and missed anything after 64 KB (e.g. PNG text chunks).
function parseTiffMetadata(bytes, base, out) {
  try {
    const v = new DataView(bytes.buffer, bytes.byteOffset + base, bytes.length - base);
    const bom = String.fromCharCode(v.getUint8(0), v.getUint8(1));
    const le = bom === 'II';
    if (!le && bom !== 'MM') return;
    const u16 = o => v.getUint16(o, le), u32 = o => v.getUint32(o, le);
    const typeSize = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8 };

    const readIfd = off => {
      const map = {};
      const n = u16(off);
      for (let i = 0; i < n && i < 512; i++) {
        const e = off + 2 + i * 12;
        const tag = u16(e), type = u16(e + 2), count = u32(e + 4);
        const size = (typeSize[type] || 1) * count;
        map[tag] = { type, count, pos: size <= 4 ? e + 8 : u32(e + 8) };
      }
      return map;
    };
    const ascii = en => {
      let s = '';
      for (let i = 0; i < en.count && i < 200; i++) {
        const c = v.getUint8(en.pos + i);
        if (c === 0) break;
        s += String.fromCharCode(c);
      }
      return s.trim();
    };
    const rationals = en => Array.from({ length: Math.min(en.count, 3) }, (_, i) =>
      u32(en.pos + i * 8) / (u32(en.pos + i * 8 + 4) || 1));
    const dms = r => r[0] + (r[1] || 0) / 60 + (r[2] || 0) / 3600;

    const ifd0 = readIfd(u32(4));
    const names = { 0x010F: 'Camera Make', 0x0110: 'Camera Model', 0x0131: 'Software', 0x0132: 'Modified', 0x013B: 'Artist', 0x8298: 'Copyright' };
    for (const [tag, label] of Object.entries(names)) {
      if (ifd0[tag]) { const s = ascii(ifd0[tag]); if (s) out.push(`⚠️ ${label}: ${s}`); }
    }
    if (ifd0[0x8769]) {
      const ex = readIfd(u32(ifd0[0x8769].pos));
      if (ex[0x9003]) out.push(`⚠️ Date Taken: ${ascii(ex[0x9003])}`);
      if (ex[0xA434]) out.push(`⚠️ Lens: ${ascii(ex[0xA434])}`);
      if (ex[0xA431]) out.push(`⚠️ Body Serial Number: ${ascii(ex[0xA431])}`);
    }
    if (ifd0[0x8825]) {
      const gps = readIfd(u32(ifd0[0x8825].pos));
      if (gps[2] && gps[4]) {
        let lat = dms(rationals(gps[2])), lon = dms(rationals(gps[4]));
        if (gps[1] && ascii(gps[1]) === 'S') lat = -lat;
        if (gps[3] && ascii(gps[3]) === 'W') lon = -lon;
        out.push(`🚨 GPS LOCATION: ${lat.toFixed(5)}, ${lon.toFixed(5)}`);
      } else {
        out.push('🚨 GPS IFD present (location tags found)');
      }
    }
  } catch { out.push('⚠️ EXIF block present but could not be fully parsed'); }
}

function parseImageMetadata(b) {
  const out = [];
  const u16be = o => (b[o] << 8) | b[o + 1];
  const u32be = o => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
  const str = (o, n) => String.fromCharCode(...b.slice(o, o + n));
  let format = 'Unknown';

  if (b.length > 8 && b[0] === 0x89 && str(1, 3) === 'PNG') {
    format = 'PNG';
    let pos = 8, end = -1;
    while (pos + 12 <= b.length) {
      const len = u32be(pos), type = str(pos + 4, 4), data = pos + 8;
      if (type === 'tEXt' || type === 'iTXt' || type === 'zTXt') {
        let k = data; while (k < data + len && b[k] !== 0) k++;
        const keyword = str(data, k - data);
        const val = type === 'tEXt' ? str(k + 1, Math.min(60, data + len - k - 1)).replace(/[^\x20-\x7E]/g, '') : '';
        out.push(`ℹ️ PNG ${type} chunk: ${keyword}${val ? ' = ' + val : ''}`);
      } else if (type === 'eXIf') {
        parseTiffMetadata(b, data, out);
      } else if (type === 'iCCP') {
        out.push('ℹ️ Embedded ICC colour profile');
      } else if (type === 'tIME') {
        out.push('ℹ️ Last-modification timestamp chunk (tIME)');
      } else if (type === 'IEND') { end = data + 4; break; }
      pos = data + len + 4;
    }
    if (end > 0 && b.length - end > 0) out.push(`🚨 ${b.length - end} bytes of trailing data after the PNG end marker (possible appended hidden data)`);
  } else if (b.length > 4 && b[0] === 0xFF && b[1] === 0xD8) {
    format = 'JPEG';
    let pos = 2;
    while (pos + 4 <= b.length && b[pos] === 0xFF) {
      const marker = b[pos + 1];
      if (marker === 0xFF) { pos++; continue; }
      if (marker === 0xDA || marker === 0xD9) break;
      if ((marker >= 0xD0 && marker <= 0xD7) || marker === 0x01) { pos += 2; continue; }
      const len = u16be(pos + 2), seg = pos + 4;
      if (marker === 0xE1 && str(seg, 6) === 'Exif\0\0') parseTiffMetadata(b, seg + 6, out);
      else if (marker === 0xE1 && str(seg, 28).startsWith('http://ns.adobe.com/xap')) out.push('⚠️ Adobe XMP metadata (editing history / tool info)');
      else if (marker === 0xED && str(seg, 13) === 'Photoshop 3.0') out.push('⚠️ Photoshop / IPTC metadata (captions, author, keywords)');
      else if (marker === 0xE2 && str(seg, 11) === 'ICC_PROFILE') out.push('ℹ️ Embedded ICC colour profile');
      else if (marker === 0xFE) out.push(`ℹ️ JPEG comment: ${str(seg, Math.min(60, len - 2)).replace(/[^\x20-\x7E]/g, '')}`);
      pos += 2 + len;
    }
    let eoi = -1;
    for (let i = b.length - 2; i > 0; i--) { if (b[i] === 0xFF && b[i + 1] === 0xD9) { eoi = i + 2; break; } }
    if (eoi > 0 && b.length - eoi > 0) out.push(`🚨 ${b.length - eoi} bytes of trailing data after the JPEG end marker (possible appended hidden data)`);
  } else if (b.length > 12 && str(0, 4) === 'RIFF' && str(8, 4) === 'WEBP') {
    format = 'WebP';
    let pos = 12;
    while (pos + 8 <= b.length) {
      const type = str(pos, 4);
      const len = (b[pos + 4] | (b[pos + 5] << 8) | (b[pos + 6] << 16) | (b[pos + 7] << 24)) >>> 0;
      if (type === 'EXIF') parseTiffMetadata(b, pos + 8 + (str(pos + 8, 6) === 'Exif\0\0' ? 6 : 0), out);
      else if (type === 'XMP ') out.push('⚠️ XMP metadata chunk');
      else if (type === 'ICCP') out.push('ℹ️ Embedded ICC colour profile');
      pos += 8 + len + (len & 1);
    }
  }
  return { format, findings: out };
}

function inspectMetadata(file, bytes) {
  const { format, findings } = parseImageMetadata(bytes);
  const lines = [
    `File Name: ${file.name}`,
    `Detected Format: ${format}${file.type ? ` (${file.type})` : ''}`,
    `Byte Size: ${bytes.length.toLocaleString()} bytes`,
    ''
  ];
  if (findings.length) lines.push(...findings);
  else lines.push('✅ No EXIF / GPS / XMP / text metadata found.');
  document.getElementById('exif-report').textContent = lines.join('\n');
}

document.getElementById('btn-scrub-exif').addEventListener('click', async () => {
  if (!forensicImg) return;
  try {
    // Re-drawing onto a fresh HTML5 Canvas strips all EXIF, GPS, XMP, and comment chunks
    const canvas = document.getElementById('work-canvas');
    canvas.width = forensicImg.width;
    canvas.height = forensicImg.height;
    const ctx = canvas.getContext('2d');
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(forensicImg, 0, 0);
    triggerDownload(await canvasToBlob(canvas, 'image/png'), 'scrubbed-clean.png');
  } catch (err) {
    document.getElementById('exif-report').textContent += `\n\n${err.message}`;
  }
});
