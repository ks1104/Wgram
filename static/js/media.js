// media.js — photos and files: resize before encrypting, a tiny blurred preview that travels inside
// the encrypted message, and a cache of decrypted attachments (as blob: URLs).

import * as P from './crypto/protocol.js';
import * as Net from './net.js';

export const MAX_FILE = 10 * 1024 * 1024;
const MAX_DIM = 1600;

function loadImage(file) {
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => { URL.revokeObjectURL(url); resolve(img); };
    img.onerror = () => { URL.revokeObjectURL(url); reject(new Error('could not read that image')); };
    img.src = url;
  });
}

const toBlob = (canvas, type, q) => new Promise((r) => canvas.toBlob(r, type, q));

// Returns { bytes, mime, w, h, thumb } — thumb is a ~1 KB data: URL shown blurred until the real photo is decrypted.
export async function prepareImage(file) {
  const img = await loadImage(file);
  const scale = Math.min(1, MAX_DIM / Math.max(img.naturalWidth, img.naturalHeight));
  const w = Math.max(1, Math.round(img.naturalWidth * scale));
  const h = Math.max(1, Math.round(img.naturalHeight * scale));
  let bytes;
  let mime;
  if (scale === 1 && (file.type === 'image/gif' || file.size < 400 * 1024)) {
    bytes = new Uint8Array(await file.arrayBuffer()); // small enough: keep the original (and GIF animation)
    mime = file.type || 'image/jpeg';
  } else {
    const c = document.createElement('canvas');
    c.width = w; c.height = h;
    const ctx = c.getContext('2d');
    ctx.fillStyle = '#fff';
    ctx.fillRect(0, 0, w, h);
    ctx.drawImage(img, 0, 0, w, h);
    const blob = await toBlob(c, 'image/jpeg', 0.85);
    bytes = new Uint8Array(await blob.arrayBuffer());
    mime = 'image/jpeg';
  }
  const t = document.createElement('canvas');
  const ts = 24 / Math.max(w, h);
  t.width = Math.max(1, Math.round(w * ts)); t.height = Math.max(1, Math.round(h * ts));
  const tctx = t.getContext('2d');
  tctx.fillStyle = '#fff';
  tctx.fillRect(0, 0, t.width, t.height);
  tctx.drawImage(img, 0, 0, t.width, t.height);
  return { bytes, mime, w, h, thumb: t.toDataURL('image/jpeg', 0.5) };
}

// att id → Promise<blob URL>. Download ciphertext, check its tag, decrypt, keep the result for this session.
const cache = new Map();
const done = new Map(); // att id → blob URL, once available (lets re-renders show the photo without a flicker)
export const resolved = (att) => done.get(att) || null;
export function remember(att, url) {
  done.set(att, url);
  cache.set(att, Promise.resolve(url));
}
export function attachmentUrl(body, path = `/api/attachments/${body.att}`) {
  if (!cache.has(body.att)) {
    cache.set(body.att, (async () => {
      const ct = await Net.getBytes(path);
      const bytes = P.openFile(ct, body);
      const url = URL.createObjectURL(new Blob([bytes], { type: body.mime || 'application/octet-stream' }));
      done.set(body.att, url);
      return url;
    })().catch((err) => { cache.delete(body.att); throw err; }));
  }
  return cache.get(body.att);
}

export async function saveAttachment(body, path) {
  const url = await attachmentUrl(body, path);
  const a = document.createElement('a');
  a.href = url;
  a.download = body.name || `photo-${body.att.slice(0, 6)}.${(body.mime || 'image/jpeg').split('/')[1] || 'bin'}`;
  document.body.append(a);
  a.click();
  a.remove();
}

export const EMOJI = ('😀 😃 😄 😁 😆 😅 😂 🤣 😊 🙂 😉 😍 🥰 😘 😋 😜 🤪 🤓 😎 🥳 🤔 🤨 😐 😴 😮 😲 🥺 😢 😭 😤 😡 🤯 😳 🫡 🤝 👍 👎 👏 🙌 🙏 💪 👋 ✌️ 🤞 👀 ' +
  '❤️ 🧡 💛 💚 💙 💜 🖤 💔 💯 🔥 ✨ 🎉 🎂 🎁 ☕ 🍕 📚 ✏️ 🧮 📐 ∑ ∞ √ π ∮ 🔐 🔑 🛡️ 🧠 💡 ✅ ❌ ⚠️ ⏰ 📅 🚀 🌙 ☀️').split(' ');
