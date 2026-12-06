// ui.js — small DOM helpers shared by the messenger (app.js, panels.js) and the Eve console (eve.js).
// Everything user-controlled goes through textContent; no innerHTML with data.

import { schemeById } from './crypto/protocol.js';

export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k === 'on') for (const [ev, fn] of Object.entries(v)) node.addEventListener(ev, fn);
    else if (k === 'dataset') Object.assign(node.dataset, v);
    else if (k in node && typeof v !== 'string') node[k] = v;
    else node.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

export const clear = (node) => { while (node.firstChild) node.removeChild(node.firstChild); return node; };

// ---------------------------------------------------------------- avatars

const HUES = [168, 200, 222, 255, 285, 320, 350, 20, 38, 95, 140];
export function hueOf(key) {
  let h = 0;
  for (const ch of String(key)) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return HUES[h % HUES.length];
}

export function initials(name) {
  const parts = String(name || '?').trim().split(/\s+/).filter(Boolean);
  const letters = parts.length > 1 ? parts[0][0] + parts[parts.length - 1][0] : (parts[0] || '?').slice(0, 2);
  return [...letters].slice(0, 2).join('').toUpperCase();
}

// size: '' (40px) | 'sm' | 'lg' | 'xl'; group avatars get a different shape.
export function avatar(name, key, { size = '', group = false, online = false } = {}) {
  const node = el('span', { class: `avatar ${size}${group ? ' group' : ''}`, 'aria-hidden': 'true' }, initials(name));
  node.style.setProperty('--hue', hueOf(key || name));
  if (online) node.append(el('i', { class: 'presence-dot' }));
  return node;
}

// ---------------------------------------------------------------- time and size

const sameDay = (a, b) => a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();

export const fmtClock = (ts) => new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

export function fmtDay(ts) {
  const d = new Date(ts);
  const today = new Date();
  const y = new Date(); y.setDate(y.getDate() - 1);
  if (sameDay(d, today)) return 'Today';
  if (sameDay(d, y)) return 'Yesterday';
  const opts = { weekday: 'long', day: 'numeric', month: 'long' };
  if (d.getFullYear() !== today.getFullYear()) opts.year = 'numeric';
  return d.toLocaleDateString([], opts);
}

export function fmtListTime(ts) {
  const d = new Date(ts);
  const today = new Date();
  if (sameDay(d, today)) return fmtClock(ts);
  const y = new Date(); y.setDate(y.getDate() - 1);
  if (sameDay(d, y)) return 'Yesterday';
  if (today - d < 6 * 864e5) return d.toLocaleDateString([], { weekday: 'short' });
  return d.toLocaleDateString([], { day: 'numeric', month: 'short', year: d.getFullYear() === today.getFullYear() ? undefined : '2-digit' });
}

export function fmtLastSeen(ts) {
  if (!ts) return 'offline';
  const day = fmtDay(ts);
  return `last seen ${day === 'Today' || day === 'Yesterday' ? day.toLowerCase() : 'on ' + new Date(ts).toLocaleDateString([], { day: 'numeric', month: 'short' })} at ${fmtClock(ts)}`;
}

export function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

// ---------------------------------------------------------------- text

const URL_RE = /\bhttps?:\/\/[^\s<>"']+[^\s<>"'.,;:!?)\]]/g;
export function linkify(text) {
  const out = [];
  let last = 0;
  for (const m of text.matchAll(URL_RE)) {
    if (m.index > last) out.push(text.slice(last, m.index));
    out.push(el('a', { href: m[0], target: '_blank', rel: 'noopener noreferrer' }, m[0]));
    last = m.index + m[0].length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

// 1–3 emoji and nothing else → shown large, like most messengers do.
const EMOJI_ONLY = /^(?:\p{Extended_Pictographic}(?:️|‍\p{Extended_Pictographic}|\p{Emoji_Modifier})*\s*){1,3}$/u;
export const isJumbo = (text) => text.length <= 24 && EMOJI_ONLY.test(text.trim());

export function schemeChip(schemeId, { short = false } = {}) {
  const s = schemeById(schemeId);
  if (!s) return el('span', { class: 'chip' }, schemeId);
  return el('span', { class: `chip ${s.strength}`, title: s.long }, short ? { strong: 'strong', weak: 'weak', classical: 'classical' }[s.strength] : s.label);
}

// ---------------------------------------------------------------- math traces (message info, Eve)

const LIMIT = 140;

// Long numbers are shown head…tail with a toggle; the full value is always one click away.
export function valueNode(value, type = 'mono') {
  const s = String(value);
  if (type === 'text') return el('div', { class: 'val text' }, s);
  if (s.length <= LIMIT) return el('div', { class: 'val mono' }, s);
  const digits = /^\d+$/.test(s) ? `${s.length} digits` : `${s.length} chars`;
  const short = `${s.slice(0, 64)} … ${s.slice(-40)}`;
  const body = el('span', {}, short);
  let open = false;
  const btn = el('button', { class: 'link', type: 'button', text: `show all (${digits})` });
  btn.addEventListener('click', () => {
    open = !open;
    body.textContent = open ? s : short;
    btn.textContent = open ? 'collapse' : `show all (${digits})`;
  });
  return el('div', { class: 'val mono' }, body, ' ', btn);
}

export function renderSections(sections) {
  return sections.map((sec) =>
    el('section', { class: 'trace' },
      el('h4', {}, sec.title),
      el('dl', {}, sec.rows.map(([label, value, type]) => [el('dt', {}, label), el('dd', {}, valueNode(value, type))])),
    ),
  );
}

// AES round viewer: pick a round, see the 4×4 State after each step (column-major, like FIPS-197).
export function renderRounds(rounds) {
  const byRound = new Map();
  for (const s of rounds.steps) {
    if (!byRound.has(s.round)) byRound.set(s.round, []);
    byRound.get(s.round).push(s);
  }
  const order = [...byRound.keys()];
  const view = el('div', { class: 'rounds-view' });
  const picker = el('div', { class: 'round-picker', role: 'tablist' });
  const grid = (hex) => {
    const g = el('div', { class: 'state-grid' });
    for (let r = 0; r < 4; r++) for (let c = 0; c < 4; c++) g.append(el('span', {}, hex.substr(2 * (r + 4 * c), 2)));
    return g;
  };
  const show = (round) => {
    for (const b of picker.children) b.classList.toggle('active', Number(b.dataset.round) === round);
    clear(view).append(
      el('div', { class: 'round-key' }, el('span', { class: 'muted' }, `Round key ${round}: `), el('code', {}, rounds.roundKeys[round])),
      el('div', { class: 'steps' }, byRound.get(round).map((s) => el('figure', {}, grid(s.state), el('figcaption', {}, s.step)))),
    );
  };
  for (const r of order) picker.append(el('button', { type: 'button', class: 'round-btn', dataset: { round: r }, on: { click: () => show(r) } }, `R${r}`));
  show(order[0]);
  return el('div', { class: 'rounds' },
    el('p', { class: 'muted small' }, rounds.title + '. Each grid is the 4×4 State, read column by column.'),
    picker, view);
}

// Envelope JSON with long strings shortened (full copy available).
export function renderWire(obj, note = 'Exactly what the server stores and relays') {
  const shorten = (v) => {
    if (typeof v === 'string' && v.length > 96) return `${v.slice(0, 48)}…${v.slice(-24)} (${v.length} chars)`;
    if (Array.isArray(v)) return v.length > 6 ? [...v.slice(0, 4).map(shorten), `… ${v.length - 4} more`] : v.map(shorten);
    if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, shorten(x)]));
    return v;
  };
  const full = JSON.stringify(obj, null, 2);
  const copy = el('button', { type: 'button', class: 'link', text: 'copy full JSON' });
  copy.addEventListener('click', async () => {
    copy.textContent = (await copyText(full)) ? 'copied' : 'copy failed';
  });
  return el('div', { class: 'wire' },
    el('p', { class: 'muted small' }, `${note} (${full.length} bytes). `, copy),
    el('pre', {}, JSON.stringify(shorten(obj), null, 2)));
}

// ---------------------------------------------------------------- clipboard

// navigator.clipboard exists only on https:// and localhost pages. When the messenger is opened from
// another device over plain http://, fall back to the older selection-based copy.
export async function copyText(text) {
  if (window.isSecureContext && navigator.clipboard) {
    try { await navigator.clipboard.writeText(text); return true; } catch { /* fall through */ }
  }
  const area = el('textarea', { readonly: true, 'aria-hidden': 'true' });
  area.value = text;
  area.style.position = 'fixed';
  area.style.opacity = '0';
  document.body.append(area);
  area.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch { ok = false; }
  area.remove();
  return ok;
}

// ---------------------------------------------------------------- toasts

let toastHost;
export function toast(message, kind = 'info') {
  if (!toastHost) { toastHost = el('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' }); document.body.append(toastHost); }
  const t = el('div', { class: `toast ${kind}` }, message);
  toastHost.append(t);
  setTimeout(() => t.classList.add('out'), 4200);
  setTimeout(() => t.remove(), 4700);
}
