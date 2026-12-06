// store.js — client state shared by app.js (chat list, conversation, composer) and panels.js
// (drawers, sidebar pages), plus decryption, which runs in a queue so the page stays responsive.

import * as Suite from './crypto/suite.js';
import * as P from './crypto/protocol.js';

export const state = {
  token: null,
  identity: null, // private keys, decrypted from the vault at sign-in; never sent anywhere
  me: null, // my public profile, as the server lists it
  users: new Map(), // username → user
  chats: new Map(), // chat id → chat (members, scheme, last message, unread count)
  msgs: new Map(), // chat id → { list, more, loaded, loading }
  polls: new Map(), // message id → poll state
  dec: new Map(), // message id → { status: 'pending' | 'ok' | 'error', body, error }
  sealTraces: new Map(), // message id → how I encrypted it (this session only)
  pending: new Map(), // cid → message still being encrypted / uploaded / sent
  typing: new Map(), // chat id → Map(username → expiry time)
  openId: null,
  drawer: null, // { kind: 'chat' | 'contact' | 'message' | 'add-members', ... }
  side: 'chats', // 'chats' | 'new-chat' | 'new-group' | 'settings'
  replyTo: null,
  search: '',
  connected: false,
  eveEnabled: false,
};

// Late-bound callbacks so modules can call each other without circular imports at load time.
export const hooks = {};

// ---------------------------------------------------------------- people and chats

export const isMe = (name) => name === state.me?.username;

export function user(name) {
  return state.users.get(name) || { username: name, display_name: name, about: '', online: false };
}

export const nameOf = (name, you = 'You') => (isMe(name) ? you : user(name).display_name);

export function otherOf(chat) {
  return chat.members.find((m) => !isMe(m.username))?.username || state.me.username;
}

export function chatTitle(chat) {
  return chat.kind === 'group' ? chat.title : user(otherOf(chat)).display_name;
}

export const chatKey = (chat) => (chat.kind === 'group' ? `group:${chat.id}` : otherOf(chat));

export const myMember = (chat) => chat.members.find((m) => isMe(m.username));

export function peer(name) {
  if (isMe(name)) return state.peerMe;
  const u = state.users.get(name);
  if (!u) throw new Error(`no public keys for ${name}`);
  return P.peerOf(u);
}

export const schemeOf = (chat) => P.schemeById(chat.scheme) || P.schemeById(P.DEFAULT_SCHEME);

// Ticks for my own messages: everyone else who was in the chat when it was sent has read / received it.
export function statusOf(chat, m) {
  if (m.pending) return m.failed ? 'failed' : 'pending';
  const others = chat.members.filter((x) => !isMe(x.username) && x.joined_after < m.id);
  if (!others.length) return 'sent';
  if (others.every((x) => x.read >= m.id)) return 'read';
  if (others.every((x) => x.delivered >= m.id)) return 'delivered';
  return 'sent';
}

export function describeSystem(s) {
  const who = (n) => nameOf(n);
  const list = (ns) => ns.map((n) => nameOf(n, 'you')).join(', ');
  switch (s.type) {
    case 'created': return `${who(s.actor)} created the group “${s.title}”`;
    case 'added': return `${who(s.actor)} added ${list(s.targets)}`;
    case 'removed': return `${who(s.actor)} removed ${nameOf(s.target, 'you')}`;
    case 'left': return `${who(s.actor)} left`;
    case 'title': return `${who(s.actor)} changed the group name to “${s.title}”`;
    case 'scheme': {
      const sc = P.schemeById(s.scheme);
      return `${who(s.actor)} switched encryption to ${sc ? sc.label : s.scheme}`;
    }
    default: return 'Group updated';
  }
}

// One-line summary of a message, for the chat list, reply quotes and notifications.
export function summary(m) {
  if (!m) return '';
  if (m.kind === 'system') return describeSystem(m.system);
  if (m.deleted) return isMe(m.sender) ? 'You deleted this message' : 'This message was deleted';
  const d = m.pending ? { status: 'ok', body: m.body } : state.dec.get(m.id);
  if (!d || d.status === 'pending') return 'Decrypting…';
  if (d.status === 'error') return d.error === 'nokey' ? 'Not encrypted for you' : 'Could not decrypt this message';
  return bodySummary(d.body);
}

export function bodySummary(b) {
  switch (b.t) {
    case 'text': return b.text;
    case 'image': return b.caption ? `Photo · ${b.caption}` : 'Photo';
    case 'file': return `File · ${b.name}`;
    case 'poll': return `Secret sum · ${b.question}`;
    default: return 'Message';
  }
}

// ---------------------------------------------------------------- decryption queue

const queue = [];
let busy = false;
const tick = () => new Promise((r) => setTimeout(r, 0));

export function decrypted(m) {
  if (!m || m.kind === 'system' || m.deleted || !m.envelope) return null;
  let d = state.dec.get(m.id);
  if (!d) {
    d = { status: 'pending' };
    state.dec.set(m.id, d);
    queue.push(m);
    pump();
  }
  return d;
}

async function pump() {
  if (busy) return;
  busy = true;
  while (queue.length) {
    // newest first: what is on screen right now matters most
    queue.sort((a, b) => b.id - a.id);
    const m = queue.shift();
    const d = state.dec.get(m.id);
    if (!d || d.status !== 'pending') continue;
    try {
      const chat = state.chats.get(m.chat_id);
      const other = chat ? peer(otherOf(chat)) : null;
      const r = await P.open(m.envelope, state.identity, peer(m.sender), other);
      d.status = 'ok';
      d.body = r.body;
    } catch (err) {
      d.status = 'error';
      d.error = err instanceof P.NoKeyError ? 'nokey' : err.message;
      if (!(err instanceof P.NoKeyError)) console.warn('decrypt', m.id, err);
    }
    hooks.onDecrypted?.(m);
    await tick();
  }
  busy = false;
}

// Recomputes the decryption with its full math trace (for "Message info").
export async function decryptWithTrace(m) {
  const chat = state.chats.get(m.chat_id);
  return P.open(m.envelope, state.identity, peer(m.sender), chat ? peer(otherOf(chat)) : null);
}

// ---------------------------------------------------------------- session storage

const KEY = 'ee-session-v2';

export function saveSession({ token, username, identity, remember }) {
  const data = JSON.stringify({ token, username, identity: Suite.serializeIdentity(identity) });
  sessionStorage.setItem(KEY, data);
  if (remember) localStorage.setItem(KEY, data);
}

export function loadSession() {
  const raw = sessionStorage.getItem(KEY) || localStorage.getItem(KEY);
  if (!raw) return null;
  try {
    const s = JSON.parse(raw);
    return { token: s.token, username: s.username, identity: Suite.deserializeIdentity(s.identity) };
  } catch {
    return null;
  }
}

export function clearSession() {
  sessionStorage.removeItem(KEY);
  localStorage.removeItem(KEY);
}
