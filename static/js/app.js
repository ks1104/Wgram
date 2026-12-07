// app.js — the messenger: sign-in, chat list, conversation, composer, live updates.
// Drawers (chat info, message info), sidebar pages and dialogs live in panels.js.

import { el, clear, avatar, hueOf, toast, fmtClock, fmtDay, fmtListTime, fmtLastSeen, fmtBytes, linkify, isJumbo, copyText } from './ui.js';
import { icon } from './icons.js';
import * as Net from './net.js';
import * as Suite from './crypto/suite.js';
import * as P from './crypto/protocol.js';
import { hillSanitize } from './crypto/classical.js';
import { randomBytes } from './crypto/bigint.js';
import { bytesToHex, hexToBytes } from './crypto/encoding.js';
import * as Media from './media.js';
import * as Panels from './panels.js';
import {
  state, hooks, isMe, user, nameOf, otherOf, chatTitle, chatKey, myMember, peer, schemeOf, statusOf,
  describeSystem, summary, decrypted, saveSession, loadSession, clearSession,
} from './store.js';

const $ = (id) => document.getElementById(id);
const APP = 'Wgram';
const USERNAME_RE = /^[a-z0-9_]{3,20}$/;
const view = { rows: new Map() };
const drafts = new Map();
const notifyIds = new Set();
const sameDay = (a, b) => new Date(a).toDateString() === new Date(b).toDateString();
// Let the browser paint a status line before a long computation. Background tabs pause
// requestAnimationFrame, so a timer makes sure this never waits for the tab to be shown.
const nextFrame = () => new Promise((resolve) => {
  let done = false;
  const go = () => { if (!done) { done = true; setTimeout(resolve, 0); } };
  requestAnimationFrame(go);
  setTimeout(go, 60);
});

// ================================================================ theme

function applyTheme() {
  document.documentElement.dataset.theme = localStorage.getItem('ee-theme') || 'system';
}
hooks.applyTheme = applyTheme;

// ================================================================ sign in / create account

// Sign in with Google confirms the Gmail address at sign-up. The trip to Google leaves the page, so the
// form is kept in sessionStorage (never the passwords) and Google's confirmation comes back as a ticket
// in the URL fragment, which the server checks when the account is created.
const GOOGLE_TICKET = 'wg-google-ticket';
const GOOGLE_ERROR = 'wg-google-error';
const SIGNUP_DRAFT = 'wg-signup-draft';

function googleEmail() {
  const t = sessionStorage.getItem(GOOGLE_TICKET);
  try {
    const body = JSON.parse(atob(t.split('.')[0].replace(/-/g, '+').replace(/_/g, '/')));
    if (body.exp * 1000 > Date.now() + 30_000) return body.email;
  } catch { /* no ticket, or not readable */ }
  sessionStorage.removeItem(GOOGLE_TICKET);
  return null;
}

function showAuth(mode = 'login', notice = sessionStorage.getItem('ee-notice') || '') {
  sessionStorage.removeItem('ee-notice');
  $('boot').hidden = true;
  $('app').hidden = true;
  const root = clear($('auth'));
  root.hidden = false;
  const status = el('p', { class: 'auth-status', role: 'status' }, notice);
  const setStatus = (text, kind = '') => {
    status.textContent = text;
    status.className = `auth-status ${kind}`;
    if (text) status.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  };

  const field = (label, input, hint) => el('label', { class: 'field' }, el('span', {}, label), input,
    hint instanceof Node ? hint : hint ? el('small', { class: 'muted' }, hint) : null);
  const tabs = el('div', { class: 'auth-tabs', role: 'tablist' },
    el('button', { type: 'button', class: mode === 'login' ? 'active' : '', on: { click: () => showAuth('login') } }, 'Sign in'),
    el('button', { type: 'button', class: mode === 'register' ? 'active' : '', on: { click: () => showAuth('register') } }, 'Create account'));

  let form;
  if (mode === 'login') {
    const username = el('input', { name: 'username', autocomplete: 'username', required: true, autocapitalize: 'none', spellcheck: false });
    const password = el('input', { name: 'password', type: 'password', autocomplete: 'current-password', required: true });
    const remember = el('input', { type: 'checkbox' });
    const submit = el('button', { type: 'submit', class: 'btn primary full' }, 'Sign in');
    form = el('form', { class: 'auth-form' },
      field('Username', username), field('Password', password),
      el('label', { class: 'check' }, remember, ' Stay signed in on this device'),
      submit);
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      submit.disabled = true;
      try {
        const name = username.value.trim().toLowerCase();
        setStatus('Deriving your keys from the password…');
        const pre = await Net.post('/api/prelogin', { username: name });
        await nextFrame();
        const keys = P.accountKeys(password.value, hexToBytes(pre.salt), pre.iterations);
        const r = await Net.post('/api/login', { username: name, auth_key: keys.authKey });
        setStatus('Unlocking your private keys…');
        await nextFrame();
        const identity = P.openVault(r.vault, keys);
        if (Suite.fingerprint(Suite.publicBundle(identity)) !== r.user.fingerprint) throw new Error('these keys do not belong to this account');
        saveSession({ token: r.token, username: name, identity, remember: remember.checked });
        start(loadSession());
      } catch (err) {
        setStatus(err.message, 'error');
        submit.disabled = false;
      }
    });
  } else {
    const display = el('input', { name: 'display', autocomplete: 'name', required: true, maxlength: 40, placeholder: 'Ada Lovelace' });
    const age = el('input', { name: 'age', type: 'number', inputmode: 'numeric', required: true, min: 13, max: 120, step: 1, placeholder: '21' });
    const email = el('input', { name: 'email', type: 'email', autocomplete: 'email', maxlength: 254, autocapitalize: 'none', spellcheck: false, placeholder: 'ada@gmail.com' });
    const phone = el('input', { name: 'phone', type: 'tel', autocomplete: 'tel', maxlength: 32, placeholder: '+91 98765 43210' });
    const username = el('input', { name: 'username', autocomplete: 'username', required: true, maxlength: 20, autocapitalize: 'none', spellcheck: false, placeholder: 'ada_lovelace' });
    const USER_HINT = '3–20 characters: a–z, 0–9 and _. This is how people find you.';
    const userHint = el('small', { class: 'muted' }, USER_HINT);
    // Check the username while it is typed, instead of only after the slow key generation step.
    const checkUsername = () => {
      const v = username.value;
      if (v !== v.toLowerCase()) {
        const at = username.selectionStart;
        username.value = v.toLowerCase();
        username.setSelectionRange(at, at);
      }
      const name = username.value;
      let problem = '';
      if (/[@.]/.test(name)) problem = 'A username, not an email address: use only a–z, 0–9 and _ (for example ada_lovelace).';
      else if (/[^a-z0-9_]/.test(name)) problem = 'Only a–z, 0–9 and _ are allowed. No spaces or other symbols.';
      userHint.textContent = problem || USER_HINT;
      userHint.className = problem ? 'bad' : 'muted';
      username.setCustomValidity(problem);
      return !problem;
    };
    username.addEventListener('input', checkUsername);
    const password = el('input', { name: 'password', type: 'password', autocomplete: 'new-password', required: true, minlength: 8 });
    const confirm = el('input', { name: 'confirm', type: 'password', autocomplete: 'new-password', required: true, minlength: 8 });
    const profile = el('select', {}, Object.entries(Suite.KEY_PROFILES).map(([id, p]) => el('option', { value: id }, p.label)));
    const remember = el('input', { type: 'checkbox' });
    const submit = el('button', { type: 'submit', class: 'btn primary full' }, 'Create account');
    const steps = el('ol', { class: 'keygen' });
    const TYPED_HINT = 'Give at least one, so the same person cannot open a second account. No one else sees them, and the server keeps only a scrambled (keyed-hash) copy. Numbers without a country code are taken as Indian (+91).';
    const GOOGLE_HINT = 'Google confirms your Gmail, so one Google account gives one Wgram account. Wgram gets only the address, and keeps only a scrambled (keyed-hash) copy. The contact number is optional; without a country code it is taken as Indian (+91).';
    const gmailSlot = el('div', { class: 'gmail-slot' }, field('Gmail', email));
    const contactHint = el('small', { class: 'field-hint muted' }, TYPED_HINT);
    let googleOn = false;
    const goGoogle = () => {
      sessionStorage.setItem(SIGNUP_DRAFT, JSON.stringify({ display: display.value, age: age.value, phone: phone.value,
        username: username.value, profile: profile.value, remember: remember.checked }));
      location.assign('/auth/google/start');
    };
    const useGoogle = () => {
      googleOn = true;
      const confirmed = googleEmail();
      clear(gmailSlot).append(el('div', { class: 'field' }, el('span', {}, 'Gmail'), confirmed
        ? el('div', { class: 'google-ok' }, icon('check', { size: 18 }), el('span', { class: 'google-email', title: confirmed }, confirmed),
          el('button', { type: 'button', class: 'btn small', on: { click: goGoogle } }, 'Change'))
        : el('button', { type: 'button', class: 'btn full google-btn', on: { click: goGoogle } }, 'Verify with Google')));
      contactHint.textContent = GOOGLE_HINT;
    };
    form = el('form', { class: 'auth-form', novalidate: true },
      el('div', { class: 'field-row name-age' }, field('Full name', display), field('Age', age)),
      el('small', { class: 'field-hint muted' }, 'Your name is shown to people you chat with. Your age is seen only by you.'),
      el('div', { class: 'field-row' }, gmailSlot, field('Contact number', phone)),
      contactHint,
      field('Username', username, userHint),
      el('div', { class: 'field-row' }, field('Password', password), field('Confirm password', confirm)),
      el('small', { class: 'field-hint muted' }, 'At least 8 characters. Your password never leaves this browser.'),
      field('Key size', profile),
      el('label', { class: 'check' }, remember, ' Stay signed in on this device'),
      submit, steps);
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const name = username.value.trim().toLowerCase();
      const years = Number(age.value);
      const mail = email.value.trim(), tel = phone.value.trim();
      if (!display.value.trim()) { display.focus(); return setStatus('Enter your full name', 'error'); }
      if (!age.value || !Number.isInteger(years) || years < 1 || years > 120) { age.focus(); return setStatus('Enter your age in years', 'error'); }
      if (years < 13) { age.focus(); return setStatus('You must be 13 or older to sign up', 'error'); }
      if (googleOn && !googleEmail()) { useGoogle(); return setStatus('Verify your Gmail with Google first', 'error'); }
      if (!googleOn && !mail && !tel) { email.focus(); return setStatus('Give a Gmail address or a contact number', 'error'); }
      if (!googleOn && mail && !/^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$/.test(mail)) { email.focus(); return setStatus('Enter a valid email address, like name@gmail.com', 'error'); }
      if (tel && (/[^\d+\s().-]/.test(tel) || tel.replace(/\D/g, '').length < 8)) { phone.focus(); return setStatus('Enter a valid phone number, like +91 98765 43210', 'error'); }
      if (!checkUsername() || !USERNAME_RE.test(name)) { username.focus(); return setStatus('Username must be 3–20 characters: a–z, 0–9 or _', 'error'); }
      if (password.value.length < 8) return setStatus('Use at least 8 characters for the password', 'error');
      if (password.value !== confirm.value) return setStatus('The passwords do not match', 'error');
      submit.disabled = true;
      clear(steps);
      const items = new Map();
      try {
        setStatus('Generating your keys in this browser…');
        const identity = await Suite.createIdentity(name, profile.value, (id, label, st, detail) => {
          if (!items.has(id)) { items.set(id, el('li', {})); steps.append(items.get(id)); }
          const li = clear(items.get(id));
          li.className = st;
          li.append(el('span', {}, label), el('small', { class: 'muted' }, detail || (st === 'run' ? 'working…' : '')));
        });
        setStatus('Encrypting your private keys with your password…');
        await nextFrame();
        const salt = randomBytes(16);
        const keys = P.accountKeys(password.value, salt, P.KDF_ITERATIONS);
        const bundle = Suite.publicBundle(identity);
        const r = await Net.post('/api/register', {
          username: name, display_name: display.value.trim(), age: years, phone: tel,
          ...(googleOn ? { google_ticket: sessionStorage.getItem(GOOGLE_TICKET) } : { email: mail }),
          salt: bytesToHex(salt), iterations: P.KDF_ITERATIONS,
          auth_key: keys.authKey, bundle, fingerprint: Suite.fingerprint(bundle), vault: P.sealVault(identity, keys),
        });
        sessionStorage.removeItem(GOOGLE_TICKET);
        saveSession({ token: r.token, username: name, identity, remember: remember.checked });
        start(loadSession());
      } catch (err) {
        setStatus(err.message, 'error');
        submit.disabled = false;
      }
    });

    // Back from Google: put the form back as it was, and say how it went.
    const draft = JSON.parse(sessionStorage.getItem(SIGNUP_DRAFT) || 'null');
    sessionStorage.removeItem(SIGNUP_DRAFT);
    if (draft) {
      display.value = draft.display || ''; age.value = draft.age || ''; phone.value = draft.phone || '';
      username.value = draft.username || ''; remember.checked = !!draft.remember;
      if (draft.profile) profile.value = draft.profile;
    }
    const googleError = sessionStorage.getItem(GOOGLE_ERROR);
    sessionStorage.removeItem(GOOGLE_ERROR);
    if (googleError) setStatus(googleError, 'error');
    else if (draft && googleEmail()) setStatus(`Google confirmed ${googleEmail()}. Choose a password to finish.`);
    Net.get('/api/health').then((h) => { if (h.google) useGoogle(); }).catch(() => {});
  }

  root.append(el('div', { class: 'auth-card' },
    el('div', { class: 'brand' }, el('span', { class: 'brand-mark' }, icon('lock', { size: 26 })),
      el('div', {}, el('h1', {}, APP), el('p', { class: 'muted' }, 'End-to-end encrypted messaging, built on the mathematics of our project.'))),
    tabs, form, status,
    el('p', { class: 'auth-foot muted small' }, icon('shield', { size: 14 }),
      ' Keys are generated and kept in your browser. The server stores your private keys only in encrypted form and never sees your messages.')));
  root.querySelector('input')?.focus();
}

// ================================================================ session and live stream

let es = null;
let retry = null;

function start(sess) {
  if (!sess) return showAuth();
  state.token = sess.token;
  Net.setToken(sess.token);
  state.identity = sess.identity;
  const bundle = Suite.publicBundle(sess.identity);
  state.peerMe = P.peerOf({ username: sess.identity.name, fingerprint: Suite.fingerprint(bundle), bundle });
  $('auth').hidden = true;
  $('boot').hidden = state.me !== null;
  connect();
  Net.get('/api/health').then((h) => { state.eveEnabled = h.eve; }).catch(() => {});
}

function connect() {
  es?.close();
  es = Net.stream({
    bootstrap: onBootstrap, user: onUser, presence: onPresence, chat: onChat, chat_removed: onChatRemoved,
    message: onMessage, message_update: onMessageUpdate, receipt: onReceipt, typing: onTyping, poll: onPoll,
  }, (src) => {
    if (state.connected) { state.connected = false; schedule('list'); }
    if (src.readyState === EventSource.CLOSED) reconnect();
  });
}

function reconnect() {
  clearTimeout(retry);
  retry = setTimeout(async () => {
    try {
      await Net.get('/api/me');
      connect();
    } catch (err) {
      if (err.status === 401) signOut('Your session ended. Please sign in again.', false);
      else reconnect();
    }
  }, 2000);
}

async function signOut(notice = '', tellServer = true) {
  if (tellServer) { try { await Net.post('/api/logout'); } catch { /* offline */ } }
  es?.close();
  clearSession();
  if (notice) sessionStorage.setItem('ee-notice', notice);
  location.reload();
}
hooks.signOut = signOut;

function onBootstrap(b) {
  if (b.me.fingerprint !== state.peerMe.fingerprint) return signOut('The keys in this browser do not match your account.', false);
  state.connected = true;
  state.me = b.me;
  state.users = new Map(b.users.map((u) => [u.username, u]));
  state.chats = new Map(b.chats.map((c) => [c.id, c]));
  for (const id of [...state.msgs.keys()]) if (id !== state.openId || !state.chats.has(id)) state.msgs.delete(id);
  if (state.openId && !state.chats.has(state.openId)) state.openId = null;
  $('boot').hidden = true;
  $('app').hidden = false;
  for (const c of state.chats.values()) {
    if (c.last) decrypted(c.last);
    const me = myMember(c);
    if (c.last && me && !isMe(c.last.sender) && me.delivered < c.last.id) Net.post('/api/receipts', { chat_id: c.id, delivered: c.last.id }).catch(() => {});
  }
  renderSidebar();
  renderMain();
  renderDrawer();
  updateTitle();
  if (state.openId) loadMessages(state.openId, { refresh: true });
}

function onUser(u) {
  state.users.set(u.username, u);
  if (isMe(u.username)) state.me = { ...u, private: u.private || state.me?.private }; // others' copies omit it
  schedule('list', 'header', 'drawer');
  if (state.side !== 'chats') renderSidebar();
}

function onPresence(p) {
  const u = state.users.get(p.username);
  if (!u) return;
  u.online = p.online;
  u.last_seen = p.last_seen;
  schedule('list', 'header');
}

function onChat(c) {
  state.chats.set(c.id, c);
  if (c.last) decrypted(c.last);
  schedule('list', 'drawer');
  if (c.id === state.openId) schedule('header', 'composer', 'messages');
}

function onChatRemoved({ chat_id }) {
  const c = state.chats.get(chat_id);
  state.chats.delete(chat_id);
  state.msgs.delete(chat_id);
  if (state.openId === chat_id) {
    state.openId = null;
    state.drawer = null;
    if (c) toast(`You are no longer in “${chatTitle(c)}”`);
    renderMain();
    renderDrawer();
  }
  schedule('list');
  updateTitle();
}

function onMessage({ message: m, poll }) {
  if (poll) state.polls.set(poll.msg_id, poll);
  const chat = state.chats.get(m.chat_id);
  if (!chat) return;
  const pend = m.cid && isMe(m.sender) ? state.pending.get(m.cid) : null;
  if (pend) {
    state.pending.delete(m.cid);
    if (!state.dec.has(m.id) || state.dec.get(m.id).status !== 'ok') state.dec.set(m.id, { status: 'ok', body: pend.body });
    if (pend.trace) state.sealTraces.set(m.id, pend.trace);
    if (pend.localUrl && pend.body.att) Media.remember(pend.body.att, pend.localUrl);
  }
  if (!chat.last || m.id >= chat.last.id) chat.last = m;
  const box = state.msgs.get(chat.id);
  if (box?.loaded && !box.list.some((x) => x.id === m.id)) box.list.push(m);
  if (!isMe(m.sender) && m.kind !== 'system') {
    if (reading(chat.id)) markRead(chat);
    else {
      chat.unread = (chat.unread || 0) + 1;
      if (chat.id === state.openId) view.newBelow = (view.newBelow || 0) + 1;
      notifyIds.add(m.id);
    }
    Net.post('/api/receipts', { chat_id: chat.id, delivered: m.id }).catch(() => {});
  }
  decrypted(m);
  if (isMe(m.sender) && chat.id === state.openId) view.stick = true;
  schedule('list', chat.id === state.openId ? 'messages' : null);
  updateTitle();
}

function onMessageUpdate({ message: m }) {
  const chat = state.chats.get(m.chat_id);
  if (!chat) return;
  state.dec.delete(m.id);
  const box = state.msgs.get(chat.id);
  if (box) box.list = box.list.map((x) => (x.id === m.id ? m : x));
  if (chat.last?.id === m.id) chat.last = m;
  schedule('list', chat.id === state.openId ? 'messages' : null, 'drawer');
}

function onReceipt(r) {
  const chat = state.chats.get(r.chat_id);
  const mem = chat?.members.find((x) => x.username === r.username);
  if (!mem) return;
  mem.delivered = Math.max(mem.delivered, r.delivered);
  mem.read = Math.max(mem.read, r.read);
  if (isMe(r.username) && chat.last && r.read >= chat.last.id) { chat.unread = 0; updateTitle(); }
  schedule('list', chat.id === state.openId ? 'ticks' : null, 'drawer');
}

function onTyping({ chat_id, username }) {
  if (!state.typing.has(chat_id)) state.typing.set(chat_id, new Map());
  state.typing.get(chat_id).set(username, Date.now() + 5000);
  schedule('list', chat_id === state.openId ? 'header' : null);
  setTimeout(() => schedule('list', 'header'), 5100);
}

function onPoll(p) {
  state.polls.set(p.msg_id, p);
  if (p.chat_id === state.openId) schedule('messages');
  schedule('drawer');
}

hooks.onDecrypted = (m) => {
  const chat = state.chats.get(m.chat_id);
  if (!chat) return;
  if (chat.last?.id === m.id) schedule('list');
  if (m.chat_id === state.openId) schedule('messages');
  if (state.drawer?.kind === 'message' && state.drawer.msgId === m.id) schedule('drawer');
  if (notifyIds.delete(m.id)) notify(chat, m);
};

// ================================================================ receipts, unread, notifications

const reading = (chatId) => state.openId === chatId && document.visibilityState === 'visible';

function markRead(chat) {
  const me = myMember(chat);
  chat.unread = 0;
  updateTitle();
  const last = chat.last;
  if (!me || !last || me.read >= last.id) return;
  me.read = last.id;
  me.delivered = Math.max(me.delivered, last.id);
  Net.post('/api/receipts', { chat_id: chat.id, read: last.id }).catch(() => {});
}

document.addEventListener('visibilitychange', () => {
  const chat = state.openId && state.chats.get(state.openId);
  if (chat && document.visibilityState === 'visible') { markRead(chat); schedule('list', 'messages'); }
});

function updateTitle() {
  const n = [...state.chats.values()].reduce((s, c) => s + (c.unread || 0), 0);
  document.title = n ? `(${n}) ${APP}` : APP;
}

function notify(chat, m) {
  if (!document.hidden || !('Notification' in window) || Notification.permission !== 'granted' || localStorage.getItem('ee-notify') !== 'on') return;
  const n = new Notification(chatTitle(chat), {
    body: (chat.kind === 'group' ? `${nameOf(m.sender)}: ` : '') + summary(m),
    tag: `chat-${chat.id}`,
  });
  n.onclick = () => { window.focus(); openChat(chat.id); n.close(); };
}

// ================================================================ batched rendering

const dirty = new Set();
let frame = 0;
function schedule(...parts) {
  for (const p of parts) if (p) dirty.add(p);
  if (!frame) frame = requestAnimationFrame(flush);
}
hooks.schedule = schedule;

function flush() {
  frame = 0;
  const d = new Set(dirty);
  dirty.clear();
  if (d.has('list')) { if (state.side === 'chats') renderChatList(); }
  const chat = state.openId && state.chats.get(state.openId);
  if (chat && view.chatId === chat.id) {
    if (d.has('header')) renderHeader();
    if (d.has('composer')) renderComposer();
    if (d.has('messages')) renderMessages();
    else if (d.has('ticks')) refreshTicks();
  }
  if (d.has('drawer') && state.drawer) renderDrawer();
}

// ================================================================ sidebar

function renderSidebar() {
  const side = clear($('sidebar'));
  if (state.side !== 'chats') return Panels.renderSide(side);
  const me = state.me;
  const search = el('input', { type: 'search', placeholder: 'Search chats or people', value: state.search, 'aria-label': 'Search' });
  search.addEventListener('input', () => { state.search = search.value; renderChatList(); });
  side.append(
    el('header', { class: 'side-head' },
      el('button', { class: 'me-btn', title: 'Profile and settings', on: { click: () => { state.side = 'settings'; renderSidebar(); } } }, avatar(me.display_name, me.username, { size: 'sm' })),
      el('h2', {}, 'Chats'),
      el('div', { class: 'head-actions' },
        el('button', { class: 'icon-btn', title: 'New chat', on: { click: () => { state.side = 'new-chat'; renderSidebar(); } } }, icon('compose')),
        el('button', { class: 'icon-btn', title: 'New group', on: { click: () => { state.side = 'new-group'; renderSidebar(); } } }, icon('group')),
        el('button', {
          class: 'icon-btn', title: 'Menu',
          on: {
            click: (e) => Panels.menu(e.currentTarget, [
              { label: 'Profile and settings', icon: 'settings', onClick: () => { state.side = 'settings'; renderSidebar(); } },
              state.eveEnabled ? { label: 'What the server sees (Eve)', icon: 'eye', onClick: () => window.open('/eve', '_blank', 'noopener') } : null,
              { label: 'Log out', icon: 'logout', danger: true, onClick: () => signOut() },
            ]),
          },
        }, icon('more')))),
    el('div', { class: 'side-search' }, icon('search', { size: 16 }), search),
    el('div', { id: 'conn-banner', class: 'conn-banner', hidden: true }, 'Reconnecting…'),
    el('div', { id: 'chat-list', class: 'chat-list', role: 'list' }));
  renderChatList();
}
hooks.renderSidebar = renderSidebar;

function typingIn(chatId) {
  const m = state.typing.get(chatId);
  if (!m) return [];
  const now = Date.now();
  return [...m.entries()].filter(([, t]) => t > now).map(([n]) => n);
}

function tickIcon(status) {
  const map = { pending: ['clock', 'pending'], failed: ['warn', 'failed'], sent: ['check', ''], delivered: ['checks', ''], read: ['checks', 'read'] };
  const [name, cls] = map[status] || map.sent;
  const node = icon(name, { size: 16, cls: `tick ${cls}` });
  node.setAttribute('aria-label', status);
  return node;
}

function previewLine(chat, m) {
  if (!m) return el('span', { class: 'ci-preview muted' }, chat.kind === 'group' ? 'No messages yet' : 'Say hello 👋');
  const parts = [];
  if (m.kind !== 'system' && !m.deleted && isMe(m.sender)) parts.push(tickIcon(statusOf(chat, m)));
  if (chat.kind === 'group' && m.kind !== 'system' && !m.deleted && !isMe(m.sender)) parts.push(`${nameOf(m.sender)}: `);
  const d = state.dec.get(m.id);
  if (d?.status === 'ok') {
    const t = d.body.t;
    if (t === 'image') parts.push(icon('image', { size: 14 }));
    if (t === 'file') parts.push(icon('file', { size: 14 }));
    if (t === 'poll') parts.push(icon('sigma', { size: 14 }));
  } else if (m.kind !== 'system' && !m.deleted) parts.push(icon('lock', { size: 14 }));
  parts.push(summary(m));
  return el('span', { class: `ci-preview${m.deleted || m.kind === 'system' ? ' muted' : ''}` }, parts);
}

function renderChatList() {
  const box = $('chat-list');
  if (!box) return;
  clear(box);
  $('conn-banner').hidden = state.connected;
  const q = state.search.trim().toLowerCase();
  let chats = [...state.chats.values()].filter((c) => c.kind === 'group' || c.last || c.id === state.openId);
  chats.sort((a, b) => (b.last?.ts || b.created) - (a.last?.ts || a.created));
  if (q) chats = chats.filter((c) => chatTitle(c).toLowerCase().includes(q) || (c.kind === 'direct' && otherOf(c).includes(q)));
  for (const c of chats) box.append(chatItem(c));
  if (q) {
    const inChats = new Set(chats.filter((c) => c.kind === 'direct').map(otherOf));
    const people = [...state.users.values()].filter((u) => !isMe(u.username) && !inChats.has(u.username)
      && (u.username.includes(q) || u.display_name.toLowerCase().includes(q)));
    if (people.length) {
      box.append(el('div', { class: 'list-label' }, 'People'));
      for (const u of people) box.append(personItem(u, () => openDirect(u.username)));
    }
    if (!chats.length && !people.length) box.append(el('p', { class: 'empty-note' }, `Nothing matches “${state.search}”.`));
  } else if (!chats.length) {
    box.append(el('div', { class: 'empty-note' },
      el('p', {}, 'No chats yet.'),
      el('button', { class: 'btn primary', on: { click: () => { state.side = 'new-chat'; renderSidebar(); } } }, 'Start a chat')));
  }
}

export function personItem(u, onClick, extra = null) {
  return el('button', { class: 'chat-item person', type: 'button', on: { click: onClick } },
    avatar(u.display_name, u.username, { online: u.online }),
    el('div', { class: 'ci-body' },
      el('div', { class: 'ci-top' }, el('span', { class: 'ci-name' }, u.display_name), extra),
      el('div', { class: 'ci-bottom' }, el('span', { class: 'ci-preview muted' }, u.about || `@${u.username}`))));
}
hooks.personItem = personItem;

function chatItem(c) {
  const typing = typingIn(c.id);
  const last = c.last;
  const sc = schemeOf(c);
  const sub = typing.length
    ? el('span', { class: 'ci-preview typing' }, c.kind === 'group' ? `${nameOf(typing[0])} is typing…` : 'typing…')
    : previewLine(c, last);
  const other = c.kind === 'direct' ? user(otherOf(c)) : null;
  return el('button', {
    class: `chat-item${c.id === state.openId ? ' active' : ''}`, type: 'button', role: 'listitem',
    on: { click: () => openChat(c.id) },
  },
  avatar(chatTitle(c), chatKey(c), { group: c.kind === 'group', online: other?.online }),
  el('div', { class: 'ci-body' },
    el('div', { class: 'ci-top' },
      el('span', { class: 'ci-name' }, chatTitle(c)),
      el('span', { class: `ci-time${c.unread ? ' unread' : ''}` }, last ? fmtListTime(last.ts) : '')),
    el('div', { class: 'ci-bottom' }, sub,
      sc.strength !== 'strong' ? el('span', { class: `weak-dot ${sc.strength}`, title: `${sc.label}: breakable` }, icon('warn', { size: 14 })) : null,
      c.unread ? el('span', { class: 'badge' }, c.unread > 99 ? '99+' : String(c.unread)) : null)));
}

// ================================================================ opening chats

async function openChat(id) {
  const chat = state.chats.get(id);
  if (!chat) return;
  if (state.openId !== id) {
    state.openId = id;
    state.replyTo = null;
    view.firstUnread = null;
    view.newBelow = 0;
    view.stick = true;
    if (state.drawer && state.drawer.kind !== 'contact') state.drawer = null;
  }
  state.side = 'chats';
  renderSidebar();
  renderMain();
  renderDrawer();
  await loadMessages(id);
  if (state.openId === id) markRead(chat);
  schedule('list');
}
hooks.openChat = openChat;

async function openDirect(username) {
  try {
    const r = await Net.post('/api/chats', { kind: 'direct', with: username });
    if (!state.chats.has(r.chat.id)) state.chats.set(r.chat.id, r.chat);
    state.search = '';
    openChat(r.chat.id);
  } catch (err) {
    toast(err.message, 'error');
  }
}
hooks.openDirect = openDirect;

function closeChat() {
  state.openId = null;
  state.drawer = null;
  renderMain();
  renderDrawer();
  renderChatList();
}

async function loadMessages(id, { refresh = false } = {}) {
  let box = state.msgs.get(id);
  if (box?.loaded && !refresh) { renderMessages(); return; }
  if (!box) { box = { list: [], more: true, loaded: false, loading: false }; state.msgs.set(id, box); }
  try {
    const r = await Net.get(`/api/chats/${id}/messages?limit=50`);
    for (const p of r.polls) state.polls.set(p.msg_id, p);
    const byId = new Map(box.list.map((m) => [m.id, m]));
    for (const m of r.messages) byId.set(m.id, m);
    box.list = [...byId.values()].sort((a, b) => a.id - b.id);
    if (!box.loaded) box.more = r.more;
    box.loaded = true;
    const chat = state.chats.get(id);
    const me = chat && myMember(chat);
    if (me && !refresh) view.firstUnread = box.list.find((m) => m.id > me.read && !isMe(m.sender) && m.kind !== 'system')?.id ?? null;
    for (const m of box.list.slice(-20).reverse()) decrypted(m);
    if (state.openId === id) renderMessages({ toUnread: !refresh });
  } catch (err) {
    toast(`Could not load messages: ${err.message}`, 'error');
  }
}

async function loadOlder() {
  const box = state.msgs.get(state.openId);
  if (!box || !box.more || box.loading || !box.list.length) return;
  box.loading = true;
  try {
    const r = await Net.get(`/api/chats/${state.openId}/messages?limit=50&before=${box.list[0].id}`);
    for (const p of r.polls) state.polls.set(p.msg_id, p);
    box.list = [...r.messages, ...box.list];
    box.more = r.more;
    renderMessages();
  } catch (err) {
    toast(err.message, 'error');
  } finally {
    box.loading = false;
  }
}

// ================================================================ main pane

function renderMain() {
  const main = clear($('main'));
  const chat = state.openId && state.chats.get(state.openId);
  $('app').classList.toggle('in-chat', !!chat);
  view.chatId = chat ? chat.id : null;
  view.rows = new Map();
  if (!chat) {
    main.append(el('div', { class: 'welcome' },
      el('div', { class: 'welcome-art' }, icon('lock', { size: 56 })),
      el('h2', {}, APP),
      el('p', { class: 'muted' }, 'Send messages, photos and files that only the people in the chat can read. Every message is encrypted in your browser with algorithms from our project before it reaches the server.'),
      el('button', { class: 'btn primary', on: { click: () => { state.side = 'new-chat'; renderSidebar(); } } }, icon('compose', { size: 18 }), 'Start a chat'),
      el('p', { class: 'welcome-foot muted small' }, icon('shield', { size: 14 }), ' End-to-end encrypted')));
    return;
  }
  view.header = el('header', { class: 'chat-head' });
  view.scroller = el('div', { class: 'messages', on: { scroll: onScroll } });
  view.list = el('div', { class: 'msg-list' });
  view.jump = el('button', { class: 'jump', hidden: true, title: 'Jump to latest', on: { click: () => { view.stick = true; view.newBelow = 0; scrollToBottom(); } } }, icon('down', { size: 18 }));
  view.scroller.append(view.list);
  view.composer = el('footer', { class: 'composer-wrap' });
  main.append(view.header, el('div', { class: 'messages-wrap' }, view.scroller, view.jump), view.composer);
  renderHeader();
  renderComposer();
  renderMessages();
}
hooks.renderMain = renderMain;

function headerStatus(chat) {
  const t = typingIn(chat.id);
  if (t.length) return el('span', { class: 'typing' }, chat.kind === 'group' ? `${nameOf(t[0])} is typing…` : 'typing…');
  if (chat.kind === 'direct') {
    const u = user(otherOf(chat));
    return u.online ? el('span', { class: 'online' }, 'online') : fmtLastSeen(u.last_seen);
  }
  const names = chat.members.map((m) => m.username).sort((a, b) => (isMe(a) ? 1 : isMe(b) ? -1 : 0)).map((n) => nameOf(n));
  return names.join(', ');
}

function renderHeader() {
  const chat = state.chats.get(state.openId);
  const sc = schemeOf(chat);
  const info = () => hooks.openDrawer({ kind: 'chat', chatId: chat.id });
  clear(view.header).append(
    el('button', { class: 'icon-btn back', title: 'Back', on: { click: closeChat } }, icon('back')),
    el('button', { class: 'head-who', on: { click: info } },
      avatar(chatTitle(chat), chatKey(chat), { group: chat.kind === 'group' }),
      el('div', { class: 'head-text' }, el('div', { class: 'head-name' }, chatTitle(chat)), el('div', { class: 'head-sub' }, headerStatus(chat)))),
    el('div', { class: 'head-actions' },
      el('button', { class: `scheme-btn ${sc.strength}`, title: `${sc.long}. Click to change.`, on: { click: info } },
        icon(sc.strength === 'strong' ? 'lock' : 'warn', { size: 15 }), el('span', {}, sc.label)),
      el('button', { class: 'icon-btn', title: 'Chat info', on: { click: info } }, icon('info'))));
}

// ---------------------------------------------------------------- messages

const keyOf = (m) => (m.pending ? `c:${m.cid}` : String(m.id));

function pendingFor(chatId) {
  return [...state.pending.values()].filter((p) => p.chat_id === chatId);
}

function anchorRow() {
  const top = view.scroller.scrollTop;
  for (const [key, row] of view.rows) {
    if (row.offsetTop + row.offsetHeight > top) return { key, delta: row.offsetTop - top };
  }
  return null;
}

function renderMessages({ toUnread = false } = {}) {
  const chat = state.chats.get(state.openId);
  if (!chat || !view.list) return;
  const box = state.msgs.get(chat.id);
  const s = view.scroller;
  const atBottom = s.scrollHeight - s.scrollTop - s.clientHeight < 80;
  const anchor = !atBottom && !view.stick ? anchorRow() : null;
  clear(view.list);
  view.rows = new Map();
  if (!box || !box.loaded) {
    view.list.append(el('div', { class: 'loading' }, el('span', { class: 'spinner' }), 'Loading messages…'));
    return;
  }
  if (!box.more) view.list.append(encryptionNotice(chat));
  else view.list.append(el('div', { class: 'loading older' }, el('span', { class: 'spinner' }), 'Loading older messages…'));
  let prev = null;
  for (const m of [...box.list, ...pendingFor(chat.id)]) {
    if (!prev || !sameDay(prev.ts, m.ts)) view.list.append(el('div', { class: 'day-sep' }, el('span', {}, fmtDay(m.ts))));
    if (m.id && m.id === view.firstUnread) {
      const n = box.list.filter((x) => x.id >= m.id && !isMe(x.sender) && x.kind !== 'system').length;
      view.list.append(el('div', { class: 'unread-sep', id: 'unread-sep' }, el('span', {}, `${n} unread message${n === 1 ? '' : 's'}`)));
    }
    const row = messageRow(chat, m, prev);
    view.rows.set(keyOf(m), row);
    view.list.append(row);
    prev = m;
  }
  if (toUnread && view.firstUnread && $('unread-sep')) {
    s.scrollTop = Math.max(0, $('unread-sep').offsetTop - 60);
    view.stick = false;
  } else if (atBottom || view.stick) {
    scrollToBottom();
  } else if (anchor && view.rows.get(anchor.key)) {
    s.scrollTop = view.rows.get(anchor.key).offsetTop - anchor.delta;
  }
  view.stick = false;
  updateJump();
}

function encryptionNotice(chat) {
  const sc = schemeOf(chat);
  const weak = sc.strength !== 'strong';
  return el('button', { class: `e2e-notice${weak ? ' weak' : ''}`, on: { click: () => hooks.openDrawer({ kind: 'chat', chatId: chat.id }) } },
    icon(weak ? 'warn' : 'lock', { size: 14 }),
    weak
      ? ` This chat uses ${sc.label}, a deliberately weak scheme: the server can break it. Click to change.`
      : ' Messages and photos are end-to-end encrypted. The server stores only ciphertext. Click to verify the keys.');
}

function scrollToBottom() {
  const s = view.scroller;
  if (s) s.scrollTop = s.scrollHeight;
  view.newBelow = 0;
  updateJump();
}

function updateJump() {
  if (!view.jump) return;
  const s = view.scroller;
  const away = s.scrollHeight - s.scrollTop - s.clientHeight > 200;
  view.jump.hidden = !away;
  clear(view.jump).append(icon('down', { size: 18 }), view.newBelow ? el('span', { class: 'badge' }, String(view.newBelow)) : null);
}

function onScroll() {
  const s = view.scroller;
  if (s.scrollTop < 120) loadOlder();
  if (s.scrollHeight - s.scrollTop - s.clientHeight < 40) view.newBelow = 0;
  updateJump();
}

function refreshTicks() {
  const chat = state.chats.get(state.openId);
  const box = state.msgs.get(chat.id);
  for (const m of box?.list || []) {
    if (!isMe(m.sender) || m.kind === 'system' || m.deleted) continue;
    const t = view.rows.get(String(m.id))?.querySelector('.tick');
    if (t) t.replaceWith(tickIcon(statusOf(chat, m)));
  }
}

function scrollToMessage(id) {
  const row = view.rows.get(String(id));
  if (!row) return toast('That message is further up. Scroll up to load it.');
  row.scrollIntoView({ block: 'center', behavior: 'smooth' });
  row.classList.add('flash');
  setTimeout(() => row.classList.remove('flash'), 1400);
}

function messageRow(chat, m, prev) {
  if (m.kind === 'system') return el('div', { class: 'sys-row' }, el('span', {}, describeSystem(m.system)));
  const mine = isMe(m.sender);
  const grouped = prev && prev.kind !== 'system' && prev.sender === m.sender && sameDay(prev.ts, m.ts) && m.ts - prev.ts < 5 * 60e3;
  const row = el('div', { class: `msg-row ${mine ? 'out' : 'in'}${grouped ? '' : ' first'}` });
  const bubble = el('div', { class: 'bubble' });
  if (chat.kind === 'group' && !mine && !grouped) {
    const s = el('button', { class: 'sender', on: { click: () => hooks.openDrawer({ kind: 'contact', username: m.sender }) } }, nameOf(m.sender));
    s.style.setProperty('--hue', hueOf(m.sender));
    bubble.append(s);
  }
  const d = m.pending ? { status: 'ok', body: m.body } : decrypted(m);
  fillBubble(bubble, chat, m, d);
  row.append(bubble);
  if (!m.pending && !m.deleted) {
    row.append(el('button', { class: 'msg-menu', title: 'Message options', on: { click: (e) => messageMenu(e.currentTarget, chat, m, d) } }, icon('chevron', { size: 16 })));
  }
  return row;
}

function meta(chat, m) {
  const sc = m.envelope ? P.schemeById(m.envelope.scheme) : null;
  return el('span', { class: 'meta' },
    sc && sc.strength !== 'strong' ? el('span', { class: `weak-mark ${sc.strength}`, title: `Sent with ${sc.label}` }, icon('warn', { size: 12 })) : null,
    fmtClock(m.ts),
    isMe(m.sender) && !m.deleted ? tickIcon(m.failed ? 'failed' : statusOf(chat, m)) : null);
}

function fillBubble(bubble, chat, m, d) {
  if (m.deleted) {
    bubble.append(el('div', { class: 'text deleted' }, icon('x', { size: 14 }), isMe(m.sender) ? ' You deleted this message' : ' This message was deleted'), meta(chat, m));
    return;
  }
  if (!d || d.status === 'pending') {
    bubble.append(el('div', { class: 'text muted' }, icon('lock', { size: 14 }), ' Decrypting…'), meta(chat, m));
    return;
  }
  if (d.status === 'error') {
    bubble.append(el('div', { class: 'text muted' }, icon('lock', { size: 14 }),
      d.error === 'nokey' ? ' Sent before you joined, so it was not encrypted for you.' : ` Could not decrypt: ${d.error}`), meta(chat, m));
    return;
  }
  const b = d.body;
  if (b.reply) {
    const q = el('button', { class: 'quote', on: { click: () => scrollToMessage(b.reply.id) } },
      el('span', { class: 'quote-name' }, nameOf(b.reply.sender)), el('span', { class: 'quote-text' }, b.reply.text));
    q.style.setProperty('--hue', hueOf(b.reply.sender));
    bubble.append(q);
  }
  switch (b.t) {
    case 'text':
      bubble.append(el('div', { class: `text${isJumbo(b.text) ? ' jumbo' : ''}` }, linkify(b.text)));
      break;
    case 'image':
      bubble.classList.add('has-photo');
      bubble.append(photoNode(b, m));
      if (b.caption) bubble.append(el('div', { class: 'text' }, linkify(b.caption)));
      break;
    case 'file':
      bubble.append(el('button', { class: 'file-card', on: { click: () => Media.saveAttachment(b).catch((err) => toast(err.message, 'error')) } },
        el('span', { class: 'file-icon' }, icon('file', { size: 22 })),
        el('span', { class: 'file-text' }, el('span', { class: 'file-name' }, b.name), el('span', { class: 'muted small' }, `${fmtBytes(b.size)} · ${(b.name.split('.').pop() || 'file').toUpperCase()}`)),
        m.pending ? el('span', { class: 'spinner' }) : icon('download', { size: 18 })));
      break;
    case 'poll':
      bubble.classList.add('has-poll');
      bubble.append(pollNode(chat, m, b));
      break;
    default:
      bubble.append(el('div', { class: 'text muted' }, 'Unsupported message'));
  }
  bubble.append(meta(chat, m));
}

function photoNode(b, m) {
  const ratio = b.h / b.w;
  let w = Math.min(300, b.w);
  let h = w * ratio;
  if (h > 360) { h = 360; w = h / ratio; }
  const ready = m.localUrl || Media.resolved(b.att);
  const img = el('img', { class: `photo${ready ? '' : ' blurred'}`, src: ready || b.thumb, alt: b.caption || 'Photo', width: Math.round(w), height: Math.round(h) });
  const wrap = el('button', { class: 'photo-wrap', title: 'Open photo', on: { click: () => Panels.lightbox(b, m) } }, img);
  if (m.pending) wrap.append(el('span', { class: 'photo-busy' }, el('span', { class: 'spinner' })));
  else if (!ready) {
    Media.attachmentUrl(b).then((url) => { img.src = url; img.classList.remove('blurred'); })
      .catch(() => wrap.append(el('span', { class: 'photo-busy' }, icon('warn'))));
  }
  return wrap;
}

// ---------------------------------------------------------------- secret-sum polls

const pollChecks = new Map();
export function pollVerified(p) {
  const key = `${p.msg_id}:${p.result}`;
  if (!pollChecks.has(key)) {
    let ok = false;
    try { ok = Suite.verifyTally(p.product, p.n, p.result, p.proof_r); } catch { ok = false; }
    pollChecks.set(key, ok);
  }
  return pollChecks.get(key);
}

hooks.pollVerified = pollVerified;

function pollNode(chat, m, b) {
  const p = state.polls.get(m.id);
  const card = el('div', { class: 'poll-card' },
    el('div', { class: 'poll-kind' }, icon('sigma', { size: 14 }), 'Secret sum'),
    el('div', { class: 'poll-q' }, b.question));
  if (!p) { card.append(el('div', { class: 'muted small' }, m.pending ? 'Sending…' : 'Loading…')); return card; }
  const me = state.me.username;
  const owner = isMe(p.owner);
  const count = p.voters.length;
  card.append(el('div', { class: 'poll-count muted small' }, `${count} number${count === 1 ? '' : 's'} added${count ? ` · ${p.voters.map((n) => nameOf(n, 'you')).join(', ')}` : ''}`));
  if (p.result !== null) {
    const ok = pollVerified(p);
    card.append(el('div', { class: 'poll-total' }, el('span', { class: 'muted small' }, 'Total'), el('strong', {}, p.result)),
      el('div', { class: `small ${ok ? 'ok' : 'bad'}` }, ok ? '✓ Proven against the encrypted sum (checked in your browser)' : '✗ The proof does not match the encrypted sum'));
  } else if (p.closed) {
    if (owner) {
      const btn = el('button', { class: 'btn primary small full' }, 'Decrypt the total');
      btn.addEventListener('click', () => revealPoll(p, btn));
      card.append(btn);
    } else card.append(el('div', { class: 'muted small' }, `Closed. Waiting for ${nameOf(p.owner)} to decrypt the total.`));
  } else {
    if (!p.voters.includes(me)) {
      const input = el('input', { type: 'number', min: '0', max: '1000000000', step: '1', placeholder: 'Your number', 'aria-label': 'Your number' });
      const btn = el('button', { class: 'btn primary small' }, 'Add');
      const go = () => votePoll(p, input.value, btn);
      btn.addEventListener('click', go);
      input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); go(); } });
      card.append(el('div', { class: 'poll-row' }, input, btn));
    } else card.append(el('div', { class: 'small ok' }, '✓ Your number is in, encrypted'));
    if (owner) {
      const enough = count >= 2;
      const btn = el('button', { class: 'btn small full', disabled: !enough, title: enough ? '' : 'Needs at least 2 numbers' }, enough ? 'Close and reveal the total' : 'Close and reveal (needs 2 numbers)');
      btn.addEventListener('click', () => revealPoll(p, btn));
      card.append(btn);
    }
  }
  card.append(el('p', { class: 'poll-note muted' }, `Each number is encrypted with ${nameOf(p.owner, 'your')}${owner ? '' : "'s"} Paillier key. The server multiplies the ciphertexts, which adds the numbers; only the total is ever decrypted.`));
  return card;
}

async function votePoll(p, value, btn) {
  if (!/^\d{1,10}$/.test(String(value)) || Number(value) > 1e9) return toast('Enter a whole number between 0 and 1,000,000,000', 'error');
  btn.disabled = true;
  try {
    const { c } = Suite.encryptVote(value, BigInt('0x' + p.n));
    await Net.post(`/api/polls/${p.msg_id}/vote`, { c });
  } catch (err) {
    toast(err.message, 'error');
    btn.disabled = false;
  }
}

// Close first, then decrypt: the product is only published once no more numbers can be added.
async function revealPoll(p, btn) {
  btn.disabled = true;
  try {
    const product = p.closed ? p.product : (await Net.post(`/api/polls/${p.msg_id}/close`)).product;
    const { total, r } = Suite.decryptTally(product, state.identity);
    await Net.post(`/api/polls/${p.msg_id}/reveal`, { total: total.toString(), r: r.toString(16) });
  } catch (err) {
    toast(err.message, 'error');
    btn.disabled = false;
  }
}

// ---------------------------------------------------------------- message menu

function messageMenu(anchor, chat, m, d) {
  const sc = schemeOf(chat);
  const ok = d?.status === 'ok';
  Panels.menu(anchor, [
    ok && !sc.textOnly ? { label: 'Reply', icon: 'reply', onClick: () => setReply(m, d.body) } : null,
    ok && d.body.t === 'text' ? { label: 'Copy text', icon: 'copy', onClick: () => copyText(d.body.text).then((ok) => toast(ok ? 'Copied' : 'Could not copy', ok ? 'info' : 'error')) } : null,
    ok && (d.body.t === 'image' || d.body.t === 'file') ? { label: 'Save', icon: 'download', onClick: () => Media.saveAttachment(d.body).catch((err) => toast(err.message, 'error')) } : null,
    { label: 'Message info', icon: 'info', onClick: () => hooks.openDrawer({ kind: 'message', chatId: chat.id, msgId: m.id }) },
    isMe(m.sender) ? {
      label: 'Delete for everyone', icon: 'trash', danger: true,
      onClick: async () => {
        if (!(await Panels.confirm('Delete this message for everyone?', { ok: 'Delete', danger: true }))) return;
        Net.post(`/api/messages/${m.id}/delete`).catch((err) => toast(err.message, 'error'));
      },
    } : null,
  ]);
}

function setReply(m, body) {
  const text = body.t === 'text' ? body.text : summary(m);
  state.replyTo = { id: m.id, sender: m.sender, text: text.length > 120 ? text.slice(0, 120) + '…' : text };
  renderComposer();
  view.input?.focus();
}

// ================================================================ composer

let lastTyping = 0;

function renderComposer() {
  const chat = state.chats.get(state.openId);
  if (!chat || !view.composer) return;
  const sc = schemeOf(chat);
  const box = clear(view.composer);
  if (state.replyTo && sc.textOnly) state.replyTo = null;
  if (sc.strength !== 'strong') {
    box.append(el('div', { class: `weak-banner ${sc.strength}` }, icon('warn', { size: 16 }),
      el('span', {}, sc.strength === 'weak'
        ? `${sc.label}: the server can break this scheme and read new messages. `
        : `${sc.label}: easily broken, and only text can be sent. `),
      el('button', { class: 'link', on: { click: () => hooks.openDrawer({ kind: 'chat', chatId: chat.id }) } }, 'Change')));
  }
  if (state.replyTo) {
    const q = el('div', { class: 'reply-bar' },
      el('div', { class: 'quote static' }, el('span', { class: 'quote-name' }, nameOf(state.replyTo.sender)), el('span', { class: 'quote-text' }, state.replyTo.text)),
      el('button', { class: 'icon-btn', title: 'Cancel reply', on: { click: () => { state.replyTo = null; renderComposer(); } } }, icon('x', { size: 18 })));
    q.querySelector('.quote').style.setProperty('--hue', hueOf(state.replyTo.sender));
    box.append(q);
  }
  const note = el('div', { class: 'compose-note muted small', hidden: true });
  const input = el('textarea', { rows: 1, placeholder: sc.textOnly ? `Type a message (${sc.label})` : 'Type a message', 'aria-label': 'Message' });
  input.value = drafts.get(chat.id) || '';
  view.input = input;
  const autosize = () => { input.style.height = 'auto'; input.style.height = `${Math.min(input.scrollHeight, 150)}px`; };
  const updateNote = () => {
    if (chat.scheme === 'hill' && input.value.trim()) {
      const { clean, dropped } = hillSanitize(input.value);
      note.hidden = false;
      note.textContent = `Will be sent as: ${clean.trim() || '(nothing)'}${dropped ? ` · ${dropped} character(s) dropped` : ''}`;
    } else note.hidden = true;
  };
  input.addEventListener('input', () => {
    drafts.set(chat.id, input.value);
    autosize();
    updateNote();
    if (Date.now() - lastTyping > 3000 && input.value.trim()) {
      lastTyping = Date.now();
      Net.post('/api/typing', { chat_id: chat.id }).catch(() => {});
    }
  });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); submitText(); }
    if (e.key === 'Escape' && state.replyTo) { state.replyTo = null; renderComposer(); }
  });
  input.addEventListener('paste', (e) => {
    const files = [...(e.clipboardData?.files || [])];
    if (files.length && !sc.textOnly) { e.preventDefault(); sendFiles(files); }
  });

  const photoInput = el('input', { type: 'file', accept: 'image/*', multiple: true, hidden: true, on: { change: () => { sendFiles([...photoInput.files], false); photoInput.value = ''; } } });
  const fileInput = el('input', { type: 'file', multiple: true, hidden: true, on: { change: () => { sendFiles([...fileInput.files], true); fileInput.value = ''; } } });
  const attach = el('button', {
    class: 'icon-btn', title: sc.textOnly ? `${sc.label} can only carry text` : 'Attach', disabled: sc.textOnly,
    on: {
      click: (e) => Panels.menu(e.currentTarget, [
        { label: 'Photo', icon: 'image', onClick: () => photoInput.click() },
        { label: 'Document', icon: 'file', onClick: () => fileInput.click() },
        { label: 'Secret sum poll', icon: 'sigma', onClick: createPoll },
      ], { above: true }),
    },
  }, icon('clip'));
  const emoji = el('button', { class: 'icon-btn', title: 'Emoji', on: { click: (e) => Panels.emojiPicker(e.currentTarget, (ch) => insertAtCursor(input, ch)) } }, icon('smile'));
  const send = el('button', { class: 'send-btn', title: 'Send (Enter)', on: { click: submitText } }, icon('send'));
  box.append(note, el('div', { class: 'composer' }, emoji, attach, input, send, photoInput, fileInput));
  requestAnimationFrame(() => { autosize(); updateNote(); });
  if (window.matchMedia('(pointer: fine)').matches) input.focus();
}

function insertAtCursor(input, text) {
  const { selectionStart: a, selectionEnd: b, value } = input;
  input.value = value.slice(0, a) + text + value.slice(b);
  input.selectionStart = input.selectionEnd = a + text.length;
  input.dispatchEvent(new Event('input'));
  input.focus();
}

function submitText() {
  const chat = state.chats.get(state.openId);
  const input = view.input;
  if (!chat || !input) return;
  const raw = input.value.replace(/^\s+|\s+$/g, '');
  if (!raw) return;
  let text = raw;
  if (chat.scheme === 'hill') {
    text = hillSanitize(raw).clean.trim();
    if (!text) return toast('The Hill cipher needs at least one letter A–Z', 'error');
  }
  const body = { t: 'text', text };
  if (state.replyTo) body.reply = state.replyTo;
  input.value = '';
  drafts.delete(chat.id);
  state.replyTo = null;
  renderComposer();
  sendBody(chat, body);
}

function newCid() { return bytesToHex(randomBytes(8)); }

// Encrypt for every current member and send. If the membership changed in the meantime the server
// answers 409 with the new list, and the message is encrypted again for exactly those people.
async function sendBody(chat, body, { prepare, localUrl } = {}) {
  const cid = newCid();
  const pend = { pending: true, cid, chat_id: chat.id, sender: state.me.username, kind: body.t === 'poll' ? 'poll' : 'msg', body, ts: Date.now(), localUrl };
  state.pending.set(cid, pend);
  if (chat.id === state.openId) { view.stick = true; schedule('messages'); }
  try {
    if (prepare) { pend.body = body = await prepare(); schedule('messages'); }
    let members = chat.members.map((x) => x.username);
    for (let attempt = 0; ; attempt++) {
      const sealed = await P.seal(chat.scheme, body, state.identity, members.map(peer));
      pend.trace = sealed.trace;
      try {
        const r = await Net.post(body.t === 'poll' ? '/api/polls' : '/api/messages', { chat_id: chat.id, envelope: sealed.envelope, cid });
        state.dec.set(r.id, { status: 'ok', body });
        state.sealTraces.set(r.id, sealed.trace);
        break;
      } catch (err) {
        if (err.status === 409 && err.data?.members && attempt < 2) { members = err.data.members; continue; }
        throw err;
      }
    }
  } catch (err) {
    pend.failed = true;
    toast(`Not sent: ${err.message}`, 'error');
    schedule('messages');
    setTimeout(() => { state.pending.delete(cid); schedule('messages'); }, 8000);
  }
}
hooks.sendBody = sendBody;

async function sendFiles(files, asDocument = false) {
  const chat = state.chats.get(state.openId);
  if (!chat || !files.length) return;
  if (schemeOf(chat).textOnly) return toast(`${schemeOf(chat).label} can only carry text`, 'error');
  for (const file of files) {
    if (file.size > Media.MAX_FILE) { toast(`${file.name} is larger than 10 MB`, 'error'); continue; }
    const isImage = !asDocument && /^image\/(png|jpe?g|gif|webp|bmp)$/.test(file.type);
    const localUrl = isImage ? URL.createObjectURL(file) : null;
    const placeholder = isImage
      ? { t: 'image', att: '', w: 300, h: 200, thumb: localUrl, mime: file.type }
      : { t: 'file', att: '', name: file.name, size: file.size, mime: file.type };
    sendBody(chat, placeholder, {
      localUrl,
      prepare: async () => {
        let bytes; let extra;
        if (isImage) {
          const img = await Media.prepareImage(file);
          bytes = img.bytes;
          extra = { t: 'image', w: img.w, h: img.h, thumb: img.thumb, mime: img.mime, size: bytes.length };
        } else {
          bytes = new Uint8Array(await file.arrayBuffer());
          extra = { t: 'file', name: file.name.slice(0, 120), mime: file.type || 'application/octet-stream', size: bytes.length };
        }
        const { ct, meta } = P.sealFile(bytes);
        const { id } = await Net.upload(chat.id, ct);
        return { ...extra, att: id, ...meta };
      },
    });
  }
}

// #main stays in the page for the whole session, so this is wired once at start-up.
function wireDrop(main) {
  main.addEventListener('dragover', (e) => {
    if (!state.openId || schemeOf(state.chats.get(state.openId)).textOnly) return;
    if (e.dataTransfer?.types.includes('Files')) { e.preventDefault(); main.classList.add('dropping'); }
  });
  main.addEventListener('dragleave', (e) => { if (e.target === main || !main.contains(e.relatedTarget)) main.classList.remove('dropping'); });
  main.addEventListener('drop', (e) => {
    main.classList.remove('dropping');
    const files = [...(e.dataTransfer?.files || [])];
    if (!files.length) return;
    e.preventDefault();
    sendFiles(files, !files.every((f) => f.type.startsWith('image/')));
  });
}

async function createPoll() {
  const chat = state.chats.get(state.openId);
  const question = await Panels.prompt('New secret sum', {
    label: 'Question',
    placeholder: 'How many hours did you study this week?',
    hint: 'Everyone adds a number. Only the total is ever decrypted.',
    maxLength: 140,
  });
  if (question) sendBody(chat, { t: 'poll', question });
}

// ================================================================ drawer

function renderDrawer() {
  const box = $('drawer');
  const open = !!state.drawer;
  box.hidden = !open;
  $('app').classList.toggle('with-drawer', open);
  if (open) Panels.renderDrawer(clear(box));
}
hooks.renderDrawer = renderDrawer;
hooks.openDrawer = (d) => { state.drawer = { ...d, prev: state.drawer }; renderDrawer(); };
hooks.closeDrawer = () => { state.drawer = null; renderDrawer(); };
hooks.backDrawer = () => { state.drawer = state.drawer?.prev || null; renderDrawer(); };

document.addEventListener('keydown', (e) => {
  if (e.key !== 'Escape' || document.querySelector('dialog[open], .popover, .lightbox')) return;
  if (state.drawer) hooks.closeDrawer();
});

// ================================================================ boot

applyTheme();
wireDrop($('main'));
// Coming back from Google: keep its answer for the sign-up form, and take it out of the address bar.
const fromGoogle = new URLSearchParams(location.hash.slice(1));
if (fromGoogle.has('google') || fromGoogle.has('google-error')) {
  if (fromGoogle.get('google')) sessionStorage.setItem(GOOGLE_TICKET, fromGoogle.get('google'));
  if (fromGoogle.get('google-error')) sessionStorage.setItem(GOOGLE_ERROR, fromGoogle.get('google-error'));
  history.replaceState(null, '', location.pathname + location.search);
}
const saved = loadSession();
if (saved) start(saved);
else showAuth(sessionStorage.getItem(SIGNUP_DRAFT) || sessionStorage.getItem(GOOGLE_ERROR) ? 'register' : 'login');
