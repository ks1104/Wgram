// panels.js — everything around the conversation: the right-hand drawer (chat info, contact info,
// message info with the math, add members), sidebar pages (new chat, new group, settings), and
// small widgets (menus, dialogs, emoji picker, photo viewer).

import { el, clear, avatar, toast, fmtClock, fmtDay, fmtLastSeen, renderSections, renderRounds, renderWire, schemeChip, valueNode } from './ui.js';
import { icon } from './icons.js';
import * as Net from './net.js';
import * as Suite from './crypto/suite.js';
import * as P from './crypto/protocol.js';
import * as Media from './media.js';
import { state, hooks, isMe, user, nameOf, otherOf, chatTitle, chatKey, myMember, schemeOf, statusOf, summary, decryptWithTrace } from './store.js';

// ================================================================ popovers

let pop = null;
function closePop() {
  pop?.remove();
  pop = null;
  document.removeEventListener('pointerdown', outside, true);
  document.removeEventListener('keydown', onPopKey, true);
}
function outside(e) { if (pop && !pop.contains(e.target)) closePop(); }
function onPopKey(e) { if (e.key === 'Escape') { e.stopPropagation(); closePop(); } }

function place(node, anchor, above) {
  closePop();
  pop = node;
  document.body.append(node);
  const r = anchor.getBoundingClientRect();
  const w = node.offsetWidth;
  const h = node.offsetHeight;
  const left = Math.min(Math.max(8, r.left + r.width / 2 - w / 2 < 8 ? 8 : r.right - w), window.innerWidth - w - 8);
  const top = above || r.bottom + h + 8 > window.innerHeight ? r.top - h - 6 : r.bottom + 6;
  node.style.left = `${Math.max(8, left)}px`;
  node.style.top = `${Math.max(8, top)}px`;
  setTimeout(() => {
    document.addEventListener('pointerdown', outside, true);
    document.addEventListener('keydown', onPopKey, true);
  });
}

export function menu(anchor, items, { above = false } = {}) {
  const node = el('div', { class: 'popover menu', role: 'menu' },
    items.filter(Boolean).map((it) => el('button', {
      class: `menu-item${it.danger ? ' danger' : ''}`, role: 'menuitem', type: 'button',
      on: { click: () => { closePop(); it.onClick(); } },
    }, icon(it.icon, { size: 18 }), it.label)));
  place(node, anchor, above);
  node.querySelector('button')?.focus();
}

export function emojiPicker(anchor, onPick) {
  const node = el('div', { class: 'popover emoji-pop', role: 'dialog', 'aria-label': 'Emoji' },
    Media.EMOJI.map((e) => el('button', { type: 'button', on: { click: () => onPick(e) } }, e)));
  place(node, anchor, true);
}

// ================================================================ dialogs

function dialog(content, onClose) {
  const d = el('dialog', { class: 'dialog' }, content);
  document.body.append(d);
  d.addEventListener('close', () => { onClose(d.returnValue, d); d.remove(); });
  d.showModal();
  return d;
}

export function confirm(text, { ok = 'OK', danger = false } = {}) {
  return new Promise((resolve) => {
    dialog(el('form', { method: 'dialog' },
      el('p', {}, text),
      el('div', { class: 'dialog-actions' },
        el('button', { value: 'cancel', class: 'btn' }, 'Cancel'),
        el('button', { value: 'ok', class: `btn ${danger ? 'danger' : 'primary'}` }, ok))),
    (v) => resolve(v === 'ok'));
  });
}

export function prompt(title, { label = '', placeholder = '', hint = '', maxLength = 140 } = {}) {
  return new Promise((resolve) => {
    const input = el('input', { placeholder, maxlength: maxLength, required: true });
    dialog(el('form', { method: 'dialog' },
      el('h3', {}, title),
      el('label', { class: 'field' }, el('span', {}, label), input, hint ? el('small', { class: 'muted' }, hint) : null),
      el('div', { class: 'dialog-actions' },
        el('button', { value: 'cancel', class: 'btn', formnovalidate: true }, 'Cancel'),
        el('button', { value: 'ok', class: 'btn primary' }, 'Send'))),
    (v) => resolve(v === 'ok' && input.value.trim() ? input.value.trim() : null));
    input.focus();
  });
}

export function lightbox(body, m) {
  const img = el('img', { alt: body.caption || 'Photo', src: m.localUrl || Media.resolved(body.att) || body.thumb });
  const close = () => { box.remove(); document.removeEventListener('keydown', onKey, true); };
  const onKey = (e) => { if (e.key === 'Escape') { e.stopPropagation(); close(); } };
  const box = el('div', { class: 'lightbox', role: 'dialog', 'aria-label': 'Photo', on: { click: (e) => { if (e.target === box || e.target === img.parentNode) close(); } } },
    el('div', { class: 'lb-bar' },
      el('div', {}, el('strong', {}, nameOf(m.sender)), el('span', { class: 'lb-time' }, ` · ${fmtDay(m.ts)}, ${fmtClock(m.ts)}`)),
      el('div', { class: 'lb-actions' },
        body.att && !m.pending ? el('button', { class: 'icon-btn', title: 'Save', on: { click: () => Media.saveAttachment(body).catch((err) => toast(err.message, 'error')) } }, icon('download')) : null,
        el('button', { class: 'icon-btn', title: 'Close', on: { click: close } }, icon('x')))),
    el('div', { class: 'lb-stage' }, img),
    body.caption ? el('p', { class: 'lb-caption' }, body.caption) : null);
  document.body.append(box);
  document.addEventListener('keydown', onKey, true);
  if (body.att && !m.pending) Media.attachmentUrl(body).then((u) => { img.src = u; }).catch(() => {});
}

// ================================================================ drawer

export function renderDrawer(box) {
  const d = state.drawer;
  try {
    if (d.kind === 'chat') return chatInfo(box, d);
    if (d.kind === 'contact') return contactInfo(box, d);
    if (d.kind === 'message') return messageInfo(box, d);
    if (d.kind === 'add-members') return addMembers(box, d);
  } catch (err) {
    console.error(err);
    box.append(el('p', { class: 'empty-note' }, err.message));
  }
  return null;
}

function drawerHead(box, title, d) {
  const back = d.prev
    ? el('button', { class: 'icon-btn', title: 'Back', on: { click: hooks.backDrawer } }, icon('back'))
    : el('button', { class: 'icon-btn', title: 'Close', on: { click: hooks.closeDrawer } }, icon('x'));
  const body = el('div', { class: 'drawer-body' });
  box.append(el('header', { class: 'drawer-head' }, back, el('h3', {}, title)), body);
  return body;
}

const section = (title, iconName, ...children) => el('section', { class: 'panel-sec' }, el('h4', {}, iconName ? icon(iconName, { size: 16 }) : null, title), ...children);

function profileCard(u) {
  return el('div', { class: 'profile-card' },
    avatar(u.display_name, u.username, { size: 'xl' }),
    el('h2', {}, u.display_name),
    el('div', { class: 'muted' }, `@${u.username}`),
    el('div', { class: `small ${u.online ? 'online' : 'muted'}` }, isMe(u.username) ? 'you' : u.online ? 'online' : fmtLastSeen(u.last_seen)),
    u.about ? el('p', { class: 'about' }, u.about) : null);
}

function chatInfo(box, d) {
  const chat = state.chats.get(d.chatId);
  if (!chat) { hooks.closeDrawer(); return; }
  const body = drawerHead(box, chat.kind === 'group' ? 'Group info' : 'Contact info', d);
  if (chat.kind === 'direct') {
    const name = otherOf(chat);
    body.append(profileCard(user(name)), encryptionSection(chat, true), securitySection(name), mediaSection(chat), keysSection(name));
    return;
  }
  const admin = myMember(chat)?.role === 'admin';
  const title = admin
    ? el('input', { class: 'title-input', value: chat.title, maxlength: 60, 'aria-label': 'Group name' })
    : el('h2', {}, chat.title);
  if (admin) {
    title.addEventListener('change', async () => {
      const t = title.value.trim();
      if (!t || t === chat.title) { title.value = chat.title; return; }
      try { await Net.post(`/api/chats/${chat.id}/update`, { title: t }); } catch (err) { toast(err.message, 'error'); title.value = chat.title; }
    });
  }
  body.append(
    el('div', { class: 'profile-card' }, avatar(chat.title, chatKey(chat), { size: 'xl', group: true }), title,
      el('div', { class: 'muted' }, `Group · ${chat.members.length} members`),
      el('div', { class: 'muted small' }, `Created by ${nameOf(chat.created_by, 'you')} on ${new Date(chat.created).toLocaleDateString()}`)),
    encryptionSection(chat, admin),
    membersSection(chat, admin),
    mediaSection(chat),
    el('section', { class: 'panel-sec' }, el('button', {
      class: 'btn danger full',
      on: {
        click: async () => {
          if (!(await confirm(`Leave “${chat.title}”? You will stop receiving its messages.`, { ok: 'Leave', danger: true }))) return;
          Net.post(`/api/chats/${chat.id}/leave`).catch((err) => toast(err.message, 'error'));
        },
      },
    }, icon('logout', { size: 18 }), 'Leave group')));
}

function schemeSelect(current, { groupChat, disabled = false } = {}) {
  const select = el('select', { disabled, 'aria-label': 'Encryption scheme' });
  for (const g of [...new Set(P.SCHEMES.map((s) => s.group))]) {
    const og = el('optgroup', { label: g });
    for (const s of P.SCHEMES.filter((x) => x.group === g)) {
      og.append(el('option', { value: s.id, disabled: s.direct && groupChat, selected: s.id === current }, s.label));
    }
    select.append(og);
  }
  return select;
}

function encryptionSection(chat, canEdit) {
  const sc = schemeOf(chat);
  const select = schemeSelect(chat.scheme, { groupChat: chat.kind === 'group', disabled: !canEdit });
  select.addEventListener('change', async () => {
    const next = P.schemeById(select.value);
    if (next.strength !== 'strong' && !(await confirm(`${next.label} is deliberately weak. ${next.how} Switch anyway?`, { ok: 'Switch', danger: true }))) {
      select.value = chat.scheme;
      return;
    }
    try { await Net.post(`/api/chats/${chat.id}/update`, { scheme: select.value }); } catch (err) { toast(err.message, 'error'); select.value = chat.scheme; }
  });
  return section('Encryption', 'lock',
    el('div', { class: `scheme-card ${sc.strength}` },
      el('div', { class: 'scheme-top' }, el('strong', {}, sc.label), schemeChip(sc.id, { short: true })),
      el('p', { class: 'small' }, `${sc.long}.`),
      el('p', { class: 'small muted' }, sc.how)),
    el('label', { class: 'field' }, el('span', {}, canEdit ? 'Encrypt new messages with' : 'Only group admins can change this'), select),
    el('p', { class: 'muted small' }, 'Every message gets its own random AES-128 key. The scheme decides how that key is locked for each member. Messages already sent keep the scheme they were sent with.'));
}

function securitySection(name) {
  const mine = state.peerMe.fingerprint;
  if (isMe(name)) return section('Your fingerprint', 'shield', el('div', { class: 'mono fp' }, mine));
  const u = user(name);
  const code = Suite.safetyNumber(mine, u.fingerprint);
  return section('Security code', 'shield',
    el('div', { class: 'safety' }, code.split(' ').map((g) => el('span', {}, g))),
    el('p', { class: 'muted small' }, `Compare this code with ${u.display_name} in person or on a call. If you both see the same code, nobody, not even the server, has swapped the keys between you.`),
    el('dl', { class: 'fp-list' },
      el('dt', {}, 'Your fingerprint'), el('dd', { class: 'mono' }, mine),
      el('dt', {}, `${u.display_name}'s fingerprint`), el('dd', { class: 'mono' }, u.fingerprint)));
}

const bits = (hex) => `${BigInt('0x' + hex).toString(2).length} bits`;

function keysSection(name) {
  const b = isMe(name) ? Suite.publicBundle(state.identity) : user(name).bundle;
  const rows = [
    ['RSA modulus n', `${bits(b.rsa.n)} · e = ${BigInt('0x' + b.rsa.e)}`, BigInt('0x' + b.rsa.n).toString()],
    ['Rabin modulus n = p·q', bits(b.rabin.n), BigInt('0x' + b.rabin.n).toString()],
    ['Paillier modulus n', bits(b.paillier.n), BigInt('0x' + b.paillier.n).toString()],
    ['Diffie–Hellman public value A = 2ᵃ mod p', `RFC 3526 group 14 (2048-bit p)`, BigInt('0x' + b.dh.y).toString()],
    ['ECDH key on secp256k1', 'point Q = d·G', `(${BigInt('0x' + b.ecdh.secp256k1.x)}, ${BigInt('0x' + b.ecdh.secp256k1.y)})`],
    ['EC-ElGamal key on secp256k1', 'point P = d·G', `(${BigInt('0x' + b.eceg.secp256k1.x)}, ${BigInt('0x' + b.eceg.secp256k1.y)})`],
    ['ECDH key on the report curve (weak)', 'y² = x³ + 5x + 87 mod 524287', `(${BigInt('0x' + b.ecdh.toy.x)}, ${BigInt('0x' + b.ecdh.toy.y)})`],
    ['EC-ElGamal key on the report curve (weak)', 'same curve', `(${BigInt('0x' + b.eceg.toy.x)}, ${BigInt('0x' + b.eceg.toy.y)})`],
  ];
  return el('details', { class: 'panel-sec keys' },
    el('summary', {}, icon('key', { size: 16 }), 'Public keys'),
    el('p', { class: 'muted small' }, 'Generated in the browser at sign-up and published so that others can encrypt to this account.'),
    el('dl', { class: 'key-list' }, rows.map(([label, note, value]) => [el('dt', {}, label, el('small', { class: 'muted' }, ` ${note}`)), el('dd', {}, valueNode(value))])));
}

function mediaSection(chat) {
  const photos = (state.msgs.get(chat.id)?.list || [])
    .map((m) => ({ m, d: state.dec.get(m.id) }))
    .filter(({ m, d }) => !m.deleted && d?.status === 'ok' && d.body.t === 'image')
    .slice(-12).reverse();
  if (!photos.length) return null;
  return section('Photos', 'image', el('div', { class: 'media-grid' }, photos.map(({ m, d }) => {
    const img = el('img', { src: Media.resolved(d.body.att) || d.body.thumb, alt: 'Photo' });
    if (!Media.resolved(d.body.att)) Media.attachmentUrl(d.body).then((u) => { img.src = u; }).catch(() => {});
    return el('button', { class: 'media-thumb', on: { click: () => lightbox(d.body, m) } }, img);
  })));
}

function membersSection(chat, admin) {
  const members = [...chat.members].sort((a, b) => (isMe(a.username) ? -1 : isMe(b.username) ? 1 : 0)
    || (a.role === 'admin' ? -1 : 0) - (b.role === 'admin' ? -1 : 0) || nameOf(a.username).localeCompare(nameOf(b.username)));
  return section(`${chat.members.length} members`, 'group',
    admin ? el('button', { class: 'chat-item action', on: { click: () => hooks.openDrawer({ kind: 'add-members', chatId: chat.id }) } },
      el('span', { class: 'avatar action' }, icon('plus')), el('div', { class: 'ci-body' }, el('span', { class: 'ci-name' }, 'Add members'))) : null,
    members.map((mem) => {
      const u = user(mem.username);
      const row = el('div', { class: 'member-row' },
        el('button', {
          class: 'chat-item person', disabled: isMe(mem.username),
          on: { click: () => hooks.openDrawer({ kind: 'contact', username: mem.username }) },
        },
        avatar(u.display_name, u.username, { online: u.online }),
        el('div', { class: 'ci-body' },
          el('div', { class: 'ci-top' }, el('span', { class: 'ci-name' }, isMe(mem.username) ? 'You' : u.display_name), mem.role === 'admin' ? el('span', { class: 'tag' }, 'admin') : null),
          el('div', { class: 'ci-bottom' }, el('span', { class: 'ci-preview muted' }, u.about || `@${u.username}`)))));
      if (admin && !isMe(mem.username)) {
        row.append(el('button', {
          class: 'icon-btn remove', title: `Remove ${u.display_name}`,
          on: {
            click: async () => {
              if (!(await confirm(`Remove ${u.display_name} from “${chat.title}”?`, { ok: 'Remove', danger: true }))) return;
              Net.post(`/api/chats/${chat.id}/remove`, { username: mem.username }).catch((err) => toast(err.message, 'error'));
            },
          },
        }, icon('x', { size: 16 })));
      }
      return row;
    }));
}

function contactInfo(box, d) {
  const u = user(d.username);
  const body = drawerHead(box, 'Contact info', d);
  body.append(profileCard(u));
  if (!isMe(u.username)) {
    body.append(el('div', { class: 'panel-sec' }, el('button', { class: 'btn primary full', on: { click: () => { hooks.closeDrawer(); hooks.openDirect(u.username); } } }, icon('chat', { size: 18 }), 'Message')));
  }
  body.append(securitySection(u.username), keysSection(u.username));
}

const traceCache = new Map();
function traceFor(m) {
  if (!traceCache.has(m.id)) traceCache.set(m.id, decryptWithTrace(m));
  return traceCache.get(m.id);
}

function messageInfo(box, d) {
  const chat = state.chats.get(d.chatId);
  const m = (state.msgs.get(d.chatId)?.list || []).find((x) => x.id === d.msgId);
  const body = drawerHead(box, 'Message info', d);
  if (!chat || !m) { body.append(el('p', { class: 'empty-note' }, 'This message is no longer available.')); return; }
  const sc = m.envelope ? P.schemeById(m.envelope.scheme) : null;
  body.append(el('div', { class: 'info-preview' },
    el('div', { class: 'muted small' }, `${nameOf(m.sender)} · ${fmtDay(m.ts)}, ${fmtClock(m.ts)}`),
    el('p', {}, summary(m)),
    el('div', { class: 'info-tags' }, sc ? schemeChip(sc.id) : null, el('span', { class: 'muted small' }, `${m.size} bytes stored on the server`))));

  if (isMe(m.sender)) {
    const others = chat.members.filter((x) => !isMe(x.username) && x.joined_after < m.id);
    const read = others.filter((x) => x.read >= m.id);
    const delivered = others.filter((x) => x.delivered >= m.id && x.read < m.id);
    const waiting = others.filter((x) => x.delivered < m.id);
    const list = (title, iconName, cls, people) => (people.length ? el('div', { class: 'receipt-group' },
      el('div', { class: `receipt-title ${cls}` }, icon(iconName, { size: 16 }), title),
      people.map((x) => el('div', { class: 'receipt-name' }, avatar(nameOf(x.username), x.username, { size: 'sm' }), nameOf(x.username)))) : null);
    body.append(section('Delivery', null,
      others.length ? null : el('p', { class: 'muted small' }, 'Nobody else was in the chat.'),
      list('Read', 'checks', 'read', read), list('Delivered', 'checks', '', delivered), list('Sent, not yet delivered', 'check', '', waiting)));
  }

  const tabs = [
    state.sealTraces.has(m.id) ? ['enc', 'Encryption'] : null,
    ['dec', 'Decryption'],
    sc && !sc.textOnly ? ['rounds', 'AES rounds'] : null,
    ['wire', 'On the wire'],
  ].filter(Boolean);
  if (!tabs.some(([k]) => k === d.tab)) d.tab = tabs[0][0];
  const content = el('div', { class: 'tab-body' });
  const bar = el('div', { class: 'tabs', role: 'tablist' }, tabs.map(([k, label]) => el('button', {
    class: `tab${d.tab === k ? ' active' : ''}`, role: 'tab', on: { click: () => { d.tab = k; hooks.renderDrawer(); } },
  }, label)));
  body.append(el('section', { class: 'panel-sec math' }, el('h4', {}, icon('sigma', { size: 16 }), 'The math behind this message'), bar, content));

  if (m.deleted || !m.envelope) { content.append(el('p', { class: 'muted small' }, 'The ciphertext was deleted from the server.')); return; }
  if (d.tab === 'wire') {
    content.append(el('p', { class: 'muted small' },
      sc.textOnly ? 'A classical cipher: the text itself is enciphered, with a key taken from the ECDH secret.'
        : `body = AES-128-CBC under a fresh key K; keys = one copy of K per member, locked with ${sc.label.replace(' + AES-128', '')}.`),
    renderWire(m.envelope));
    return;
  }
  if (d.tab === 'enc') {
    const t = state.sealTraces.get(m.id);
    content.append(el('p', { class: 'muted small' }, 'What your browser did when you sent this.'), ...renderSections(t.sections));
    return;
  }
  content.append(el('p', { class: 'muted small' }, el('span', { class: 'spinner' }), ' Working it out…'));
  traceFor(m).then((r) => {
    clear(content);
    if (d.tab === 'dec') {
      content.append(el('p', { class: 'muted small' }, isMe(m.sender) ? 'How your browser opens your own copy of this message.' : 'How your browser opened this message with your private key.'),
        ...renderSections(r.trace.sections));
    } else if (d.tab === 'rounds') {
      const rounds = r.trace.rounds || state.sealTraces.get(m.id)?.rounds;
      content.append(rounds ? renderRounds(rounds) : el('p', { class: 'muted small' }, 'No AES rounds for this message.'));
    }
  }).catch((err) => { clear(content).append(el('p', { class: 'bad small' }, err.message)); });
}

function addMembers(box, d) {
  const chat = state.chats.get(d.chatId);
  if (!chat) { hooks.closeDrawer(); return; }
  d.selected = d.selected || new Set();
  const body = drawerHead(box, 'Add members', d);
  const inChat = new Set(chat.members.map((x) => x.username));
  const candidates = [...state.users.values()].filter((u) => !inChat.has(u.username)).sort((a, b) => a.display_name.localeCompare(b.display_name));
  const addBtn = el('button', { class: 'btn primary full', disabled: !d.selected.size }, d.selected.size ? `Add ${d.selected.size}` : 'Add');
  addBtn.addEventListener('click', async () => {
    addBtn.disabled = true;
    try {
      await Net.post(`/api/chats/${chat.id}/members`, { usernames: [...d.selected] });
      toast('Added. They will see messages sent from now on.');
      hooks.backDrawer();
    } catch (err) { toast(err.message, 'error'); addBtn.disabled = false; }
  });
  body.append(
    el('p', { class: 'muted small panel-pad' }, 'New members can read messages sent after they join. Earlier messages were never encrypted for them.'),
    candidates.length ? candidates.map((u) => selectable(u, d.selected, () => hooks.renderDrawer())) : el('p', { class: 'empty-note' }, 'Everyone on this server is already in the group.'),
    el('div', { class: 'panel-sec sticky-foot' }, addBtn));
}

function selectable(u, selected, onChange) {
  const on = selected.has(u.username);
  return hooks.personItem(u, () => {
    if (selected.has(u.username)) selected.delete(u.username); else selected.add(u.username);
    onChange();
  }, el('span', { class: `checkbox${on ? ' on' : ''}`, 'aria-hidden': 'true' }, on ? icon('check', { size: 14 }) : null));
}

// ================================================================ sidebar pages

export function renderSide(side) {
  if (state.side === 'new-chat') return newChat(side);
  if (state.side === 'new-group') return newGroup(side);
  if (state.side === 'settings') return settings(side);
  return null;
}

function sideHead(side, title, onBack = () => { state.side = 'chats'; hooks.renderSidebar(); }) {
  side.append(el('header', { class: 'side-head page' }, el('button', { class: 'icon-btn', title: 'Back', on: { click: onBack } }, icon('back')), el('h2', {}, title)));
}

function newChat(side) {
  sideHead(side, 'New chat');
  const list = el('div', { class: 'chat-list' });
  const search = el('input', { type: 'search', placeholder: 'Search people', 'aria-label': 'Search people' });
  const render = () => {
    clear(list);
    const q = search.value.trim().toLowerCase();
    const people = [...state.users.values()].filter((u) => !isMe(u.username) && (!q || u.username.includes(q) || u.display_name.toLowerCase().includes(q)))
      .sort((a, b) => a.display_name.localeCompare(b.display_name));
    list.append(el('button', { class: 'chat-item action', on: { click: () => { state.side = 'new-group'; hooks.renderSidebar(); } } },
      el('span', { class: 'avatar action' }, icon('group')), el('div', { class: 'ci-body' }, el('span', { class: 'ci-name' }, 'New group'))),
    el('div', { class: 'list-label' }, 'People on this server'));
    if (!people.length) {
      list.append(el('p', { class: 'empty-note' }, q ? `No one matches “${search.value}”.`
        : 'No one else has an account yet. Open this page in another browser or a private window and create a second account to try it out.'));
    }
    for (const u of people) list.append(hooks.personItem(u, () => { state.side = 'chats'; hooks.openDirect(u.username); }));
  };
  search.addEventListener('input', render);
  side.append(el('div', { class: 'side-search' }, icon('search', { size: 16 }), search), list);
  render();
  search.focus();
}

function newGroup(side) {
  const g = state.groupDraft || (state.groupDraft = { sel: new Set(), step: 1, title: '', scheme: P.DEFAULT_SCHEME });
  const back = () => {
    if (g.step === 2) { g.step = 1; hooks.renderSidebar(); return; }
    state.groupDraft = null;
    state.side = 'chats';
    hooks.renderSidebar();
  };
  if (g.step === 1) {
    sideHead(side, 'Add group members', back);
    const chips = el('div', { class: 'chips' }, [...g.sel].map((n) => el('button', {
      class: 'chip-person', on: { click: () => { g.sel.delete(n); hooks.renderSidebar(); } },
    }, avatar(nameOf(n), n, { size: 'sm' }), nameOf(n), icon('x', { size: 12 }))));
    const list = el('div', { class: 'chat-list' });
    const search = el('input', { type: 'search', placeholder: 'Search people', 'aria-label': 'Search people' });
    const render = () => {
      clear(list);
      const q = search.value.trim().toLowerCase();
      const people = [...state.users.values()].filter((u) => !isMe(u.username) && (!q || u.username.includes(q) || u.display_name.toLowerCase().includes(q)))
        .sort((a, b) => a.display_name.localeCompare(b.display_name));
      if (!people.length) list.append(el('p', { class: 'empty-note' }, q ? 'No one matches.' : 'No one else has an account yet.'));
      for (const u of people) list.append(selectable(u, g.sel, () => hooks.renderSidebar()));
    };
    search.addEventListener('input', render);
    side.append(chips, el('div', { class: 'side-search' }, icon('search', { size: 16 }), search), list,
      el('div', { class: 'side-foot' }, el('button', {
        class: 'btn primary full', disabled: !g.sel.size, on: { click: () => { g.step = 2; hooks.renderSidebar(); } },
      }, g.sel.size ? `Next · ${g.sel.size} selected` : 'Pick at least one person')));
    render();
    return;
  }
  sideHead(side, 'New group', back);
  const title = el('input', { value: g.title, maxlength: 60, placeholder: 'Group name', required: true, 'aria-label': 'Group name' });
  title.addEventListener('input', () => { g.title = title.value; });
  const scheme = schemeSelect(g.scheme, { groupChat: true });
  const info = el('p', { class: 'muted small' }, P.schemeById(g.scheme).how);
  scheme.addEventListener('change', () => { g.scheme = scheme.value; info.textContent = P.schemeById(g.scheme).how; });
  const create = el('button', { class: 'btn primary full' }, 'Create group');
  create.addEventListener('click', async () => {
    if (!title.value.trim()) { title.focus(); return toast('Give the group a name', 'error'); }
    create.disabled = true;
    try {
      const r = await Net.post('/api/chats', { kind: 'group', title: title.value.trim(), members: [...g.sel], scheme: g.scheme });
      state.groupDraft = null;
      state.chats.set(r.chat.id, r.chat);
      state.side = 'chats';
      hooks.openChat(r.chat.id);
    } catch (err) {
      toast(err.message, 'error');
      create.disabled = false;
    }
  });
  side.append(el('div', { class: 'side-form' },
    el('div', { class: 'profile-card' }, avatar(g.title || 'Group', 'new-group', { size: 'xl', group: true })),
    el('label', { class: 'field' }, el('span', {}, 'Group name'), title),
    el('label', { class: 'field' }, el('span', {}, 'Encryption'), scheme), info,
    el('div', { class: 'list-label' }, `Members: you and ${g.sel.size} other${g.sel.size === 1 ? '' : 's'}`),
    el('div', { class: 'chips' }, [...g.sel].map((n) => el('span', { class: 'chip-person' }, avatar(nameOf(n), n, { size: 'sm' }), nameOf(n)))),
    create));
  title.focus();
}

// What you gave at sign-up. The server sends it to you alone; it stores the contact details only as a
// keyed hash, so all it can show here is a masked hint.
function privateDetails(p) {
  if (!p || (p.age == null && !p.contact?.email && !p.contact?.phone)) return null;
  const gmail = p.contact?.email && (p.contact.google ? `${p.contact.email} (confirmed by Google)` : p.contact.email);
  const rows = [['Age', p.age], ['Gmail', gmail], ['Contact number', p.contact?.phone]].filter(([, v]) => v != null);
  return section('Only you can see this', 'lock',
    el('dl', { class: 'key-list' }, rows.map(([label, v]) => [el('dt', {}, label), el('dd', {}, String(v))])),
    el('p', { class: 'muted small' }, 'Asked at sign-up so one person has one account. The server keeps only a keyed hash of your Gmail and number, never the address or number itself.'));
}

function settings(side) {
  sideHead(side, 'Profile and settings');
  const me = state.me;
  const name = el('input', { value: me.display_name, maxlength: 40, 'aria-label': 'Your name' });
  const about = el('input', { value: me.about || '', maxlength: 140, placeholder: 'Hey there! I am using Wgram.', 'aria-label': 'About' });
  const save = async (field, input) => {
    try { await Net.post('/api/profile', { [field]: input.value.trim() }); toast('Saved'); } catch (err) { toast(err.message, 'error'); }
  };
  name.addEventListener('change', () => { if (name.value.trim()) save('display_name', name); });
  about.addEventListener('change', () => save('about', about));

  const theme = el('select', { 'aria-label': 'Theme' }, ['system', 'light', 'dark'].map((t) => el('option', { value: t, selected: (localStorage.getItem('ee-theme') || 'system') === t }, t[0].toUpperCase() + t.slice(1))));
  theme.addEventListener('change', () => { localStorage.setItem('ee-theme', theme.value); hooks.applyTheme(); });

  const notifyOn = localStorage.getItem('ee-notify') === 'on' && 'Notification' in window && Notification.permission === 'granted';
  const notify = el('input', { type: 'checkbox', checked: notifyOn });
  notify.addEventListener('change', async () => {
    if (!notify.checked) { localStorage.removeItem('ee-notify'); return; }
    if (!('Notification' in window)) { notify.checked = false; return toast('This browser does not support notifications', 'error'); }
    const perm = await Notification.requestPermission();
    if (perm === 'granted') localStorage.setItem('ee-notify', 'on');
    else { notify.checked = false; toast('Notifications are blocked for this site', 'error'); }
  });

  const k = state.identity.keys;
  const secret = [
    ['RSA private exponent d', k.rsa.d], ['RSA primes p and q', `${k.rsa.p}, ${k.rsa.q}`],
    ['Rabin primes p and q', `${k.rabin.p}, ${k.rabin.q}`], ['Paillier λ', k.paillier.lam],
    ['Diffie–Hellman exponent a', k.dh.x], ['ECDH d (secp256k1)', k.ecdh.secp256k1.d], ['EC-ElGamal d (secp256k1)', k.eceg.secp256k1.d],
  ];

  side.append(el('div', { class: 'side-scroll' },
    el('div', { class: 'profile-card' }, avatar(me.display_name, me.username, { size: 'xl' }), el('div', { class: 'muted' }, `@${me.username}`)),
    el('div', { class: 'side-form' },
      el('label', { class: 'field' }, el('span', {}, 'Your name'), name),
      el('label', { class: 'field' }, el('span', {}, 'About'), about)),
    privateDetails(me.private),
    section('Security', 'shield',
      el('p', { class: 'muted small' }, 'Your fingerprint. Contacts see the same value next to your name.'),
      el('div', { class: 'mono fp' }, state.peerMe.fingerprint),
      el('details', { class: 'secret-keys' },
        el('summary', {}, 'Show my private keys'),
        el('p', { class: 'bad small' }, 'Anyone who sees these can read your messages. They exist only in this browser; the server holds them encrypted with your password.'),
        el('dl', { class: 'key-list' }, secret.map(([label, v]) => [el('dt', {}, label), el('dd', {}, valueNode(String(v)))]))),
      keysSection(me.username)),
    section('Appearance', null, el('label', { class: 'field' }, el('span', {}, 'Theme'), theme)),
    section('Notifications', 'bell', el('label', { class: 'check' }, notify, ' Show a notification for new messages while this tab is in the background')),
    state.eveEnabled ? section('What the server sees', 'eye',
      el('p', { class: 'muted small' }, 'The eavesdropper console shows everything stored on this server, ciphertext only, and breaks the weak demo schemes live.'),
      el('a', { class: 'btn full', href: '/eve', target: '_blank', rel: 'noopener' }, icon('eye', { size: 18 }), 'Open the Eve console')) : null,
    el('section', { class: 'panel-sec' }, el('button', { class: 'btn danger full', on: { click: () => hooks.signOut() } }, icon('logout', { size: 18 }), 'Log out')),
    el('p', { class: 'muted small side-about' }, 'Wgram · built on the SciMathSoc Encrypting Equations project, IIT Kanpur. RSA, Rabin, Paillier, Diffie–Hellman, ECDH, EC-ElGamal, AES-128, Affine and Hill, implemented from scratch.')));
}
