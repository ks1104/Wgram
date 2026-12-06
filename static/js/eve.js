// eve.js — the eavesdropper console. Mirrors everything the server stores (accounts, public keys,
// chat membership, ciphertext) and tries to break each message using only that public information.
// Strong schemes stay locked; the deliberately weak demo schemes fall to the attacks in attacks.js.

import { el, clear, avatar, fmtClock, fmtDay, fmtBytes, renderSections, renderRounds, renderWire, schemeChip, valueNode } from './ui.js';
import { icon } from './icons.js';
import * as P from './crypto/protocol.js';
import { attackEnvelope } from './crypto/attacks.js';

document.documentElement.dataset.theme = localStorage.getItem('ee-theme') || 'system';
document.getElementById('eve-mark').append(icon('eye', { size: 24 }));

const $ = (id) => document.getElementById(id);
const S = {
  users: new Map(), // username → user (with public key bundle)
  chats: new Map(), // chat id → chat (members, scheme)
  msgs: new Map(), // message id → message (envelope = ciphertext)
  polls: new Map(), // message id → poll (encrypted votes, product)
  atts: new Map(), // attachment id → { chat_id, uploader, size }
  results: new Map(), // message id → attack result
  selected: null,
  filter: 'all', // all | broken | locked | system
  chatFilter: null,
  connected: false,
};
const queue = [];
let attacking = false;

// ---------------------------------------------------------------- helpers

const nameOf = (n) => S.users.get(n)?.display_name || n;
const peers = () => new Map([...S.users.values()].map((u) => [u.username, P.peerOf(u)]));
const isWeak = (m) => m.envelope && P.schemeById(m.envelope.scheme)?.strength !== 'strong' && m.envelope.scheme !== 'hill';
const autoAttack = () => $('auto-attack').checked;

function chatLabel(c) {
  if (!c) return '?';
  if (c.kind === 'group') return c.title;
  return c.members.map((x) => x.username).join(' ↔ ');
}

function describeSystem(s) {
  const list = (ns) => ns.map(nameOf).join(', ');
  switch (s.type) {
    case 'created': return `${nameOf(s.actor)} created the group “${s.title}”`;
    case 'added': return `${nameOf(s.actor)} added ${list(s.targets)}`;
    case 'removed': return `${nameOf(s.actor)} removed ${nameOf(s.target)}`;
    case 'left': return `${nameOf(s.actor)} left`;
    case 'title': return `${nameOf(s.actor)} renamed the group to “${s.title}”`;
    case 'scheme': return `${nameOf(s.actor)} switched encryption to ${P.schemeById(s.scheme)?.label || s.scheme}`;
    default: return 'group updated';
  }
}

function bodySummary(b) {
  if (!b) return '';
  if (b.t === 'text') return b.text;
  if (b.t === 'image') return `📷 Photo${b.caption ? ` · ${b.caption}` : ''}`;
  if (b.t === 'file') return `📄 ${b.name} (${fmtBytes(b.size)})`;
  if (b.t === 'poll') return `Σ Secret sum: ${b.question}`;
  return '(unknown message type)';
}

// ---------------------------------------------------------------- attacks (queued, so the page stays responsive)

function enqueue(m) {
  if (!isWeak(m) || m.deleted || S.results.has(m.id)) return;
  S.results.set(m.id, { status: 'pending' });
  queue.push(m.id);
  pump();
}

function pump() {
  if (attacking || !queue.length) return;
  attacking = true;
  setTimeout(() => {
    const id = queue.shift();
    const m = S.msgs.get(id);
    try {
      const t0 = performance.now();
      const r = attackEnvelope(m.envelope, m.sender, peers());
      S.results.set(id, { status: r.ok ? 'ok' : 'fail', ...r, ms: performance.now() - t0 });
    } catch (err) {
      S.results.set(id, { status: 'fail', reason: err.message });
    }
    attacking = false;
    render();
    pump();
  }, 0);
}

function runAttack(m) {
  S.results.delete(m.id);
  enqueue(m);
  render();
}

// ---------------------------------------------------------------- live stream

function connect() {
  const es = new EventSource('/api/eve/stream');
  const on = (ev, fn) => es.addEventListener(ev, (e) => { fn(JSON.parse(e.data)); render(); });
  on('snapshot', (s) => {
    S.connected = true;
    S.users = new Map(s.users.map((u) => [u.username, u]));
    S.chats = new Map(s.chats.map((c) => [c.id, c]));
    S.msgs = new Map(s.messages.map((m) => [m.id, m]));
    S.polls = new Map(s.polls.map((p) => [p.msg_id, p]));
    S.atts = new Map(s.attachments.map((a) => [a.id, a]));
    if (autoAttack()) for (const m of S.msgs.values()) enqueue(m);
  });
  on('user', (u) => S.users.set(u.username, u));
  on('chat', (c) => S.chats.set(c.id, c));
  on('message', ({ message: m, poll }) => {
    S.msgs.set(m.id, m);
    if (poll) S.polls.set(poll.msg_id, poll);
    if (autoAttack()) enqueue(m);
  });
  on('message_update', ({ message: m }) => {
    S.msgs.set(m.id, m);
    if (m.deleted) S.results.delete(m.id);
  });
  on('receipt', (r) => {
    const mem = S.chats.get(r.chat_id)?.members.find((x) => x.username === r.username);
    if (mem) { mem.delivered = Math.max(mem.delivered, r.delivered); mem.read = Math.max(mem.read, r.read); }
  });
  on('poll', (p) => S.polls.set(p.msg_id, p));
  on('attachment', (a) => S.atts.set(a.id, a));
  es.onerror = () => { S.connected = false; render(); };
  es.onopen = () => { S.connected = true; render(); };
}

$('auto-attack').addEventListener('change', () => {
  if (autoAttack()) for (const m of S.msgs.values()) enqueue(m);
});

// ---------------------------------------------------------------- rendering

let frame = 0;
function render() {
  if (!frame) frame = requestAnimationFrame(() => { frame = 0; renderSide(); renderFilters(); renderTraffic(); renderDetail(); });
}

function renderSide() {
  const side = clear($('eve-side'));
  const conn = $('eve-conn');
  conn.textContent = S.connected ? 'live' : 'reconnecting…';
  conn.classList.toggle('live', S.connected);

  const msgs = [...S.msgs.values()].filter((m) => m.kind !== 'system');
  const bytes = msgs.reduce((s, m) => s + (m.size || 0), 0) + [...S.atts.values()].reduce((s, a) => s + a.size, 0);
  const broken = [...S.results.values()].filter((r) => r.status === 'ok').length;
  side.append(el('section', { class: 'panel-sec' },
    el('h4', {}, icon('eye', { size: 16 }), 'What Eve holds'),
    el('div', { class: 'stat-grid' },
      el('div', { class: 'stat' }, el('strong', {}, S.users.size), el('span', {}, 'accounts')),
      el('div', { class: 'stat' }, el('strong', {}, S.chats.size), el('span', {}, 'chats')),
      el('div', { class: 'stat' }, el('strong', {}, msgs.length), el('span', {}, 'encrypted messages')),
      el('div', { class: 'stat' }, el('strong', {}, broken), el('span', {}, 'broken')),
      el('div', { class: 'stat' }, el('strong', {}, S.atts.size), el('span', {}, 'encrypted files')),
      el('div', { class: 'stat' }, el('strong', {}, fmtBytes(bytes)), el('span', {}, 'of ciphertext')))));

  const counts = new Map();
  for (const m of msgs) if (m.envelope) counts.set(m.envelope.scheme, (counts.get(m.envelope.scheme) || 0) + 1);
  if (counts.size) {
    side.append(el('section', { class: 'panel-sec' }, el('h4', {}, icon('lock', { size: 16 }), 'Schemes in use'),
      [...counts.entries()].sort((a, b) => b[1] - a[1]).map(([id, n]) => el('div', { class: 'scheme-count' }, schemeChip(id), el('span', { class: 'muted' }, `${n} message${n === 1 ? '' : 's'}`)))));
  }

  side.append(el('section', { class: 'panel-sec' },
    el('h4', {}, icon('group', { size: 16 }), 'Who talks to whom'),
    el('p', { class: 'muted small' }, 'Metadata is not encrypted: the server must know who is in each chat to deliver messages.'),
    S.chats.size ? [...S.chats.values()].map((c) => el('button', {
      class: `eve-chat${S.chatFilter === c.id ? ' active' : ''}`,
      on: { click: () => { S.chatFilter = S.chatFilter === c.id ? null : c.id; render(); } },
    },
    el('div', { class: 'eve-chat-top' }, el('strong', {}, chatLabel(c)), schemeChip(c.scheme, { short: true })),
    el('span', { class: 'muted small' }, c.kind === 'group' ? `${c.members.length} members: ${c.members.map((x) => x.username).join(', ')}` : 'direct chat'))) : el('p', { class: 'muted small' }, 'No chats yet.')));

  side.append(el('section', { class: 'panel-sec' },
    el('h4', {}, icon('key', { size: 16 }), 'Key directory'),
    el('p', { class: 'muted small' }, 'Public keys and password-encrypted key vaults. Eve has the vaults too, but each is locked with a key derived from its owner’s password (PBKDF2, 300,000 rounds).'),
    S.users.size ? [...S.users.values()].map((u) => el('div', { class: 'eve-user' },
      avatar(u.display_name, u.username, { online: u.online }),
      el('div', { class: 'eve-user-text' }, el('span', {}, `${u.display_name} `, el('span', { class: 'muted small' }, `@${u.username}`)), el('span', { class: 'mono' }, u.fingerprint)))) : el('p', { class: 'muted small' }, 'No accounts yet.')));
}

function verdictOf(m) {
  if (m.kind === 'system') return 'system';
  if (m.deleted) return 'deleted';
  const r = S.results.get(m.id);
  if (r?.status === 'ok') return 'broken';
  return 'locked';
}

function renderFilters() {
  const box = clear($('eve-filters'));
  const all = [...S.msgs.values()];
  const count = (v) => all.filter((m) => v === 'all' || verdictOf(m) === v).length;
  for (const [v, label] of [['all', 'All'], ['broken', 'Broken'], ['locked', 'Locked'], ['system', 'Server-visible events']]) {
    box.append(el('button', { class: `filter${S.filter === v ? ' active' : ''}`, on: { click: () => { S.filter = v; render(); } } }, `${label} · ${count(v)}`));
  }
  if (S.chatFilter) {
    box.append(el('button', { class: 'filter active', on: { click: () => { S.chatFilter = null; render(); } } }, `${chatLabel(S.chats.get(S.chatFilter))} ×`));
  }
}

function verdictCell(m) {
  if (m.kind === 'system') return el('div', { class: 'verdict sys' }, icon('eye', { size: 14 }), el('span', {}, describeSystem(m.system)));
  if (m.deleted) return el('div', { class: 'verdict locked' }, icon('trash', { size: 14 }), 'deleted: ciphertext erased');
  const sc = P.schemeById(m.envelope.scheme);
  const r = S.results.get(m.id);
  if (r?.status === 'ok') return el('div', { class: 'verdict broken' }, icon('warn', { size: 14 }), el('div', {}, 'BROKEN ', el('span', { class: 'plain preview' }, bodySummary(r.body))));
  if (r?.status === 'pending') return el('div', { class: 'verdict locked' }, el('span', { class: 'spinner' }), 'attacking…');
  if (r?.status === 'fail') return el('div', { class: 'verdict locked' }, icon('x', { size: 14 }), r.reason);
  if (isWeak(m)) return el('div', { class: 'verdict locked' }, icon('warn', { size: 14 }), 'weak: click to attack');
  return el('div', { class: 'verdict locked' }, icon('lock', { size: 14 }), sc?.strength === 'strong' ? 'locked' : 'locked (no automatic attack)');
}

function renderTraffic() {
  const body = clear($('traffic'));
  let list = [...S.msgs.values()].sort((a, b) => b.id - a.id);
  if (S.chatFilter) list = list.filter((m) => m.chat_id === S.chatFilter);
  if (S.filter !== 'all') list = list.filter((m) => verdictOf(m) === S.filter);
  $('traffic-empty').hidden = list.length > 0;
  for (const m of list) {
    const sys = m.kind === 'system';
    body.append(el('tr', {
      class: `${sys ? 'sys' : ''}${S.selected === m.id ? ' selected' : ''}`,
      on: { click: () => { S.selected = m.id; if (isWeak(m) && !S.results.has(m.id)) enqueue(m); render(); } },
    },
    el('td', { class: 'num' }, m.id),
    el('td', { class: 'time', title: new Date(m.ts).toLocaleString() }, fmtClock(m.ts)),
    el('td', { class: 'chat' }, chatLabel(S.chats.get(m.chat_id))),
    el('td', {}, sys ? '' : m.sender),
    el('td', {}, m.envelope ? schemeChip(m.envelope.scheme) : sys ? el('span', { class: 'muted small' }, 'plaintext') : ''),
    el('td', { class: 'size' }, sys ? '' : fmtBytes(m.size || 0)),
    el('td', {}, verdictCell(m))));
  }
}

const section = (title, iconName, ...children) => el('section', { class: 'panel-sec' }, el('h4', {}, iconName ? icon(iconName, { size: 16 }) : null, title), ...children);

function renderDetail() {
  const box = $('eve-detail');
  const m = S.selected && S.msgs.get(S.selected);
  box.hidden = !m;
  document.querySelector('.eve-grid').classList.toggle('with-detail', !!m);
  if (!m) return;
  // Keep the open panel (and anything the user expanded in it) unless the message or its state changed.
  const r = S.results.get(m.id);
  const sig = `${m.id}:${m.deleted}:${r?.status}:${JSON.stringify(S.polls.get(m.id) || null)}`;
  if (box.dataset.sig === sig) return;
  box.dataset.sig = sig;
  clear(box);
  const chat = S.chats.get(m.chat_id);
  const bodyEl = el('div', { class: 'drawer-body' });
  box.append(el('header', { class: 'drawer-head' },
    el('button', { class: 'icon-btn', title: 'Close', on: { click: () => { S.selected = null; render(); } } }, icon('x')),
    el('h3', {}, m.kind === 'system' ? `Event #${m.id}` : `Message #${m.id}`)), bodyEl);

  const holders = m.envelope?.keys ? Object.keys(m.envelope.keys) : [];
  bodyEl.append(section('What the server knows without breaking anything', 'eye',
    el('dl', { class: 'meta-list' },
      el('dt', {}, 'Chat'), el('dd', {}, `${chatLabel(chat)} (${chat?.kind || '?'})`),
      el('dt', {}, 'Members'), el('dd', {}, chat ? chat.members.map((x) => x.username).join(', ') : '?'),
      m.kind !== 'system' ? [el('dt', {}, 'Sender'), el('dd', {}, `${nameOf(m.sender)} (@${m.sender})`)] : null,
      el('dt', {}, 'Time'), el('dd', {}, `${fmtDay(m.ts)}, ${new Date(m.ts).toLocaleTimeString()}`),
      m.kind !== 'system' ? [el('dt', {}, 'Size'), el('dd', {}, `${m.size} bytes`)] : null,
      holders.length ? [el('dt', {}, 'Key copies for'), el('dd', {}, holders.join(', '))] : null,
      m.kind !== 'system' && chat ? [el('dt', {}, 'Read by'), el('dd', {}, chat.members.filter((x) => x.username !== m.sender && x.read >= m.id).map((x) => x.username).join(', ') || 'nobody yet')] : null)));

  if (m.kind === 'system') {
    bodyEl.append(section('Plaintext event', null, el('p', {}, describeSystem(m.system)),
      el('p', { class: 'muted small' }, 'Group changes are made by the server, so it sees them in the clear.'), renderWire(m.system)));
    return;
  }
  if (m.deleted) {
    bodyEl.append(section('Deleted', 'trash', el('p', { class: 'muted small' }, 'The sender deleted this message, and the server erased its ciphertext.')));
    return;
  }

  const sc = P.schemeById(m.envelope.scheme);
  const attack = section(`Attack on ${sc.label}`, 'warn');
  if (!isWeak(m)) {
    const reason = attackEnvelope(m.envelope, m.sender, peers()).reason;
    attack.append(el('div', { class: 'reason' }, icon('lock', { size: 16 }), ' ', reason));
  } else if (!r) {
    attack.append(el('button', { class: 'btn primary', on: { click: () => runAttack(m) } }, 'Run the attack'));
  } else if (r.status === 'pending') {
    attack.append(el('p', { class: 'muted' }, el('span', { class: 'spinner' }), ' Attacking…'));
  } else if (r.status === 'fail') {
    attack.append(el('div', { class: 'reason fail' }, r.reason), el('button', { class: 'btn small', on: { click: () => runAttack(m) } }, 'Try again'));
  } else {
    attack.append(recovered(r.body), el('p', { class: 'muted small' }, `Broken in ${r.ms.toFixed(0)} ms using only public keys and this ciphertext.`), ...renderSections(r.sections));
    if (r.rounds) attack.append(el('details', { class: 'rounds-details' }, el('summary', {}, 'AES rounds Eve ran'), renderRounds(r.rounds)));
  }
  bodyEl.append(attack);

  const poll = S.polls.get(m.id);
  if (poll) bodyEl.append(pollSection(poll));
  bodyEl.append(section('Ciphertext as stored', 'file', renderWire(m.envelope)));
}

function recovered(b) {
  const box = el('div', { class: 'recovered' }, el('strong', { class: 'bad' }, 'Recovered plaintext'));
  if (b.reply) box.append(el('div', { class: 'quote' }, el('span', { class: 'quote-name' }, `replying to ${b.reply.sender}`), el('span', { class: 'quote-text' }, b.reply.text)));
  if (b.t === 'text') box.append(el('div', { class: 'plain' }, b.text));
  else if (b.t === 'poll') box.append(el('div', { class: 'plain' }, `Secret sum: ${b.question}`));
  else if (b.t === 'image' || b.t === 'file') {
    box.append(el('div', { class: 'plain' }, bodySummary(b)));
    const slot = el('div', { class: 'muted small' }, el('span', { class: 'spinner' }), ' Downloading and decrypting the attachment with the recovered key…');
    box.append(slot);
    fetch(`/api/eve/attachments/${b.att}`)
      .then((res) => { if (!res.ok) throw new Error(`download failed (${res.status})`); return res.arrayBuffer(); })
      .then((buf) => {
        const bytes = P.openFile(new Uint8Array(buf), b);
        const url = URL.createObjectURL(new Blob([bytes], { type: b.mime || 'application/octet-stream' }));
        slot.replaceWith(b.t === 'image'
          ? el('img', { src: url, alt: 'Recovered photo' })
          : el('a', { class: 'btn small', href: url, download: b.name }, icon('download', { size: 16 }), `Save ${b.name}`));
      })
      .catch((err) => { slot.textContent = err.message; });
  } else box.append(el('div', { class: 'plain' }, JSON.stringify(b)));
  return box;
}

function pollSection(p) {
  return section('Secret-sum poll', 'sigma',
    el('p', { class: 'muted small' }, `Every number is Paillier-encrypted under ${nameOf(p.owner)}’s public key. Eve can multiply the ciphertexts just as the server does, but only ${nameOf(p.owner)}’s private key λ can decrypt the product.`),
    el('dl', { class: 'meta-list' },
      el('dt', {}, 'Owner'), el('dd', {}, p.owner),
      el('dt', {}, 'Modulus n'), el('dd', {}, `${BigInt('0x' + p.n).toString(2).length} bits`),
      el('dt', {}, 'Status'), el('dd', {}, p.result !== null ? `revealed: total = ${p.result}` : p.closed ? 'closed, waiting for the owner' : 'open')),
    el('div', { class: 'vote-list' }, Object.entries(p.votes || {}).map(([who, c]) => el('div', {}, el('div', { class: 'small' }, `${who}’s encrypted number`), valueNode(BigInt('0x' + c).toString())))),
    p.product ? el('div', {}, el('div', { class: 'small' }, 'Product of all ciphertexts mod n² (the encrypted total)'), valueNode(BigInt('0x' + p.product).toString())) : null);
}

connect();
render();
