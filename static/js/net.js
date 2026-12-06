// net.js — talking to the server: JSON calls, encrypted attachment upload/download, live event stream.

let token = null;
export const setToken = (t) => { token = t; };

async function handle(res) {
  let data = {};
  try { data = await res.json(); } catch { /* not JSON */ }
  if (!res.ok) {
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

const authHeaders = () => (token ? { Authorization: `Bearer ${token}` } : {});

export async function post(path, body = {}) {
  const res = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json', ...authHeaders() }, body: JSON.stringify(body) });
  return handle(res);
}

export async function get(path) {
  return handle(await fetch(path, { headers: authHeaders() }));
}

// Ciphertext only: the bytes were encrypted in this browser before upload.
export async function upload(chatId, bytes) {
  const res = await fetch(`/api/attachments?chat_id=${chatId}`, {
    method: 'POST', headers: { 'Content-Type': 'application/octet-stream', ...authHeaders() }, body: bytes,
  });
  return handle(res);
}

export async function getBytes(path) {
  const res = await fetch(path, { headers: authHeaders() });
  if (!res.ok) await handle(res);
  return new Uint8Array(await res.arrayBuffer());
}

// Server-Sent Events. EventSource cannot send headers, so the session token goes in the query string.
export function stream(handlers, onError) {
  const es = new EventSource(`/api/stream?token=${encodeURIComponent(token)}`);
  for (const [event, fn] of Object.entries(handlers)) {
    es.addEventListener(event, (e) => {
      try { fn(JSON.parse(e.data)); } catch (err) { console.error(`event ${event}`, err); }
    });
  }
  es.onerror = () => onError?.(es);
  return es;
}
