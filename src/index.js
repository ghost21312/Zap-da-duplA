// Zap da dupla — Cloudflare Worker (API + arquivos estáticos)
// D1 guarda usuários, sessões e mensagens. KV guarda as mídias (até 25 MB cada).

const MAX_FILE = 25 * 1024 * 1024;
const SESSION_DAYS = 365;
let schemaReady = false;

async function ensureSchema(db) {
  if (schemaReady) return;
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY, username TEXT UNIQUE COLLATE NOCASE, name TEXT,
      pass TEXT, salt TEXT, created INTEGER)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY, user_id TEXT, created INTEGER)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS clips (
      id TEXT PRIMARY KEY, pair TEXT, mime TEXT, name TEXT, data TEXT)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT, pair TEXT, sender TEXT, recipient TEXT,
      kind TEXT, text TEXT, file_id TEXT, file_name TEXT, mime TEXT, size INTEGER,
      created INTEGER)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_msg_sender ON messages(sender, id)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_msg_recipient ON messages(recipient, id)`),
    db.prepare(`CREATE INDEX IF NOT EXISTS idx_msg_pair ON messages(pair, id)`),
  ]);
  schemaReady = true;
}

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers },
  });
const fail = (msg, status = 400) => json({ error: msg }, status);

const rand = (bytes = 24) => {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return [...a].map((b) => b.toString(16).padStart(2, '0')).join('');
};
const pairOf = (a, b) => [a, b].sort().join('__');

async function hashPassword(password, saltHex) {
  const salt = new Uint8Array(saltHex.match(/../g).map((h) => parseInt(h, 16)));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100000 }, key, 256);
  return [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

function sessionCookie(token, maxAge) {
  return `sid=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}

async function currentUser(req, env) {
  const m = (req.headers.get('cookie') || '').match(/(?:^|;\s*)sid=([a-f0-9]+)/);
  if (!m) return null;
  return env.DB.prepare(
    `SELECT u.id, u.username, u.name FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?`
  ).bind(m[1]).first();
}

async function newSession(env, userId) {
  const token = rand(32);
  await env.DB.prepare(`INSERT INTO sessions (token, user_id, created) VALUES (?, ?, ?)`)
    .bind(token, userId, Date.now()).run();
  return token;
}

const msgOut = (r) => ({
  id: r.id, from: r.sender, to: r.recipient, kind: r.kind, text: r.text,
  file: r.file_id ? { id: r.file_id, name: r.file_name, mime: r.mime, size: r.size } : null,
  t: r.created,
});

function kindFromMime(mime) {
  if (mime.startsWith('image/')) return 'image';
  if (mime.startsWith('video/')) return 'video';
  if (mime.startsWith('audio/')) return 'audio';
  return 'file';
}

async function api(req, env, url, path) {
  const db = env.DB;
  await ensureSchema(db);
  const method = req.method;

  // ---------- contas ----------
  if (path === '/api/signup' && method === 'POST') {
    const b = await req.json().catch(() => ({}));
    const username = String(b.username || '').trim().toLowerCase();
    const name = String(b.name || '').trim().slice(0, 40) || username;
    const password = String(b.password || '');
    if (!/^[a-z0-9_.]{3,20}$/.test(username))
      return fail('O usuário precisa ter de 3 a 20 caracteres: letras, números, ponto ou _.');
    if (password.length < 6) return fail('A senha precisa ter pelo menos 6 caracteres.');
    if (env.INVITE_CODE && String(b.invite || '') !== env.INVITE_CODE) return fail('Código de convite inválido.');
    const exists = await db.prepare(`SELECT 1 FROM users WHERE username = ?`).bind(username).first();
    if (exists) return fail('Esse usuário já existe. Escolha outro.');
    const id = rand(10), salt = rand(16);
    const pass = await hashPassword(password, salt);
    await db.prepare(`INSERT INTO users (id, username, name, pass, salt, created) VALUES (?, ?, ?, ?, ?, ?)`)
      .bind(id, username, name, pass, salt, Date.now()).run();
    const token = await newSession(env, id);
    return json({ id, username, name }, 200, { 'set-cookie': sessionCookie(token, SESSION_DAYS * 86400) });
  }

  if (path === '/api/login' && method === 'POST') {
    const b = await req.json().catch(() => ({}));
    const username = String(b.username || '').trim().toLowerCase();
    const u = await db.prepare(`SELECT * FROM users WHERE username = ?`).bind(username).first();
    if (!u) return fail('Usuário ou senha incorretos.', 401);
    const h = await hashPassword(String(b.password || ''), u.salt);
    if (!safeEqual(h, u.pass)) return fail('Usuário ou senha incorretos.', 401);
    const token = await newSession(env, u.id);
    return json({ id: u.id, username: u.username, name: u.name }, 200,
      { 'set-cookie': sessionCookie(token, SESSION_DAYS * 86400) });
  }

  if (path === '/api/logout' && method === 'POST') {
    const m = (req.headers.get('cookie') || '').match(/(?:^|;\s*)sid=([a-f0-9]+)/);
    if (m) await db.prepare(`DELETE FROM sessions WHERE token = ?`).bind(m[1]).run();
    return json({ ok: true }, 200, { 'set-cookie': sessionCookie('', 0) });
  }

  const me = await currentUser(req, env);
  if (!me) return fail('Faça login de novo.', 401);

  if (path === '/api/me') return json(me);

  // ---------- contatos ----------
  if (path === '/api/users' && method === 'GET') {
    const { results } = await db.prepare(`SELECT id, username, name FROM users WHERE id != ? ORDER BY name`).bind(me.id).all();
    return json(results);
  }

  // ---------- mensagens ----------
  // Tudo o que chegou ou saiu depois do id "after" (usado pro polling e pra carga inicial).
  if (path === '/api/poll' && method === 'GET') {
    const after = parseInt(url.searchParams.get('after') || '0', 10) || 0;
    const { results } = await db.prepare(
      `SELECT * FROM messages WHERE (sender = ?1 OR recipient = ?1) AND id > ?2 ORDER BY id LIMIT 1000`
    ).bind(me.id, after).all();
    return json(results.map(msgOut));
  }

  if (path === '/api/messages' && method === 'POST') {
    const b = await req.json().catch(() => ({}));
    const to = String(b.to || '');
    const text = String(b.text || '').slice(0, 8000);
    if (!text.trim()) return fail('Mensagem vazia.');
    const other = await db.prepare(`SELECT id FROM users WHERE id = ?`).bind(to).first();
    if (!other || to === me.id) return fail('Contato não encontrado.', 404);
    const r = await db.prepare(
      `INSERT INTO messages (pair, sender, recipient, kind, text, created) VALUES (?, ?, ?, 'text', ?, ?) RETURNING *`
    ).bind(pairOf(me.id, to), me.id, to, text, Date.now()).first();
    return json(msgOut(r));
  }

  if (path.startsWith('/api/messages/') && method === 'DELETE') {
    const id = parseInt(path.split('/').pop(), 10);
    const r = await db.prepare(`SELECT * FROM messages WHERE id = ? AND sender = ?`).bind(id, me.id).first();
    if (!r) return fail('Mensagem não encontrada.', 404);
    if (r.file_id?.length === 34) await db.prepare('DELETE FROM clips WHERE id = ?').bind(r.file_id).run();
    else if (r.file_id) await env.FILES.delete('f:' + r.file_id);
    // Marca como apagada e cria um "aviso" que o polling do outro lado também recebe.
    await db.batch([
      db.prepare(`UPDATE messages SET kind = 'deleted', text = '', file_id = NULL, file_name = NULL, mime = NULL, size = NULL WHERE id = ?`).bind(id),
      db.prepare(`INSERT INTO messages (pair, sender, recipient, kind, text, created) VALUES (?, ?, ?, 'del', ?, ?)`)
        .bind(r.pair, r.sender, r.recipient, String(id), Date.now()),
    ]);
    return json({ ok: true });
  }

  // ---------- mídia ----------
  if (path === '/api/upload' && method === 'POST') {
    const to = url.searchParams.get('to') || '';
    const name = (url.searchParams.get('name') || 'arquivo').slice(0, 200);
    const caption = (url.searchParams.get('caption') || '').slice(0, 2000);
    let mime = (req.headers.get('content-type') || 'application/octet-stream').split(';')[0].trim().toLowerCase();
    if (!/^[a-z0-9.+-]+\/[a-z0-9.+-]+$/.test(mime)) mime = 'application/octet-stream';
    const forced = url.searchParams.get('kind');
    const other = await db.prepare(`SELECT id FROM users WHERE id = ?`).bind(to).first();
    if (!other || to === me.id) return fail('Contato não encontrado.', 404);
    const len = parseInt(req.headers.get('content-length') || '0', 10);
    if (len > MAX_FILE) return fail('Arquivo muito grande. O limite é 25 MB.', 413);
    const buf = await req.arrayBuffer();
    if (!buf.byteLength) return fail('Arquivo vazio.');
    if (buf.byteLength > MAX_FILE) return fail('Arquivo muito grande. O limite é 25 MB.', 413);
    // Small recordings need immediate cross-region reads. Legacy KV IDs have 32 hex digits.
    const clip = mime.startsWith('audio/') && buf.byteLength <= 512 * 1024;
    const fileId = rand(clip ? 17 : 16);
    const pair = pairOf(me.id, to);
    if (clip) {
      await db.prepare('INSERT INTO clips (id,pair,mime,name,data) VALUES (?,?,?,?,?)')
        .bind(fileId, pair, mime, name, new Uint8Array(buf).toBase64()).run();
    } else await env.FILES.put('f:' + fileId, buf, { metadata: { pair, mime, name } });
    const kind = forced === 'voice' ? 'voice' : kindFromMime(mime);
    const r = await db.prepare(
      `INSERT INTO messages (pair, sender, recipient, kind, text, file_id, file_name, mime, size, created)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *`
    ).bind(pair, me.id, to, kind, caption, fileId, name, mime, buf.byteLength, Date.now()).first();
    return json(msgOut(r));
  }

  if (path.startsWith('/api/file/') && method === 'GET') {
    const fileId = path.slice('/api/file/'.length).replace(/[^a-f0-9]/g, '');
    let value, metadata;
    if (fileId.length === 34) {
      metadata = await db.prepare('SELECT pair,mime,name,data FROM clips WHERE id = ?').bind(fileId).first();
      if (metadata) value = Uint8Array.fromBase64(metadata.data).buffer;
    } else {
      ({ value, metadata } = await env.FILES.getWithMetadata('f:' + fileId, { type: 'arrayBuffer' }));
    }
    if (!value || !metadata) return fail('Arquivo não encontrado.', 404);
    if (!metadata.pair.split('__').includes(me.id)) return fail('Sem acesso.', 403);
    const total = value.byteLength;
    const dl = url.searchParams.get('dl') === '1';
    const headers = {
      'content-type': metadata.mime,
      'accept-ranges': 'bytes',
      'cache-control': 'private, max-age=31536000, immutable',
      'x-content-type-options': 'nosniff',
      'content-disposition': `${dl ? 'attachment' : 'inline'}; filename*=UTF-8''${encodeURIComponent(metadata.name)}`,
    };
    // HTML/SVG nunca abre inline (evita script rodando no domínio do chat)
    if (/html|svg|xml|javascript/.test(metadata.mime)) {
      headers['content-type'] = 'application/octet-stream';
      headers['content-disposition'] = `attachment; filename*=UTF-8''${encodeURIComponent(metadata.name)}`;
    }
    const range = req.headers.get('range');
    const m = range && range.match(/bytes=(\d*)-(\d*)/);
    if (m) {
      let start = m[1] === '' ? total - parseInt(m[2], 10) : parseInt(m[1], 10);
      let end = m[1] !== '' && m[2] !== '' ? parseInt(m[2], 10) : total - 1;
      if (isNaN(start) || start < 0) start = 0;
      end = Math.min(end, total - 1);
      if (start > end) return new Response(null, { status: 416, headers: { 'content-range': `bytes */${total}` } });
      return new Response(value.slice(start, end + 1), {
        status: 206,
        headers: { ...headers, 'content-range': `bytes ${start}-${end}/${total}`, 'content-length': String(end - start + 1) },
      });
    }
    return new Response(value, { headers: { ...headers, 'content-length': String(total) } });
  }

  return fail('Rota não encontrada.', 404);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    if (path.startsWith('/api/')) {
      try {
        return await api(req, env, url, path);
      } catch (e) {
        return fail('Erro no servidor: ' + (e && e.message ? e.message : 'desconhecido'), 500);
      }
    }
    return env.ASSETS.fetch(req);
  },
};
