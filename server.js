const express = require('express');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');

const BASE = (process.env.BASE_DOMAIN || 'craburlink').toLowerCase();
const PORT = process.env.PORT || 3000;
// subdomain: abc.BASE_DOMAIN (cần wildcard DNS) | path: host/r/abc (chạy được trên hosting miễn phí)
const STYLE = process.env.LINK_STYLE === 'path' ? 'path' : 'subdomain';
const REQUIRE_LOGIN = process.env.REQUIRE_LOGIN === 'true';
const GOOGLE = { id: process.env.GOOGLE_CLIENT_ID, secret: process.env.GOOGLE_CLIENT_SECRET };
const GITHUB = { id: process.env.GITHUB_CLIENT_ID, secret: process.env.GITHUB_CLIENT_SECRET };
let SECRET = process.env.SESSION_SECRET;
if (!SECRET) {
  SECRET = crypto.randomBytes(32).toString('hex');
  console.warn('Chưa đặt SESSION_SECRET: phiên đăng nhập sẽ mất mỗi lần khởi động lại.');
}

const pool = new Pool({ connectionString: process.env.DATABASE_URL, max: 5, idleTimeoutMillis: 10000 });
// Database miễn phí (Neon) tự ngắt kết nối khi rảnh: không để lỗi này làm sập ứng dụng
pool.on('error', (e) => console.error('Kết nối DB bị ngắt, sẽ tự kết nối lại:', e.message));
const RESERVED = new Set(['www', 'api', 'admin', 'mail', 'static', 'auth']);
const ALPHABET = 'abcdefghijkmnpqrstuvwxyz23456789';

const NOT_FOUND = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Không tìm thấy</title>
<body style="margin:0;min-height:100vh;display:grid;place-items:center;background:#050102;color:#ff4d63;font:22px monospace;text-align:center;padding:24px">
<div><h1 style="font-size:2.4rem;margin:0 0 8px">404</h1><p>Liên kết này không tồn tại hoặc đã bị xóa.</p>
<p><a style="color:#ff6074" href="//${BASE}/">Tạo liên kết mới</a></p></div></body>`;

const app = express();
app.set('trust proxy', true);
app.use(express.json({ limit: '10kb' }));

async function initDb() {
  for (let i = 0; i < 30; i++) {
    try {
      await pool.query(`CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        provider TEXT NOT NULL,
        provider_id TEXT NOT NULL,
        name TEXT, email TEXT, avatar TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
        UNIQUE (provider, provider_id))`);
      await pool.query(`CREATE TABLE IF NOT EXISTS links (
        code TEXT PRIMARY KEY,
        url TEXT NOT NULL,
        clicks INTEGER NOT NULL DEFAULT 0,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now())`);
      await pool.query('ALTER TABLE links ADD COLUMN IF NOT EXISTS user_id INTEGER REFERENCES users(id) ON DELETE SET NULL');
      await pool.query('CREATE INDEX IF NOT EXISTS links_user_idx ON links (user_id)');
      return;
    } catch (e) {
      console.log('Đang chờ database...', e.message);
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
  throw new Error('Không kết nối được database');
}

async function go(code, res) {
  const r = await pool.query('UPDATE links SET clicks = clicks + 1 WHERE code = $1 RETURNING url', [code]);
  if (!r.rowCount) return res.status(404).type('html').send(NOT_FOUND);
  res.redirect(302, r.rows[0].url);
}

// code.BASE_DOMAIN -> chuyển hướng
app.use((req, res, next) => {
  const host = (req.hostname || '').toLowerCase();
  const suffix = '.' + BASE;
  if (host.endsWith(suffix)) {
    const code = host.slice(0, -suffix.length);
    if (/^[a-z0-9-]+$/.test(code) && !RESERVED.has(code)) return go(code, res).catch(next);
  }
  next();
});

/* ---------- Phiên đăng nhập (cookie ký HMAC) ---------- */
const sign = (v) => crypto.createHmac('sha256', SECRET).update(v).digest('base64url');
function makeSession(uid) {
  const p = Buffer.from(JSON.stringify({ u: uid, e: Date.now() + 30 * 864e5 })).toString('base64url');
  return p + '.' + sign(p);
}
function readSession(tok) {
  if (!tok) return null;
  const [p, s] = tok.split('.');
  if (!p || !s) return null;
  const good = sign(p);
  if (s.length !== good.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(good))) return null;
  try {
    const o = JSON.parse(Buffer.from(p, 'base64url').toString());
    return o.e > Date.now() ? o.u : null;
  } catch (e) { return null; }
}
function cookies(req) {
  const o = {};
  (req.headers.cookie || '').split(';').forEach((c) => {
    const i = c.indexOf('=');
    if (i > 0) o[c.slice(0, i).trim()] = decodeURIComponent(c.slice(i + 1).trim());
  });
  return o;
}
function setCookie(req, res, name, val, maxAge) {
  res.append('Set-Cookie', `${name}=${encodeURIComponent(val)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${req.secure ? '; Secure' : ''}`);
}
// Chặn CSRF: yêu cầu ghi dữ liệu phải đến từ chính trang này
function sameOrigin(req, res, next) {
  if (req.method === 'GET' || req.method === 'HEAD') return next();
  const o = req.get('origin');
  if (o) {
    try { if (new URL(o).host !== req.get('host')) return res.status(403).json({ error: 'Yêu cầu không hợp lệ.' }); }
    catch (e) { return res.status(403).json({ error: 'Yêu cầu không hợp lệ.' }); }
  }
  next();
}
async function loadUser(req, res, next) {
  try {
    req.user = null;
    const uid = readSession(cookies(req).sid);
    if (uid) {
      const r = await pool.query('SELECT id, name, email, avatar, provider FROM users WHERE id = $1', [uid]);
      req.user = r.rows[0] || null;
    }
    next();
  } catch (e) { next(e); }
}
app.use('/api', (req, res, next) => { res.set('Cache-Control', 'no-store'); next(); }, sameOrigin, loadUser);

/* ---------- OAuth: Google & GitHub ---------- */
const baseUrl = (req) => (process.env.PUBLIC_URL || `${req.protocol}://${req.get('host')}`).replace(/\/$/, '');
const json = async (r) => r.json();
const providers = {
  google: {
    enabled: () => !!(GOOGLE.id && GOOGLE.secret),
    authUrl: (redirect, state) => 'https://accounts.google.com/o/oauth2/v2/auth?' + new URLSearchParams({
      client_id: GOOGLE.id, redirect_uri: redirect, response_type: 'code', scope: 'openid email profile', state, prompt: 'select_account',
    }),
    async profile(code, redirect) {
      const t = await json(await fetch('https://oauth2.googleapis.com/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ code, client_id: GOOGLE.id, client_secret: GOOGLE.secret, redirect_uri: redirect, grant_type: 'authorization_code' }),
      }));
      if (!t.access_token) throw new Error('Google không trả về token: ' + (t.error || ''));
      const u = await json(await fetch('https://openidconnect.googleapis.com/v1/userinfo', { headers: { Authorization: 'Bearer ' + t.access_token } }));
      if (!u.sub) throw new Error('Google không trả về hồ sơ');
      return { id: String(u.sub), name: u.name || null, email: u.email_verified === false ? null : u.email || null, avatar: u.picture || null };
    },
  },
  github: {
    enabled: () => !!(GITHUB.id && GITHUB.secret),
    authUrl: (redirect, state) => 'https://github.com/login/oauth/authorize?' + new URLSearchParams({
      client_id: GITHUB.id, redirect_uri: redirect, scope: 'read:user user:email', state,
    }),
    async profile(code, redirect) {
      const t = await json(await fetch('https://github.com/login/oauth/access_token', {
        method: 'POST',
        headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
        body: JSON.stringify({ client_id: GITHUB.id, client_secret: GITHUB.secret, code, redirect_uri: redirect }),
      }));
      if (!t.access_token) throw new Error('GitHub không trả về token: ' + (t.error || ''));
      const h = { Authorization: 'Bearer ' + t.access_token, 'User-Agent': 'craburlink', Accept: 'application/vnd.github+json' };
      const u = await json(await fetch('https://api.github.com/user', { headers: h }));
      if (!u.id) throw new Error('GitHub không trả về hồ sơ');
      let email = u.email;
      if (!email) {
        try {
          const es = await json(await fetch('https://api.github.com/user/emails', { headers: h }));
          const p = Array.isArray(es) && es.find((e) => e.primary && e.verified);
          email = p ? p.email : null;
        } catch (e) { /* bỏ qua */ }
      }
      return { id: String(u.id), name: u.name || u.login, email: email || null, avatar: u.avatar_url || null };
    },
  },
};

app.get('/auth/:p', (req, res) => {
  const p = providers[req.params.p];
  if (!p || !p.enabled()) return res.redirect('/?login=error');
  const state = crypto.randomBytes(16).toString('hex');
  setCookie(req, res, 'oauth_state', state, 600);
  res.redirect(p.authUrl(`${baseUrl(req)}/auth/${req.params.p}/callback`, state));
});

app.get('/auth/:p/callback', async (req, res) => {
  try {
    const p = providers[req.params.p];
    if (!p || !p.enabled()) throw new Error('Nhà cung cấp chưa được cấu hình');
    const st = cookies(req).oauth_state;
    if (!st || st !== req.query.state || !req.query.code) throw new Error('State không khớp hoặc người dùng từ chối');
    setCookie(req, res, 'oauth_state', '', 0);
    const f = await p.profile(String(req.query.code), `${baseUrl(req)}/auth/${req.params.p}/callback`);
    const r = await pool.query(
      `INSERT INTO users (provider, provider_id, name, email, avatar) VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (provider, provider_id) DO UPDATE SET name = EXCLUDED.name, email = EXCLUDED.email, avatar = EXCLUDED.avatar
       RETURNING id`,
      [req.params.p, f.id, f.name, f.email, f.avatar]
    );
    setCookie(req, res, 'sid', makeSession(r.rows[0].id), 30 * 86400);
    res.redirect('/');
  } catch (e) {
    console.error('Đăng nhập OAuth lỗi:', e.message);
    res.redirect('/?login=error');
  }
});

app.post('/auth/logout', sameOrigin, (req, res) => {
  setCookie(req, res, 'sid', '', 0);
  res.json({ ok: true });
});

/* ---------- API ---------- */
// Giới hạn 20 lượt tạo / phút / IP
const hits = new Map();
setInterval(() => hits.clear(), 10 * 60 * 1000).unref();
function limit(req, res, next) {
  const now = Date.now();
  const arr = (hits.get(req.ip) || []).filter((t) => now - t < 60000);
  if (arr.length >= 20) return res.status(429).json({ error: 'Bạn thao tác quá nhanh. Hãy thử lại sau ít phút.' });
  arr.push(now);
  hits.set(req.ip, arr);
  next();
}
function gen() {
  return Array.from(crypto.randomBytes(6), (b) => ALPHABET[b % 32]).join('');
}

app.get('/healthz', (req, res) => res.send('ok'));
app.get('/api/config', (req, res) => res.json({ base: BASE, style: STYLE }));
app.get('/api/me', (req, res) => {
  const u = req.user;
  res.json({
    user: u ? { name: u.name, email: u.email, avatar: u.avatar, provider: u.provider } : null,
    providers: { google: providers.google.enabled(), github: providers.github.enabled() },
    requireLogin: REQUIRE_LOGIN,
  });
});
app.get('/r/:code', (req, res, next) => go(String(req.params.code).toLowerCase(), res).catch(next));

app.post('/api/links', limit, async (req, res, next) => {
  try {
    const bad = (msg, code = 400) => res.status(code).json({ error: msg });
    if (REQUIRE_LOGIN && !req.user) return bad('Hãy đăng nhập để tạo liên kết.', 401);
    const uid = req.user ? req.user.id : null;
    let u;
    try { u = new URL(String(req.body.url || '').trim()); } catch (e) { return bad('Liên kết chưa hợp lệ.'); }
    if (!/^https?:$/.test(u.protocol) || !u.hostname.includes('.') || u.href.length > 2048) return bad('Liên kết chưa hợp lệ.');
    const h = u.hostname.toLowerCase();
    if (h === BASE || h.endsWith('.' + BASE)) return bad('Không thể rút gọn liên kết craburlink.');

    const alias = String(req.body.alias || '').trim().toLowerCase();
    let code = null;
    if (alias) {
      if (!/^[a-z0-9-]{3,24}$/.test(alias) || RESERVED.has(alias)) return bad('Tên tùy chọn chỉ gồm chữ thường, số, dấu gạch ngang, dài 3–24 ký tự.');
      const r = await pool.query('INSERT INTO links (code, url, user_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING', [alias, u.href, uid]);
      if (!r.rowCount) return bad('Tên này đã được dùng. Hãy chọn tên khác.', 409);
      code = alias;
    } else {
      for (let i = 0; i < 5 && !code; i++) {
        const c = gen();
        const r = await pool.query('INSERT INTO links (code, url, user_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING', [c, u.href, uid]);
        if (r.rowCount) code = c;
      }
      if (!code) return bad('Không tạo được mã. Hãy thử lại.', 500);
    }
    res.status(201).json({ code, url: u.href, short: STYLE === 'path' ? `${req.get('host')}/r/${code}` : `${code}.${BASE}` });
  } catch (e) { next(e); }
});

app.get('/api/links', async (req, res, next) => {
  try {
    const codes = String(req.query.codes || '').toLowerCase().split(',').filter((c) => /^[a-z0-9-]{3,24}$/.test(c)).slice(0, 50);
    if (!codes.length) return res.json([]);
    const r = await pool.query('SELECT code, clicks FROM links WHERE code = ANY($1)', [codes]);
    res.json(r.rows);
  } catch (e) { next(e); }
});

app.get('/api/my/links', async (req, res, next) => {
  try {
    if (!req.user) return res.status(401).json({ error: 'Chưa đăng nhập.' });
    const r = await pool.query('SELECT code, url, clicks, created_at FROM links WHERE user_id = $1 ORDER BY created_at DESC LIMIT 100', [req.user.id]);
    res.json(r.rows);
  } catch (e) { next(e); }
});

app.delete('/api/links/:code', async (req, res, next) => {
  try {
    if (!req.user) return res.status(401).json({ error: 'Chưa đăng nhập.' });
    const r = await pool.query('DELETE FROM links WHERE code = $1 AND user_id = $2', [String(req.params.code).toLowerCase(), req.user.id]);
    if (!r.rowCount) return res.status(404).json({ error: 'Không tìm thấy liên kết của bạn.' });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.use(express.static(path.join(__dirname, 'web')));

app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: 'Lỗi máy chủ.' });
});

initDb().then(() => app.listen(PORT, () => console.log(`craburlink chạy tại cổng ${PORT}, domain: *.${BASE}`)));
