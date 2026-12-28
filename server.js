// ============================================================
//  AdBlogger — всё в одном файле (v8.8)
//  Исправлена регистрация, минимум 1000 подписчиков,
//  ссылка на канал обязательна, избранное, отзывы, статистика
// ============================================================
const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const nodemailer = require('nodemailer');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret_change_me';
const COMMISSION_RATE = 0.15;
const BRAND = 'AdBlogger';
const FREE_LEADS_LIMIT = 3;
const MIN_AUDIENCE = 1000;
const SITE_URL = process.env.SITE_URL || `http://localhost:${PORT}`;
const SUPPORT_EMAIL = 'dadaan981@gmail.com';
const PLATFORMS = ['YouTube', 'TikTok', 'Instagram', 'Telegram', 'Twitch', 'VK', 'Дзен'];

const dataDir = fs.existsSync('/data') ? '/data' : path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir);
const db = new Database(path.join(dataDir, 'app.db'));
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    role TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    name TEXT NOT NULL,
    website TEXT,
    verified INTEGER DEFAULT 0,
    big_brand INTEGER DEFAULT 0,
    verify_note TEXT,
    email_verified INTEGER DEFAULT 0,
    reset_token TEXT,
    reset_expires TEXT,
    last_read_message_id INTEGER DEFAULT 0,
    last_read_lead_at TEXT,
    theme TEXT DEFAULT 'light',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS bloggers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    name TEXT NOT NULL,
    niche TEXT NOT NULL,
    platform TEXT NOT NULL,
    audience INTEGER NOT NULL,
    price INTEGER NOT NULL,
    formats TEXT,
    description TEXT,
    channel_url TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    tariff TEXT NOT NULL DEFAULT 'free',
    tariff_until TEXT,
    rating REAL DEFAULT 0,
    reviews INTEGER DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS leads (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    blogger_id INTEGER NOT NULL,
    brand_user_id INTEGER,
    brand_name TEXT NOT NULL,
    budget INTEGER,
    message TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new',
    deal_amount INTEGER,
    commission INTEGER,
    commission_paid INTEGER DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    lead_id INTEGER NOT NULL,
    sender TEXT NOT NULL,
    text TEXT NOT NULL,
    read_at TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS support (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT,
    email TEXT NOT NULL,
    message TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    reporter_id INTEGER,
    target_type TEXT NOT NULL,
    target_id INTEGER NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new',
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    lead_id INTEGER NOT NULL,
    blogger_id INTEGER NOT NULL,
    brand_user_id INTEGER,
    rating INTEGER NOT NULL,
    text TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS favorites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    blogger_id INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id INTEGER,
    actor_name TEXT,
    action TEXT NOT NULL,
    details TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE IF NOT EXISTS rate_limit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    action TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

function ensureColumn(table, column, type) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all().map(c => c.name);
  if (!cols.includes(column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${type}`);
}
ensureColumn('users', 'website', 'TEXT');
ensureColumn('users', 'verified', 'INTEGER DEFAULT 0');
ensureColumn('users', 'big_brand', 'INTEGER DEFAULT 0');
ensureColumn('users', 'verify_note', 'TEXT');
ensureColumn('users', 'email_verified', 'INTEGER DEFAULT 0');
ensureColumn('users', 'reset_token', 'TEXT');
ensureColumn('users', 'reset_expires', 'TEXT');
ensureColumn('users', 'theme', "TEXT DEFAULT 'light'");
ensureColumn('bloggers', 'rating', 'REAL DEFAULT 0');
ensureColumn('bloggers', 'reviews', 'INTEGER DEFAULT 0');
ensureColumn('bloggers', 'channel_url', 'TEXT');
ensureColumn('leads', 'commission_paid', 'INTEGER DEFAULT 0');
ensureColumn('messages', 'read_at', 'TEXT');

app.use(express.json());
app.use(cookieParser());

let mailer = null;
if (process.env.SMTP_HOST && process.env.SMTP_USER) {
  mailer = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT || 465),
    secure: true,
    auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
  });
}
async function sendMail(to, subject, text) {
  if (!mailer || !to) return false;
  try { await mailer.sendMail({ from: process.env.SMTP_FROM || process.env.SMTP_USER, to, subject, text }); return true; }
  catch (e) { console.error('mail error', e.message); return false; }
}

function rateLimit(ip, action, maxPerHour) {
  const hourAgo = new Date(Date.now() - 3600 * 1000).toISOString();
  const count = db.prepare('SELECT COUNT(*) c FROM rate_limit WHERE ip=? AND action=? AND created_at>=?').get(ip, action, hourAgo).c;
  if (count >= maxPerHour) return false;
  db.prepare('INSERT INTO rate_limit (ip, action) VALUES (?, ?)').run(ip, action);
  db.prepare('DELETE FROM rate_limit WHERE created_at < ?').run(hourAgo);
  return true;
}
function clientIp(req) { return (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').toString().split(',')[0].trim(); }

function log(actorId, actorName, action, details = '') {
  try { db.prepare('INSERT INTO logs (actor_id, actor_name, action, details) VALUES (?,?,?,?)').run(actorId || null, actorName || 'system', action, details); }
  catch (e) { console.error('log error', e.message); }
}

function backupDb() {
  try {
    const backupDir = path.join(dataDir, 'backups');
    if (!fs.existsSync(backupDir)) fs.mkdirSync(backupDir);
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    db.backup(path.join(backupDir, `app-${stamp}.db`)).then(() => {
      const files = fs.readdirSync(backupDir).filter(f => f.startsWith('app-')).sort();
      while (files.length > 7) fs.unlinkSync(path.join(backupDir, files.shift()));
    });
  } catch (e) { console.error('backup error', e.message); }
}
setInterval(backupDb, 6 * 3600 * 1000);
setTimeout(backupDb, 10000);

(async () => {
  const email = 'admin@adblogger.local';
  const pass = 'Admin12345';
  if (!db.prepare('SELECT id FROM users WHERE email=?').get(email)) {
    const hash = await bcrypt.hash(pass, 10);
    db.prepare("INSERT INTO users (role,email,password_hash,name,email_verified) VALUES ('superadmin',?,?,?,1)").run(email, hash, 'Главный администратор');
    console.log('Создан админ: admin@adblogger.local / Admin12345');
  }
})();

function signToken(u) { return jwt.sign({ id: u.id, role: u.role, email: u.email }, JWT_SECRET, { expiresIn: '30d' }); }
function setCookie(res, t) { res.cookie('auth', t, { httpOnly: true, sameSite: 'lax', maxAge: 30*24*3600*1000 }); }
function auth(req, res, next) {
  const t = req.cookies.auth;
  if (!t) return res.status(401).json({ error: 'Не авторизован' });
  try { req.user = jwt.verify(t, JWT_SECRET); next(); }
  catch { return res.status(401).json({ error: 'Неверный токен' }); }
}
function admin(req, res, next) {
  const t = req.cookies.auth;
  if (!t) return res.status(401).json({ error: 'Не авторизован' });
  try {
    req.user = jwt.verify(t, JWT_SECRET);
    if (!['superadmin','moderator'].includes(req.user.role)) return res.status(403).json({ error: 'Нет прав' });
    next();
  } catch { return res.status(401).json({ error: 'Неверный токен' }); }
}

app.post('/api/register', async (req, res) => {
  if (!rateLimit(clientIp(req), 'register', 10)) return res.status(429).json({ error: 'Слишком много попыток' });
  const { role, email, password, name } = req.body;
  if (!['blogger','brand'].includes(role)) return res.status(400).json({ error: 'Неверная роль' });
  if (!email || !password || !name) return res.status(400).json({ error: 'Заполните поля' });
  if (password.length < 6) return res.status(400).json({ error: 'Пароль минимум 6 символов' });
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return res.status(400).json({ error: 'Некорректный email' });
  if (db.prepare('SELECT id FROM users WHERE email=?').get(email)) return res.status(400).json({ error: 'Email занят' });
  const hash = await bcrypt.hash(password, 10);
  const info = db.prepare('INSERT INTO users (role,email,password_hash,name,email_verified) VALUES (?,?,?,?,1)').run(role, email, hash, name);
  const u = { id: info.lastInsertRowid, role, email, name };
  setCookie(res, signToken(u));
  log(u.id, name, 'register', `role=${role}`);
  res.json({ ok: true, user: u });
});

app.post('/api/login', async (req, res) => {
  if (!rateLimit(clientIp(req), 'login', 20)) return res.status(429).json({ error: 'Слишком много попыток входа' });
  const { email, password } = req.body;
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!u || !(await bcrypt.compare(password, u.password_hash))) return res.status(400).json({ error: 'Неверный email или пароль' });
  setCookie(res, signToken(u));
  res.json({ ok: true, user: { id: u.id, role: u.role, email: u.email, name: u.name } });
});

app.post('/api/logout', (req, res) => { res.clearCookie('auth'); res.json({ ok: true }); });
app.get('/api/me', auth, (req, res) => { res.json({ user: db.prepare('SELECT id,role,email,name,theme,email_verified FROM users WHERE id=?').get(req.user.id) }); });

app.post('/api/theme', auth, (req, res) => {
  const { theme } = req.body;
  if (!['light','dark'].includes(theme)) return res.status(400).json({ error: 'Тема?' });
  db.prepare('UPDATE users SET theme=? WHERE id=?').run(theme, req.user.id);
  res.json({ ok: true });
});

app.post('/api/change-password', auth, async (req, res) => {
  const { old_password, new_password } = req.body;
  if (!old_password || !new_password) return res.status(400).json({ error: 'Заполните поля' });
  if (new_password.length < 6) return res.status(400).json({ error: 'Пароль минимум 6 символов' });
  const u = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  if (!(await bcrypt.compare(old_password, u.password_hash))) return res.status(400).json({ error: 'Неверный старый пароль' });
  const hash = await bcrypt.hash(new_password, 10);
  db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hash, req.user.id);
  res.json({ ok: true });
});

app.post('/api/forgot', async (req, res) => {
  if (!rateLimit(clientIp(req), 'forgot', 5)) return res.status(429).json({ error: 'Слишком много попыток' });
  const { email } = req.body;
  if (!email) return res.status(400).json({ error: 'Укажите email' });
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!u) return res.json({ ok: true });
  const token = crypto.randomUUID();
  const expires = new Date(Date.now() + 60 * 60 * 1000).toISOString();
  db.prepare('UPDATE users SET reset_token=?, reset_expires=? WHERE id=?').run(token, expires, u.id);
  const link = `${SITE_URL}/reset?token=${token}`;
  const sent = await sendMail(u.email, 'Сброс пароля — AdBlogger', `Здравствуйте! Для сброса пароля перейдите: ${link}`);
  console.log('Ссылка для сброса пароля:', link);
  res.json({ ok: true, note: sent ? 'Ссылка отправлена на email' : 'Почта не настроена — ссылка выведена в консоль' });
});

app.get('/reset', (req, res) => {
  const token = req.query.token;
  if (!token) return res.status(400).send('Нет токена');
  const u = db.prepare('SELECT * FROM users WHERE reset_token=?').get(token);
  if (!u || new Date(u.reset_expires) < new Date()) return res.status(400).send('Ссылка недействительна или истекла');
  res.send(page('Сброс пароля', `
  <main style="max-width:420px;"><div class="card"><h1 style="font-size:22px;">Новый пароль</h1>
  <form id="f" style="display:grid;gap:10px;"><input id="p1" type="password" placeholder="Новый пароль (мин. 6)" required /><input id="p2" type="password" placeholder="Повторите пароль" required /><button class="btn" type="submit">Сохранить</button><div id="err" style="color:#e5484d;font-size:13px;"></div></form></div></main>
  <script>f.addEventListener('submit', async e => { e.preventDefault(); if (p1.value !== p2.value) return err.textContent = 'Пароли не совпадают'; const r = await fetch('/api/reset', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ token: '${token}', password: p1.value }) }); const d = await r.json(); if (!r.ok) return err.textContent = d.error; alert('Пароль изменён'); location.href = '/auth'; });</script>`));
});

app.post('/api/reset', async (req, res) => {
  const { token, password } = req.body;
  if (!token || !password || password.length < 6) return res.status(400).json({ error: 'Некорректные данные' });
  const u = db.prepare('SELECT * FROM users WHERE reset_token=?').get(token);
  if (!u || new Date(u.reset_expires) < new Date()) return res.status(400).json({ error: 'Ссылка недействительна' });
  const hash = await bcrypt.hash(password, 10);
  db.prepare('UPDATE users SET password_hash=?, reset_token=NULL, reset_expires=NULL WHERE id=?').run(hash, u.id);
  res.json({ ok: true });
});

app.get('/api/bloggers', (req, res) => {
  const { q, niche, platform, min_price, max_price, sort, page = 1, limit = 12 } = req.query;
  const where = ["status='approved'"]; const params = [];
  if (q) { where.push('(name LIKE ? OR description LIKE ?)'); params.push(`%${q}%`, `%${q}%`); }
  if (niche) { where.push('niche=?'); params.push(niche); }
  if (platform) { where.push('platform=?'); params.push(platform); }
  if (min_price) { where.push('price>=?'); params.push(Number(min_price)); }
  if (max_price) { where.push('price<=?'); params.push(Number(max_price)); }
  let order = "CASE tariff WHEN 'featured' THEN 0 WHEN 'top' THEN 1 ELSE 2 END, rating DESC, id DESC";
  if (sort==='price_asc') order='price ASC';
  if (sort==='price_desc') order='price DESC';
  if (sort==='audience_desc') order='audience DESC';
  if (sort==='rating_desc') order='rating DESC';
  const wsql = 'WHERE ' + where.join(' AND ');
  const total = db.prepare(`SELECT COUNT(*) c FROM bloggers ${wsql}`).get(...params).c;
  const offset = (Number(page)-1)*Number(limit);
  const items = db.prepare(`SELECT * FROM bloggers ${wsql} ORDER BY ${order} LIMIT ? OFFSET ?`).all(...params, Number(limit), offset);
  res.json({ items, total, page: Number(page), pages: Math.ceil(total/Number(limit)) });
});
app.get('/api/bloggers/:id', (req, res) => {
  const r = db.prepare("SELECT * FROM bloggers WHERE id=? AND status='approved'").get(req.params.id);
  if (!r) return res.status(404).json({ error: 'Не найден' });
  res.json(r);
});
app.post('/api/bloggers', auth, (req, res) => {
  if (req.user.role !== 'blogger') return res.status(403).json({ error: 'Только для блогеров' });
  const { name, niche, platform, audience, price, formats, description, channel_url } = req.body;
  if (!name || !niche || !platform || !audience || !price) return res.status(400).json({ error: 'Заполните поля' });
  if (Number(audience) < MIN_AUDIENCE) return res.status(400).json({ error: `Минимум ${MIN_AUDIENCE} подписчиков` });
  if (!channel_url || !/^https?:\/\//i.test(channel_url)) return res.status(400).json({ error: 'Укажите ссылку на канал' });
  if (db.prepare('SELECT id FROM bloggers WHERE user_id=?').get(req.user.id)) return res.status(400).json({ error: 'Карточка уже есть' });
  const info = db.prepare(`INSERT INTO bloggers (user_id,name,niche,platform,audience,price,formats,description,channel_url,status) VALUES (?,?,?,?,?,?,?,?,?,'pending')`).run(req.user.id, name, niche, platform, Number(audience), Number(price), formats||'', description||'', channel_url||'');
  log(req.user.id, req.user.email, 'create_blogger', `id=${info.lastInsertRowid}`);
  res.json({ id: info.lastInsertRowid, status: 'pending' });
});
app.put('/api/bloggers', auth, (req, res) => {
  if (req.user.role !== 'blogger') return res.status(403).json({ error: 'Только для блогеров' });
  const b = db.prepare('SELECT * FROM bloggers WHERE user_id=?').get(req.user.id);
  if (!b) return res.status(404).json({ error: 'Карточка не найдена' });
  const { name, niche, platform, audience, price, formats, description, channel_url } = req.body;
  if (!name || !niche || !platform || !audience || !price) return res.status(400).json({ error: 'Заполните обязательные поля' });
  if (Number(audience) < MIN_AUDIENCE) return res.status(400).json({ error: `Минимум ${MIN_AUDIENCE} подписчиков` });
  if (!channel_url || !/^https?:\/\//i.test(channel_url)) return res.status(400).json({ error: 'Укажите ссылку на канал' });
  db.prepare('UPDATE bloggers SET name=?, niche=?, platform=?, audience=?, price=?, formats=?, description=?, channel_url=? WHERE id=?')
    .run(name, niche, platform, Number(audience), Number(price), formats||'', description||'', channel_url||'', b.id);
  log(req.user.id, req.user.email, 'edit_blogger', `id=${b.id}`);
  res.json({ ok: true });
});

app.get('/api/brands/:id', (req, res) => {
  const u = db.prepare("SELECT id,name,website,verified,big_brand,verify_note FROM users WHERE id=? AND role='brand'").get(req.params.id);
  if (!u) return res.status(404).json({ error: 'Бренд не найден' });
  res.json(u);
});

app.post('/api/leads', auth, (req, res) => {
  if (req.user.role !== 'brand') return res.status(403).json({ error: 'Только для брендов' });
  if (!rateLimit(clientIp(req), 'lead', 20)) return res.status(429).json({ error: 'Слишком много заявок' });
  const { blogger_id, budget, message } = req.body;
  if (!blogger_id || !message) return res.status(400).json({ error: 'Заполните поля' });
  if (!db.prepare('SELECT id FROM bloggers WHERE id=?').get(blogger_id)) return res.status(404).json({ error: 'Блогер не найден' });
  const brand = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  if (!brand.big_brand) {
    const monthStart = new Date(); monthStart.setDate(1); monthStart.setHours(0,0,0,0);
    const used = db.prepare('SELECT COUNT(*) c FROM leads WHERE brand_user_id=? AND created_at>=?').get(req.user.id, monthStart.toISOString()).c;
    if (used >= FREE_LEADS_LIMIT) return res.status(403).json({ error: `Лимит бесплатных заявок (${FREE_LEADS_LIMIT} в месяц) исчерпан.` });
  }
  const info = db.prepare('INSERT INTO leads (blogger_id,brand_user_id,brand_name,budget,message) VALUES (?,?,?,?,?)').run(blogger_id, req.user.id, brand.name, Number(budget)||0, message);
  log(req.user.id, brand.name, 'create_lead', `id=${info.lastInsertRowid}, blogger=${blogger_id}`);
  res.json({ ok: true, lead_id: info.lastInsertRowid });
});

function canAccessLead(req, res, next) {
  const lead = db.prepare('SELECT * FROM leads WHERE id=?').get(req.params.id);
  if (!lead) return res.status(404).json({ error: 'Заявка не найдена' });
  if (req.user && ['superadmin','moderator'].includes(req.user.role)) { req.lead = lead; req.sender='mod'; return next(); }
  const blogger = db.prepare('SELECT user_id FROM bloggers WHERE id=?').get(lead.blogger_id);
  if (req.user.id === lead.brand_user_id) { req.lead = lead; req.sender='brand'; return next(); }
  if (blogger && req.user.id === blogger.user_id) { req.lead = lead; req.sender='blogger'; return next(); }
  return res.status(403).json({ error: 'Нет доступа' });
}
app.get('/api/leads/:id/messages', auth, canAccessLead, (req, res) => {
  const brand = db.prepare('SELECT id,name,verified,big_brand,website FROM users WHERE id=?').get(req.lead.brand_user_id);
  const msgs = db.prepare('SELECT * FROM messages WHERE lead_id=? ORDER BY id').all(req.lead.id);
  res.json({ lead: req.lead, messages: msgs, sender: req.sender, brand });
});
app.post('/api/leads/:id/messages', auth, canAccessLead, (req, res) => {
  if (!rateLimit(clientIp(req), 'chat', 30)) return res.status(429).json({ error: 'Слишком много сообщений' });
  const { text } = req.body;
  if (!text || !text.trim()) return res.status(400).json({ error: 'Пусто' });
  db.prepare('INSERT INTO messages (lead_id,sender,text) VALUES (?,?,?)').run(req.lead.id, req.sender, text.trim());
  res.json({ ok: true });
});
app.post('/api/leads/:id/read', auth, canAccessLead, (req, res) => {
  db.prepare("UPDATE messages SET read_at=datetime('now') WHERE lead_id=? AND sender != ? AND read_at IS NULL").run(req.lead.id, req.sender);
  res.json({ ok: true });
});

app.post('/api/leads/:id/accept', auth, canAccessLead, (req, res) => {
  if (req.sender !== 'blogger' && req.sender !== 'mod') return res.status(403).json({ error: 'Только блогер может принять' });
  db.prepare("UPDATE leads SET status='accepted' WHERE id=?").run(req.lead.id);
  log(req.user.id, req.user.email, 'accept_lead', `id=${req.lead.id}`);
  res.json({ ok: true });
});
app.post('/api/leads/:id/decline', auth, canAccessLead, (req, res) => {
  if (req.sender !== 'blogger' && req.sender !== 'mod') return res.status(403).json({ error: 'Только блогер может отклонить' });
  db.prepare("UPDATE leads SET status='declined' WHERE id=?").run(req.lead.id);
  log(req.user.id, req.user.email, 'decline_lead', `id=${req.lead.id}`);
  res.json({ ok: true });
});
app.post('/api/leads/:id/done', auth, canAccessLead, (req, res) => {
  if (req.sender !== 'brand' && req.sender !== 'mod') return res.status(403).json({ error: 'Только бренд может завершить' });
  db.prepare("UPDATE leads SET status='done' WHERE id=?").run(req.lead.id);
  log(req.user.id, req.user.email, 'done_lead', `id=${req.lead.id}`);
  res.json({ ok: true });
});

app.get('/api/cabinet', auth, (req, res) => {
  if (req.user.role === 'blogger') {
    const b = db.prepare('SELECT * FROM bloggers WHERE user_id=?').get(req.user.id);
    const stats = b ? {
      leads: db.prepare('SELECT COUNT(*) c FROM leads WHERE blogger_id=?').get(b.id).c,
      messages: db.prepare('SELECT COUNT(*) c FROM messages m JOIN leads l ON l.id=m.lead_id WHERE l.blogger_id=?').get(b.id).c,
      reviews: db.prepare('SELECT COUNT(*) c FROM reviews WHERE blogger_id=?').get(b.id).c
    } : null;
    if (!b) return res.json({ blogger: null, leads: [], stats });
    res.json({ blogger: b, leads: db.prepare('SELECT l.*, b.name AS blogger_name FROM leads l JOIN bloggers b ON b.id=l.blogger_id WHERE l.blogger_id=? ORDER BY l.id DESC').all(b.id), stats });
  }
  const stats = {
    leads: db.prepare('SELECT COUNT(*) c FROM leads WHERE brand_user_id=?').get(req.user.id).c,
    messages: db.prepare('SELECT COUNT(*) c FROM messages m JOIN leads l ON l.id=m.lead_id WHERE l.brand_user_id=?').get(req.user.id).c
  };
  res.json({ leads: db.prepare('SELECT l.*, b.name AS blogger_name FROM leads l JOIN bloggers b ON b.id=l.blogger_id WHERE l.brand_user_id=? ORDER BY l.id DESC').all(req.user.id), stats });
});

app.post('/api/support', (req, res) => {
  if (!rateLimit(clientIp(req), 'support', 10)) return res.status(429).json({ error: 'Слишком много сообщений' });
  const { name, email, message } = req.body;
  if (!email || !message) return res.status(400).json({ error: 'Заполните поля' });
  db.prepare('INSERT INTO support (name,email,message) VALUES (?,?,?)').run(name||'', email, message);
  res.json({ ok: true });
});

app.post('/api/reports', auth, (req, res) => {
  const { target_type, target_id, reason } = req.body;
  if (!target_type || !target_id || !reason) return res.status(400).json({ error: 'Заполните поля' });
  db.prepare('INSERT INTO reports (reporter_id,target_type,target_id,reason) VALUES (?,?,?,?)').run(req.user.id, target_type, Number(target_id), reason);
  res.json({ ok: true });
});

app.post('/api/reviews', auth, (req, res) => {
  if (req.user.role !== 'brand') return res.status(403).json({ error: 'Только для брендов' });
  const { lead_id, rating, text } = req.body;
  if (!lead_id || !rating || rating < 1 || rating > 5) return res.status(400).json({ error: 'Оценка 1–5' });
  const lead = db.prepare('SELECT * FROM leads WHERE id=? AND brand_user_id=? AND status=?').get(lead_id, req.user.id, 'done');
  if (!lead) return res.status(400).json({ error: 'Можно оценить только завершённую сделку' });
  db.prepare('INSERT INTO reviews (lead_id,blogger_id,brand_user_id,rating,text) VALUES (?,?,?,?,?)').run(lead_id, lead.blogger_id, req.user.id, Number(rating), text || '');
  const agg = db.prepare('SELECT AVG(rating) r, COUNT(*) c FROM reviews WHERE blogger_id=?').get(lead.blogger_id);
  db.prepare('UPDATE bloggers SET rating=?, reviews=? WHERE id=?').run(agg.r, agg.c, lead.blogger_id);
  res.json({ ok: true, rating: agg.r, reviews: agg.c });
});

app.get('/api/bloggers/:id/reviews', (req, res) => {
  res.json(db.prepare('SELECT rating, text, created_at FROM reviews WHERE blogger_id=? ORDER BY id DESC LIMIT 20').all(req.params.id));
});

app.post('/api/favorites/:bloggerId', auth, (req, res) => {
  if (req.user.role !== 'brand') return res.status(403).json({ error: 'Только для брендов' });
  const b = db.prepare('SELECT id FROM bloggers WHERE id=?').get(req.params.bloggerId);
  if (!b) return res.status(404).json({ error: 'Блогер не найден' });
  const existing = db.prepare('SELECT id FROM favorites WHERE user_id=? AND blogger_id=?').get(req.user.id, b.id);
  if (existing) { db.prepare('DELETE FROM favorites WHERE id=?').run(existing.id); return res.json({ ok: true, action: 'removed' }); }
  db.prepare('INSERT INTO favorites (user_id,blogger_id) VALUES (?,?)').run(req.user.id, b.id);
  res.json({ ok: true, action: 'added' });
});
app.get('/api/favorites', auth, (req, res) => {
  if (req.user.role !== 'brand') return res.json({ items: [] });
  const rows = db.prepare('SELECT b.* FROM favorites f JOIN bloggers b ON b.id=f.blogger_id WHERE f.user_id=? ORDER BY f.id DESC').all(req.user.id);
  res.json({ items: rows });
});

app.get('/api/notifications', auth, (req, res) => {
  const u = req.user;
  if (u.role === 'blogger') {
    const b = db.prepare('SELECT id FROM bloggers WHERE user_id=?').get(u.id);
    if (!b) return res.json({ items: [], count: 0 });
    const msgs = db.prepare(`SELECT m.id, m.text, m.created_at, l.brand_name AS from_name, 'message' AS type FROM messages m JOIN leads l ON l.id=m.lead_id WHERE l.blogger_id=? AND m.sender='brand' AND m.id > COALESCE((SELECT last_read_message_id FROM users WHERE id=?),0) ORDER BY m.id DESC LIMIT 20`).all(b.id, u.id);
    const leads = db.prepare(`SELECT l.id, l.brand_name AS from_name, l.message AS text, l.created_at, 'lead' AS type FROM leads l WHERE l.blogger_id=? AND l.created_at > COALESCE((SELECT last_read_lead_at FROM users WHERE id=?),'1970-01-01') ORDER BY l.id DESC LIMIT 20`).all(b.id, u.id);
    const items = [...msgs, ...leads].sort((a,b)=>(b.created_at||'').localeCompare(a.created_at||''));
    return res.json({ items, count: items.length });
  }
  if (u.role === 'brand') {
    const msgs = db.prepare(`SELECT m.id, m.text, m.created_at, b.name AS from_name, 'message' AS type FROM messages m JOIN leads l ON l.id=m.lead_id JOIN bloggers b ON b.id=l.blogger_id WHERE l.brand_user_id=? AND m.sender='blogger' AND m.id > COALESCE((SELECT last_read_message_id FROM users WHERE id=?),0) ORDER BY m.id DESC LIMIT 20`).all(u.id, u.id);
    return res.json({ items: msgs, count: msgs.length });
  }
  const pending = db.prepare("SELECT COUNT(*) c FROM bloggers WHERE status='pending'").get().c;
  const support = db.prepare("SELECT COUNT(*) c FROM support WHERE status='new'").get().c;
  const reports = db.prepare("SELECT COUNT(*) c FROM reports WHERE status='new'").get().c;
  const items = [];
  if (pending) items.push({ type: 'pending', text: `${pending} заявок на проверку`, created_at: new Date().toISOString() });
  if (support) items.push({ type: 'support', text: `${support} обращений в поддержку`, created_at: new Date().toISOString() });
  if (reports) items.push({ type: 'report', text: `${reports} жалоб`, created_at: new Date().toISOString() });
  res.json({ items, count: pending + support + reports });
});
app.post('/api/notifications/read', auth, (req, res) => {
  const max = db.prepare('SELECT COALESCE(MAX(id),0) m FROM messages').get().m;
  db.prepare("UPDATE users SET last_read_message_id=?, last_read_lead_at=datetime('now') WHERE id=?").run(max, req.user.id);
  res.json({ ok: true });
});

app.get('/api/admin/pending', admin, (req, res) => res.json(db.prepare("SELECT * FROM bloggers WHERE status='pending' ORDER BY id DESC").all()));
app.post('/api/admin/approve/:id', admin, (req, res) => { db.prepare("UPDATE bloggers SET status='approved' WHERE id=?").run(req.params.id); log(req.user.id, req.user.email, 'approve_blogger', `id=${req.params.id}`); res.json({ ok: true }); });
app.post('/api/admin/reject/:id', admin, (req, res) => { db.prepare("DELETE FROM bloggers WHERE id=? AND status='pending'").run(req.params.id); log(req.user.id, req.user.email, 'reject_blogger', `id=${req.params.id}`); res.json({ ok: true }); });
app.get('/api/admin/leads', admin, (req, res) => res.json(db.prepare('SELECT l.*, b.name AS blogger_name FROM leads l JOIN bloggers b ON b.id=l.blogger_id ORDER BY l.id DESC').all()));
app.post('/api/admin/leads/:id/complete', admin, (req, res) => {
  const amt = Number(req.body.deal_amount);
  if (!amt || amt <= 0) return res.status(400).json({ error: 'Сумма?' });
  const comm = Math.round(amt * COMMISSION_RATE);
  db.prepare("UPDATE leads SET status='done', deal_amount=?, commission=? WHERE id=?").run(amt, comm, req.params.id);
  log(req.user.id, req.user.email, 'complete_lead', `id=${req.params.id}, amount=${amt}, commission=${comm}`);
  res.json({ ok: true, commission: comm });
});
app.post('/api/admin/leads/:id/cancel', admin, (req, res) => { db.prepare("UPDATE leads SET status='cancelled' WHERE id=?").run(req.params.id); log(req.user.id, req.user.email, 'cancel_lead', `id=${req.params.id}`); res.json({ ok: true }); });
app.post('/api/admin/bloggers/:id/tariff', admin, (req, res) => {
  const { tariff } = req.body;
  if (!['free','top','featured'].includes(tariff)) return res.status(400).json({ error: 'Тариф?' });
  db.prepare('UPDATE bloggers SET tariff=? WHERE id=?').run(tariff, req.params.id);
  log(req.user.id, req.user.email, 'set_tariff', `id=${req.params.id}, tariff=${tariff}`);
  res.json({ ok: true });
});
app.get('/api/admin/brands', admin, (req, res) => res.json(db.prepare("SELECT id,name,email,website,verified,big_brand,verify_note FROM users WHERE role='brand' ORDER BY id DESC").all()));
app.post('/api/admin/brands/:id/verify', admin, (req, res) => {
  const { verified, big_brand, verify_note } = req.body;
  db.prepare('UPDATE users SET verified=?, big_brand=?, verify_note=? WHERE id=? AND role=?').run(verified ? 1 : 0, big_brand ? 1 : 0, verify_note || '', req.params.id, 'brand');
  log(req.user.id, req.user.email, 'verify_brand', `id=${req.params.id}, verified=${verified}, big=${big_brand}`);
  res.json({ ok: true });
});
app.get('/api/admin/logs', admin, (req, res) => res.json(db.prepare('SELECT * FROM logs ORDER BY id DESC LIMIT 100').all()));
app.get('/api/admin/stats', admin, (req, res) => {
  res.json({
    totalLeads: db.prepare('SELECT COUNT(*) c FROM leads').get().c,
    doneLeads: db.prepare("SELECT COUNT(*) c FROM leads WHERE status='done'").get().c,
    totalCommission: db.prepare("SELECT COALESCE(SUM(commission),0) s FROM leads WHERE status='done'").get().s,
    paidBloggers: db.prepare("SELECT COUNT(*) c FROM bloggers WHERE tariff!='free'").get().c,
    supportNew: db.prepare("SELECT COUNT(*) c FROM support WHERE status='new'").get().c,
    reportsNew: db.prepare("SELECT COUNT(*) c FROM reports WHERE status='new'").get().c,
    totalBrands: db.prepare("SELECT COUNT(*) c FROM users WHERE role='brand'").get().c,
    totalUsers: db.prepare("SELECT COUNT(*) c FROM users").get().c
  });
});
app.get('/api/admin/support', admin, (req, res) => res.json(db.prepare('SELECT * FROM support ORDER BY id DESC').all()));
app.post('/api/admin/support/:id/close', admin, (req, res) => { db.prepare("UPDATE support SET status='closed' WHERE id=?").run(req.params.id); res.json({ ok: true }); });
app.get('/api/admin/reports', admin, (req, res) => res.json(db.prepare('SELECT * FROM reports ORDER BY id DESC').all()));
app.post('/api/admin/reports/:id/close', admin, (req, res) => { db.prepare("UPDATE reports SET status='closed' WHERE id=?").run(req.params.id); res.json({ ok: true }); });
app.post('/api/admin/backup', admin, (req, res) => { backupDb(); res.json({ ok: true, note: 'Бэкап запущен' }); });
app.get('/api/stats', (req, res) => {
  res.json({
    bloggers: db.prepare("SELECT COUNT(*) c FROM bloggers WHERE status='approved'").get().c,
    brands: db.prepare("SELECT COUNT(*) c FROM users WHERE role='brand'").get().c,
    leads: db.prepare("SELECT COUNT(*) c FROM leads").get().c,
    done: db.prepare("SELECT COUNT(*) c FROM leads WHERE status='done'").get().c
  });
});
app.post('/api/pay', auth, (req, res) => res.json({ error: 'Оплата скоро. Сейчас сайт бесплатный.' }));

// ============================================================
//  СТИЛИ
// ============================================================
const STYLE = `
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'><rect width='24' height='24' rx='6' fill='%232563eb'/><path d='M12 4l2.4 5.6L20 10.2l-4.3 3.8 1.3 6.1L12 16.9 7 20.1l1.3-6.1L4 10.2l5.6-.6z' fill='white'/></svg>">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Manrope:wght@500;700;800&family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
  :root{--ink:#0f1b2d;--muted:#64748b;--bg:#f1f5f9;--a1:#2563eb;--a2:#f97316;--soft:#e0ecff;--card:#fff;--radius:20px;--shadow:0 10px 40px rgba(15,27,45,.08);--shadow-hover:0 20px 60px rgba(37,99,235,.22);--border:#e2e8f0;--input:#fff;}
  body.dark{--ink:#e2e8f0;--muted:#94a3b8;--bg:#0b1220;--soft:#1e293b;--card:#111c2e;--shadow:0 10px 40px rgba(0,0,0,.5);--shadow-hover:0 20px 60px rgba(37,99,235,.35);--border:#1e293b;--input:#0f1b2d;}
  *{box-sizing:border-box;margin:0;padding:0}
  html{-webkit-text-size-adjust:100%;scroll-behavior:smooth}
  body{font-family:'Inter',system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;background:radial-gradient(1000px 500px at 85% -10%, rgba(37,99,235,.14), transparent 60%),radial-gradient(800px 400px at -10% 10%, rgba(249,115,22,.12), transparent 55%),var(--bg);color:var(--ink);line-height:1.55;-webkit-font-smoothing:antialiased;min-height:100vh;overflow-x:hidden;transition:background .3s,color .3s}
  a{color:var(--a1);text-decoration:none}
  h1,h2,.logo,.hero h2,.price{font-family:'Manrope','Inter',sans-serif;letter-spacing:-.6px}
  main{max-width:1180px;margin:0 auto;padding:32px 22px 96px}
  @keyframes fadeUp{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:translateY(0)}}
  @keyframes float{0%,100%{transform:translateY(0)}50%{transform:translateY(-6px)}}
  @keyframes shimmer{0%{background-position:-200% 0}100%{background-position:200% 0}}
  .card,.step,.price-card{animation:fadeUp .5s cubic-bezier(.22,.9,.3,1) both}
  .btn{background:linear-gradient(135deg,var(--a1) 0%,#3b82f6 55%,var(--a2) 130%);color:#fff;border:none;padding:13px 24px;border-radius:14px;cursor:pointer;font-weight:700;font-family:'Manrope',inherit;font-size:14px;text-decoration:none;display:inline-flex;align-items:center;justify-content:center;gap:8px;transition:transform .15s,box-shadow .2s;box-shadow:0 8px 24px rgba(37,99,235,.32);position:relative;overflow:hidden}
  .btn::before{content:'';position:absolute;inset:0;background:linear-gradient(120deg,transparent 30%,rgba(255,255,255,.25) 50%,transparent 70%);background-size:200% 100%;opacity:0;transition:opacity .3s}
  .btn:hover{transform:translateY(-2px);box-shadow:0 14px 34px rgba(37,99,235,.42)}
  .btn:hover::before{opacity:1;animation:shimmer 1.2s linear}
  .btn-outline{background:var(--card);color:var(--a1);border:1.5px solid var(--a1);box-shadow:none}
  .btn-outline:hover{background:var(--soft)}
  .btn-small{padding:8px 14px;font-size:12px;border-radius:11px}
  .btn-danger{background:var(--card);color:#e5484d;border:1.5px solid #e5484d;box-shadow:none}
  .card{background:var(--card);border-radius:var(--radius);padding:24px;box-shadow:var(--shadow);margin-bottom:16px;border:1px solid var(--border);transition:transform .25s,box-shadow .25s,background .3s}
  .card-hover:hover{transform:translateY(-6px);box-shadow:var(--shadow-hover)}
  .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:22px}
  .meta{font-size:13px;color:var(--muted)}
  .tag{display:inline-block;background:var(--soft);color:var(--a1);font-size:12px;padding:3px 11px;border-radius:999px;margin-right:5px;font-weight:600}
  .tag.pending{background:#fef3c7;color:#92400e}
  .tag.ok{background:#dcfce7;color:#166534}
  .tag.accepted{background:#dbeafe;color:#1e40af}
  .tag.declined{background:#fee2e2;color:#991b1b}
  .price{font-weight:800;font-size:19px;font-family:'Manrope',sans-serif}
  input,textarea,select{padding:13px 14px;border:1.5px solid var(--border);border-radius:13px;font-family:inherit;font-size:14px;background:var(--input);color:var(--ink);transition:border-color .15s,box-shadow .15s;width:100%}
  input:focus,textarea:focus,select:focus{outline:none;border-color:var(--a1);box-shadow:0 0 0 3px rgba(37,99,235,.15)}
  h1{font-size:34px;margin-bottom:18px}
  h2{font-size:22px;margin:28px 0 16px}
  .hero{text-align:center;padding:70px 24px;border-radius:30px;margin-bottom:38px;background:radial-gradient(circle at 20% 20%, rgba(37,99,235,.22), transparent 45%),radial-gradient(circle at 82% 0%, rgba(249,115,22,.20), transparent 45%),linear-gradient(135deg,var(--card) 0%,var(--soft) 100%);box-shadow:0 16px 50px rgba(15,27,45,.10);border:1px solid var(--border)}
  .hero h2{font-size:clamp(28px,5.5vw,48px);line-height:1.08;margin-bottom:16px;background:linear-gradient(135deg,#0f1b2d 0%,#2563eb 55%,#f97316 110%);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
  body.dark .hero h2{background:linear-gradient(135deg,#fff 0%,#60a5fa 55%,#fb923c 110%);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
  .hero p{color:var(--muted);max-width:640px;margin:0 auto 26px;font-size:clamp(14px,2vw,17px)}
  .hero .cta{display:flex;gap:12px;justify-content:center;flex-wrap:wrap}
  .steps{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:22px;margin-bottom:38px}
  .step{background:var(--card);padding:26px;border-radius:20px;box-shadow:var(--shadow);border:1px solid var(--border);transition:transform .25s,box-shadow .25s;position:relative;overflow:hidden}
  .step::before{content:'';position:absolute;top:0;left:0;right:0;height:3px;background:linear-gradient(90deg,var(--a1),var(--a2));transform:scaleX(0);transform-origin:left;transition:transform .4s}
  .step:hover{transform:translateY(-8px);box-shadow:var(--shadow-hover)}
  .step:hover::before{transform:scaleX(1)}
  .step .ic{width:48px;height:48px;border-radius:14px;background:linear-gradient(135deg,var(--soft),var(--card));display:grid;place-items:center;font-size:22px;margin-bottom:14px}
  .step h3{color:var(--a1);margin-bottom:6px;font-size:16px}
  .step p{font-size:14px;color:var(--muted)}
  .avatar{width:58px;height:58px;border-radius:18px;background:linear-gradient(135deg,var(--a1),var(--a2));color:#fff;display:grid;place-items:center;font-weight:800;font-size:22px;box-shadow:0 8px 22px rgba(37,99,235,.35)}
  .badge-featured{border:1.5px solid var(--a1);background:linear-gradient(180deg,var(--soft),var(--card) 45%)}
  .badge-top{border:1.5px solid var(--a2);background:linear-gradient(180deg,#fff7ed,var(--card) 45%)}
  body.dark .badge-top{background:linear-gradient(180deg,#3a1d0b,var(--card) 45%)}
  .burger{display:none;background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.15);color:#fff;width:42px;height:42px;border-radius:12px;cursor:pointer;font-size:18px;z-index:110}
  .notif-wrap{position:relative;display:inline-block}
  .notif-btn{position:relative;background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.15);color:#fff;width:42px;height:42px;border-radius:12px;cursor:pointer;font-size:18px;display:grid;place-items:center}
  .notif-count{position:absolute;top:-5px;right:-5px;background:#e5484d;color:#fff;font-size:10px;min-width:18px;height:18px;border-radius:9px;display:none;align-items:center;justify-content:center;font-weight:700;padding:0 5px}
  .notif-panel{display:none;position:absolute;right:0;top:115%;width:350px;max-height:450px;overflow-y:auto;background:var(--card);color:var(--ink);border-radius:18px;box-shadow:0 30px 80px rgba(15,27,45,.35);padding:12px;z-index:200;border:1px solid var(--border)}
  .notif-panel.open{display:block}
  .notif-item{padding:11px 13px;border-bottom:1px solid var(--border);border-radius:11px}
  .notif-item .from{font-weight:700;font-size:12px;color:var(--a1)}
  .notif-item .text{font-size:13px;margin-top:2px}
  footer{background:linear-gradient(135deg,#0f1b2d 0%,#1e293b 100%);color:#94a3b8;padding:40px 24px;margin-top:60px;text-align:center;font-size:13px;border-top:3px solid var(--a2)}
  footer a{color:#94a3b8;margin:0 8px}
  footer a:hover{color:#fff}
  .price-card{background:var(--card);padding:28px;border-radius:20px;box-shadow:var(--shadow);border:1.5px solid transparent;transition:transform .25s,box-shadow .25s;position:relative;overflow:hidden}
  .price-card:hover{transform:translateY(-8px);box-shadow:var(--shadow-hover);border-color:rgba(37,99,235,.25)}
  .price-card h3{margin-bottom:8px;font-size:14px;color:var(--muted);font-weight:600}
  .price-card .amount{font-size:32px;font-weight:800;margin:10px 0 18px;font-family:'Manrope',sans-serif;background:linear-gradient(135deg,#2563eb,#f97316);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
  .price-card ul{list-style:none;font-size:14px;color:var(--muted)}
  .price-card li{padding:6px 0 6px 24px;position:relative}
  .price-card li::before{content:'✓';position:absolute;left:0;color:var(--a1);font-weight:700}
  .pricing{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:22px;margin-bottom:28px}
  .rating{color:#f59e0b;font-weight:700;font-size:14px}
  .verified{color:#10b981;font-weight:700}
  @media (max-width:720px){
    .burger{display:block}
    header{padding:12px 14px !important}
    #mainNav{display:none !important;position:absolute;top:100%;left:0;right:0;background:#1e293b;flex-direction:column;padding:12px;gap:8px;box-shadow:0 10px 30px rgba(0,0,0,.3);border-top:1px solid rgba(255,255,255,.1);z-index:105}
    #mainNav.open{display:flex !important}
    #mainNav a{width:100%;text-align:center;padding:12px 14px !important;font-size:14px !important}
    #mainNav .notif-wrap{width:100%;display:flex;justify-content:center}
    .notif-panel{width:290px;right:50%;transform:translateX(50%)}
    main{padding:18px 14px 70px}
    .hero{padding:42px 18px;border-radius:22px;margin-bottom:24px}
    .hero h2{font-size:26px;letter-spacing:-.8px}
    .hero p{font-size:14px;margin-bottom:20px}
    .hero .cta{flex-direction:column;align-items:stretch}
    .hero .cta .btn{width:100%}
    .steps{grid-template-columns:1fr;gap:14px;margin-bottom:24px}
    .step{padding:18px}
    .grid{grid-template-columns:1fr;gap:14px}
    .card{padding:18px;border-radius:16px}
    h1{font-size:26px;margin-bottom:14px}
    h2{font-size:19px;margin:22px 0 12px}
    .filters{flex-direction:column;align-items:stretch;padding:12px}
    .filters input,.filters select{width:100% !important}
    .pricing{grid-template-columns:1fr;gap:14px}
    .price-card{padding:20px}
    .price-card .amount{font-size:28px}
    .avatar{width:50px;height:50px;font-size:20px;border-radius:15px}
    .btn{padding:12px 18px;font-size:14px}
    .btn-small{padding:8px 12px;font-size:12px}
    footer{padding:28px 18px;margin-top:40px}
    footer a{display:block;margin:6px 0}
    main > div[style*="display:flex"][style*="gap:10px"]{flex-direction:column;align-items:stretch}
    main > div[style*="display:flex"][style*="gap:10px"] input,
    main > div[style*="display:flex"][style*="gap:10px"] select{width:100% !important}
  }
</style>`;

const LOGO = `
<div onclick="location.href='/'" style="display:flex;align-items:center;gap:10px;font-weight:800;font-size:21px;cursor:pointer;font-family:'Manrope',sans-serif;letter-spacing:-.5px;">
  <span style="width:36px;height:36px;border-radius:12px;background:linear-gradient(135deg,#2563eb,#f97316);display:grid;place-items:center;box-shadow:0 6px 18px rgba(37,99,235,.45);animation:float 4s ease-in-out infinite;">
    <svg width="20" height="20" viewBox="0 0 24 24" fill="#fff"><path d="M12 2l2.9 6.9L22 9.3l-5.5 4.8L18.2 22 12 18.2 5.8 22l1.7-7.9L2 9.3l7.1-.4z"/></svg>
  </span>
  Ad<span style="color:#f97316;">Blogger</span>
</div>`;

const HEADER = (user) => `
<header style="background:linear-gradient(135deg,#0f1b2d 0%,#1e293b 55%,#1e3a8a 100%);color:#fff;padding:14px 26px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;position:sticky;top:0;z-index:100;box-shadow:0 4px 30px rgba(15,27,45,.25);">
  ${LOGO}
  <button class="burger" onclick="toggleMenu()">☰</button>
  <nav id="mainNav" style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
    <a href="/" style="color:#e2e8f0;text-decoration:none;padding:8px 13px;border-radius:11px;background:rgba(255,255,255,.06);font-size:13px;font-weight:500;">Главная</a>
    <a href="/catalog" style="color:#e2e8f0;text-decoration:none;padding:8px 13px;border-radius:11px;background:rgba(255,255,255,.06);font-size:13px;font-weight:500;">Каталог</a>
    <a href="/for-bloggers" style="color:#e2e8f0;text-decoration:none;padding:8px 13px;border-radius:11px;background:rgba(255,255,255,.06);font-size:13px;font-weight:500;">Стать блогером</a>
    <a href="/for-brands" style="color:#e2e8f0;text-decoration:none;padding:8px 13px;border-radius:11px;background:rgba(255,255,255,.06);font-size:13px;font-weight:500;">Для брендов</a>
    <a href="/pricing" style="color:#e2e8f0;text-decoration:none;padding:8px 13px;border-radius:11px;background:rgba(255,255,255,.06);font-size:13px;font-weight:500;">Тарифы</a>
    <a href="/faq" style="color:#e2e8f0;text-decoration:none;padding:8px 13px;border-radius:11px;background:rgba(255,255,255,.06);font-size:13px;font-weight:500;">FAQ</a>
    <a href="/contacts" style="color:#e2e8f0;text-decoration:none;padding:8px 13px;border-radius:11px;background:rgba(255,255,255,.06);font-size:13px;font-weight:500;">Контакты</a>
    ${user && ['superadmin','moderator'].includes(user.role) ? '<a href="/admin" style="color:#e2e8f0;text-decoration:none;padding:8px 13px;border-radius:11px;background:rgba(255,255,255,.06);font-size:13px;font-weight:500;">Админка</a>' : ''}
    <button onclick="toggleTheme()" style="background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.15);color:#fff;width:42px;height:42px;border-radius:12px;cursor:pointer;font-size:18px;">🌙</button>
    ${user ? `
      <div class="notif-wrap">
        <button class="notif-btn" onclick="toggleNotif()">🔔<span class="notif-count" id="notifCount">0</span></button>
        <div class="notif-panel" id="notifPanel">
          <div id="notifList" style="font-size:13px;">Загрузка...</div>
          <button onclick="markAllRead()" style="width:100%;margin-top:8px;padding:9px;border:none;background:var(--soft);color:var(--a1);border-radius:11px;cursor:pointer;font-weight:700;font-size:12px;font-family:inherit;">Отметить все прочитанными</button>
        </div>
      </div>
      <a href="/cabinet" style="color:#fff;text-decoration:none;padding:8px 14px;border-radius:11px;background:linear-gradient(135deg,#2563eb,#3b82f6);font-weight:700;font-size:13px;">${user.name}</a>
    ` : `<a href="/auth" style="color:#2563eb;text-decoration:none;padding:8px 14px;border-radius:11px;background:#fff;font-weight:700;font-size:13px;">Войти</a>`}
  </nav>
</header>
<style>
  @media (max-width:720px){
    #mainNav{display:none !important;position:absolute;top:100%;left:0;right:0;background:#1e293b;flex-direction:column;padding:12px;gap:8px;box-shadow:0 10px 30px rgba(0,0,0,.3);border-top:1px solid rgba(255,255,255,.1);z-index:105}
    #mainNav.open{display:flex !important}
    #mainNav a{width:100%;text-align:center;padding:12px 14px !important;font-size:14px !important}
  }
</style>
<script>
function toggleMenu(){
  var nav = document.getElementById('mainNav');
  if (!nav) return;
  if (nav.classList.contains('open')) nav.classList.remove('open');
  else nav.classList.add('open');
}
document.addEventListener('click', function(e){
  var nav = document.getElementById('mainNav');
  var burger = document.querySelector('.burger');
  if (nav && nav.classList.contains('open') && !nav.contains(e.target) && burger && !burger.contains(e.target)) nav.classList.remove('open');
});
document.querySelectorAll('#mainNav a').forEach(function(a){
  a.addEventListener('click', function(){ var nav = document.getElementById('mainNav'); if (nav) nav.classList.remove('open'); });
});
function toggleTheme(){
  var isDark = document.body.classList.toggle('dark');
  try { fetch('/api/theme', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({theme:isDark?'dark':'light'})}); } catch(e){}
  localStorage.setItem('adblogger_theme', isDark ? 'dark' : 'light');
}
(function(){
  var saved = localStorage.getItem('adblogger_theme');
  if (saved === 'dark') document.body.classList.add('dark');
})();
</script>`;

const FOOTER = `
<footer>
  <div style="font-weight:800;font-size:15px;color:#fff;margin-bottom:6px;font-family:'Manrope',sans-serif;">AdBlogger — реклама у блогеров</div>
  <div style="margin-top:10px;">
    <a href="/about">О сайте</a><a href="/faq">FAQ</a><a href="/for-bloggers">Стать блогером</a><a href="/for-brands">Для брендов</a><a href="/contacts">Контакты</a><a href="/terms">Оферта</a><a href="/privacy">Политика</a>
  </div>
  <div style="margin-top:14px;opacity:.7;">© ${new Date().getFullYear()} AdBlogger</div>
</footer>`;

const NOTIF_JS = `
<script>
function esc(s){return String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
let notifOpen=false;
async function loadNotifs(){
  const r=await fetch('/api/notifications'); if(!r.ok)return;
  const d=await r.json();
  const badge=document.getElementById('notifCount'); if(!badge)return;
  if(d.count>0){badge.style.display='flex';badge.textContent=d.count>99?'99+':d.count;}else{badge.style.display='none';}
  const list=document.getElementById('notifList'); if(!list)return;
  if(!d.items.length){list.innerHTML='<div style="padding:14px;text-align:center;color:#64748b;">Новых уведомлений нет</div>';return;}
  list.innerHTML=d.items.map(i=>\`<div class="notif-item"><div class="from">\${esc(i.from_name||(i.type==='pending'?'Модерация':i.type==='support'?'Поддержка':i.type==='report'?'Жалобы':'Уведомление'))}</div><div class="text">\${esc(i.text)}</div></div>\`).join('');
}
function toggleNotif(){notifOpen=!notifOpen;const p=document.getElementById('notifPanel');if(p)p.classList.toggle('open',notifOpen);if(notifOpen)loadNotifs();}
async function markAllRead(){await fetch('/api/notifications/read',{method:'POST'});loadNotifs();}
document.addEventListener('click',e=>{if(!e.target.closest('.notif-wrap')){notifOpen=false;document.getElementById('notifPanel')?.classList.remove('open');}});
setInterval(loadNotifs,15000); loadNotifs();
</script>`;

function page(title, body, user = null, description = '') {
  return `<!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title}</title>
<meta name="description" content="${description || 'AdBlogger — площадка для рекламы у блогеров. Бренды находят блогеров, блогеры получают заявки.'}">
<meta property="og:title" content="${title}">
<meta property="og:description" content="${description || 'Реклама у блогеров без посредников.'}">
${STYLE}</head><body>${HEADER(user)}${body}${FOOTER}${NOTIF_JS}</body></html>`;
}
function getUser(req) { try { return jwt.verify(req.cookies.auth, JWT_SECRET); } catch { return null; } }

// ---------- Главная ----------
app.get('/', (req, res) => {
  const stats = {
    bloggers: db.prepare("SELECT COUNT(*) c FROM bloggers WHERE status='approved'").get().c,
    brands: db.prepare("SELECT COUNT(*) c FROM users WHERE role='brand'").get().c,
    leads: db.prepare("SELECT COUNT(*) c FROM leads").get().c,
    done: db.prepare("SELECT COUNT(*) c FROM leads WHERE status='done'").get().c
  };
  res.send(page(`${BRAND} — реклама у блогеров`, `
  <main>
    <div class="hero">
      <h2>Реклама у блогеров — просто и прозрачно</h2>
      <p>${BRAND} помогает брендам находить блогеров для видео, сторис и интеграций. Блогеры размещают условия и получают заявки.</p>
      <div class="cta">
        <a class="btn" href="/catalog">Смотреть каталог →</a>
        <a class="btn btn-outline" href="/auth">Войти / Регистрация</a>
      </div>
    </div>
    <div class="steps">
      <div class="step"><div class="ic">🎯</div><h3>Для брендов</h3><p>Выберите блогера, посмотрите аудиторию и цену, отправьте заявку.</p></div>
      <div class="step"><div class="ic">✨</div><h3>Для блогеров</h3><p>Заполните форму, укажите нишу, платформу и цену. После проверки карточка появится в каталоге.</p></div>
      <div class="step"><div class="ic">💸</div><h3>Комиссия 15%</h3><p>Мы берём процент только с состоявшихся сделок. Сейчас сайт бесплатный — оплата скоро.</p></div>
    </div>
    <div class="card" style="text-align:center;">
      <p class="meta">На площадке: <strong>${stats.bloggers}</strong> блогеров • <strong>${stats.brands}</strong> брендов • <strong>${stats.leads}</strong> заявок • <strong>${stats.done}</strong> сделок</p>
    </div>
  </main>`, getUser(req), 'AdBlogger — площадка для рекламы у блогеров без посредников.'));
});

// ---------- Стать блогером ----------
app.get('/for-bloggers', (req, res) => {
  res.send(page(`Стать блогером — ${BRAND}`, `
  <main style="max-width:820px;">
    <div class="hero" style="padding:50px 20px;">
      <h2>Получай рекламу от брендов</h2>
      <p>Заполни карточку — бренды сами найдут тебя. Бесплатно. Комиссия только со сделки.</p>
      <div class="cta"><a class="btn" href="/auth">Зарегистрироваться как блогер →</a></div>
    </div>
    <div class="steps">
      <div class="step"><div class="ic">📝</div><h3>Заполни карточку</h3><p>Ниша, платформа, аудитория, цена, ссылка на канал.</p></div>
      <div class="step"><div class="ic">✅</div><h3>Пройди проверку</h3><p>Модератор одобрит карточку до 24 часов.</p></div>
      <div class="step"><div class="ic">💬</div><h3>Отвечай брендам</h3><p>Заявки приходят в кабинет. Общайся в чате.</p></div>
    </div>
    <div class="card"><h2>Что нужно для размещения</h2>
      <p class="meta">• Аудитория от ${MIN_AUDIENCE} подписчиков</p>
      <p class="meta">• Ссылка на канал (YouTube, TikTok, Telegram, Instagram и т.д.)</p>
      <p class="meta">• Ниша, платформа, цена</p>
    </div>
    <div class="card"><h2>Шаблон сообщения для приглашения</h2>
      <p class="meta" style="white-space:pre-wrap;">Привет! Запустил площадку AdBlogger — каталог блогеров для рекламы. Размещение бесплатное. Бренды находят блогеров, отправляют заявки, ты отвечаешь в чате. Зарегистрируйся: ${SITE_URL}/auth</p>
    </div>
  </main>`, getUser(req), 'Стать блогером на AdBlogger — бесплатное размещение, заявки от брендов.'));
});

// ---------- Для брендов ----------
app.get('/for-brands', (req, res) => {
  res.send(page(`Для брендов — ${BRAND}`, `
  <main style="max-width:820px;">
    <div class="hero" style="padding:50px 20px;">
      <h2>Найди блогера за 5 минут</h2>
      <p>Каталог блогеров с фильтрами по нише, платформе и цене. Отправь заявку — блогер ответит в чате.</p>
      <div class="cta"><a class="btn" href="/catalog">Смотреть каталог →</a><a class="btn btn-outline" href="/auth">Войти / Регистрация</a></div>
    </div>
    <div class="steps">
      <div class="step"><div class="ic">🔍</div><h3>Выбери блогера</h3><p>Фильтры по нише, платформе, цене, рейтингу.</p></div>
      <div class="step"><div class="ic">📨</div><h3>Отправь заявку</h3><p>Опиши бюджет и задачу — блогер увидит в кабинете.</p></div>
      <div class="step"><div class="ic">🤝</div><h3>Договорись напрямую</h3><p>Без агентств и посредников. Комиссия только со сделки.</p></div>
    </div>
    <div class="card"><h2>Шаблон сообщения для бренда</h2>
      <p class="meta" style="white-space:pre-wrap;">Здравствуйте! Я запустил AdBlogger — площадку, где бренды находят блогеров для рекламы. Комиссию беру только с состоявшейся сделки. Могу бесплатно подобрать 2–3 блогеров под ваш бюджет. Заходите: ${SITE_URL}</p>
    </div>
  </main>`, getUser(req), 'AdBlogger для брендов — найди блогера за 5 минут.'));
});

// ---------- Каталог ----------
app.get('/catalog', (req, res) => {
  res.send(page(`Каталог — ${BRAND}`, `
  <main>
    <h1>Каталог блогеров</h1>
    <div class="filters" style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:22px;background:var(--card);padding:16px;border-radius:20px;box-shadow:var(--shadow);">
      <input id="search" placeholder="Поиск..." />
      <select id="niche"><option value="">Все ниши</option></select>
      <select id="platform"><option value="">Все платформы</option></select>
      <input id="minPrice" type="number" placeholder="Цена от" style="width:100px" />
      <input id="maxPrice" type="number" placeholder="Цена до" style="width:100px" />
      <select id="sort"><option value="new">Сначала новые</option><option value="rating_desc">По рейтингу</option><option value="price_asc">Цена ↑</option><option value="price_desc">Цена ↓</option><option value="audience_desc">Аудитория ↓</option></select>
    </div>
    <div id="grid" class="grid"></div>
    <div id="pagination" style="display:flex;justify-content:center;gap:6px;margin-top:24px;"></div>
  </main>
  <script>
    function esc(s){return String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
    async function load(page=1){
      const p = new URLSearchParams();
      if(search.value)p.set('q',search.value);
      if(niche.value)p.set('niche',niche.value);
      if(platform.value)p.set('platform',platform.value);
      if(minPrice.value)p.set('min_price',minPrice.value);
      if(maxPrice.value)p.set('max_price',maxPrice.value);
      if(sort.value&&sort.value!=='new')p.set('sort',sort.value);
      p.set('page',page); p.set('limit',12);
      const r = await fetch('/api/bloggers?'+p);
      const d = await r.json();
      if(!d.items.length){
        grid.innerHTML='<div class=\"card\" style=\"grid-column:1/-1;text-align:center;padding:40px;\"><h3 style=\"margin-bottom:10px;\">Пока нет блогеров</h3><p class=\"meta\">Каталог наполняется. Если вы блогер — <a href=\"/auth\">зарегистрируйтесь</a> и создайте карточку.</p></div>';
        return;
      }
      grid.innerHTML = d.items.map(b=>\`
        <div class=\"card card-hover \${b.tariff==='featured'?'badge-featured':b.tariff==='top'?'badge-top':''}\" onclick=\"location.href='/blogger/\${b.id}'\" style=\"cursor:pointer;\">
          <div class=\"avatar\">\${esc(b.name[0].toUpperCase())}</div>
          <h3 style=\"margin:12px 0 8px;font-family:'Manrope',sans-serif;\">\${esc(b.name)} <span class=\"verified\" title=\"Проверен\">✓</span></h3>
          <div><span class=\"tag\">\${esc(b.niche)}</span><span class=\"tag\">\${esc(b.platform)}</span></div>
          <div class=\"meta\" style=\"margin-top:10px;\">Аудитория: \${b.audience.toLocaleString('ru-RU')}</div>
          <div class=\"meta\">Форматы: \${esc(b.formats||'—')}</div>
          \${b.rating>0?\`<div class=\"rating\" style=\"margin-top:6px;\">★ \${b.rating.toFixed(1)} (\${b.reviews})</div>\`:''}
          <div class=\"price\" style=\"margin-top:12px;\">от \${b.price.toLocaleString('ru-RU')} ₽</div>
        </div>\`).join('');
      pagination.innerHTML = d.pages>1 ? Array.from({length:d.pages},(_,i)=>i+1).map(i=>\`<button class=\"btn btn-small \${i===d.page?'':'btn-outline'}\" onclick=\"load(\${i})\">\${i}</button>\`).join('') : '';
    }
    [search,niche,platform,minPrice,maxPrice,sort].forEach(el=>el.addEventListener('input',()=>load(1)));
    (async()=>{const r=await fetch('/api/bloggers?limit=1000');const d=await r.json();
      niche.innerHTML='<option value=\"\">Все ниши</option>'+[...new Set(d.items.map(b=>b.niche))].map(n=>\`<option>\${esc(n)}</option>\`).join('');
      const pls = ${JSON.stringify(PLATFORMS)};
      platform.innerHTML='<option value=\"\">Все платформы</option>'+pls.map(p=>\`<option>\${p}</option>\`).join('');
      load(1);})();
  </script>`, getUser(req)));
});

// ---------- Тарифы ----------
app.get('/pricing', (req, res) => {
  res.send(page(`Тарифы — ${BRAND}`, `
  <main>
    <h1>Тарифы</h1>
    <p class="meta" style="margin-bottom:22px;">Сейчас сайт работает <strong>бесплатно</strong>. Платные тарифы и комиссия появятся позже — мы честно пишем, что уже работает, а что скоро.</p>
    <div class="pricing">
      <div class="price-card"><h3>Блогерам — Бесплатно</h3><div class="amount">0 ₽</div><ul><li>Карточка в каталоге</li><li>Базовые фильтры</li><li>Заявки от брендов</li><li>✅ Работает сейчас</li></ul></div>
      <div class="price-card"><h3>Блогерам — Топ</h3><div class="amount">500 ₽/мес</div><ul><li>Карточка выше остальных</li><li>Оранжевая рамка</li><li>Бейдж «Топ»</li><li>⏳ Скоро</li></ul></div>
      <div class="price-card"><h3>Блогерам — Выделенный</h3><div class="amount">1000 ₽/мес</div><ul><li>Первая позиция в каталоге</li><li>Синяя рамка</li><li>Бейдж «Выделенный»</li><li>⏳ Скоро</li></ul></div>
      <div class="price-card"><h3>Брендам — Pro</h3><div class="amount">2000 ₽/мес</div><ul><li>Безлимит заявок</li><li>Прямые контакты</li><li>Приоритетная поддержка</li><li>⏳ Скоро</li></ul></div>
    </div>
    <div class="card"><h2>Как мы зарабатываем</h2>
      <p class="meta" style="margin-bottom:10px;">Комиссия 15% взимается <strong>только с состоявшейся сделки</strong>. Бренд и блогер договариваются напрямую, а комиссию бренд оплачивает нам после подтверждения сделки. Сейчас оплата не подключена — комиссия не взимается.</p>
      <p class="meta">С размещения в каталоге и с бесплатных заявок — 0 ₽.</p>
    </div>
  </main>`, getUser(req)));
});

// ---------- Страница блогера ----------
app.get('/blogger/:id', (req, res) => {
  res.send(page(`Блогер — ${BRAND}`, `
  <main id="app">Загрузка...</main>
  <script>
    function esc(s){return String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
    (async()=>{
      const r=await fetch('/api/bloggers/${req.params.id}');
      const app=document.getElementById('app');
      if(!r.ok){app.innerHTML='<div class="card">Блогер не найден</div>';return;}
      const b=await r.json();
      const rev = await fetch('/api/bloggers/${req.params.id}/reviews').then(r=>r.json()).catch(()=>[]);
      app.innerHTML=\`
        <a href="/catalog" style="display:inline-block;margin-bottom:16px;font-weight:600;">← Назад в каталог</a>
        <div class="card">
          <div class="avatar" style="width:84px;height:84px;font-size:34px;margin-bottom:18px;">\${esc(b.name[0].toUpperCase())}</div>
          <h1 style="margin-bottom:8px;">\${esc(b.name)} <span class="verified">✓</span></h1>
          <div><span class="tag">\${esc(b.niche)}</span><span class="tag">\${esc(b.platform)}</span></div>
          <p style="margin:18px 0;color:var(--muted);">\${esc(b.description||'Описание не указано.')}</p>
          <p class="meta">Аудитория: \${b.audience.toLocaleString('ru-RU')}</p>
          <p class="meta">Форматы: \${esc(b.formats||'—')}</p>
          \${b.rating>0?\`<p class="rating" style="margin-top:8px;">★ \${b.rating.toFixed(1)} (\${b.reviews} отзывов)</p>\`:''}
          \${b.channel_url?\`<p style=\"margin-top:10px;\"><a href=\"\${esc(b.channel_url)}\" target=\"_blank\" rel=\"noopener\">🔗 Ссылка на канал</a></p>\`:''}
          <p class="price" style="font-size:28px;margin:20px 0;">от \${b.price.toLocaleString('ru-RU')} ₽</p>
          <button class="btn" onclick="openContact()">Связаться</button>
          <button class="btn btn-outline" style="margin-left:8px;" onclick="favToggle()">❤️ В избранное</button>
          <button class="btn btn-outline" style="margin-left:8px;" onclick="reportProfile()">Пожаловаться</button>
        </div>
        <div class="card"><h2>Отзывы (\${rev.length})</h2>\${rev.length?rev.map(r=>\`<div style=\"border-bottom:1px solid var(--border);padding:10px 0;\"><span class=\"rating\">★ \${r.rating}</span> <span class=\"meta\">\${new Date(r.created_at).toLocaleDateString('ru-RU')}</span><p class=\"meta\">\${esc(r.text||'')}</p></div>\`).join(''):'<p class=\"meta\">Отзывов пока нет</p>'}</div>\`;
      window.openContact=()=>{
        const brand=prompt('Ваш бренд / компания:'); if(!brand)return;
        const budget=prompt('Бюджет (₽):');
        const msg=prompt('Сообщение:'); if(!msg)return;
        fetch('/api/leads',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({blogger_id:b.id,budget:Number(budget)||0,message:msg})})
          .then(r=>r.json().then(d=>{if(r.ok){alert('Заявка отправлена!');location.href='/cabinet';}else alert(d.error||'Ошибка');}));
      };
      window.favToggle=()=>{
        fetch('/api/favorites/'+b.id,{method:'POST'})
          .then(r=>r.json().then(d=>{if(r.ok)alert(d.action==='added'?'Добавлено в избранное':'Удалено из избранного');else alert(d.error||'Ошибка');}));
      };
      window.reportProfile=()=>{
        const reason=prompt('Причина жалобы:'); if(!reason)return;
        fetch('/api/reports',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target_type:'blogger',target_id:b.id,reason})})
          .then(r=>r.json().then(d=>{if(r.ok)alert('Жалоба отправлена');else alert(d.error||'Ошибка');}));
      };
    })();
  </script>`, getUser(req)));
});

// ---------- Страница бренда ----------
app.get('/brand/:id', (req, res) => {
  res.send(page(`Бренд — ${BRAND}`, `
  <main id="app" style="max-width:720px;">Загрузка...</main>
  <script>
    function esc(s){return String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
    (async()=>{
      const r = await fetch('/api/brands/${req.params.id}');
      const app = document.getElementById('app');
      if (!r.ok) { app.innerHTML = '<div class="card">Бренд не найден</div>'; return; }
      const b = await r.json();
      app.innerHTML = \`
        <div class="card">
          <h1 style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
            \${esc(b.name)}
            \${b.verified ? '<span class="tag ok">✅ Проверен</span>' : ''}
            \${b.big_brand ? '<span class="tag" style="background:#fff7ed;color:#9a3412;">🏆 Крупный бренд</span>' : ''}
          </h1>
          \${b.website ? \`<p class="meta">Сайт: <a href="\${esc(b.website)}" target="_blank" rel="noopener">\${esc(b.website)}</a></p>\` : '<p class="meta">Сайт не указан</p>'}
          \${b.verify_note ? \`<p class="meta">Проверка: \${esc(b.verify_note)}</p>\` : ''}
          <p class="meta" style="margin-top:16px;">Это публичная карточка бренда на ${BRAND}.</p>
        </div>\`;
    })();
  </script>`, getUser(req)));
});

// ---------- О сайте / FAQ / Контакты / Оферта / Политика ----------
app.get('/about', (req, res) => {
  res.send(page(`О сайте — ${BRAND}`, `
  <main style="max-width:820px;">
    <h1>О сайте ${BRAND}</h1>
    <div class="card"><p><strong>${BRAND}</strong> — площадка, где бренды находят блогеров для рекламы, а блогеры получают заявки. Комиссия 15% — только с состоявшихся сделок. Сейчас сайт бесплатный, оплата скоро.</p></div>
    <h2>Для брендов</h2><div class="card"><p>1. Зарегистрируйтесь как бренд.</p><p>2. Выберите блогера в каталоге.</p><p>3. Отправьте заявку через чат.</p><p>4. Договоритесь напрямую.</p></div>
    <h2>Для блогеров</h2><div class="card"><p>1. Зарегистрируйтесь как блогер.</p><p>2. Заполните карточку.</p><p>3. После проверки карточка появится в каталоге.</p><p>4. Отвечайте брендам в чате.</p></div>
  </main>`, getUser(req)));
});
app.get('/faq', (req, res) => {
  const qa = [
    ['Сколько стоит размещение?', 'Бесплатно. Тарифы Топ (500 ₽/мес) и Выделенный (1000 ₽/мес) появятся в скором времени.'],
    ['Как проходит проверка?', 'Модератор проверяет карточку до 24 часов.'],
    ['Как я получу деньги от бренда?', 'Напрямую. Сайт не участвует в расчётах.'],
    ['Сколько заявок можно отправить бесплатно?', '3 заявки в месяц. Pro-тариф (2000 ₽/мес) — безлимит, скоро.'],
    ['Вы берёте комиссию?', '15% с состоявшихся сделок. Оплата комиссии пока не подключена.'],
    ['Сколько нужно подписчиков?', `Минимум ${MIN_AUDIENCE} подписчиков для размещения в каталоге.`],
    ['Как с вами связаться?', `Через форму на странице «Контакты» или по почте ${SUPPORT_EMAIL}.`]
  ];
  res.send(page(`FAQ — ${BRAND}`, `<main style="max-width:820px;"><h1>Частые вопросы</h1>${qa.map(([q,a])=>`<div class="card"><h3 style="margin-bottom:6px;">${q}</h3><p class="meta">${a}</p></div>`).join('')}</main>`, getUser(req)));
});
app.get('/contacts', (req, res) => {
  res.send(page(`Контакты — ${BRAND}`, `
  <main style="max-width:720px;">
    <h1>Контакты</h1>
    <div class="card"><h2>Написать нам</h2>
      <form id="sf" style="display:grid;gap:12px;">
        <input id="sn" placeholder="Ваше имя" />
        <input id="se" type="email" placeholder="Email" required />
        <textarea id="sm" rows="4" placeholder="Сообщение" required></textarea>
        <button class="btn" type="submit">Отправить</button>
        <div id="ok" style="color:#16a34a;" hidden>✅ Отправлено</div>
      </form>
    </div>
    <div class="card">
      <p>Email: <a href="mailto:${SUPPORT_EMAIL}">${SUPPORT_EMAIL}</a></p>
      <p class="meta" style="margin-top:8px;">Время ответа: обычно 1–2 рабочих дня.</p>
    </div>
  </main>
  <script>
    document.getElementById('sf').addEventListener('submit', async e => {
      e.preventDefault();
      const r = await fetch('/api/support',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:sn.value,email:se.value,message:sm.value})});
      if(r.ok){e.target.reset();document.getElementById('ok').hidden=false;} else alert('Ошибка');
    });
  </script>`, getUser(req)));
});
app.get('/terms', (req, res) => {
  res.send(page(`Оферта — ${BRAND}`, `
  <main style="max-width:820px;">
    <h1>Публичная оферта</h1>
    <p class="meta" style="margin-bottom:18px;">Редакция от 1 января 2026 г.</p>
    <div class="card">
      <h2>1. Предмет договора</h2>
      <p>${BRAND} (далее — «Площадка») предоставляет услуги по размещению информации о блогерах и брендах, а также по содействию в установлении контакта между ними. Площадка не является стороной сделки между брендом и блогером.</p>
      <h2>2. Комиссия</h2>
      <p>Площадка взимает комиссию 15% с суммы состоявшейся сделки. Комиссия оплачивается брендом после подтверждения сделки. При отмене сделки комиссия не взимается.</p>
      <h2>3. Тарифы</h2>
      <p>Блогеры могут размещать карточки бесплатно или оформить платный тариф: «Топ» — 500 ₽/мес, «Выделенный» — 1000 ₽/мес. Бренды могут оформить Pro-подписку — 2000 ₽/мес. Сейчас платные тарифы не подключены — сайт работает бесплатно.</p>
      <h2>4. Права и обязанности</h2>
      <p>Пользователь обязуется предоставлять достоверную информацию. Площадка вправе модерировать контент и отклонять заявки без объяснения причин. Площадка не несёт ответственности за качество услуг блогера или оплату со стороны бренда.</p>
      <h2>5. Возврат средств</h2>
      <p>Оплата подписок и тарифов возврату не подлежит, если услуга была активирована. При технической ошибке — возврат по заявлению в поддержку.</p>
      <h2>6. Персональные данные</h2>
      <p>Площадка обрабатывает персональные данные в соответствии с Политикой конфиденциальности.</p>
      <h2>7. Изменения условий</h2>
      <p>Площадка вправе изменять условия оферты. Новая редакция вступает в силу с момента публикации.</p>
      <h2>8. Контакты</h2>
      <p>По вопросам оферты: ${SUPPORT_EMAIL}</p>
    </div>
  </main>`, getUser(req)));
});
app.get('/privacy', (req, res) => {
  res.send(page(`Политика — ${BRAND}`, `
  <main style="max-width:820px;">
    <h1>Политика конфиденциальности</h1>
    <p class="meta" style="margin-bottom:18px;">Редакция от 1 января 2026 г.</p>
    <div class="card">
      <h2>1. Какие данные мы собираем</h2>
      <p>Email, имя или название бренда, пароль (в зашифрованном виде), ссылка на канал блогера, сайт бренда, сообщения в чате, технические данные (IP, cookie сессии).</p>
      <h2>2. Зачем мы собираем данные</h2>
      <p>Для работы аккаунта, авторизации, связи бренда и блогера через чат, отправки уведомлений, верификации брендов.</p>
      <h2>3. Кто видит данные</h2>
      <p>Email и имя не видны другим пользователям. Ссылка на канал и описание блогера публичны. Сообщения в чате видны только участникам заявки и модератору. Сайт бренда виден модератору и в публичной карточке.</p>
      <h2>4. Cookie</h2>
      <p>Мы используем cookie только для сессии авторизации. Рекламных и трекинговых cookie нет.</p>
      <h2>5. Хранение данных</h2>
      <p>Данные хранятся на сервере в базе SQLite. Доступ к базе имеет только администратор.</p>
      <h2>6. Ваши права</h2>
      <p>Вы можете запросить копию своих данных, удалить аккаунт, исправить неточные данные. Для этого напишите в поддержку.</p>
      <h2>7. Контакты</h2>
      <p>По вопросам персональных данных: ${SUPPORT_EMAIL}</p>
    </div>
  </main>`, getUser(req)));
});

// ---------- Вход / регистрация ----------
app.get('/auth', (req, res) => {
  res.send(page(`Вход — ${BRAND}`, `
  <main style="max-width:440px;">
    <div class="card">
      <h1 style="font-size:24px;">${BRAND}</h1>
      <div style="display:flex;gap:8px;margin-bottom:18px;">
        <button id="t1" class="btn btn-small" style="flex:1;">Вход</button>
        <button id="t2" class="btn btn-small btn-outline" style="flex:1;">Регистрация</button>
      </div>
      <form id="f" style="display:grid;gap:12px;">
        <div id="roleBlock" hidden>
          <select id="role" style="width:100%;">
            <option value="brand">Бренд (ищу блогеров)</option>
            <option value="blogger">Блогер (хочу рекламу)</option>
          </select>
        </div>
        <input id="name" placeholder="Имя / название" required />
        <input id="email" type="email" placeholder="Email" required />
        <input id="pass" type="password" placeholder="Пароль (мин. 6)" required />
        <button class="btn" type="submit" id="sb">Войти</button>
        <div id="err" style="color:#e5484d;font-size:13px;"></div>
      </form>
      <div style="margin-top:16px;text-align:center;">
        <a href="#" id="forgotLink" style="font-size:13px;font-weight:600;">Забыли пароль?</a>
      </div>
    </div>
  </main>
  <script>
    var mode='login';
    var t1=document.getElementById('t1');
    var t2=document.getElementById('t2');
    var roleBlock=document.getElementById('roleBlock');
    var sb=document.getElementById('sb');
    var f=document.getElementById('f');
    var err=document.getElementById('err');

    t1.onclick=function(){mode='login';t1.className='btn btn-small';t2.className='btn btn-small btn-outline';roleBlock.hidden=true;sb.textContent='Войти';};
    t2.onclick=function(){mode='register';t2.className='btn btn-small';t1.className='btn btn-small btn-outline';roleBlock.hidden=false;sb.textContent='Зарегистрироваться';};

    f.addEventListener('submit', async function(e){
      e.preventDefault();
      err.textContent='';
      var nm=document.getElementById('name').value.trim();
      var em=document.getElementById('email').value.trim();
      var pw=document.getElementById('pass').value;
      var rl=document.getElementById('role').value;
      if(!nm||!em||!pw){err.textContent='Заполните поля';return;}
      var body={email:em,password:pw,name:nm};
      if(mode==='register') body.role=rl;
      try {
        var r=await fetch(mode==='register'?'/api/register':'/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
        var d=await r.json();
        if(!r.ok){err.textContent=d.error||'Ошибка';return;}
        location.href='/cabinet';
      } catch(ex){ err.textContent='Ошибка сети'; }
    });

    document.getElementById('forgotLink').addEventListener('click', async function(e){
      e.preventDefault();
      var em=prompt('Введите email, указанный при регистрации:');
      if(!em)return;
      var r=await fetch('/api/forgot',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:em})});
      var d=await r.json();
      alert(d.note||'Если такой email есть — ссылка в консоли.');
    });
  </script>`, getUser(req)));
});

// ---------- Кабинет ----------
app.get('/cabinet', (req, res) => {
  res.send(page(`Кабинет — ${BRAND}`, `
  <main><div id="app">Загрузка...</div></main>
  <script>
    function esc(s){return String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
    let me=null;
    async function init(){const r=await fetch('/api/me');if(!r.ok){location.href='/auth';return;}me=(await r.json()).user;render();}
    async function render(){
      const d=await(await fetch('/api/cabinet')).json();
      const app=document.getElementById('app');
      const top=\`<div class="card" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
        <div><strong style="font-size:16px;">\${esc(me.name)}</strong> <span class="meta">(\${esc(me.role)})</span></div>
        <div style="display:flex;gap:8px;">
          <button class="btn btn-small btn-outline" onclick="openPass()">Сменить пароль</button>
          <button class="btn btn-small btn-danger" onclick="logout()">Выйти</button>
        </div></div>\`;
      const statsBlock = d.stats ? \`<div class="card"><h3 style="font-size:16px;margin-bottom:8px;">Статистика</h3><p class="meta">Заявок: \${d.stats.leads} • Сообщений: \${d.stats.messages}\${d.stats.reviews!==undefined?' • Отзывов: '+d.stats.reviews:''}</p></div>\` : '';
      if(me.role==='blogger'){
        if(!d.blogger){
          const pls = ${JSON.stringify(PLATFORMS)};
          app.innerHTML=top+'<div class="card"><h2>Создать карточку блогера</h2><form id="cf" style="display:grid;gap:12px;"><input id="bn" placeholder="Имя" required /><input id="bni" placeholder="Ниша" required /><select id="bp" required><option value="">Выберите платформу</option>'+pls.map(p=>\`<option>\${p}</option>\`).join('')+'</select><input id="ba" type="number" min="'+${MIN_AUDIENCE}+'" placeholder="Аудитория (мин. '+${MIN_AUDIENCE}+')" required /><input id="bpr" type="number" placeholder="Цена от" required /><input id="bf" placeholder="Форматы" /><input id="bc" placeholder="Ссылка на канал (https://...)" required /><textarea id="bd" rows="3" placeholder="О себе"></textarea><button class="btn" type="submit">Создать</button></form></div>';
          document.getElementById('cf').addEventListener('submit', async e=>{
            e.preventDefault();
            const r=await fetch('/api/bloggers',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:bn.value,niche:bni.value,platform:bp.value,audience:Number(ba.value),price:Number(bpr.value),formats:bf.value,description:bd.value,channel_url:bc.value})});
            const x=await r.json(); if(!r.ok)return alert(x.error||'Ошибка'); alert('Отправлено на проверку'); render();
          });
          return;
        }
        const b=d.blogger;
        const pls = ${JSON.stringify(PLATFORMS)};
        app.innerHTML=top+statsBlock+\`
          <div class="card"><h2>\${esc(b.name)} <span class="verified">✓</span></h2>
            <div><span class="tag">\${esc(b.niche)}</span><span class="tag">\${esc(b.platform)}</span>
              \${b.status==='approved'?'<span class="tag ok">Одобрен</span>':'<span class="tag pending">На проверке</span>'}
            </div>
            <p class="meta" style="margin-top:10px;">Тариф: <strong>\${esc(b.tariff)}</strong></p>
            <p class="meta">Аудитория: \${b.audience.toLocaleString('ru-RU')} • от \${b.price.toLocaleString('ru-RU')} ₽</p>
            <div style="display:flex;gap:8px;margin-top:12px;flex-wrap:wrap;">
              <button class="btn btn-small btn-outline" onclick="toggleEdit()">Редактировать</button>
              <button class="btn btn-small btn-outline" onclick="payTariff('top')">Тариф Топ (500₽)</button>
              <button class="btn btn-small btn-outline" onclick="payTariff('featured')">Выделенный (1000₽)</button>
            </div>
            <div id="editBox" style="display:none;margin-top:14px;">
              <form id="ef" style="display:grid;gap:10px;">
                <input id="eName" placeholder="Имя" value="\${esc(b.name)}" required />
                <input id="eNiche" placeholder="Ниша" value="\${esc(b.niche)}" required />
                <select id="ePlatform" required>\${pls.map(p=>\`<option \${p===b.platform?'selected':''}>\${p}</option>\`).join('')}</select>
                <input id="eAudience" type="number" min="'+${MIN_AUDIENCE}+'" placeholder="Аудитория" value="\${b.audience}" required />
                <input id="ePrice" type="number" placeholder="Цена от" value="\${b.price}" required />
                <input id="eFormats" placeholder="Форматы" value="\${esc(b.formats||'')}" />
                <input id="eChannel" placeholder="Ссылка на канал" value="\${esc(b.channel_url||'')}" required />
                <textarea id="eDesc" rows="3" placeholder="О себе">\${esc(b.description||'')}</textarea>
                <div style="display:flex;gap:8px;">
                  <button class="btn btn-small" type="submit">Сохранить</button>
                  <button class="btn btn-small btn-outline" type="button" onclick="toggleEdit()">Отмена</button>
                </div>
              </form>
            </div>
          </div>
          <div class="card"><h2>Заявки (\${d.leads.length})</h2>\${d.leads.length?d.leads.map(l=>renderLead(l,'blogger')).join(''):'<p class="meta">Заявок нет</p>'}</div>\`;
        document.getElementById('ef').addEventListener('submit', async e => {
          e.preventDefault();
          const r = await fetch('/api/bloggers', { method: 'PUT', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ name: eName.value, niche: eNiche.value, platform: ePlatform.value, audience: Number(eAudience.value), price: Number(ePrice.value), formats: eFormats.value, description: eDesc.value, channel_url: eChannel.value }) });
          const x = await r.json();
          if (!r.ok) return alert(x.error || 'Ошибка');
          alert('Сохранено'); render();
        });
        window.toggleEdit = () => { const box = document.getElementById('editBox'); box.style.display = box.style.display === 'none' ? 'block' : 'none'; };
        d.leads.forEach(l=>loadMsgs(l.id));
      } else {
        const fav = await fetch('/api/favorites').then(r=>r.json()).catch(()=>({items:[]}));
        const favHtml = fav.items && fav.items.length ? \`<div class="card"><h2>Избранные блогеры (\${fav.items.length})</h2><div class="grid">\${fav.items.map(b=>\`<div class="card card-hover" onclick="location.href='/blogger/\${b.id}'" style="cursor:pointer;"><div class="avatar">\${esc(b.name[0].toUpperCase())}</div><h3 style="margin:8px 0;">\${esc(b.name)}</h3><span class="tag">\${esc(b.niche)}</span><span class="tag">\${esc(b.platform)}</span><div class="price" style="margin-top:8px;">от \${b.price.toLocaleString('ru-RU')} ₽</div></div>\`).join('')}</div></div>\` : '';
        app.innerHTML=top+statsBlock+favHtml+\`<div class="card"><h2>Заявки (\${d.leads.length})</h2>\${d.leads.length?d.leads.map(l=>renderLead(l,'brand')).join(''):'<p class="meta">Вы ещё не отправляли заявки. <a href="/catalog">В каталог</a></p>'}</div>\`;
        d.leads.forEach(l=>loadMsgs(l.id));
      }
    }
    function renderLead(l,role){
      const t=role==='brand'?l.blogger_name:l.brand_name;
      const st = l.status==='new'?'Ожидает':l.status==='accepted'?'Принята':l.status==='declined'?'Отклонена':l.status==='done'?'Завершена':l.status==='cancelled'?'Отменена':l.status;
      let actions = '';
      if(role==='blogger' && l.status==='new'){
        actions = \`<div style="display:flex;gap:6px;margin-top:8px;"><button class="btn btn-small" onclick="leadAccept(\${l.id})">Принять</button><button class="btn btn-small btn-danger" onclick="leadDecline(\${l.id})">Отклонить</button></div>\`;
      }
      if(role==='brand' && l.status==='accepted'){
        actions = \`<div style="display:flex;gap:6px;margin-top:8px;"><button class="btn btn-small" onclick="leadDone(\${l.id})">Завершить сделку</button></div>\`;
      }
      if(role==='brand' && l.status==='done'){
        actions = \`<div style="display:flex;gap:6px;margin-top:8px;"><button class="btn btn-small btn-outline" onclick="leaveReview(\${l.id})">Оставить отзыв</button></div>\`;
      }
      return \`<div style="border:1.5px solid var(--border);border-radius:16px;padding:18px;margin-bottom:14px;">
        <h3 style="font-family:'Manrope',sans-serif;">\${esc(t)} <span class="tag \${l.status}">\${st}</span></h3>
        <p class="meta" style="margin-top:6px;">Бюджет: \${(l.budget||0).toLocaleString('ru-RU')} ₽</p>
        <p class="meta">\${esc(l.message)}</p>
        \${actions}
        <div id="msgs-\${l.id}" style="margin:14px 0;display:flex;flex-direction:column;gap:7px;max-height:240px;overflow-y:auto;"></div>
        <div style="display:flex;gap:8px;"><input id="rep-\${l.id}" placeholder="Написать..." style="flex:1;" /><button class="btn btn-small" onclick="sendMsg(\${l.id})">Отправить</button></div>
      </div>\`;
    }
    async function loadMsgs(id){
      const r=await fetch('/api/leads/'+id+'/messages'); if(!r.ok)return;
      const d=await r.json(); const box=document.getElementById('msgs-'+id); if(!box)return;
      const badge = d.brand?.verified ? ' ✅' : '';
      const big = d.brand?.big_brand ? ' 🏆' : '';
      const profile = d.brand?.id ? \` • <a href="/brand/\${d.brand.id}" target="_blank">профиль</a>\` : '';
      box.innerHTML=\`<div class="meta" style="margin-bottom:6px;">Бренд: \${esc(d.brand?.name||'')}\${badge}\${big}\${profile}</div>\` +
        (d.messages.map(m=>\`<div style="padding:8px 13px;border-radius:13px;font-size:13px;\${m.sender==='brand'?'background:linear-gradient(135deg,#2563eb,#f97316);color:#fff;align-self:flex-end;':'background:var(--soft);align-self:flex-start;'}">\${esc(m.text)}\${m.read_at?' <span style="font-size:10px;opacity:.6;">✓✓</span>':''}</div>\`).join('')||'<span class="meta">Сообщений нет</span>');
      box.scrollTop=box.scrollHeight;
      fetch('/api/leads/'+id+'/read',{method:'POST'}).catch(()=>{});
    }
    window.sendMsg=async(id)=>{const inp=document.getElementById('rep-'+id);const t=inp.value.trim();if(!t)return;const r=await fetch('/api/leads/'+id+'/messages',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({text:t})});if(r.ok){inp.value='';loadMsgs(id);}};
    window.leadAccept=async(id)=>{const r=await fetch('/api/leads/'+id+'/accept',{method:'POST'});if(r.ok)render();else alert('Ошибка');};
    window.leadDecline=async(id)=>{const r=await fetch('/api/leads/'+id+'/decline',{method:'POST'});if(r.ok)render();else alert('Ошибка');};
    window.leadDone=async(id)=>{const r=await fetch('/api/leads/'+id+'/done',{method:'POST'});if(r.ok)render();else alert('Ошибка');};
    window.leaveReview=async(id)=>{const r=prompt('Оценка (1–5):');if(!r)return;const t=prompt('Текст отзыва (необязательно):')||'';const res=await fetch('/api/reviews',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({lead_id:id,rating:Number(r),text:t})});if(res.ok){alert('Отзыв оставлен');render();}else{const d=await res.json();alert(d.error||'Ошибка');}};
    window.logout=async()=>{await fetch('/api/logout',{method:'POST'});location.href='/';};
    window.openPass=()=>{const old=prompt('Старый пароль:');if(!old)return;const np=prompt('Новый пароль (мин. 6):');if(!np)return;fetch('/api/change-password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({old_password:old,new_password:np})}).then(r=>r.json().then(d=>{if(r.ok)alert('Пароль изменён');else alert(d.error||'Ошибка');}));};
    window.payTariff=async(plan)=>{const r=await fetch('/api/pay',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({plan})});const d=await r.json();alert(d.error||'Оплата скоро');};
    init();
    setInterval(()=>{if(me)document.querySelectorAll('[id^=msgs-]').forEach(el=>{const id=el.id.replace('msgs-','');if(id)loadMsgs(id);});},5000);
  </script>`, getUser(req)));
});

// ---------- Админка ----------
app.get('/admin', (req, res) => {
  res.send(page(`Админка — ${BRAND}`, `
  <main><div id="app">Загрузка...</div></main>
  <script>
    function esc(s){return String(s||'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
    async function api(url,opts={}){const r=await fetch(url,{...opts,headers:{'Content-Type':'application/json',...(opts.headers||{})}});if(!r.ok)throw new Error((await r.json().catch(()=>({}))).error||'Ошибка');return r.json();}
    let tab='pending';
    async function init(){const r=await fetch('/api/me');if(!r.ok){location.href='/auth';return;}const me=(await r.json()).user;if(!['superadmin','moderator'].includes(me.role)){document.getElementById('app').innerHTML='<div class="card">Нет прав. Войдите как администратор.</div>';return;}render();}
    async function render(){
      const s=await api('/api/admin/stats');
      const pending=await api('/api/admin/pending');
      const leads=await api('/api/admin/leads');
      const brands=await api('/api/admin/brands');
      const support=await api('/api/admin/support');
      const reports=await api('/api/admin/reports');
      const logs=await api('/api/admin/logs');
      const app=document.getElementById('app');
      app.innerHTML=\`
        <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin-bottom:22px;">
          <div class="card" style="text-align:center;"><div class="price" style="color:#2563eb;font-size:28px;">\${s.totalUsers}</div><div class="meta">Пользователей</div></div>
          <div class="card" style="text-align:center;"><div class="price" style="color:#2563eb;font-size:28px;">\${s.totalBrands}</div><div class="meta">Брендов</div></div>
          <div class="card" style="text-align:center;"><div class="price" style="color:#2563eb;font-size:28px;">\${s.totalLeads}</div><div class="meta">Заявок</div></div>
          <div class="card" style="text-align:center;"><div class="price" style="color:#2563eb;font-size:28px;">\${s.doneLeads}</div><div class="meta">Сделок</div></div>
          <div class="card" style="text-align:center;"><div class="price" style="color:#2563eb;font-size:28px;">\${s.supportNew}</div><div class="meta">Обращений</div></div>
          <div class="card" style="text-align:center;"><div class="price" style="color:#2563eb;font-size:28px;">\${s.reportsNew}</div><div class="meta">Жалоб</div></div>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:18px;">
          \${['pending','leads','brands','support','reports','logs'].map(t=>\`<button class="btn btn-small \${tab===t?'':'btn-outline'}" onclick="setTab('\${t}')">\${{pending:'Заявки блогеров',leads:'Заявки брендов',brands:'Бренды',support:'Поддержка',reports:'Жалобы',logs:'Логи'}[t]}</button>\`).join('')}
          <button class="btn btn-small btn-outline" onclick="doBackup()">Бэкап</button>
        </div>
        <div id="tabContent"></div>\`;
      renderTab({pending, leads, brands, support, reports, logs});
    }
    window.setTab=(t)=>{tab=t;render();};
    window.doBackup=async()=>{await api('/api/admin/backup',{method:'POST'});alert('Бэкап запущен');};
    function renderTab(data){
      const box=document.getElementById('tabContent');
      if(tab==='pending'){
        box.innerHTML = data.pending.length ? \`<div class="grid">\${data.pending.map(b=>\`<div class="card"><h3 style="font-family:'Manrope',sans-serif;">\${esc(b.name)}</h3><div style="margin-top:6px;"><span class="tag pending">На проверке</span><span class="tag">\${esc(b.niche)}</span></div><p class="meta" style="margin-top:8px;">Аудитория: \${b.audience.toLocaleString('ru-RU')}</p><p class="meta">Цена: от \${b.price.toLocaleString('ru-RU')} ₽</p><div style="display:flex;gap:6px;margin-top:10px;"><button class="btn btn-small" onclick="approve(\${b.id})">Одобрить</button><button class="btn btn-small btn-danger" onclick="reject(\${b.id})">Отклонить</button></div></div>\`).join('')}</div>\` : '<div class="card">Нет заявок</div>';
      }
      if(tab==='leads'){
        box.innerHTML = data.leads.length ? \`<div class="grid">\${data.leads.map(l=>\`<div class="card"><h3 style="font-family:'Manrope',sans-serif;">\${esc(l.brand_name)}</h3><p class="meta">Блогер: \${esc(l.blogger_name)}</p><p class="meta">Бюджет: \${(l.budget||0).toLocaleString('ru-RU')} ₽</p><p class="meta">\${esc(l.message)}</p>\${l.status==='new'?\`<div style="display:flex;gap:6px;margin-top:10px;"><button class="btn btn-small" onclick="completeLead(\${l.id})">Сделка</button><button class="btn btn-small btn-danger" onclick="cancelLead(\${l.id})">Отменить</button></div>\`:\`<p class="meta" style="margin-top:8px;">Статус: \${esc(l.status)}</p>\`}</div>\`).join('')}</div>\` : '<div class="card">Нет заявок</div>';
      }
      if(tab==='brands'){
        box.innerHTML = data.brands.length ? \`<div class="grid">\${data.brands.map(b=>\`<div class="card"><h3 style="font-family:'Manrope',sans-serif;">\${esc(b.name)} \${b.verified?'✅':''} \${b.big_brand?'🏆':''}</h3><p class="meta">\${esc(b.email)}</p><p class="meta">Сайт: \${b.website?\`<a href="\${esc(b.website)}" target="_blank" rel="noopener">\${esc(b.website)}</a>\`:'—'}</p><p class="meta">Заметка: \${esc(b.verify_note||'—')}</p><div style="display:flex;gap:6px;margin-top:10px;flex-wrap:wrap;"><button class="btn btn-small \${b.verified?'btn-danger':''}" onclick="setBrandVerify(\${b.id},\${!b.verified},\${!!b.big_brand})">\${b.verified?'Снять ✅':'Поставить ✅'}</button><button class="btn btn-small btn-outline" onclick="setBrandVerify(\${b.id},\${!!b.verified},\${!b.big_brand})">\${b.big_brand?'Снять 🏆':'Поставить 🏆'}</button><a class="btn btn-small btn-outline" href="/brand/\${b.id}" target="_blank">Профиль</a></div></div>\`).join('')}</div>\` : '<div class="card">Брендов нет</div>';
      }
      if(tab==='support'){
        box.innerHTML = data.support.length ? \`<div class="grid">\${data.support.map(s=>\`<div class="card"><h3 style="font-family:'Manrope',sans-serif;">\${esc(s.name||'Без имени')}</h3><p class="meta">\${esc(s.email)}</p><p class="meta">\${esc(s.message)}</p><p class="meta">\${esc(s.status)}</p>\${s.status==='new'?\`<button class="btn btn-small" onclick="closeSupport(\${s.id})">Закрыть</button>\`:''}</div>\`).join('')}</div>\` : '<div class="card">Обращений нет</div>';
      }
      if(tab==='reports'){
        box.innerHTML = data.reports.length ? \`<div class="grid">\${data.reports.map(r=>\`<div class="card"><h3 style="font-family:'Manrope',sans-serif;">Жалоба #\${r.id}</h3><p class="meta">На: \${esc(r.target_type)} #\${r.target_id}</p><p class="meta">Причина: \${esc(r.reason)}</p><p class="meta">\${esc(r.status)}</p>\${r.status==='new'?\`<button class="btn btn-small" onclick="closeReport(\${r.id})">Закрыть</button>\`:''}</div>\`).join('')}</div>\` : '<div class="card">Жалоб нет</div>';
      }
      if(tab==='logs'){
        box.innerHTML = data.logs.length ? \`<div class="card"><table style="width:100%;border-collapse:collapse;font-size:13px;"><thead><tr style="text-align:left;color:#64748b;"><th style="padding:8px;">Время</th><th style="padding:8px;">Кто</th><th style="padding:8px;">Действие</th><th style="padding:8px;">Детали</th></tr></thead><tbody>\${data.logs.map(l=>\`<tr style="border-top:1px solid #eee;"><td style="padding:8px;">\${new Date(l.created_at).toLocaleString('ru-RU')}</td><td style="padding:8px;">\${esc(l.actor_name||'—')}</td><td style="padding:8px;">\${esc(l.action)}</td><td style="padding:8px;">\${esc(l.details||'')}</td></tr>\`).join('')}</tbody></table></div>\` : '<div class="card">Логов нет</div>';
      }
    }
    window.approve=async(id)=>{await api('/api/admin/approve/'+id,{method:'POST'});render();};
    window.reject=async(id)=>{await api('/api/admin/reject/'+id,{method:'POST'});render();};
    window.completeLead=async(id)=>{const a=prompt('Сумма сделки (₽):');if(!a)return;const r=await api('/api/admin/leads/'+id+'/complete',{method:'POST',body:JSON.stringify({deal_amount:Number(a)})});alert('Комиссия: '+r.commission+' ₽');render();};
    window.cancelLead=async(id)=>{await api('/api/admin/leads/'+id+'/cancel',{method:'POST'});render();};
    window.closeSupport=async(id)=>{await api('/api/admin/support/'+id+'/close',{method:'POST'});render();};
    window.closeReport=async(id)=>{await api('/api/admin/reports/'+id+'/close',{method:'POST'});render();};
    window.setBrandVerify=async(id,v,b)=>{await api('/api/admin/brands/'+id+'/verify',{method:'POST',body:JSON.stringify({verified:v,big_brand:b})});render();};
    init();
  </script>`, getUser(req)));
});

app.listen(PORT, () => {
  console.log('');
  console.log('========================================');
  console.log('  AdBlogger запущен!');
  console.log('  Открой: http://localhost:' + PORT);
  console.log('  Админ: admin@adblogger.local / Admin12345');
  console.log('========================================');
  console.log('');
});
