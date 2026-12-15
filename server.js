import express from 'express';
import { OAuth2Client } from 'google-auth-library';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { randomBytes } from 'node:crypto';

const { GOOGLE_CLIENT_ID, PORT = 3000, NODE_ENV } = process.env;
if (!GOOGLE_CLIENT_ID) {
  console.error('ضع GOOGLE_CLIENT_ID في ملف .env (شوف README.md)');
  process.exit(1);
}

const google = new OAuth2Client(GOOGLE_CLIENT_ID);
const FILE = 'db.json';
const db = existsSync(FILE)
  ? JSON.parse(readFileSync(FILE, 'utf8'))
  : { users: {}, sessions: {}, posts: [] };
const save = () => writeFileSync(FILE, JSON.stringify(db));

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));
app.get('/', (_, res) => res.sendFile('index.html', { root: process.cwd() }));

const DAY = 86400000;
const getCookie = (req, k) =>
  (req.headers.cookie || '').split(';').map(c => c.trim().split('=')).find(([n]) => n === k)?.[1];
const pub = u => ({ id: u.id, name: u.name, picture: u.picture });
const clean = (s, n) => String(s || '').trim().slice(0, n);

function auth(req, res, next) {
  const s = db.sessions[getCookie(req, 'sid')];
  if (!s || s.exp < Date.now() || !db.users[s.uid]) {
    return res.status(401).json({ error: 'سجّل دخولك أولاً' });
  }
  req.user = db.users[s.uid];
  next();
}

const view = (p, me) => ({
  id: p.id, text: p.text, t: p.t,
  author: pub(db.users[p.uid]),
  likes: p.likes.length,
  liked: p.likes.includes(me.id),
  mine: p.uid === me.id,
  comments: p.comments.map(c => ({ author: pub(db.users[c.uid]), text: c.text })),
});

app.get('/api/config', (_, res) => res.json({ clientId: GOOGLE_CLIENT_ID }));

// تسجيل الدخول / إنشاء الحساب: نتحقق من توكن غوغل على الخادم
app.post('/api/auth/google', async (req, res) => {
  try {
    const ticket = await google.verifyIdToken({
      idToken: String(req.body.credential || ''),
      audience: GOOGLE_CLIENT_ID,
    });
    const p = ticket.getPayload();
    if (!p.email_verified) return res.status(403).json({ error: 'البريد غير موثّق عند غوغل' });

    let user = Object.values(db.users).find(u => u.sub === p.sub);
    const isNew = !user;
    if (isNew) {
      user = { id: randomBytes(8).toString('hex'), sub: p.sub, created: Date.now() };
      db.users[user.id] = user;
    }
    Object.assign(user, { name: p.name || p.email, email: p.email, picture: p.picture || '' });

    const sid = randomBytes(32).toString('hex');
    db.sessions[sid] = { uid: user.id, exp: Date.now() + 30 * DAY };
    save();
    res.setHeader('Set-Cookie',
      `sid=${sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${30 * 86400}${NODE_ENV === 'production' ? '; Secure' : ''}`);
    res.json({ user: pub(user), isNew });
  } catch {
    res.status(401).json({ error: 'تعذر التحقق من حساب غوغل' });
  }
});

app.get('/api/me', auth, (req, res) => res.json({ user: pub(req.user) }));

app.post('/api/logout', (req, res) => {
  delete db.sessions[getCookie(req, 'sid')];
  save();
  res.setHeader('Set-Cookie', 'sid=; HttpOnly; Path=/; Max-Age=0');
  res.json({ ok: true });
});

app.get('/api/posts', auth, (req, res) =>
  res.json(db.posts.slice(0, 100).map(p => view(p, req.user))));

app.post('/api/posts', auth, (req, res) => {
  const text = clean(req.body.text, 280);
  if (!text) return res.status(400).json({ error: 'المنشور فاضي' });
  const p = { id: randomBytes(6).toString('hex'), uid: req.user.id, text, t: Date.now(), likes: [], comments: [] };
  db.posts.unshift(p);
  save();
  res.json(view(p, req.user));
});

const find = (req, res) => {
  const p = db.posts.find(x => x.id === req.params.id);
  if (!p) res.status(404).json({ error: 'المنشور غير موجود' });
  return p;
};

app.post('/api/posts/:id/like', auth, (req, res) => {
  const p = find(req, res); if (!p) return;
  const i = p.likes.indexOf(req.user.id);
  if (i < 0) p.likes.push(req.user.id); else p.likes.splice(i, 1);
  save();
  res.json(view(p, req.user));
});

app.post('/api/posts/:id/comments', auth, (req, res) => {
  const p = find(req, res); if (!p) return;
  const text = clean(req.body.text, 200);
  if (!text) return res.status(400).json({ error: 'التعليق فاضي' });
  p.comments.push({ uid: req.user.id, text });
  save();
  res.json(view(p, req.user));
});

app.delete('/api/posts/:id', auth, (req, res) => {
  const p = find(req, res); if (!p) return;
  if (p.uid !== req.user.id) return res.status(403).json({ error: 'ما تقدر تحذف منشور غيرك' });
  db.posts = db.posts.filter(x => x !== p);
  save();
  res.json({ ok: true });
});

app.listen(PORT, () => console.log(`حمامة تعمل على http://localhost:${PORT}`));
