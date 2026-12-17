import express from 'express';
import pg from 'pg';
import { OAuth2Client } from 'google-auth-library';
import { randomBytes, createHash } from 'node:crypto';

const { GOOGLE_CLIENT_ID, DATABASE_URL, PORT = 3000, NODE_ENV } = process.env;
if (!GOOGLE_CLIENT_ID || !DATABASE_URL) {
  console.error('لازم تضيف GOOGLE_CLIENT_ID و DATABASE_URL في متغيرات البيئة');
  process.exit(1);
}

const google = new OAuth2Client(GOOGLE_CLIENT_ID);

// الريلز: تخزين الفيديو في Cloudinary (اختياري، يشتغل إذا انضافت المتغيرات الثلاثة)
const { CLOUDINARY_CLOUD_NAME: CLOUD, CLOUDINARY_API_KEY: CKEY, CLOUDINARY_API_SECRET: CSECRET } = process.env;
const cloudOn = !!(CLOUD && CKEY && CSECRET);
const csign = p => createHash('sha1')
  .update(Object.keys(p).sort().map(k => `${k}=${p[k]}`).join('&') + CSECRET).digest('hex');
async function cloudInfo(id) {
  const r = await fetch(`https://api.cloudinary.com/v1_1/${CLOUD}/resources/video/upload/${id}`, {
    headers: { Authorization: 'Basic ' + Buffer.from(`${CKEY}:${CSECRET}`).toString('base64') },
  });
  return r.ok ? r.json() : null;
}
async function cloudDestroy(id) {
  try {
    const p = { public_id: id, timestamp: Math.floor(Date.now() / 1000) };
    await fetch(`https://api.cloudinary.com/v1_1/${CLOUD}/video/destroy`, {
      method: 'POST', body: new URLSearchParams({ ...p, api_key: CKEY, signature: csign(p) }),
    });
  } catch (e) { console.error(e); }
}
const pool = new pg.Pool({ connectionString: DATABASE_URL, ssl: true, max: 5 });
const q = (text, params) => pool.query(text, params).then(r => r.rows);

await pool.query(`
create table if not exists users(id text primary key, sub text unique not null, name text, email text, picture text, created bigint);
create table if not exists sessions(sid text primary key, uid text not null references users(id), exp bigint not null);
create table if not exists posts(id text primary key, uid text not null references users(id), text text not null, t bigint not null);
create table if not exists likes(post_id text references posts(id) on delete cascade, uid text references users(id), primary key(post_id, uid));
create table if not exists comments(id serial primary key, post_id text references posts(id) on delete cascade, uid text references users(id), text text not null, t bigint not null);
alter table users add column if not exists bio text default '';
create table if not exists follows(follower text references users(id), followee text references users(id), primary key(follower, followee));
create table if not exists images(id text primary key, uid text references users(id), data bytea not null, t bigint not null);
alter table posts add column if not exists image text;
alter table posts add column if not exists video text;
create table if not exists uploads(id text primary key, uid text references users(id), created bigint not null);
create table if not exists notifs(id serial primary key, uid text references users(id), actor text references users(id), type text not null, post_id text, t bigint not null, read boolean not null default false);
`);
await pool.query(`
create table if not exists dms(id serial primary key, sender text references users(id), recipient text references users(id), body text not null, t bigint not null, read boolean not null default false);
create index if not exists dms_sender on dms(sender);
create index if not exists dms_recipient on dms(recipient);
create table if not exists stories(id text primary key, uid text references users(id), image text, text text, bg text, t bigint not null);
`);
await pool.query('delete from images where t<$1 and id not in (select image from posts where image is not null union select image from stories where image is not null)', [Date.now() - 86400000]);

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));
app.get('/', (_, res) => res.sendFile('index.html', { root: process.cwd() }));
app.get('/icon.png', (_, res) => res.sendFile('icon.png', { root: process.cwd() }));
app.get('/manifest.webmanifest', (_, res) => res.type('application/manifest+json').sendFile('manifest.webmanifest', { root: process.cwd() }));

const DAY = 86400000;
const getCookie = (req, k) =>
  (req.headers.cookie || '').split(';').map(c => c.trim().split('=')).find(([n]) => n === k)?.[1];
const clean = (s, n) => String(s || '').trim().slice(0, n);
const wrap = fn => (req, res, next) => fn(req, res, next).catch(e => {
  console.error(e);
  res.status(500).json({ error: 'خطأ في الخادم، حاول مرة ثانية' });
});

const auth = wrap(async (req, res, next) => {
  const sid = getCookie(req, 'sid');
  const [u] = sid
    ? await q('select u.* from sessions s join users u on u.id=s.uid where s.sid=$1 and s.exp>$2', [sid, Date.now()])
    : [];
  if (!u) return res.status(401).json({ error: 'سجّل دخولك أولاً' });
  req.user = u;
  next();
});

const pub = u => ({ id: u.id, name: u.name, picture: u.picture });

async function loadPosts(me, { id, by, following, search, reels } = {}) {
  const params = [me.id], where = [];
  const add = (sql, v) => { params.push(v); where.push(sql.replace('?', '$' + params.length)); };
  if (id) add('p.id=?', id);
  if (by) add('p.uid=?', by);
  if (reels) where.push('p.video is not null');
  else if (!id && !by) where.push('p.video is null');
  if (following) where.push('(p.uid in (select followee from follows where follower=$1) or p.uid=$1)');
  if (search) add('p.text ilike ?', '%' + search.replace(/[%_\\]/g, '\\$&') + '%');
  const posts = await q(
    `select p.id, p.text, p.t, p.uid, p.image, p.video, u.name, u.picture,
       (select count(*)::int from likes l where l.post_id=p.id) as likes,
       exists(select 1 from likes l where l.post_id=p.id and l.uid=$1) as liked,
       exists(select 1 from follows f where f.follower=$1 and f.followee=p.uid) as followed
     from posts p join users u on u.id=p.uid
     ${where.length ? 'where ' + where.join(' and ') : ''}
     order by p.t desc limit 100`, params);
  if (!posts.length) return [];
  const cm = await q(
    `select c.post_id, c.text, u.id, u.name, u.picture
     from comments c join users u on u.id=c.uid
     where c.post_id = any($1) order by c.id`, [posts.map(p => p.id)]);
  return posts.map(p => ({
    id: p.id, text: p.text, t: Number(p.t), image: p.image, video: p.video,
    author: { id: p.uid, name: p.name, picture: p.picture, followed: p.followed },
    likes: p.likes, liked: p.liked, mine: p.uid === me.id,
    comments: cm.filter(c => c.post_id === p.id)
      .map(c => ({ author: { id: c.id, name: c.name, picture: c.picture }, text: c.text })),
  }));
}

app.get('/api/config', (_, res) => res.json({ clientId: GOOGLE_CLIENT_ID, cloud: cloudOn ? CLOUD : '' }));

// تسجيل الدخول / إنشاء الحساب: نتحقق من توكن غوغل على الخادم
app.post('/api/auth/google', wrap(async (req, res) => {
  let p;
  try {
    const ticket = await google.verifyIdToken({
      idToken: String(req.body.credential || ''),
      audience: GOOGLE_CLIENT_ID,
    });
    p = ticket.getPayload();
  } catch {
    return res.status(401).json({ error: 'تعذر التحقق من حساب غوغل' });
  }
  if (!p.email_verified) return res.status(403).json({ error: 'البريد غير موثّق عند غوغل' });

  const [u] = await q(
    `insert into users(id,sub,name,email,picture,created) values($1,$2,$3,$4,$5,$6)
     on conflict(sub) do update set name=excluded.name, email=excluded.email, picture=excluded.picture
     returning *, (xmax = 0) as is_new`,
    [randomBytes(8).toString('hex'), p.sub, p.name || p.email, p.email, p.picture || '', Date.now()]);

  await q('delete from sessions where exp<$1', [Date.now()]);
  const sid = randomBytes(32).toString('hex');
  await q('insert into sessions(sid,uid,exp) values($1,$2,$3)', [sid, u.id, Date.now() + 30 * DAY]);
  res.setHeader('Set-Cookie',
    `sid=${sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${30 * 86400}${NODE_ENV === 'production' ? '; Secure' : ''}`);
  res.json({ user: pub(u), isNew: u.is_new });
}));

app.get('/api/me', auth, (req, res) => res.json({ user: pub(req.user) }));

app.post('/api/logout', wrap(async (req, res) => {
  const sid = getCookie(req, 'sid');
  if (sid) await q('delete from sessions where sid=$1', [sid]);
  res.setHeader('Set-Cookie', 'sid=; HttpOnly; Path=/; Max-Age=0');
  res.json({ ok: true });
}));

app.get('/api/posts', auth, wrap(async (req, res) => res.json(await loadPosts(req.user, {
  following: req.query.feed === 'following',
  reels: req.query.feed === 'reels',
  search: clean(req.query.q, 50),
}))));

app.post('/api/posts', auth, wrap(async (req, res) => {
  const text = clean(req.body.text, 280);
  let image = null;
  if (req.body.image) {
    const [im] = await q('select id from images where id=$1 and uid=$2 and id not in (select image from posts where image is not null union select image from stories where image is not null)', [String(req.body.image), req.user.id]);
    if (!im) return res.status(400).json({ error: 'الصورة غير موجودة' });
    image = im.id;
  }
  let video = null;
  if (req.body.video) {
    if (!cloudOn) return res.status(503).json({ error: 'الريلز غير مفعّلة بعد' });
    const vid = String(req.body.video);
    const [u] = await q('select id from uploads where id=$1 and uid=$2 and id not in (select video from posts where video is not null)', [vid, req.user.id]);
    if (!u) return res.status(400).json({ error: 'الفيديو غير صالح' });
    const info = await cloudInfo(vid);
    if (!info) return res.status(400).json({ error: 'الفيديو ما وصل، حاول مرة ثانية' });
    if (info.duration && info.duration > 65) { await cloudDestroy(vid); return res.status(400).json({ error: 'الريل لازم يكون أقل من 60 ثانية' }); }
    video = vid;
  }
  if (!text && !image && !video) return res.status(400).json({ error: 'المنشور فاضي' });
  const id = randomBytes(6).toString('hex');
  await q('insert into posts(id,uid,text,t,image,video) values($1,$2,$3,$4,$5,$6)', [id, req.user.id, text, Date.now(), image, video]);
  res.json((await loadPosts(req.user, { id }))[0]);
}));

const exists = async (id) => (await q('select uid, image, video from posts where id=$1', [id]))[0];

async function notify(uid, actor, type, postId) {
  if (uid === actor) return;
  await q(
    `insert into notifs(uid,actor,type,post_id,t)
     select $1::text,$2::text,$3::text,$4::text,$5::bigint
     where $3::text='comment' or not exists(
       select 1 from notifs where uid=$1::text and actor=$2::text and type=$3::text and post_id is not distinct from $4::text)`,
    [uid, actor, type, postId, Date.now()]);
}

app.post('/api/posts/:id/like', auth, wrap(async (req, res) => {
  const post = await exists(req.params.id);
  if (!post) return res.status(404).json({ error: 'المنشور غير موجود' });
  const del = await q('delete from likes where post_id=$1 and uid=$2 returning 1', [req.params.id, req.user.id]);
  if (!del.length) {
    await q('insert into likes(post_id,uid) values($1,$2) on conflict do nothing', [req.params.id, req.user.id]);
    await notify(post.uid, req.user.id, 'like', req.params.id);
  }
  res.json((await loadPosts(req.user, { id: req.params.id }))[0]);
}));

app.post('/api/posts/:id/comments', auth, wrap(async (req, res) => {
  const post = await exists(req.params.id);
  if (!post) return res.status(404).json({ error: 'المنشور غير موجود' });
  const text = clean(req.body.text, 200);
  if (!text) return res.status(400).json({ error: 'التعليق فاضي' });
  await q('insert into comments(post_id,uid,text,t) values($1,$2,$3,$4)', [req.params.id, req.user.id, text, Date.now()]);
  await notify(post.uid, req.user.id, 'comment', req.params.id);
  res.json((await loadPosts(req.user, { id: req.params.id }))[0]);
}));

app.delete('/api/posts/:id', auth, wrap(async (req, res) => {
  const p = await exists(req.params.id);
  if (!p) return res.status(404).json({ error: 'المنشور غير موجود' });
  if (p.uid !== req.user.id) return res.status(403).json({ error: 'ما تقدر تحذف منشور غيرك' });
  await q('delete from posts where id=$1', [req.params.id]);
  if (p.image) await q('delete from images where id=$1', [p.image]);
  if (p.video) await cloudDestroy(p.video);
  res.json({ ok: true });
}));

app.put('/api/me', auth, wrap(async (req, res) => {
  const bio = clean(req.body.bio, 160);
  await q('update users set bio=$1 where id=$2', [bio, req.user.id]);
  res.json({ bio });
}));

app.get('/api/users/:id', auth, wrap(async (req, res) => {
  const [u] = await q(
    `select id, name, picture, bio,
       (select count(*)::int from follows where followee=users.id) as followers,
       (select count(*)::int from follows where follower=users.id) as following,
       exists(select 1 from follows where follower=$2 and followee=users.id) as followed
     from users where id=$1`, [req.params.id, req.user.id]);
  if (!u) return res.status(404).json({ error: 'المستخدم غير موجود' });
  res.json({ user: { ...u, bio: u.bio || '', mine: u.id === req.user.id }, posts: await loadPosts(req.user, { by: u.id }) });
}));

app.post('/api/users/:id/follow', auth, wrap(async (req, res) => {
  if (req.params.id === req.user.id) return res.status(400).json({ error: 'ما تقدر تتابع نفسك' });
  const [t] = await q('select id from users where id=$1', [req.params.id]);
  if (!t) return res.status(404).json({ error: 'المستخدم غير موجود' });
  const del = await q('delete from follows where follower=$1 and followee=$2 returning 1', [req.user.id, t.id]);
  if (!del.length) {
    await q('insert into follows(follower,followee) values($1,$2) on conflict do nothing', [req.user.id, t.id]);
    await notify(t.id, req.user.id, 'follow', null);
  }
  res.json({ followed: !del.length });
}));

app.get('/api/posts/:id', auth, wrap(async (req, res) => {
  const [p] = await loadPosts(req.user, { id: req.params.id });
  if (!p) return res.status(404).json({ error: 'المنشور غير موجود' });
  res.json(p);
}));

app.post('/api/images', auth, express.raw({ type: 'image/jpeg', limit: '1mb' }), wrap(async (req, res) => {
  const b = req.body;
  if (!Buffer.isBuffer(b) || b.length < 100 || b[0] !== 0xFF || b[1] !== 0xD8 || b[2] !== 0xFF) {
    return res.status(400).json({ error: 'الملف مو صورة صالحة' });
  }
  const [{ n }] = await q('select count(*)::int as n from images where uid=$1 and t>$2', [req.user.id, Date.now() - 86400000]);
  if (n >= 30) return res.status(429).json({ error: 'وصلت الحد اليومي لرفع الصور' });
  const id = randomBytes(10).toString('hex');
  await q('insert into images(id,uid,data,t) values($1,$2,$3,$4)', [id, req.user.id, b, Date.now()]);
  res.json({ id });
}));

app.get('/api/images/:id', auth, wrap(async (req, res) => {
  const [im] = await q('select data from images where id=$1', [req.params.id]);
  if (!im) return res.status(404).end();
  res.set({ 'Content-Type': 'image/jpeg', 'Cache-Control': 'private, max-age=31536000, immutable', 'X-Content-Type-Options': 'nosniff' });
  res.send(im.data);
}));

app.get('/api/notifs/count', auth, wrap(async (req, res) => {
  const [{ n }] = await q('select count(*)::int as n from notifs where uid=$1 and not read', [req.user.id]);
  res.json({ count: n });
}));

app.get('/api/notifs', auth, wrap(async (req, res) => {
  res.json(await q(
    `select n.id, n.type, n.post_id, n.t::float8 as t, n.read, u.id as aid, u.name, u.picture, left(p.text, 60) as snippet
     from notifs n join users u on u.id=n.actor left join posts p on p.id=n.post_id
     where n.uid=$1 order by n.id desc limit 30`, [req.user.id]));
}));

app.post('/api/notifs/read', auth, wrap(async (req, res) => {
  await q('update notifs set read=true where uid=$1 and not read', [req.user.id]);
  res.json({ ok: true });
}));

app.post('/api/reels/sign', auth, wrap(async (req, res) => {
  if (!cloudOn) return res.status(503).json({ error: 'الريلز غير مفعّلة بعد' });
  const [{ n }] = await q('select count(*)::int as n from uploads where uid=$1 and created>$2', [req.user.id, Date.now() - 3600000]);
  if (n >= 6) return res.status(429).json({ error: 'رفعت ريلز كثيرة، حاول بعد شوي' });
  const id = 'hamama_reels/' + randomBytes(8).toString('hex');
  await q('insert into uploads(id,uid,created) values($1,$2,$3)', [id, req.user.id, Date.now()]);
  const p = { public_id: id, timestamp: Math.floor(Date.now() / 1000) };
  res.json({ cloud: CLOUD, apiKey: CKEY, publicId: id, timestamp: p.timestamp, signature: csign(p) });
}));

// ===== الرسائل الخاصة =====
const peerOf = async id => (await q('select id, name, picture from users where id=$1', [id]))[0];

app.get('/api/dm', auth, wrap(async (req, res) => {
  const rows = await q(
    `with m as (select *, case when sender=$1 then recipient else sender end as other from dms where sender=$1 or recipient=$1)
     select distinct on (m.other) m.other as id, u.name, u.picture, m.body, m.t, (m.sender=$1) as mine,
       (select count(*)::int from dms d where d.sender=m.other and d.recipient=$1 and not d.read) as unread
     from m join users u on u.id=m.other order by m.other, m.t desc`, [req.user.id]);
  res.json(rows.map(r => ({ ...r, t: Number(r.t) })).sort((a, b) => b.t - a.t));
}));

app.get('/api/dmcount', auth, wrap(async (req, res) => {
  const [r] = await q('select count(*)::int as n from dms where recipient=$1 and not read', [req.user.id]);
  res.json({ count: r.n });
}));

app.get('/api/dm/:uid', auth, wrap(async (req, res) => {
  const peer = await peerOf(req.params.uid);
  if (!peer) return res.status(404).json({ error: 'المستخدم غير موجود' });
  const after = Number(req.query.after) || 0;
  const rows = await q(
    `select id, sender, body, t from dms
     where ((sender=$1 and recipient=$2) or (sender=$2 and recipient=$1)) and id>$3
     order by id desc limit 100`, [req.user.id, peer.id, after]);
  await q('update dms set read=true where sender=$1 and recipient=$2 and not read', [peer.id, req.user.id]);
  res.json({ peer, messages: rows.reverse().map(m => ({ id: m.id, body: m.body, t: Number(m.t), mine: m.sender === req.user.id })) });
}));

app.post('/api/dm/:uid', auth, wrap(async (req, res) => {
  if (req.params.uid === req.user.id) return res.status(400).json({ error: 'ما تقدر تراسل نفسك' });
  const peer = await peerOf(req.params.uid);
  if (!peer) return res.status(404).json({ error: 'المستخدم غير موجود' });
  const body = clean(req.body.body, 500);
  if (!body) return res.status(400).json({ error: 'الرسالة فاضية' });
  const [{ n }] = await q('select count(*)::int as n from dms where sender=$1 and t>$2', [req.user.id, Date.now() - 60000]);
  if (n >= 20) return res.status(429).json({ error: 'رسائل كثيرة بسرعة، انتظر شوي' });
  const [m] = await q('insert into dms(sender,recipient,body,t) values($1,$2,$3,$4) returning id, t', [req.user.id, peer.id, body, Date.now()]);
  res.json({ id: m.id, body, t: Number(m.t), mine: true });
}));

// ===== القصص (تختفي بعد 24 ساعة) =====
const DAYMS = 86400000;

app.get('/api/stories', auth, wrap(async (req, res) => {
  const rows = await q(
    `select s.id, s.uid, s.image, s.text, s.bg, s.t, u.name, u.picture
     from stories s join users u on u.id=s.uid
     where s.t>$2 and (s.uid=$1 or s.uid in (select followee from follows where follower=$1))
     order by s.t asc`, [req.user.id, Date.now() - DAYMS]);
  const g = new Map();
  for (const r of rows) {
    if (!g.has(r.uid)) g.set(r.uid, { user: { id: r.uid, name: r.name, picture: r.picture, mine: r.uid === req.user.id }, stories: [] });
    g.get(r.uid).stories.push({ id: r.id, image: r.image, text: r.text, bg: r.bg, t: Number(r.t) });
  }
  res.json([...g.values()].sort((a, b) => (b.user.mine - a.user.mine) || (b.stories.at(-1).t - a.stories.at(-1).t)));
}));

app.post('/api/stories', auth, wrap(async (req, res) => {
  const text = clean(req.body.text, 200);
  let image = null;
  if (req.body.image) {
    const [im] = await q('select id from images where id=$1 and uid=$2 and id not in (select image from posts where image is not null union select image from stories where image is not null)', [String(req.body.image), req.user.id]);
    if (!im) return res.status(400).json({ error: 'الصورة غير صالحة' });
    image = im.id;
  }
  if (!text && !image) return res.status(400).json({ error: 'القصة فاضية' });
  const bg = /^#[0-9a-fA-F]{6}$/.test(req.body.bg || '') ? req.body.bg : '#0E7C86';
  const [{ n }] = await q('select count(*)::int as n from stories where uid=$1 and t>$2', [req.user.id, Date.now() - DAYMS]);
  if (n >= 20) return res.status(429).json({ error: 'وصلت الحد اليومي للقصص' });
  const id = randomBytes(6).toString('hex');
  await q('insert into stories(id,uid,image,text,bg,t) values($1,$2,$3,$4,$5,$6)', [id, req.user.id, image, text, bg, Date.now()]);
  res.json({ id });
}));

app.delete('/api/stories/:id', auth, wrap(async (req, res) => {
  const [d] = await q('delete from stories where id=$1 and uid=$2 returning image', [req.params.id, req.user.id]);
  if (!d) return res.status(404).json({ error: 'القصة غير موجودة' });
  if (d.image) await q('delete from images where id=$1', [d.image]);
  res.json({ ok: true });
}));

async function sweep() {
  const old = await q('delete from stories where t<$1 returning image', [Date.now() - DAYMS]);
  for (const o of old) if (o.image) await q('delete from images where id=$1', [o.image]);
}
sweep().catch(console.error);
setInterval(() => sweep().catch(console.error), 3600000);

app.listen(PORT, () => console.log(`حمامة تعمل على المنفذ ${PORT}`));
