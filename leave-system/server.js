'use strict';
const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const ExcelJS = require('exceljs');

const PORT = process.env.PORT || 3000;
const ADMIN_PATH = process.env.ADMIN_PATH || '/admin';       // غيّره لمسار سري
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const SESSION_HOURS = 8;
fs.mkdirSync(path.join(DATA_DIR, 'backups'), { recursive: true });

// ---------- Database ----------
const db = new Database(path.join(DATA_DIR, 'leaves.db'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS admins(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pass_hash TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1, must_change INTEGER NOT NULL DEFAULT 0,
  created_by TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS requests(
  id INTEGER PRIMARY KEY, ref TEXT UNIQUE NOT NULL, name TEXT NOT NULL, trip TEXT NOT NULL,
  phone TEXT NOT NULL, trip_date TEXT NOT NULL, days INTEGER NOT NULL,
  request_date TEXT NOT NULL, created_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', decided_by TEXT, decided_at TEXT, note TEXT, ip TEXT);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT, details TEXT, ip TEXT);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, admin_id INTEGER NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS date_limits(trip_date TEXT PRIMARY KEY, capacity INTEGER NOT NULL);
-- حماية من المسح: الطلبات وسجل النشاط لا يمكن حذفهم، وسجل النشاط لا يمكن تعديله
CREATE TRIGGER IF NOT EXISTS req_no_delete BEFORE DELETE ON requests BEGIN SELECT RAISE(ABORT,'deletion not allowed'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT,'deletion not allowed'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT,'update not allowed'); END;
CREATE TRIGGER IF NOT EXISTS admin_no_delete BEFORE DELETE ON admins BEGIN SELECT RAISE(ABORT,'deletion not allowed'); END;
`);

const now = () => new Date().toISOString();
const cairoDate = () => new Date().toLocaleDateString('en-CA', { timeZone: 'Africa/Cairo' });
const audit = (actor, action, target, details, ip) =>
  db.prepare('INSERT INTO audit(at,actor,action,target,details,ip) VALUES(?,?,?,?,?,?)')
    .run(now(), actor, action, target || null, details || null, ip || null);
const getDefault = () => { const r = db.prepare("SELECT value FROM settings WHERE key='approval_limit'").get(); return r ? Number(r.value) : 10; };
const getCapacity = d => { const r = db.prepare('SELECT capacity FROM date_limits WHERE trip_date=?').get(d); return r ? r.capacity : getDefault(); };
const approvedOn = (d, exceptId = 0) => db.prepare("SELECT COUNT(*) c FROM requests WHERE trip_date=? AND status='approved' AND id!=?").get(d, exceptId).c;
const validDate = v => /^\d{4}-\d{2}-\d{2}$/.test(v) && !isNaN(new Date(v + 'T00:00:00Z'));

// أول تشغيل: إنشاء مدير أساسي
if (!db.prepare('SELECT COUNT(*) c FROM admins').get().c) {
  const user = process.env.ADMIN_USER || 'admin';
  const pass = process.env.ADMIN_PASS || crypto.randomBytes(9).toString('base64url');
  db.prepare('INSERT INTO admins(username,pass_hash,must_change,created_by,created_at) VALUES(?,?,?,?,?)')
    .run(user, bcrypt.hashSync(pass, 12), 1, 'SYSTEM', now());
  audit('SYSTEM', 'create_admin', user, 'initial admin');
  console.log('\n=== بيانات المدير الأساسي ===\nاسم المستخدم:', user, '\nكلمة المرور:', pass, '\n(سيُطلب تغيير كلمة المرور عند أول دخول)\n');
}

// نسخ احتياطي يومي (ولا يتم حذف أي نسخة)
async function backup() {
  const f = path.join(DATA_DIR, 'backups', `leaves-${cairoDate()}.db`);
  if (!fs.existsSync(f)) { try { await db.backup(f); } catch (e) { console.error('backup failed', e.message); } }
}
backup(); setInterval(backup, 6 * 3600 * 1000);

// ---------- Helpers ----------
const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(express.json({ limit: '20kb' }));
app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'"
  });
  next();
});

const hits = new Map(); // rate limit بسيط في الذاكرة
function limiter(key, max, windowMs) {
  const t = Date.now(), arr = (hits.get(key) || []).filter(x => t - x < windowMs);
  if (arr.length >= max) { hits.set(key, arr); return false; }
  arr.push(t); hits.set(key, arr); return true;
}
setInterval(() => hits.clear(), 3600 * 1000);

const hash = s => crypto.createHash('sha256').update(s).digest('hex');
const cookies = req => Object.fromEntries((req.headers.cookie || '').split(';').map(c => c.trim().split('=')).filter(a => a[0]));
const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');

// ---------- Worker API (عام) ----------
app.post('/api/requests', (req, res) => {
  if (!limiter('sub:' + req.ip, 10, 3600 * 1000)) return res.status(429).json({ error: 'عدد المحاولات كبير، يرجى المحاولة لاحقًا.' });
  const b = req.body || {};
  const name = str(b.name, 80), trip = str(b.trip, 80), phone = str(b.phone, 20), tripDate = str(b.tripDate, 10);
  const days = Number(b.days);
  if (!name || !trip || !/^[0-9+\s-]{8,20}$/.test(phone) || !validDate(tripDate) || !Number.isInteger(days) || days < 1 || days > 365)
    return res.status(400).json({ error: 'البيانات المدخلة ناقصة أو غير صحيحة.' });
  const today = cairoDate();
  if (tripDate < today) return res.status(400).json({ error: 'يجب أن يكون تاريخ الرحلة اليوم أو بعده.' });
  if (db.prepare("SELECT 1 FROM requests WHERE phone=? AND trip=? AND trip_date=? AND status='approved'").get(phone, trip, tripDate))
    return res.status(409).json({ error: 'يوجد طلب معتمد مسجل بالبيانات نفسها.' });
  const tx = db.transaction(() => {
    const ok = approvedOn(tripDate) < getCapacity(tripDate);
    const st = ok ? 'approved' : 'rejected';
    const note = ok ? null : 'اكتمل العدد المسموح به في تاريخ الرحلة المطلوب';
    const info = db.prepare(`INSERT INTO requests(ref,name,trip,phone,trip_date,days,request_date,created_at,status,decided_by,decided_at,note,ip)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(crypto.randomUUID(), name, trip, phone, tripDate, days, today, now(), st, 'SYSTEM', now(), note, req.ip);
    const ref = `LV-${today.slice(0, 4)}-${String(info.lastInsertRowid).padStart(5, '0')}`;
    db.prepare('UPDATE requests SET ref=? WHERE id=?').run(ref, info.lastInsertRowid);
    audit('SYSTEM', ok ? 'auto_approve' : 'auto_reject', ref, `${name} / ${trip} / ${tripDate}`, req.ip);
    return { ref, status: st };
  });
  res.json(tx());
});

app.post('/api/track', (req, res) => {
  if (!limiter('trk:' + req.ip, 20, 3600 * 1000)) return res.status(429).json({ error: 'عدد المحاولات كبير' });
  const r = db.prepare('SELECT ref,name,trip,trip_date,days,request_date,status,note FROM requests WHERE ref=? AND phone=?')
    .get(str(req.body.ref, 30).toUpperCase(), str(req.body.phone, 20));
  if (!r) return res.status(404).json({ error: 'لا يوجد طلب مطابق للبيانات المدخلة.' });
  res.json(r);
});

// ---------- Admin auth ----------
function auth(req, res, next) {
  const tok = cookies(req).sid;
  const s = tok && db.prepare('SELECT * FROM sessions WHERE token=?').get(hash(tok));
  if (!s || s.expires < Date.now()) return res.status(401).json({ error: 'يرجى تسجيل الدخول' });
  const a = db.prepare('SELECT id,username,active,must_change FROM admins WHERE id=?').get(s.admin_id);
  if (!a || !a.active) return res.status(401).json({ error: 'الحساب غير مفعّل' });
  req.admin = a;
  if (a.must_change && !req.path.startsWith('/change-password') && !req.path.startsWith('/me') && !req.path.startsWith('/logout'))
    return res.status(403).json({ error: 'يجب تغيير كلمة المرور أولًا', mustChange: true });
  next();
}
const admin = express.Router();
app.use('/api/admin', admin);

admin.post('/login', (req, res) => {
  const username = str(req.body.username, 40), password = typeof req.body.password === 'string' ? req.body.password : '';
  const key = 'login:' + req.ip + ':' + username.toLowerCase();
  if (!limiter(key, 5, 15 * 60 * 1000)) return res.status(429).json({ error: 'تم إيقاف المحاولات لمدة 15 دقيقة' });
  const a = db.prepare('SELECT * FROM admins WHERE username=? COLLATE NOCASE').get(username);
  const ok = a && a.active && bcrypt.compareSync(password, a.pass_hash);
  if (!ok) { audit(username || '?', 'login_failed', null, null, req.ip); return res.status(401).json({ error: 'بيانات الدخول غير صحيحة' }); }
  hits.delete(key);
  const tok = crypto.randomBytes(32).toString('base64url');
  db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(hash(tok), a.id, Date.now() + SESSION_HOURS * 3600e3);
  db.prepare('DELETE FROM sessions WHERE expires<?').run(Date.now());
  res.cookie('sid', tok, { httpOnly: true, sameSite: 'strict', secure: req.secure, maxAge: SESSION_HOURS * 3600e3, path: '/' });
  audit(a.username, 'login', null, null, req.ip);
  res.json({ ok: true });
});
admin.post('/logout', auth, (req, res) => {
  db.prepare('DELETE FROM sessions WHERE token=?').run(hash(cookies(req).sid));
  res.clearCookie('sid'); audit(req.admin.username, 'logout', null, null, req.ip); res.json({ ok: true });
});
admin.get('/me', auth, (req, res) => res.json({ username: req.admin.username, mustChange: !!req.admin.must_change }));
admin.post('/change-password', auth, (req, res) => {
  const { oldPassword = '', newPassword = '' } = req.body;
  const a = db.prepare('SELECT * FROM admins WHERE id=?').get(req.admin.id);
  if (!bcrypt.compareSync(oldPassword, a.pass_hash)) return res.status(400).json({ error: 'كلمة المرور الحالية غير صحيحة' });
  if (typeof newPassword !== 'string' || newPassword.length < 8) return res.status(400).json({ error: 'يجب ألا تقل كلمة المرور عن 8 أحرف' });
  db.prepare('UPDATE admins SET pass_hash=?, must_change=0 WHERE id=?').run(bcrypt.hashSync(newPassword, 12), a.id);
  audit(a.username, 'change_password', a.username, null, req.ip); res.json({ ok: true });
});

// ---------- Admin: requests ----------
function where(q) {
  const w = [], p = [];
  if (q.q) { const s = '%' + String(q.q).replace(/[%_]/g, '') + '%'; w.push('(name LIKE ? OR trip LIKE ? OR phone LIKE ? OR ref LIKE ?)'); p.push(s, s, s, s); }
  if (['pending', 'approved', 'rejected'].includes(q.status)) { w.push('status=?'); p.push(q.status); }
  if (/^\d{4}-\d{2}-\d{2}$/.test(q.from || '')) { w.push('request_date>=?'); p.push(q.from); }
  if (/^\d{4}-\d{2}-\d{2}$/.test(q.to || '')) { w.push('request_date<=?'); p.push(q.to); }
  if (validDate(q.tripFrom || '')) { w.push('trip_date>=?'); p.push(q.tripFrom); }
  if (validDate(q.tripTo || '')) { w.push('trip_date<=?'); p.push(q.tripTo); }
  return { sql: w.length ? 'WHERE ' + w.join(' AND ') : '', p };
}
admin.get('/requests', auth, (req, res) => {
  const { sql, p } = where(req.query), page = Math.max(1, parseInt(req.query.page) || 1), size = 25;
  const total = db.prepare(`SELECT COUNT(*) c FROM requests ${sql}`).get(...p).c;
  const rows = db.prepare(`SELECT id,ref,name,trip,phone,trip_date,days,request_date,created_at,status,decided_by,decided_at,note FROM requests ${sql} ORDER BY id DESC LIMIT ? OFFSET ?`).all(...p, size, (page - 1) * size);
  res.json({ rows, total, page, pages: Math.max(1, Math.ceil(total / size)) });
});
admin.get('/stats', auth, (req, res) => {
  const c = s => db.prepare('SELECT COUNT(*) c FROM requests WHERE status=?').get(s).c;
  res.json({ approved: c('approved'), rejected: c('rejected'), total: c('approved') + c('rejected'), limit: getDefault() });
});
const FIELDS = { name: 80, trip: 80, phone: 20 };
admin.post('/requests/:id', auth, (req, res) => {
  const r = db.prepare('SELECT * FROM requests WHERE id=?').get(req.params.id);
  if (!r) return res.status(404).json({ error: 'الطلب غير موجود' });
  const b = req.body || {}, n = { ...r }, changes = [];
  for (const k of Object.keys(FIELDS)) if (b[k] !== undefined) n[k] = str(b[k], FIELDS[k]);
  if (b.trip_date !== undefined) n.trip_date = str(b.trip_date, 10);
  if (b.days !== undefined) n.days = Number(b.days);
  if (b.status !== undefined) n.status = b.status;
  if (b.note !== undefined) n.note = str(b.note, 300) || null;
  if (!n.name || !n.trip || !/^[0-9+\s-]{8,20}$/.test(n.phone) || !validDate(n.trip_date) || !Number.isInteger(n.days) || n.days < 1 || n.days > 365 || !['approved', 'rejected'].includes(n.status))
    return res.status(400).json({ error: 'البيانات المدخلة ناقصة أو غير صحيحة.' });
  const L = { name: 'الاسم', trip: 'الرحلة', phone: 'الهاتف', trip_date: 'تاريخ الرحلة', days: 'المدة', status: 'الحالة', note: 'الملاحظة' };
  const ST = { approved: 'معتمد', rejected: 'غير معتمد' };
  for (const k of Object.keys(L)) if ((r[k] ?? null) !== (n[k] ?? null)) changes.push(`${L[k]}: ${k === 'status' ? ST[r[k]] : (r[k] ?? '-')} ← ${k === 'status' ? ST[n[k]] : (n[k] ?? '-')}`);
  if (!changes.length) return res.status(400).json({ error: 'لم يتم إجراء أي تغيير.' });
  const statusChanged = r.status !== n.status;
  if (n.status === 'approved' && (statusChanged || r.trip_date !== n.trip_date) && !b.force && approvedOn(n.trip_date, r.id) >= getCapacity(n.trip_date))
    return res.status(409).json({ needsForce: true, error: `اكتمل العدد المسموح به في تاريخ ${n.trip_date}. هل تريد الاعتماد رغم ذلك؟` });
  db.prepare('UPDATE requests SET name=?,trip=?,phone=?,trip_date=?,days=?,status=?,note=?,decided_by=?,decided_at=? WHERE id=?')
    .run(n.name, n.trip, n.phone, n.trip_date, n.days, n.status, n.note, statusChanged ? req.admin.username : r.decided_by, statusChanged ? now() : r.decided_at, r.id);
  audit(req.admin.username, statusChanged ? (n.status === 'approved' ? 'approve' : 'reject') : 'edit', r.ref, changes.join(' | '), req.ip);
  res.json({ ok: true });
});
admin.get('/requests/:id/history', auth, (req, res) => {
  const r = db.prepare('SELECT ref FROM requests WHERE id=?').get(req.params.id);
  res.json(r ? db.prepare('SELECT at,actor,action,details FROM audit WHERE target=? ORDER BY id').all(r.ref) : []);
});
admin.get('/capacity', auth, (req, res) => {
  const today = cairoDate(), map = {};
  db.prepare("SELECT trip_date, SUM(status='approved') approved, SUM(status='rejected') rejected FROM requests WHERE trip_date>=? GROUP BY trip_date").all(today)
    .forEach(x => map[x.trip_date] = { trip_date: x.trip_date, approved: x.approved, rejected: x.rejected, custom: false });
  db.prepare('SELECT trip_date FROM date_limits WHERE trip_date>=?').all(today)
    .forEach(x => { map[x.trip_date] = map[x.trip_date] || { trip_date: x.trip_date, approved: 0, rejected: 0 }; map[x.trip_date].custom = true; });
  res.json({ defaultLimit: getDefault(), rows: Object.values(map).map(x => ({ ...x, capacity: getCapacity(x.trip_date) })).sort((a, b) => a.trip_date.localeCompare(b.trip_date)) });
});
admin.post('/capacity', auth, (req, res) => {
  const d = str(req.body.trip_date, 10), n = Number(req.body.capacity);
  if (!validDate(d) || !Number.isInteger(n) || n < 0 || n > 100000) return res.status(400).json({ error: 'التاريخ أو العدد غير صحيح.' });
  const old = getCapacity(d);
  db.prepare('INSERT INTO date_limits VALUES(?,?) ON CONFLICT(trip_date) DO UPDATE SET capacity=excluded.capacity').run(d, n);
  audit(req.admin.username, 'set_capacity', d, `${old} ← ${n}`, req.ip); res.json({ ok: true });
});
admin.post('/capacity/reset', auth, (req, res) => {
  const d = str(req.body.trip_date, 10);
  db.prepare('DELETE FROM date_limits WHERE trip_date=?').run(d);
  audit(req.admin.username, 'reset_capacity', d, 'الرجوع إلى العدد الافتراضي', req.ip); res.json({ ok: true });
});
admin.get('/export.xlsx', auth, async (req, res, next) => {
  try {
    const { sql, p } = where(req.query);
    const rows = db.prepare(`SELECT ref,name,trip,phone,trip_date,days,request_date,created_at,status,decided_by,decided_at,note,ip FROM requests ${sql} ORDER BY id DESC`).all(...p);
    const logs = db.prepare(`SELECT a.at,a.actor,a.action,a.target,a.details FROM audit a JOIN requests ON a.target=requests.ref ${sql} ORDER BY a.id`).all(...p);
    const cairo = x => x ? new Date(x).toLocaleString('en-GB', { timeZone: 'Africa/Cairo', hour12: false }) : '';
    const day = x => new Date(x + 'T00:00:00Z');
    const who = x => !x ? '' : x === 'SYSTEM' ? 'النظام (تلقائي)' : x;
    const ST = { approved: 'معتمد', rejected: 'غير معتمد' };
    const ACT = { submit: 'تقديم طلب', auto_approve: 'اعتماد تلقائي', auto_reject: 'رفض تلقائي', approve: 'اعتماد', reject: 'عدم اعتماد', edit: 'تعديل بيانات' };
    const wb = new ExcelJS.Workbook(); wb.creator = 'نظام طلبات الإجازات'; wb.created = new Date();
    const sheet = (title, cols) => {
      const ws = wb.addWorksheet(title, { views: [{ rightToLeft: true, state: 'frozen', ySplit: 1 }] });
      ws.columns = cols.map(c => ({ header: c[0], key: c[1], width: c[2] }));
      const h = ws.getRow(1); h.height = 24;
      h.eachCell(c => { c.font = { bold: true, color: { argb: 'FFFFFFFF' } }; c.fill = { type: 'pattern', pattern: 'solid', fgColor: { argb: 'FF12213A' } }; c.alignment = { horizontal: 'center', vertical: 'middle', wrapText: true }; });
      return ws;
    };
    const body = ws => ws.eachRow((row, i) => { if (i > 1) row.eachCell(c => { c.alignment = { horizontal: 'right', vertical: 'middle', wrapText: true }; c.border = { bottom: { style: 'thin', color: { argb: 'FFD0D5DB' } } }; }); });
    const ws = sheet('الطلبات', [['رقم الطلب', 'ref', 18], ['الاسم', 'name', 26], ['الرحلة', 'trip', 22], ['رقم الهاتف', 'phone', 16], ['تاريخ الرحلة', 'trip_date', 14], ['مدة الإجازة (يوم)', 'days', 14],
      ['تاريخ تقديم الطلب', 'request_date', 16], ['وقت تقديم الطلب', 'created_at', 22], ['الحالة', 'status', 14], ['صاحب القرار', 'decided_by', 18], ['وقت القرار', 'decided_at', 22], ['ملاحظات', 'note', 40], ['عنوان IP', 'ip', 16]]);
    rows.forEach(r => ws.addRow({ ...r, trip_date: day(r.trip_date), request_date: day(r.request_date), created_at: cairo(r.created_at), status: ST[r.status] || r.status, decided_by: who(r.decided_by), decided_at: cairo(r.decided_at), note: r.note || '' }));
    ws.getColumn('phone').numFmt = '@'; ['trip_date', 'request_date'].forEach(k => ws.getColumn(k).numFmt = 'yyyy-mm-dd');
    body(ws); ws.autoFilter = { from: { row: 1, column: 1 }, to: { row: 1, column: 13 } };
    const wl = sheet('سجل القرارات', [['الوقت', 'at', 22], ['المستخدم', 'actor', 20], ['الإجراء', 'action', 18], ['رقم الطلب', 'target', 18], ['التفاصيل', 'details', 70]]);
    logs.forEach(l => wl.addRow({ at: cairo(l.at), actor: who(l.actor), action: ACT[l.action] || l.action, target: l.target, details: l.details || '' }));
    body(wl);
    audit(req.admin.username, 'export_xlsx', null, `${rows.length} طلب`, req.ip);
    res.set({ 'Content-Type': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'Content-Disposition': `attachment; filename="leave-requests-${cairoDate()}.xlsx"` });
    await wb.xlsx.write(res); res.end();
  } catch (e) { next(e); }
});

// ---------- Admin: settings / admins / audit ----------
admin.post('/limit', auth, (req, res) => {
  const n = Number(req.body.limit);
  if (!Number.isInteger(n) || n < 0 || n > 100000) return res.status(400).json({ error: 'العدد غير صحيح.' });
  const old = getDefault();
  db.prepare("INSERT INTO settings VALUES('approval_limit',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(String(n));
  audit(req.admin.username, 'set_limit', null, `${old} ← ${n}`, req.ip); res.json({ ok: true });
});
admin.get('/admins', auth, (req, res) =>
  res.json(db.prepare('SELECT id,username,active,created_by,created_at FROM admins ORDER BY id').all()));
admin.post('/admins', auth, (req, res) => {
  const u = str(req.body.username, 40), p = req.body.password;
  if (!/^[A-Za-z0-9_.-]{3,40}$/.test(u)) return res.status(400).json({ error: 'اسم المستخدم من 3 إلى 40 حرفًا إنجليزيًا أو أرقامًا فقط' });
  if (typeof p !== 'string' || p.length < 8) return res.status(400).json({ error: 'يجب ألا تقل كلمة المرور عن 8 أحرف' });
  if (db.prepare('SELECT 1 FROM admins WHERE username=? COLLATE NOCASE').get(u)) return res.status(409).json({ error: 'اسم المستخدم مستخدم من قبل' });
  db.prepare('INSERT INTO admins(username,pass_hash,must_change,created_by,created_at) VALUES(?,?,1,?,?)').run(u, bcrypt.hashSync(p, 12), req.admin.username, now());
  audit(req.admin.username, 'create_admin', u, null, req.ip); res.json({ ok: true });
});
admin.post('/admins/:id/active', auth, (req, res) => {
  const t = db.prepare('SELECT * FROM admins WHERE id=?').get(req.params.id), on = req.body.active ? 1 : 0;
  if (!t) return res.status(404).json({ error: 'غير موجود' });
  if (t.id === req.admin.id) return res.status(400).json({ error: 'لا يمكن إيقاف حسابك الحالي' });
  db.prepare('UPDATE admins SET active=? WHERE id=?').run(on, t.id);
  if (!on) db.prepare('DELETE FROM sessions WHERE admin_id=?').run(t.id);
  audit(req.admin.username, on ? 'activate_admin' : 'deactivate_admin', t.username, null, req.ip); res.json({ ok: true });
});
admin.post('/admins/:id/reset', auth, (req, res) => {
  const t = db.prepare('SELECT * FROM admins WHERE id=?').get(req.params.id), p = req.body.password;
  if (!t) return res.status(404).json({ error: 'غير موجود' });
  if (typeof p !== 'string' || p.length < 8) return res.status(400).json({ error: 'يجب ألا تقل كلمة المرور عن 8 أحرف' });
  db.prepare('UPDATE admins SET pass_hash=?, must_change=1 WHERE id=?').run(bcrypt.hashSync(p, 12), t.id);
  db.prepare('DELETE FROM sessions WHERE admin_id=?').run(t.id);
  audit(req.admin.username, 'reset_password', t.username, null, req.ip); res.json({ ok: true });
});
admin.get('/audit', auth, (req, res) => {
  const page = Math.max(1, parseInt(req.query.page) || 1), total = db.prepare('SELECT COUNT(*) c FROM audit').get().c;
  res.json({ rows: db.prepare('SELECT at,actor,action,target,details,ip FROM audit ORDER BY id DESC LIMIT 50 OFFSET ?').all((page - 1) * 50), page, pages: Math.max(1, Math.ceil(total / 50)) });
});
admin.use((req, res) => res.status(404).json({ error: 'غير موجود' }));

// ---------- Pages ----------
app.get(ADMIN_PATH, (req, res) => { res.set('X-Robots-Tag', 'noindex'); res.sendFile(path.join(__dirname, 'views', 'admin.html')); });
app.use(express.static(path.join(__dirname, 'public')));
app.use((err, req, res, next) => { console.error(err); res.status(500).json({ error: 'حدث خطأ في الخادم' }); });

app.listen(PORT, () => console.log(`صفحة العاملين: http://localhost:${PORT}/\nصفحة المدير:  http://localhost:${PORT}${ADMIN_PATH}`));
