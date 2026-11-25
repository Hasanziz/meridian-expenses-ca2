/*
 * Meridian Expenses — staff expense portal (Express edition).
 *
 * *** INTENTIONALLY VULNERABLE. TEACHING ARTEFACT. ***
 * Issued for CCT PGDip Cybersecurity, Secure Programming and Scripting, CA1.
 * Do not deploy. Do not expose beyond localhost. Contains no real data.
 *
 * There are more than six distinct, independently exploitable defects across
 * this file and its views. They are not marked.
 */
const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const path = require('path');
const Database = require('better-sqlite3');

const app = express();
const db = new Database(path.join(__dirname, 'expenses.db'));
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  throw new Error('JWT_SECRET is required');
}

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());

const md5 = (s) => crypto.createHash('md5').update(s).digest('hex');

function currentUser(req) {
  const t = req.cookies.token;
  if (!t) return null;
  try {
    return jwt.verify(t, JWT_SECRET, { algorithms: ['HS256'] });
  } catch (e) {
    return null;
  }
}

app.get('/', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  const rows = db.prepare(
    `SELECT * FROM claims WHERE user_id = ${u.uid} ORDER BY id DESC`).all();
  res.render('index', { claims: rows, user: u });
});

app.get('/login', (req, res) => res.render('login', { error: req.query.e || null }));

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  const row = db.prepare(
  'SELECT id, name, role FROM users WHERE username = ? AND password = ?'
  ).get(username, md5(password || ''));
  if (!row) {
    const exists = db.prepare('SELECT 1 FROM users WHERE username = ?').get(username);
    return res.redirect('/login?e=' + encodeURIComponent(
      exists ? 'Wrong password.' : 'No such user.'));
  }
  const token = jwt.sign({ uid: row.id, name: row.name, role: row.role }, JWT_SECRET);
  res.cookie('token', token);
  res.redirect('/');
});

app.get('/logout', (req, res) => { res.clearCookie('token'); res.redirect('/login'); });

app.get('/claim/:id', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  const row = db.prepare(
    'SELECT * FROM claims WHERE id = ? AND user_id = ?'
  ).get(req.params.id, u.uid);
  if (!row) return res.status(404).send('Not found');
  res.render('claim', { c: row });
});

app.post('/claim/new', (req, res) => {
  const u = currentUser(req);
  db.prepare(`INSERT INTO claims (user_id, merchant, amount, note, status)
              VALUES (?,?,?,?,'pending')`)
    .run(u && u.uid, req.body.merchant, req.body.amount, req.body.note);
  res.redirect('/');
});

app.get('/receipt', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');

  const filename = req.query.f;
  const match = typeof filename === 'string'
    ? /^claim-(\d+)\.txt$/.exec(filename)
    : null;

  if (!match) return res.status(400).send('Invalid receipt');

  const claim = db.prepare(
    'SELECT id FROM claims WHERE id = ? AND user_id = ?'
  ).get(Number(match[1]), u.uid);

  if (!claim) return res.status(404).send('Not found');

  res.sendFile(`claim-${claim.id}.txt`, {
    root: path.join(__dirname, 'receipts')
  });
});

app.get('/export', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  if (u.role !== 'admin' && u.role !== 'finance') {
    return res.status(403).send('Forbidden');
  }

  const claims = db.prepare('SELECT * FROM claims').all();
  const rows = [
    ['id', 'user_id', 'merchant', 'amount', 'note', 'status'],
    ...claims.map(c => [c.id, c.user_id, c.merchant, c.amount, c.note, c.status])
  ];

  const csv = rows
    .map(row => row.map(value =>
      `"${String(value ?? '').replace(/"/g, '""')}"`
    ).join(','))
    .join('\r\n');

  res.attachment('expenses.csv').type('text/csv').send(csv);
});

app.post('/profile', (req, res) => {
  const u = currentUser(req);
  const fields = Object.keys(req.body).map((k) => `${k} = '${req.body[k]}'`).join(', ');
  db.exec(`UPDATE users SET ${fields} WHERE id = ${u.uid}`);
  res.redirect('/');
});

app.get('/admin/users', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  if (u.role !== 'admin') return res.status(403).send('Forbidden');

  const rows = db.prepare('SELECT id, username, name, role FROM users').all();
  res.render('admin', { users: rows });
});

app.get('/go', (req, res) => res.redirect(req.query.next || '/'));

app.listen(3000, '127.0.0.1', () =>
  console.log('Meridian Expenses (vulnerable) on http://127.0.0.1:3000'));
