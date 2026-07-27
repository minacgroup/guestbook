// Talari Guestbook — a small, real web app: create an account, sign in,
// leave a message everyone can see.
//
// Two things make it a good first deploy on Talaricloud:
//
//   - It reads PORT from the environment, which is the one thing an app must
//     do to run anywhere the platform puts it.
//   - It reads DATABASE_URL if present. Link a managed Postgres to the
//     service in the dashboard and messages survive restarts; without one it
//     runs on memory and says so, so nothing blocks trying it out.

const crypto = require('crypto')
const express = require('express')
const bcrypt = require('bcryptjs')

const app = express()
app.use(express.urlencoded({ extended: false }))

const port = process.env.PORT || 3000

// Signing secret for the session cookie. Set SESSION_SECRET in the service's
// environment to keep sessions across restarts; otherwise one is generated
// per boot, which simply signs everyone out on redeploy.
const secret = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex')

/* ---------------------------------------------------------------- storage */

// One interface, two backings. Postgres when the platform injects
// DATABASE_URL, plain arrays otherwise.
let db

async function initStorage() {
  if (process.env.DATABASE_URL) {
    const { Pool } = require('pg')
    const pool = new Pool({ connectionString: process.env.DATABASE_URL })
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      )`)
    await pool.query(`
      CREATE TABLE IF NOT EXISTS messages (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id),
        body TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT now()
      )`)

    db = {
      persistent: true,
      async createUser(name, email, hash) {
        const r = await pool.query(
          'INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3) RETURNING id',
          [name, email, hash],
        )
        return r.rows[0].id
      },
      async findUser(email) {
        const r = await pool.query('SELECT * FROM users WHERE email = $1', [email])
        return r.rows[0] || null
      },
      async findUserById(id) {
        const r = await pool.query('SELECT * FROM users WHERE id = $1', [id])
        return r.rows[0] || null
      },
      async addMessage(userId, body) {
        await pool.query('INSERT INTO messages (user_id, body) VALUES ($1, $2)', [userId, body])
      },
      async listMessages() {
        const r = await pool.query(`
          SELECT m.body, m.created_at, u.name
          FROM messages m JOIN users u ON u.id = m.user_id
          ORDER BY m.id DESC LIMIT 50`)
        return r.rows
      },
    }
  } else {
    const users = []
    const messages = []
    db = {
      persistent: false,
      async createUser(name, email, hash) {
        if (users.some((u) => u.email === email)) {
          const err = new Error('duplicate')
          err.code = '23505'
          throw err
        }
        const id = users.length + 1
        users.push({ id, name, email, password_hash: hash })
        return id
      },
      async findUser(email) {
        return users.find((u) => u.email === email) || null
      },
      async findUserById(id) {
        return users.find((u) => u.id === id) || null
      },
      async addMessage(userId, body) {
        messages.unshift({ user_id: userId, body, created_at: new Date() })
      },
      async listMessages() {
        return messages
          .slice(0, 50)
          .map((m) => ({ ...m, name: users.find((u) => u.id === m.user_id)?.name ?? '?' }))
      },
    }
  }
}

/* ---------------------------------------------------------------- session */

const sign = (value) =>
  `${value}.${crypto.createHmac('sha256', secret).update(String(value)).digest('hex')}`

function verify(cookie) {
  if (!cookie) return null
  const dot = cookie.lastIndexOf('.')
  if (dot < 1) return null
  const value = cookie.slice(0, dot)
  const expected = sign(value)
  if (cookie.length !== expected.length) return null
  return crypto.timingSafeEqual(Buffer.from(cookie), Buffer.from(expected)) ? value : null
}

function currentUserId(req) {
  const raw = (req.headers.cookie || '')
    .split(';')
    .map((part) => part.trim())
    .find((part) => part.startsWith('session='))
  return verify(raw ? raw.slice('session='.length) : null)
}

/* ------------------------------------------------------------------ views */

const escapeHtml = (text) =>
  String(text).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`)

function page(title, body) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${title} — Talari Guestbook</title>
  <style>
    :root { --blue: #4285f4; --ink: #101620; --muted: #5a6577; --line: #e0e6ef; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, sans-serif; background: #f6f8fb; color: var(--ink); }
    .wrap { max-width: 560px; margin: 0 auto; padding: 40px 20px; }
    .top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 28px; }
    .brand { font-weight: 700; font-size: 20px; }
    .brand span { color: var(--blue); }
    .card { background: #fff; border: 1px solid var(--line); border-radius: 14px; padding: 22px; margin-bottom: 14px; }
    h1 { font-size: 22px; margin: 0 0 6px; }
    p.muted, .muted { color: var(--muted); font-size: 14px; }
    label { display: block; font-size: 13px; font-weight: 600; margin: 14px 0 5px; }
    input, textarea { width: 100%; padding: 10px 12px; border: 1px solid var(--line); border-radius: 9px; font: inherit; }
    button { margin-top: 16px; width: 100%; padding: 11px; border: 0; border-radius: 9px; background: var(--blue); color: #fff; font: inherit; font-weight: 600; cursor: pointer; }
    button:hover { background: #1a73e8; }
    a { color: var(--blue); text-decoration: none; }
    .msg { border-bottom: 1px solid var(--line); padding: 12px 0; }
    .msg:last-child { border-bottom: 0; }
    .msg .who { font-weight: 600; font-size: 14px; }
    .msg .when { color: var(--muted); font-size: 12px; margin-left: 8px; }
    .msg .body { margin-top: 4px; white-space: pre-wrap; overflow-wrap: anywhere; }
    .error { background: #fdecea; color: #c23a34; border-radius: 9px; padding: 10px 14px; font-size: 14px; margin-bottom: 6px; }
    .note { background: #fff7e0; border: 1px solid #f0dda0; color: #7a5d0a; border-radius: 9px; padding: 10px 14px; font-size: 13px; margin-bottom: 14px; }
  </style>
</head>
<body><div class="wrap">${body}</div></body>
</html>`
}

const header = (user) => `
  <div class="top">
    <div class="brand">Talari <span>Guestbook</span></div>
    <div class="muted">${
      user
        ? `${escapeHtml(user.name)} · <a href="/logout">Sign out</a>`
        : `<a href="/login">Sign in</a> · <a href="/signup">Create account</a>`
    }</div>
  </div>`

const memoryNote = () =>
  db.persistent
    ? ''
    : `<div class="note">Running without a database — messages vanish on restart.
       In Talaricloud: create a PostgreSQL database, link it to this service,
       and this note disappears.</div>`

/* ----------------------------------------------------------------- routes */

app.get('/', async (req, res) => {
  const user = currentUserId(req) ? await db.findUserById(Number(currentUserId(req))) : null
  const messages = await db.listMessages()

  res.send(
    page(
      'Guestbook',
      `${header(user)}
      ${memoryNote()}
      ${
        user
          ? `<div class="card">
               <form method="post" action="/messages">
                 <label for="body">Leave a message</label>
                 <textarea id="body" name="body" rows="3" maxlength="500" required></textarea>
                 <button type="submit">Post</button>
               </form>
             </div>`
          : `<div class="card"><p class="muted">
               <a href="/signup">Create an account</a> to leave a message.
             </p></div>`
      }
      <div class="card">
        ${
          messages.length === 0
            ? '<p class="muted">No messages yet. Be the first.</p>'
            : messages
                .map(
                  (m) => `<div class="msg">
                    <span class="who">${escapeHtml(m.name)}</span>
                    <span class="when">${new Date(m.created_at).toLocaleString()}</span>
                    <div class="body">${escapeHtml(m.body)}</div>
                  </div>`,
                )
                .join('')
        }
      </div>`,
    ),
  )
})

const form = (title, action, fields, alt, error) =>
  page(
    title,
    `${header(null)}
    <div class="card">
      <h1>${title}</h1>
      ${error ? `<div class="error">${escapeHtml(error)}</div>` : ''}
      <form method="post" action="${action}">${fields}
        <button type="submit">${title}</button>
      </form>
      <p class="muted" style="margin-top:14px">${alt}</p>
    </div>`,
  )

const signupFields = `
  <label for="name">Name</label>
  <input id="name" name="name" required maxlength="60">
  <label for="email">Email</label>
  <input id="email" name="email" type="email" required>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" required minlength="8">`

const loginFields = `
  <label for="email">Email</label>
  <input id="email" name="email" type="email" required>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" required>`

app.get('/signup', (_req, res) =>
  res.send(
    form('Create account', '/signup', signupFields, 'Have one? <a href="/login">Sign in</a>'),
  ),
)

app.get('/login', (_req, res) =>
  res.send(form('Sign in', '/login', loginFields, 'New here? <a href="/signup">Create account</a>')),
)

function startSession(res, userId) {
  res.setHeader(
    'Set-Cookie',
    `session=${sign(userId)}; HttpOnly; Path=/; Max-Age=604800; SameSite=Lax`,
  )
  res.redirect('/')
}

app.post('/signup', async (req, res) => {
  const { name, email, password } = req.body
  if (!name || !email || !password || password.length < 8) {
    return res.send(
      form('Create account', '/signup', signupFields, '', 'Every field is required; passwords need 8+ characters.'),
    )
  }
  try {
    const id = await db.createUser(name.trim(), email.trim().toLowerCase(), bcrypt.hashSync(password, 10))
    startSession(res, id)
  } catch (err) {
    const message =
      err.code === '23505' ? 'That email already has an account.' : 'Could not create the account.'
    res.send(form('Create account', '/signup', signupFields, '', message))
  }
})

app.post('/login', async (req, res) => {
  const { email, password } = req.body
  const user = await db.findUser((email || '').trim().toLowerCase())
  if (!user || !bcrypt.compareSync(password || '', user.password_hash)) {
    return res.send(
      form('Sign in', '/login', loginFields, 'New here? <a href="/signup">Create account</a>', 'Wrong email or password.'),
    )
  }
  startSession(res, user.id)
})

app.get('/logout', (_req, res) => {
  res.setHeader('Set-Cookie', 'session=; Path=/; Max-Age=0')
  res.redirect('/')
})

app.post('/messages', async (req, res) => {
  const userId = currentUserId(req)
  const body = (req.body.body || '').trim()
  if (userId && body) await db.addMessage(Number(userId), body.slice(0, 500))
  res.redirect('/')
})

/* ------------------------------------------------------------------ start */

initStorage().then(() => {
  app.listen(port, '0.0.0.0', () => {
    console.log(
      `guestbook listening on ${port} (${db.persistent ? 'postgres' : 'in-memory'} storage)`,
    )
  })
})
