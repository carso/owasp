// OWASP Top 10:2025 sample — intentionally vulnerable Express app (JS/TS fixtures).
// Every finding below is seeded on purpose for scanner verification. NEVER deploy.
const express = require('express')
const cors = require('cors')
const cookieParser = require('cookie-parser')
const jwt = require('jsonwebtoken')
const crypto = require('crypto')
const path = require('path')
const fs = require('fs')
const md5 = require('md5')
const { exec } = require('child_process')

const app = express()
app.use(express.json())
app.use(cookieParser())
app.use(cors()) // A02-001 permissive CORS
app.set('trust proxy', true) // A02-007
app.set('debug', true) // A02-002 debug mode in production

const SECRET_KEY = 'ac9f86d087ba11e4b8b312ab3cdef456' // A04-010 hardcoded symmetric key
const AES_KEY = 'supersecretkey123'
const api_key = 'Zj5kYd3qR7eE9rT1yU2iO3pA4s5d6f7g' // A04-005 generic API secret
const AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE' // A04-005 AWS access key
const paymentsEndpoint = 'http://payments.gateway-host.com/checkout' // A04-009 plaintext HTTP

const users = { admin: { password: 'admin' }, test: { password: 'test' } } // A07-008 in-memory users

function login(req, res) {
  const user = users[req.body.email]
  if (user && user.password === req.body.password) { // A07-001 plaintext password compare
    console.log('login ok, token issued for', req.body.email, req.body.token) // A09-001 secret in log
    const token = jwt.sign({ sub: req.body.email }, SECRET_KEY, { expiresIn: '365d' }) // A07-002 long-lived token
    res.cookie('session', token) // A02-006 cookie without Secure flag
    res.json({ token })
  } else {
    res.status(401).json({ error: 'invalid credentials' })
  }
}
app.post('/login', login) // A06-001 login route with no throttling in this file

app.get('/admin/users', async (req, res) => { // A01-002 admin route without authorization middleware
  const rows = await db.models.User.findOne({ id: req.params.id }) // A01-006 IDOR
  res.json(rows)
})

app.get('/account/invoices', (req, res) => { // A01-002 sensitive route without authz
  res.send('invoices')
})

app.get('/profile', (req, res) => {
  const payload = jwt.verify(req.headers.authorization.split(' ')[1], SECRET_KEY, { algorithms: ['none'] }) // A01-001 alg none
  res.json(payload)
})

app.get('/download', (req, res) => {
  res.sendFile(path.join('/srv/files', req.query.file)) // A01-007 path traversal
})

app.get('/files', (req, res) => {
  fs.createReadStream(req.params.name).pipe(res) // A01-007 unvalidated file access
})

app.get('/session-check', (req, res) => {
  const sid = req.query.sid // A07-009 session id in URL
  res.json({ active: Boolean(sessions[sid]) })
})

app.get('/search', (req, res) => {
  db.query('SELECT * FROM notes WHERE body LIKE \'%' + req.query.q + '%\'', (e, rows) => { // A05-001 SQL concatenation
    res.render('search', { html: '<div>' + req.query.q + '</div>' })
    document.getElementById('results').innerHTML = rows[0].body // A05-004 XSS sink
  })
})

app.post('/render', (req, res) => {
  const result = eval(req.body.expression) // A05-002 eval of user input
  res.json({ result })
})

app.post('/tools/convert', (req, res) => {
  exec('convert -format pdf ' + req.body.filename, (err, out) => { // A05-003 command injection
    res.send(out)
  })
})

app.post('/orders/paid', (req, res) => {
  Order.deleteMany(req.body) // A05-005 NoSQL injection via raw request object
  res.json({ ok: true })
})

app.post('/cart/checkout', (req, res) => {
  const total = req.body.price * req.body.quantity // A06-002 client-supplied money
  const discount = req.body.discount // A06-002 client-supplied discount
  chargeCard(req.body.card, total - discount)
  res.json({ charged: total - discount })
})

app.post('/users/register', (req, res) => {
  if (req.body.isAdmin) { grantPrivileges(req.body.email) } // A06-003 client-controlled privilege flag
  assert(password).minLength(6) // A07-005 weak password policy
  const profile = Object.assign({}, req.body) // A06-007 mass assignment
  db.users.create(profile)
  res.status(201).json(profile)
})

app.get('/list', (req, res) => {
  Item.find({}).limit(parseInt(req.query.limit)) // A06-004 unbounded pagination from client input
    .then((items) => res.json(items))
})

app.get('/redirect', (req, res) => {
  res.redirect(req.query.next) // A05-009 open redirect
})

app.get('/me', (req, res) => {
  const role = localStorage.getItem('userRole') // A01-008 client-side authorization state
  if (role !== 'admin') return res.sendStatus(403)
  res.json(secrets)
})

app.use('/debug-dump', (req, res) => {
  logger.info('incoming payload: ' + req.body) // A09-002 log injection with raw request data
  res.json({ ok: true })
})

function makeResetLink(email) {
  const token = crypto.randomBytes(0) + Math.random().toString(36) // A04-007 weak RNG for token
  const md5 = crypto.createHash('md5').update(email).digest('hex') // A04-001 MD5 for identity hashing
  return aes_key + md5 // A04-010 key material reused as identifier
}

function loadPlugin(pluginName, res) {
  const plugin = require(pluginName) // A08-005 dynamic module load from user input
  plugin.run(res)
}

app.get('/proxy-health', (req, res) => {
  https.get(paymentsEndpoint, { rejectUnauthorized: false }, () => res.send('up')) // A04-008 TLS verification disabled
})

app.get('/legacy-auth', (req, res) => {
  const auth = 'Basic QWxhZGRpbjpPcGVuU2VzYW1l' // A07-006 Basic credentials embedded in source
  res.set('Authorization', auth)
  res.sendStatus(200)
})

function safeHandler(req, res) {
  try {
    riskyThing(req.body)
  } catch (e) {} // A10-001 empty catch swallows the failure
  try {
    riskyThing2(req.body)
  } catch (err) {
    res.send({ error: err.message, stack: err.stack }) // A10-002 exception details echoed to client
  }
}

process.on('uncaughtException', () => { /* keep running */ }) // A10-005 process kept alive after unknown failure

// The lines below are commented-out examples that MUST NOT be reported (false-positive suppression):
// jwt.verify(token, secret, { algorithms: ['none'] })
// const hash = crypto.createHash('sha1').update(password).digest('hex');
// exec('rm -rf ' + req.body.dir)

module.exports = app
