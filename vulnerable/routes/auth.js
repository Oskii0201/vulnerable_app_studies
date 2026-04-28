const express = require('express');
const bcrypt = require('bcrypt');
const rateLimit = require('express-rate-limit');
const { db } = require('../db');

const router = express.Router();
const SALT_ROUNDS = 12;

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: 'Zbyt wiele prób logowania. Spróbuj ponownie za 15 minut.',
  standardHeaders: true,
  legacyHeaders: false,
});

const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 5,
  message: 'Zbyt wiele rejestracji z tego IP.',
  standardHeaders: true,
  legacyHeaders: false,
});

const USERNAME_RE = /^[a-zA-Z0-9_]{3,30}$/;
const EMAIL_RE    = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

router.get('/login', (req, res) => {
  res.render('login', { error: null });
});

router.post('/login', loginLimiter, async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.render('login', { error: 'Podaj login i hasło' });
  }
  if (username.length > 100 || password.length > 200) {
    return res.render('login', { error: 'Nieprawidłowe dane' });
  }
  const row = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (row && await bcrypt.compare(password, row.password)) {
    req.session.regenerate((err) => {
      if (err) return res.render('login', { error: 'Błąd sesji' });
      req.session.user = { id: row.id, username: row.username, is_admin: row.is_admin };
      res.redirect('/');
    });
  } else {
    res.render('login', { error: 'Nieprawidłowy login lub hasło' });
  }
});

router.get('/register', (req, res) => {
  res.render('register', { error: null });
});

router.post('/register', registerLimiter, async (req, res) => {
  const { username, password, email } = req.body;
  if (!USERNAME_RE.test(username)) {
    return res.render('register', { error: 'Login: 3–30 znaków, tylko litery, cyfry i _' });
  }
  if (!password || password.length < 8 || password.length > 128) {
    return res.render('register', { error: 'Hasło musi mieć 8–128 znaków' });
  }
  if (email && !EMAIL_RE.test(email)) {
    return res.render('register', { error: 'Nieprawidłowy adres email' });
  }
  const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
  if (existing) {
    return res.render('register', { error: 'Taka nazwa użytkownika jest już zajęta' });
  }
  const hash = await bcrypt.hash(password, SALT_ROUNDS);
  db.prepare(
    'INSERT INTO users (username, password, email) VALUES (?, ?, ?)'
  ).run(username, hash, email || null);
  res.redirect('/login');
});

router.get('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/'));
});

module.exports = router;
