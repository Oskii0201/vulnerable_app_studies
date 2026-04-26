const express = require('express');
const { db } = require('../db');

const router = express.Router();

router.get('/login', (req, res) => {
  res.render('login', { error: null });
});

// VULN: SQL Injection — interpolacja stringów do zapytania
// VULN: hasła trzymane plain text — brak hashowania
// VULN: brak rate limitingu / blokady po N próbach
router.post('/login', (req, res) => {
  const { username, password } = req.body;
  const sql = `SELECT * FROM users WHERE username='${username}' AND password='${password}'`;
  const row = db.prepare(sql).get();
  if (row) {
    req.session.user = { id: row.id, username: row.username, is_admin: row.is_admin };
    res.redirect('/');
  } else {
    res.render('login', { error: 'Nieprawidłowy login lub hasło' });
  }
});

router.get('/register', (req, res) => {
  res.render('register');
});

// VULN: Mass assignment — is_admin przyjmowane z formularza
// VULN: brak polityki haseł (długość, złożoność)
// VULN: hasło zapisywane plain text
router.post('/register', (req, res) => {
  const { username, password, email, is_admin } = req.body;
  db.prepare(
    `INSERT INTO users (username, password, email, is_admin) VALUES (?, ?, ?, ?)`
  ).run(username, password, email, is_admin ? 1 : 0);
  res.redirect('/login');
});

router.get('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/'));
});

module.exports = router;
