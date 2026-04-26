const express = require('express');
const { db } = require('../db');

const router = express.Router();

// VULN: SQL Injection w wyszukiwarce
router.get('/', (req, res) => {
  const q = req.query.q || '';
  const sql = `SELECT * FROM posts WHERE title LIKE '%${q}%' OR body LIKE '%${q}%' ORDER BY id DESC`;
  const posts = db.prepare(sql).all();
  res.render('posts', { posts, q });
});

router.get('/new', (req, res) => {
  if (!req.session.user) return res.redirect('/login');
  res.render('new_post');
});

// VULN: brak ochrony CSRF — POST wykonywalny z dowolnej domeny
// VULN: brak walidacji długości / formatu wejścia
router.post('/new', (req, res) => {
  if (!req.session.user) return res.redirect('/login');
  const { title, body } = req.body;
  db.prepare(
    `INSERT INTO posts (author_id, title, body) VALUES (?, ?, ?)`
  ).run(req.session.user.id, title, body);
  res.redirect('/posts');
});

router.get('/:id', (req, res) => {
  const post = db.prepare(`SELECT * FROM posts WHERE id = ?`).get(req.params.id);
  const comments = db.prepare(`SELECT * FROM comments WHERE post_id = ?`).all(req.params.id);
  res.render('post', { post, comments });
});

// VULN: brak CSRF, brak autoryzacji (anon może komentować jako "anon")
// VULN: treść komentarza renderowana raw (stored XSS — patrz views/post.ejs)
router.post('/:id/comment', (req, res) => {
  const author = req.session.user ? req.session.user.username : 'anon';
  db.prepare(
    `INSERT INTO comments (post_id, author, body) VALUES (?, ?, ?)`
  ).run(req.params.id, author, req.body.body);
  res.redirect(`/posts/${req.params.id}`);
});

module.exports = router;
