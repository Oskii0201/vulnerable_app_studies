const express = require('express');
const { db } = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

router.get('/', (req, res) => {
  const q = req.query.q || '';
  const posts = db.prepare(
    `SELECT * FROM posts WHERE title LIKE ? OR body LIKE ? ORDER BY id DESC`
  ).all(`%${q}%`, `%${q}%`);
  res.render('posts', { posts, q });
});

router.get('/new', requireAuth, (req, res) => {
  res.render('new_post');
});

router.post('/new', requireAuth, (req, res) => {
  const { title, body } = req.body;
  if (!title || title.trim().length === 0 || title.length > 200) {
    return res.status(400).send('Tytuł: 1–200 znaków');
  }
  if (!body || body.trim().length === 0 || body.length > 5000) {
    return res.status(400).send('Treść: 1–5000 znaków');
  }
  db.prepare(
    'INSERT INTO posts (author_id, title, body) VALUES (?, ?, ?)'
  ).run(req.session.user.id, title.trim(), body.trim());
  res.redirect('/posts');
});

router.get('/:id', (req, res) => {
  const post = db.prepare(`SELECT * FROM posts WHERE id = ?`).get(req.params.id);
  const comments = db.prepare(`SELECT * FROM comments WHERE post_id = ?`).all(req.params.id);
  res.render('post', { post, comments });
});

router.post('/:id/comment', requireAuth, (req, res) => {
  const { body } = req.body;
  if (!body || body.trim().length === 0 || body.length > 1000) {
    return res.status(400).send('Komentarz: 1–1000 znaków');
  }
  db.prepare(
    'INSERT INTO comments (post_id, author, body) VALUES (?, ?, ?)'
  ).run(req.params.id, req.session.user.username, body.trim());
  res.redirect(`/posts/${req.params.id}`);
});

module.exports = router;
