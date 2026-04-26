const express = require('express');
const { db } = require('../db');

const router = express.Router();

// VULN: IDOR — anonim może wyświetlić dowolnego użytkownika
// VULN: zwracane jest też hasło (plain text) i flaga is_admin — patrz views/profile.ejs
router.get('/:id', (req, res) => {
  const user = db.prepare(`SELECT * FROM users WHERE id = ?`).get(req.params.id);
  if (!user) return res.status(404).send('Not found');
  res.render('profile', { profile: user });
});

module.exports = router;
