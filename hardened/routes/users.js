const express = require('express');
const { db } = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

router.get('/:id', requireAuth, (req, res) => {
  const requestedId = parseInt(req.params.id, 10);
  if (!req.session.user.is_admin && req.session.user.id !== requestedId) {
    return res.status(403).send('Brak dostępu — możesz przeglądać tylko własny profil');
  }
  const user = db.prepare(
    'SELECT id, username, email, is_admin, bio FROM users WHERE id = ?'
  ).get(requestedId);
  if (!user) return res.status(404).send('Not found');
  res.render('profile', { profile: user });
});

module.exports = router;
