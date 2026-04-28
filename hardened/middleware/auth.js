function requireAuth(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  next();
}

function requireAdmin(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  if (!req.session.user.is_admin) return res.status(403).send('Brak dostępu');
  next();
}

module.exports = { requireAuth, requireAdmin };
