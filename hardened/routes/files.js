const express = require('express');
const multer = require('multer');
const path = require('path');
const crypto = require('crypto');
const { db } = require('../db');
const { requireAuth } = require('../middleware/auth');

const router = express.Router();

const UPLOADS_DIR = path.resolve(__dirname, '..', 'uploads');

const ALLOWED_MIME = new Set(['image/jpeg', 'image/png', 'image/gif', 'image/webp']);
const ALLOWED_EXT  = new Set(['.jpg', '.jpeg', '.png', '.gif', '.webp']);

const storage = multer.diskStorage({
  destination: UPLOADS_DIR,
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    cb(null, `${crypto.randomUUID()}${ext}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    if (!ALLOWED_MIME.has(file.mimetype) || !ALLOWED_EXT.has(ext)) {
      return cb(new Error('Niedozwolony typ pliku. Akceptowane: JPG, PNG, GIF, WEBP'));
    }
    cb(null, true);
  }
});

router.get('/', requireAuth, (req, res) => {
  const files = db.prepare('SELECT * FROM files WHERE owner_id = ?').all(req.session.user.id);
  res.render('files', { files });
});

router.post('/upload', requireAuth, upload.single('file'), (req, res) => {
  db.prepare(
    'INSERT INTO files (owner_id, original_name, stored_path) VALUES (?, ?, ?)'
  ).run(req.session.user.id, req.file.originalname, req.file.filename);
  res.redirect('/files');
});

router.get('/download', requireAuth, (req, res) => {
  const fileId = parseInt(req.query.id, 10);
  const record = db.prepare('SELECT * FROM files WHERE id = ?').get(fileId);

  if (!record) return res.status(404).send('Plik nie istnieje');
  if (!req.session.user.is_admin && record.owner_id !== req.session.user.id) {
    return res.status(403).send('Brak dostępu do tego pliku');
  }

  const safeName = path.basename(record.stored_path);
  const filePath = path.resolve(UPLOADS_DIR, safeName);

  if (!filePath.startsWith(UPLOADS_DIR + path.sep) && filePath !== UPLOADS_DIR) {
    return res.status(400).send('Nieprawidłowa ścieżka pliku');
  }

  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.download(filePath, record.original_name);
});

router.use((err, req, res, next) => {
  if (err.message && err.message.includes('Niedozwolony typ')) {
    return res.status(400).send(err.message);
  }
  if (err.code === 'LIMIT_FILE_SIZE') {
    return res.status(400).send('Plik przekracza limit 2 MB');
  }
  next(err);
});

module.exports = router;
