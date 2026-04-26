const express = require('express');
const multer = require('multer');
const path = require('path');
const { db } = require('../db');

const router = express.Router();

// VULN: zachowuje oryginalną nazwę pliku, brak walidacji typu/rozmiaru,
// zapis w katalogu serwowanym statycznie z web roota (/uploads)
const storage = multer.diskStorage({
  destination: path.join(__dirname, '..', 'uploads'),
  filename: (req, file, cb) => cb(null, file.originalname)
});
const upload = multer({ storage });

router.get('/', (req, res) => {
  const files = db.prepare(`SELECT * FROM files`).all();
  res.render('files', { files });
});

// VULN: brak CSRF, brak walidacji typu MIME / rozszerzenia / rozmiaru
router.post('/upload', upload.single('file'), (req, res) => {
  if (!req.session.user) return res.redirect('/login');
  db.prepare(
    `INSERT INTO files (owner_id, original_name, stored_path) VALUES (?, ?, ?)`
  ).run(req.session.user.id, req.file.originalname, req.file.filename);
  res.redirect('/files');
});

// VULN: path traversal — nazwa pliku z query bez sanityzacji
router.get('/download', (req, res) => {
  const name = req.query.name;
  const filePath = path.join(__dirname, '..', 'uploads', name);
  res.sendFile(filePath);
});

module.exports = router;
