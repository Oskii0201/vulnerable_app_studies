const express = require('express');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const path = require('path');

const { initDb } = require('./db');
const authRoutes = require('./routes/auth');
const postRoutes = require('./routes/posts');
const fileRoutes = require('./routes/files');
const userRoutes = require('./routes/users');

initDb();

const app = express();
const PORT = process.env.PORT || 3000;

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());

// VULN: słaba konfiguracja sesji — twardo zakodowany sekret,
// brak httpOnly, brak secure, brak sameSite, saveUninitialized=true
app.use(session({
  secret: 'secret123',
  resave: true,
  saveUninitialized: true,
  cookie: { httpOnly: false, secure: false }
}));

// VULN: brak helmet / nagłówków bezpieczeństwa (CSP, HSTS, X-Content-Type-Options, ...)

// VULN: katalog uploads serwowany bezpośrednio z web roota
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));
app.use('/static', express.static(path.join(__dirname, 'public')));

app.use((req, res, next) => {
  res.locals.user = req.session.user || null;
  next();
});

app.get('/', (req, res) => {
  res.render('index');
});

app.use('/', authRoutes);
app.use('/posts', postRoutes);
app.use('/files', fileRoutes);
app.use('/users', userRoutes);

// VULN: globalny handler błędów ujawnia stack trace i zapytanie SQL
app.use((err, req, res, next) => {
  res.status(500).send(
    `<h1>Błąd serwera</h1><pre>${err.stack}</pre><pre>${err.sql || ''}</pre>`
  );
});

app.listen(PORT, () => {
  console.log(`Vulnerable app działa na http://localhost:${PORT}`);
});
