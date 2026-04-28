const express = require('express');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const csrf = require('csurf');
const path = require('path');

const { initDb } = require('./db');
const authRoutes = require('./routes/auth');
const postRoutes = require('./routes/posts');
const fileRoutes = require('./routes/files');
const userRoutes = require('./routes/users');

initDb();

const app = express();
const PORT = process.env.PORT || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc:  ["'self'"],
      styleSrc:   ["'self'", "'unsafe-inline'"],
      imgSrc:     ["'self'", 'data:'],
      frameSrc:   ["'none'"],
    }
  },
  hsts: IS_PROD ? { maxAge: 31536000, includeSubDomains: true } : false,
}));

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());

const SESSION_SECRET = process.env.SESSION_SECRET || (() => {
  if (!IS_PROD) return 'dev-only-secret-change-in-prod';
  throw new Error('SESSION_SECRET env var is required in production');
})();

app.use(session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: IS_PROD,
    sameSite: 'lax',
    maxAge: 2 * 60 * 60 * 1000,
  }
}));

app.use('/static', express.static(path.join(__dirname, 'public')));
app.use(csrf({ cookie: false }));

app.use((req, res, next) => {
  res.locals.user = req.session.user || null;
  res.locals.csrfToken = req.csrfToken();
  next();
});

app.get('/', (req, res) => {
  res.render('index');
});

app.use('/', authRoutes);
app.use('/posts', postRoutes);
app.use('/files', fileRoutes);
app.use('/users', userRoutes);

app.use((err, req, res, next) => {
  if (err.code === 'EBADCSRFTOKEN') {
    return res.status(403).send('<h1>Nieprawidłowy token CSRF</h1><p>Wróć i spróbuj ponownie.</p>');
  }
  console.error(err);
  res.status(500).send('<h1>Wystąpił błąd serwera</h1><p>Spróbuj ponownie później.</p>');
});

app.listen(PORT, () => {
  console.log(`Vulnerable app działa na http://localhost:${PORT}`);
});
