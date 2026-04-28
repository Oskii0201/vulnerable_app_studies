const bcrypt = require('bcrypt');
const { db, initDb } = require('./db');

const SALT_ROUNDS = 12;

initDb();

db.exec(`
  DELETE FROM users;
  DELETE FROM posts;
  DELETE FROM comments;
  DELETE FROM files;
`);

const insertUser = db.prepare(
  `INSERT INTO users (username, password, email, is_admin, bio) VALUES (?, ?, ?, ?, ?)`
);

const users = [
  { username: 'admin', password: 'admin123', email: 'admin@example.com', is_admin: 1, bio: 'Administrator systemu' },
  { username: 'alice', password: 'password1', email: 'alice@example.com', is_admin: 0, bio: 'Cześć, jestem Alice.' },
  { username: 'bob', password: 'qwerty', email: 'bob@example.com', is_admin: 0, bio: 'Bob tutaj.' },
];

for (const u of users) {
  const hash = bcrypt.hashSync(u.password, SALT_ROUNDS);
  insertUser.run(u.username, hash, u.email, u.is_admin, u.bio);
}

const insertPost = db.prepare(
  `INSERT INTO posts (author_id, title, body) VALUES (?, ?, ?)`
);
insertPost.run(1, 'Witajcie na tablicy', 'To jest pierwszy post na tablicy ogłoszeń.');
insertPost.run(2, 'Cześć od Alice', 'Dzień dobry wszystkim.');

console.log('Seed OK. Konta: admin/admin123, alice/password1, bob/qwerty');
