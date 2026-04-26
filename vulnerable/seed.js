const { db, initDb } = require('./db');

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
insertUser.run('admin', 'admin123', 'admin@example.com', 1, 'Administrator systemu');
insertUser.run('alice', 'password1', 'alice@example.com', 0, 'Cześć, jestem Alice.');
insertUser.run('bob', 'qwerty', 'bob@example.com', 0, 'Bob tutaj.');

const insertPost = db.prepare(
  `INSERT INTO posts (author_id, title, body) VALUES (?, ?, ?)`
);
insertPost.run(1, 'Witajcie na tablicy', 'To jest pierwszy post na tablicy ogłoszeń.');
insertPost.run(2, 'Cześć od Alice', 'Dzień dobry wszystkim.');

console.log('Seed OK. Konta: admin/admin123, alice/password1, bob/qwerty');
