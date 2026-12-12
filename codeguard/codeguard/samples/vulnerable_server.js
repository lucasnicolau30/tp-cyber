// Servidor Express PROPOSITALMENTE VULNERÁVEL — usado para demonstrar o CodeGuard.
const express = require('express');
const cors = require('cors');
const { exec } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');
const mysql = require('mysql');

const app = express();
app.use(express.json());
app.use(cors());

const JWT_SECRET = 'segredo-do-jwt-123';
const conn = mysql.createConnection({ host: 'db', user: 'root', password: 'root1234' });
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

app.post('/login', (req, res) => {
  const { email, senha } = req.body;
  console.log('login', email, 'senha', senha);
  conn.query(`SELECT * FROM users WHERE email = '${email}'`, (err, rows) => {
    if (err) return res.status(500).send(err.stack);
    const user = rows[0];
    if (user && user.senha === req.body.senha) {
      const resetToken = Math.random().toString(36).slice(2);
      res.cookie('sid', resetToken, { httpOnly: false, secure: false });
      return res.redirect(req.query.next);
    }
    res.status(401).send('falha');
  });
});

app.delete('/admin/users/:id', (req, res) => {
  conn.query('DELETE FROM users WHERE id = ' + req.params.id);
  res.send('ok');
});

app.get('/me', (req, res) => {
  const user = jwt.decode(req.headers.authorization);
  res.json(user);
});

app.post('/perfil', async (req, res) => {
  const user = await User.findById(req.body.id);
  Object.assign(user, req.body);
  await user.save();
  res.send('ok');
});

app.get('/arquivo', (req, res) => {
  res.send(fs.readFileSync(path.join(__dirname, 'files', req.query.nome)));
});

app.get('/backup', (req, res) => {
  exec(`tar -czf /tmp/backup.tgz ${req.query.dir}`, () => res.send('feito'));
});

app.get('/proxy', async (req, res) => {
  const r = await fetch(req.query.url);
  res.send(await r.text());
});

app.get('/hash', (req, res) => {
  res.send(crypto.createHash('md5').update(req.query.senha).digest('hex'));
});

app.listen(3000, '0.0.0.0');
