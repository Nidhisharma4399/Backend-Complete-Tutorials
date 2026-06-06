const express = require('express');
const mysql = require('mysql2');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');

const app = express();
app.use(express.json());

const PORT = 3000;
const JWT_SECRET = 'my_secret_key'; // keep secret in real apps

// ================= DATABASE =================
const db = mysql.createConnection({
  host: 'localhost',
  user: 'root',
  password: '',
  database: 'justdial_db'
});

db.connect(() => {
  console.log('Database connected');
});

// ================= PASSWORD HASH FUNCTION =================
function hashPassword(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}

// ================= REGISTER =================
app.post('/api/auth/local/register', (req, res) => {
  const { username, email, password } = req.body;

  if (!username || !email || !password) {
    return res.status(400).json({
      error: {
        status: 400,
        name: "ValidationError",
        message: "All fields are required"
      }
    });
  }

  const hashedPassword = hashPassword(password);

  const sql = `INSERT INTO user_tbl (username, email, password) VALUES (?, ?, ?)`;

  db.query(sql, [username, email, hashedPassword], (err, result) => {
    if (err) {
      return res.status(400).json({
        error: {
          status: 400,
          name: "ApplicationError",
          message: "Email or Username already taken"
        }
      });
    }

    // ✅ CREATE JWT HERE
    const token = jwt.sign(
      { id: result.insertId },
      JWT_SECRET,
      { expiresIn: '19h' }
    );

    // ✅ RETURN JWT + USER
    res.status(200).json({
      jwt: token,
      user: {
        id: result.insertId,
        username,
        email,
        provider: "local",
        confirmed: true,
        blocked: false,
        createdAt: new Date(),
        updatedAt: new Date()
      }
    });
  });
});



// ================= LOGIN =================
app.post('/api/auth/local', (req, res) => {
  const { identifier, password } = req.body;

  if (!identifier || !password) {
    return res.status(400).json({
      error: {
        status: 400,
        message: "Missing identifier or password"
      }
    });
  }

  const hashedPassword = hashPassword(password);

  const sql = `
    SELECT id, username, email
    FROM user_tbl
    WHERE (username = ? OR email = ?) AND password = ?
  `;

  db.query(sql, [identifier, identifier, hashedPassword], (err, users) => {
    if (users.length === 0) {
      return res.status(400).json({
        error: {
          status: 400,
          message: "Invalid identifier or password"
        }
      });
    }

    const user = users[0];

    const token = jwt.sign(
      { id: user.id },
      JWT_SECRET,
      { expiresIn: '19h' },

    );

    res.json({
      jwt: token,
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        provider: "local",
        confirmed: true,
        blocked: false,
        createdAt: new Date(),
        updatedAt: new Date()
      }
    });
  });
});

function verifyToken(req, res, next) {
  const header = req.headers.authorization;

  if (!header) {
    return res.status(401).json({
      error: {
        status: 401,
        message: "No authorization header"
      }
    });
  }

  const token = header.split(' ')[1];

  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) {
      return res.status(401).json({
        error: {
          status: 401,
          message: "Invalid token"
        }
      });
    }

    req.user = decoded;
    next();
  });
}

app.get('/api/users/me', verifyToken, (req, res) => {
  db.query(
    'SELECT id, username, email FROM user_tbl WHERE id = ?',
    [req.user.id],
    (err, users) => {
      res.json(users[0]);
    }
  );
});


// ================= PRIVATE API =================
app.get('/api/profile', verifyToken, (req, res) => {
  res.json({
    message: 'This is a protected route',
    user: req.user
  });
});

// ================= HOME =================
app.get('/', (req, res) => {
  res.send('Welcome to Auth API');
});

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
