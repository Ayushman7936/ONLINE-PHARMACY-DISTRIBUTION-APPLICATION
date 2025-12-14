const express = require('express');
const mysql = require('mysql2');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
require('dotenv').config();

// === MONGOOSE CONNECTION (Place this BEFORE requiring noticeRoutes or any Mongoose model) ===
const mongoose = require('mongoose');
mongoose.connect(process.env.MONGODB_URI)
  .then(() => console.log('MongoDB connected!'))
  .catch(err => console.error('MongoDB connection error:', err));

// === ROUTES ===
const noticeRoutes = require('./routes/notice');

const app = express();

// Middleware - MUST come before routes
app.use(cors());
app.use(express.json());
app.use('/api/notice', noticeRoutes);

// Connection pool setup
const db = mysql.createPool({
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || 'Dudul@2004',
  database: process.env.DB_NAME || 'pharmacy',
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
});

// Test DB connection
db.getConnection((err, connection) => {
  if (err) {
    console.error('Error connecting to MySQL:', err.message);
  } else {
    console.log('MySQL connected!');
    connection.release();
  }
});

// Make db accessible in routes
app.use((req, res, next) => {
  req.db = db;
  next();
});

// Helper function to check if input is email
function isEmail(str) {
  return /\S+@\S+\.\S+/.test(str);
}

// Root route
app.get('/', (req, res) => {
  res.send('Pharmacy backend running!');
});

// JWT Authentication Middleware
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  
  if (!token) return res.status(401).json({ error: "No token provided" });

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: "Invalid token" });
    req.user = user;
    next();
  });
}

// ADMIN ROLE CHECK MIDDLEWARE
function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: "Access denied. Admins only." });
  }
  next();
}

// AUTH ROUTES

// User Registration (email or phone)
app.post('/api/register', async (req, res) => {
  const { name, emailOrPhone, password, role } = req.body;
  if (!name || !emailOrPhone || !password) {
    return res.status(400).json({ error: "Name, email/phone, and password are required." });
  }

  let email = null, phone = null;
  if (isEmail(emailOrPhone)) {
    email = emailOrPhone;
  } else {
    phone = emailOrPhone;
  }

  try {
    // Check if user exists by email or phone
    const checkQuery = email
      ? "SELECT * FROM users WHERE email = ?"
      : "SELECT * FROM users WHERE phone = ?";
    const checkValue = email || phone;

    db.query(checkQuery, [checkValue], async (err, results) => {
      if (err) return res.status(500).json({ error: err.message });
      if (results.length > 0) {
        return res.status(409).json({ error: "User already exists with this email or phone." });
      }

      // Hash password and insert user
      const hashedPassword = await bcrypt.hash(password, 10);
      db.query(
        "INSERT INTO users (name, email, phone, password, role) VALUES (?, ?, ?, ?, ?)",
        [name, email, phone, hashedPassword, role || "user"],
        (err, result) => {
          if (err) return res.status(500).json({ error: err.message });
          res.json({ success: true, message: "Registration successful!" });
        }
      );
    });
  } catch (err) {
    res.status(500).json({ error: "Server error." });
  }
});

// User Login (email or phone)
app.post('/api/login', (req, res) => {
  const { emailOrPhone, password } = req.body;
  if (!emailOrPhone || !password) {
    return res.status(400).json({ error: "Email/phone and password are required." });
  }

  const query = isEmail(emailOrPhone)
    ? "SELECT * FROM users WHERE email = ?"
    : "SELECT * FROM users WHERE phone = ?";

  db.query(query, [emailOrPhone], async (err, results) => {
    if (err) return res.status(500).json({ error: "Database error." });
    if (results.length === 0) return res.status(401).json({ error: "Invalid credentials." });

    const user = results[0];
    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(401).json({ error: "Invalid credentials." });

    // Generate JWT token
    const token = jwt.sign(
      { id: user.id, name: user.name, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: "1d" }
    );
    res.json({ token, email: user.email });
  });
});

// Protected Profile Route
app.get('/api/profile', authenticateToken, (req, res) => {
  // Fetch user from DB
  db.query(
    "SELECT id, name, email, phone, role FROM users WHERE id = ?",
    [req.user.id],
    (err, results) => {
      if (err) return res.status(500).json({ error: "Database error" });
      if (!results.length) return res.status(404).json({ error: "User not found" });
      res.json(results[0]);
    }
  );
});

// Public Medicine Routes
app.get('/api/medicines', (req, res) => {
  db.query('SELECT * FROM medicines', (err, results) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(results);
  });
});

// PROTECTED ADMIN ROUTES

// Add Medicine
app.post('/api/medicines', authenticateToken, requireAdmin, (req, res) => {
  const { name, price, serial, M_R_P_, discount_percent } = req.body;
  
  // Validation
  if (!name?.trim()) return res.status(400).json({ error: 'Name required' });
  if (isNaN(price) || price <= 0) return res.status(400).json({ error: 'Invalid price' });
  if (isNaN(serial) || serial <= 0) return res.status(400).json({ error: 'Invalid serial' });

  db.query(
    'INSERT INTO medicines (name, price, serial, M_R_P_, discount_percent, soldOut) VALUES (?, ?, ?, ?, ?, ?)',
    [name.trim(), parseFloat(price), parseInt(serial), M_R_P_ || null, discount_percent || 15, false],
    (err, result) => {
      if (err) {
        if (err.code === 'ER_DUP_ENTRY') {
          return res.status(409).json({ error: 'Duplicate medicine entry detected.' });
        }
        return res.status(500).json({ error: err.message });
      }
      res.json({ 
        id: result.insertId, 
        name: name.trim(), 
        price: parseFloat(price), 
        serial: parseInt(serial),
        M_R_P_: M_R_P_ || null,
        discount_percent: discount_percent || 15,
        soldOut: false
      });
    }
  );
});

// PUT route for updating medicine (by Code) - now allows editing M_R_P_ and discount_percent
app.put('/api/medicines/:id', authenticateToken, requireAdmin, (req, res) => {
  const code = req.params.id;
  const { name, price, serial, M_R_P_, discount_percent } = req.body;
  
  // Validation
  if (!name?.trim()) return res.status(400).json({ error: 'Name required' });
  if (isNaN(price) || price <= 0) return res.status(400).json({ error: 'Invalid price' });
  if (isNaN(serial) || serial <= 0) return res.status(400).json({ error: 'Invalid serial' });

  db.query(
    'UPDATE medicines SET name = ?, price = ?, serial = ?, M_R_P_ = ?, discount_percent = ? WHERE Code = ?',
    [name.trim(), parseFloat(price), parseInt(serial), M_R_P_ || null, discount_percent || 15, code],
    (err) => {
      if (err) return res.status(500).json({ error: err.message });
      res.json({ code, name: name.trim(), price: parseFloat(price), serial: parseInt(serial), M_R_P_: M_R_P_ || null, discount_percent: discount_percent || 15 });
    }
  );
});

// PATCH route for soldOut status (by Code)
app.patch('/api/medicines/:id', authenticateToken, requireAdmin, (req, res) => {
  const code = req.params.id; // This is actually the Code, not a numeric id
  const { soldOut } = req.body;
  db.query(
    'UPDATE medicines SET soldOut = ? WHERE Code = ?',
    [soldOut ? 1 : 0, code],
    (err, result) => {
      if (err) {
        return res.status(500).json({ error: err.message });
      }
      if (result.affectedRows === 0) {
        return res.status(404).json({ error: "Medicine not found" });
      }
      res.json({ code, soldOut });
    }
  );
});

// DELETE route for deleting medicine (by Code)
app.delete('/api/medicines/:id', authenticateToken, requireAdmin, (req, res) => {
  const code = req.params.id;
  db.query('DELETE FROM medicines WHERE Code = ?', [code], (err, result) => {
    if (err) return res.status(500).json({ error: err.message });
    if (result.affectedRows === 0) {
      return res.status(404).json({ error: "Medicine not found" });
    }
    res.json({ message: 'Medicine deleted successfully' });
  });
});

// Start server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
