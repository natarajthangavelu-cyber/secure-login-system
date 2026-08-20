const express = require('express');
const bcrypt = require('bcrypt');
const speakeasy = require('speakeasy');
const qrcode = require('qrcode');
const { body, validationResult } = require('express-validator');
const db = require('../config/db');
const { requireAuth, requirePartialAuth } = require('../middleware/auth');

const router = express.Router();
const SALT_ROUNDS = 12;

/* -------------------------- Prepared statements -------------------------- *
 * better-sqlite3 prepared statements use bound parameters (the "?" marks).
 * User input is NEVER concatenated into the SQL string, which is what
 * prevents SQL injection - the driver treats the input as pure data.
 * -------------------------------------------------------------------------- */
const findUserByUsernameOrEmail = db.prepare(
  'SELECT * FROM users WHERE username = ? OR email = ?'
);
const insertUser = db.prepare(
  'INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)'
);
const findUserById = db.prepare('SELECT * FROM users WHERE id = ?');
const findUserByUsername = db.prepare('SELECT * FROM users WHERE username = ?');
const setTwoFASecret = db.prepare(
  'UPDATE users SET twofa_secret = ? WHERE id = ?'
);
const enableTwoFA = db.prepare(
  'UPDATE users SET twofa_enabled = 1 WHERE id = ?'
);
const disableTwoFA = db.prepare(
  'UPDATE users SET twofa_enabled = 0, twofa_secret = NULL WHERE id = ?'
);

/* --------------------------------- GET / --------------------------------- */
router.get('/', (req, res) => {
  if (req.session.fullyAuthenticated) return res.redirect('/dashboard');
  res.redirect('/login');
});

/* ------------------------------ Register --------------------------------- */
router.get('/register', (req, res) => {
  res.render('register', { errors: [], oldInput: {} });
});

router.post(
  '/register',
  [
    body('username')
      .trim()
      .isLength({ min: 3, max: 20 })
      .withMessage('Username must be 3-20 characters')
      .matches(/^[a-zA-Z0-9_]+$/)
      .withMessage('Username can only contain letters, numbers, and underscores'),
    body('email').trim().isEmail().withMessage('Enter a valid email address').normalizeEmail(),
    body('password')
      .isLength({ min: 8 })
      .withMessage('Password must be at least 8 characters')
      .matches(/[A-Z]/)
      .withMessage('Password must contain an uppercase letter')
      .matches(/[0-9]/)
      .withMessage('Password must contain a number'),
    body('confirmPassword').custom((value, { req }) => {
      if (value !== req.body.password) {
        throw new Error('Passwords do not match');
      }
      return true;
    }),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    const { username, email, password } = req.body;

    if (!errors.isEmpty()) {
      return res.render('register', {
        errors: errors.array(),
        oldInput: { username, email },
      });
    }

    try {
      const existing = findUserByUsernameOrEmail.get(username, email);
      if (existing) {
        return res.render('register', {
          errors: [{ msg: 'Username or email is already taken' }],
          oldInput: { username, email },
        });
      }

      // Passwords are hashed with bcrypt before ever touching the database.
      const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);
      insertUser.run(username, email, passwordHash);

      res.redirect('/login?registered=1');
    } catch (err) {
      console.error('Registration error:', err.message);
      res.render('register', {
        errors: [{ msg: 'Something went wrong. Please try again.' }],
        oldInput: { username, email },
      });
    }
  }
);

/* -------------------------------- Login ----------------------------------- */
router.get('/login', (req, res) => {
  res.render('login', { error: null, registered: req.query.registered === '1' });
});

router.post(
  '/login',
  [
    body('username').trim().notEmpty().withMessage('Username is required'),
    body('password').notEmpty().withMessage('Password is required'),
  ],
  async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
      return res.render('login', { error: 'Please enter both username and password', registered: false });
    }

    const { username, password } = req.body;
    const user = findUserByUsername.get(username);

    // Same generic error whether the username doesn't exist or the password
    // is wrong - this avoids leaking which usernames are registered.
    const genericError = 'Invalid username or password';

    if (!user) {
      return res.render('login', { error: genericError, registered: false });
    }

    const match = await bcrypt.compare(password, user.password_hash);
    if (!match) {
      return res.render('login', { error: genericError, registered: false });
    }

    if (user.twofa_enabled) {
      // Password is correct, but we don't grant full access until OTP is verified.
      req.session.pendingUserId = user.id;
      return res.redirect('/verify-2fa');
    }

    req.session.userId = user.id;
    req.session.fullyAuthenticated = true;
    res.redirect('/dashboard');
  }
);

/* ------------------------------- Dashboard --------------------------------- */
router.get('/dashboard', requireAuth, (req, res) => {
  const user = findUserById.get(req.session.userId);
  res.render('dashboard', { user });
});

/* --------------------------------- Logout ----------------------------------- */
router.post('/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('connect.sid');
    res.redirect('/login');
  });
});

/* ------------------------------ 2FA: Setup ---------------------------------- */
router.get('/setup-2fa', requireAuth, (req, res) => {
  const user = findUserById.get(req.session.userId);
  res.render('2fa-setup', { user, qrCode: null, secret: null, error: null });
});

router.post('/setup-2fa', requireAuth, async (req, res) => {
  const user = findUserById.get(req.session.userId);
  const secret = speakeasy.generateSecret({
    name: `SecureLoginSystem (${user.username})`,
  });

  setTwoFASecret.run(secret.base32, user.id);

  const qrCode = await qrcode.toDataURL(secret.otpauth_url);
  res.render('2fa-setup', { user, qrCode, secret: secret.base32, error: null });
});

router.post('/confirm-2fa', requireAuth, (req, res) => {
  const user = findUserById.get(req.session.userId);
  const { token } = req.body;

  const verified = speakeasy.totp.verify({
    secret: user.twofa_secret,
    encoding: 'base32',
    token,
    window: 1,
  });

  if (!verified) {
    return res.render('2fa-setup', {
      user,
      qrCode: null,
      secret: user.twofa_secret,
      error: 'Invalid code. Please scan the QR code again and try the current code.',
    });
  }

  enableTwoFA.run(user.id);
  res.redirect('/dashboard');
});

router.post('/disable-2fa', requireAuth, (req, res) => {
  disableTwoFA.run(req.session.userId);
  res.redirect('/dashboard');
});

/* ------------------------------ 2FA: Verify --------------------------------- */
router.get('/verify-2fa', requirePartialAuth, (req, res) => {
  res.render('2fa-verify', { error: null });
});

router.post('/verify-2fa', requirePartialAuth, (req, res) => {
  const user = findUserById.get(req.session.pendingUserId);
  const { token } = req.body;

  const verified = speakeasy.totp.verify({
    secret: user.twofa_secret,
    encoding: 'base32',
    token,
    window: 1,
  });

  if (!verified) {
    return res.render('2fa-verify', { error: 'Invalid or expired code. Try again.' });
  }

  // Promote the pending session to a fully-authenticated one.
  req.session.userId = user.id;
  req.session.fullyAuthenticated = true;
  delete req.session.pendingUserId;

  res.redirect('/dashboard');
});

module.exports = router;
