# Secure Login System

A secure authentication web app built with Node.js, Express, and SQLite.
Built for an internship assignment — develops a login system that protects
user accounts from common attacks.

## Features

- **User registration & login** with passwords hashed using **bcrypt** (12 salt rounds) — plaintext passwords are never stored.
- **Input validation** on the server (via `express-validator`) for username, email, and password strength.
- **SQL injection protection** — all database queries use parameterized/prepared statements (`better-sqlite3`), so user input is never concatenated into SQL.
- **Session management** — `express-session` with `httpOnly` cookies, session expiry, and a working **logout** that destroys the session.
- **Rate limiting** on login/register/2FA endpoints to slow down brute-force attempts.
- **Optional Two-Factor Authentication (2FA)** — TOTP-based (compatible with Google Authenticator, Authy, etc.) using `speakeasy` + QR code setup via `qrcode`.

## Tech Stack

| Layer      | Technology                     |
|------------|---------------------------------|
| Backend    | Node.js, Express                |
| Database   | SQLite (`better-sqlite3`)       |
| Auth       | bcrypt, express-session         |
| 2FA        | speakeasy (TOTP), qrcode         |
| Views      | EJS templates                   |

## Project Structure

```
secure-login-system/
├── config/
│   └── db.js              # SQLite connection & schema
├── middleware/
│   └── auth.js            # Route guards (requireAuth, requirePartialAuth)
├── routes/
│   └── auth.js            # Register, login, logout, 2FA routes
├── views/
│   ├── register.ejs
│   ├── login.ejs
│   ├── dashboard.ejs
│   ├── 2fa-setup.ejs
│   └── 2fa-verify.ejs
├── public/
│   └── css/style.css
├── server.js               # App entry point
├── package.json
├── .env.example
└── .gitignore
```

## Setup & Run Locally

1. **Clone the repo**
   ```bash
   git clone https://github.com/<your-username>/secure-login-system.git
   cd secure-login-system
   ```

2. **Install dependencies**
   ```bash
   npm install
   ```

3. **Configure environment variables**
   ```bash
   cp .env.example .env
   ```
   Then open `.env` and set `SESSION_SECRET` to a random string. You can generate one with:
   ```bash
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   ```

4. **Start the server**
   ```bash
   npm start
   ```

5. Visit **http://localhost:3000** in your browser.

## How It Meets the Assignment Requirements

| Requirement | Where it's implemented |
|---|---|
| User registration/login with hashed passwords (bcrypt) | `routes/auth.js` — `bcrypt.hash()` / `bcrypt.compare()` |
| Input validation & SQL injection protection | `routes/auth.js` (`express-validator`) + `config/db.js` (prepared statements) |
| Session management with logout | `server.js` (`express-session`) + `POST /logout` in `routes/auth.js` |
| Optional 2FA | `routes/auth.js` — `/setup-2fa`, `/confirm-2fa`, `/verify-2fa` using `speakeasy` |

## Security Notes

- Passwords are hashed with bcrypt before storage; the plaintext password is never persisted or logged.
- All SQL queries use `?` placeholders (prepared statements), which is the standard defense against SQL injection.
- Session cookies are `httpOnly` so client-side JavaScript cannot read them, reducing XSS-based session theft.
- The `.env` file (containing secrets) and the SQLite database file are excluded from version control via `.gitignore`.

## License

MIT
