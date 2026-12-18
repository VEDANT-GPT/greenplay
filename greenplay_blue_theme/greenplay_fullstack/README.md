# GreenPlay full-stack starter

A dark-green, mobile-friendly knowledge-game website with:
- Email/password signup and login
- Password hashing with bcrypt
- SQLite user database and persistent sessions
- User points and points history
- Admin-only dashboard, player enable/disable, and audited demo-point adjustments
- Rate-limited authentication endpoints

All points are **non-cash demo points**. There are no deposits, wagers, cash prizes, transfers, or withdrawals.

## Requirements
- Node.js 18 or newer
- npm

## Run locally
1. Extract the ZIP and open this folder in a terminal.
2. Install dependencies:
   ```bash
   npm install
   ```
3. Copy `.env.example` to `.env`.
4. Set a long random `SESSION_SECRET`, and set `ADMIN_EMAIL` plus a unique `ADMIN_PASSWORD` (at least 10 characters).
5. Start:
   ```bash
   npm start
   ```
6. Open `http://localhost:3000`.

The first admin account is created from the environment variables when the database is first initialized. Keep `.env` private. If the database already exists, changing those variables does not change the existing admin password.

## Important before public deployment
This is a starter project, not a production-audited service. Use HTTPS, a strong random session secret, secure hosting, backups, database/file permissions, email verification, password reset, CSRF protection appropriate to your deployment, monitoring, and security review. Set `NODE_ENV=production` behind HTTPS. Do not commit `.env` or the `data/` folder. Use a managed database/session store if deploying multiple server instances.

## Android
This website is responsive and can be packaged as an Android app later (for example, with a trusted WebView/Capacitor wrapper). For public distribution, complete the deployment and security review first.
