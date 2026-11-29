# Floral Blossom — HTML, CSS, JavaScript & Node.js/SQLite Boutique Website

## Run Locally
```bash
cd floral-blossom
npm start
```
- **Storefront (HTTP):** http://localhost:3000
- **Storefront (HTTPS with X.509 Cert):** https://localhost:3443
- **Customer Login / Sign Up:** `/login` and `/signup`
- **Security & Viva Reference Page:** `/security`
- **Isolated Admin Portal (Hidden from User Site):** `/admin/login`, `/admin/signup` (Invite Code: `FB-UOS-ADMIN-2026`), `/admin/dashboard`

## Seeded Accounts
- **Admin:** `admin@floralblossom.pk` / `Admin@Floral2026!`
- **Customer:** `ayesha@floralblossom.pk` / `Ayesha@Flower26!`

## Notebook Requirements Implemented
1. **HTML, CSS & Vanilla JS Frontend** (`public/`) + **Node.js & SQLite Backend** (`src/`) — zero Python.
2. **Encryption & Transit Security** (`src/security.js`, `public/js/crypto-client.js`):
   - Client-to-server username & password encrypted in browser via **Hybrid RSA-2048 OAEP + AES-256-GCM** before sending.
   - Database fields stored encrypted at rest with **AES-256-GCM**; Admin Dashboard includes an authenticated **Decrypt Record** vault (`POST /api/admin/users/:id/decrypt`) logged to `security_audit_logs`.
3. **Hashing, Digital Signatures & X.509 Certificate** (`src/certs.js`, `src/security.js`):
   - **PBKDF2-HMAC-SHA512** (100,000 iterations, 16-byte random salt) for password verification.
   - **HMAC-SHA256** `password_fingerprint` with SQL `UNIQUE` constraint so **two users cannot share the same password**.
   - **RSA-SHA256** digital signatures on order receipts (`/orders`) & verification (`/api/orders/verify`).
   - **X.509 v3 Certificate** (`certs/server.crt`, `certs/server.key`) for HTTPS.
4. **SQL Injection & Buffer Overflow Protection**:
   - 100% parameterized SQLite prepared statements + SQLi pattern probe detection & logging.
   - `MAX_BODY_BYTES = 65536` (64 KB) payload limit (`413`) + strict field length limits.
5. **Real-Time Validation, Regex & Limit Code** (`public/js/validation.js`, `src/config.js`):
   - Instant keystroke errors: Username allows alphabets only (digits like `123` trigger immediate error); Phone rejects alphabets; Email enforces regex + 50-char limit; Password enforces complexity & uniqueness.
6. **Session / Cookie & Topic-Based Auto-Logout**:
   - Signed `HttpOnly; SameSite=Lax` cookies (`fb_session` and isolated `fb_admin_session`).
   - Idle timers: Browsing (10 min), Checkout (5 min), Admin Dashboard (3 min).
7. **Filters**: Category pills, Search keyword, Occasion dropdown, Max Price slider, Sort order (`public/js/storefront.js`, `/api/products`).
8. **Admin Isolation & Separate Category/Product CRUD**:
   - Zero admin links on public website/user auth pages; separate Categories CRUD and Products CRUD in `/admin/dashboard`.
9. **Non-Functional Accessibility**:
   - Light/Dark mode, Page Up/Page Down floating buttons, per-page `A- / A+` font scaling (scoped only to current page, not `Ctrl+`), browser tab favicon + clickable Home logo on every page, complete footer.
10. **Live Map (UOS Default)** & **Groq AI FAQ Assistant** (1000-token cap + zero-crash offline FAQ fallback).
