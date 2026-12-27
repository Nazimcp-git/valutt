# Secret Vault — Security-Hardened Private Cloud Archive

A disguised luxury shopping editorial website (**Atelier & Edit**) paired with a private, server-side authenticated cloud vault backed by **Node.js + Express**, **SQLite (`node:sqlite`)**, **Argon2id (`crypto.argon2`)**, and **ImageKit.io** private storage.

> **Zero Firebase.** No Firebase SDK, Auth, Firestore, Realtime Database, or frontend frameworks (Vanilla JavaScript, HTML5, CSS3 only).

---

## Architecture Highlights

- **Disguised Public Frontend (`public/index.html`)**: Luxury editorial shopping blog with zero visible login buttons and zero private vault markup or metadata.
  - Discreet trigger #1: Press `Ctrl + Shift + K` (or `Cmd + Shift + K` on macOS).
  - Discreet trigger #2: Click the subtle footer `©` symbol **5 times within 3 seconds**.
- **Protected Vault Shell (`server/views/vault.html`)**: Stored **outside** `public/` and served only after Express verifies the server-side session cookie. Private dashboard JS/CSS assets are also gated behind `/private-assets/*` session authentication.
- **Argon2id Master Passcode**: Native Node.js `crypto.argon2('argon2id', ...)` with OWASP defaults (64 MiB memory, 3 passes, 1 lane, 16-byte CSPRNG salt, 32-byte tag), PHC format storage, constant-time `crypto.timingSafeEqual` verification, and compromised/weak password rejection.
- **Server-Side Sessions**: 256-bit CSPRNG session token stored **hashed (SHA-256)** in SQLite, `HttpOnly` + `SameSite=Strict` + `Secure` (production) cookies, `__Host-` prefix when HTTPS cookies are active, idle & absolute expirations, session regeneration on login, and full revocation on passcode change or logout.
- **ImageKit.io Private Storage**: Private API key remains strictly on the backend. Every upload uses `isPrivateFile=true` and randomized UUID storage keys. Previews and downloads proxy through authenticated backend routes using short-lived HMAC-SHA1 signed URLs.

---

## Prerequisites

- **Node.js >= 24.7.0** (provides built-in `crypto.argon2` and `node:sqlite`).
- An **ImageKit.io** account (for cloud file storage), or explicit `STORAGE_DRIVER=local-encrypted` for offline encrypted local testing.

---

## Setup Instructions

1. **Install dependencies**
   ```bash
   npm install
   ```

2. **Configure environment**
   Copy `.env.example` to `.env` and fill in your values (never commit `.env`):
   - `IMAGEKIT_PUBLIC_KEY`
   - `IMAGEKIT_PRIVATE_KEY` (server-side only)
   - `IMAGEKIT_URL_ENDPOINT`
   - For production: set `NODE_ENV=production`, `COOKIE_SECURE=true`, `FORCE_HTTPS=true`, `ALLOWED_ORIGINS=https://your-domain.com`, and `TRUST_PROXY=true` if behind a reverse proxy.

3. **Initialize the master passcode (server-side CLI)**
   ```bash
   npm run setup-passcode
   ```
   - Prompts with hidden input (never logged, never hardcoded).
   - Enforces minimum 12 characters, allows long passphrases & special characters, blocks common breached passwords and trivial sequences.

4. **Start the server**
   ```bash
   npm start
   ```
   Open `http://127.0.0.1:3000`.

5. **Run the automated 15-scenario security audit**
   ```bash
   npm run audit:security
   ```

---

## Owner-Controlled Passcode Recovery

There is **no hardcoded master password or universal backdoor**. If the master passcode is lost, the server owner must authenticate directly to the host machine and run:

```bash
npm run recover-passcode
```

This hashes the new passcode with Argon2id, updates the SQLite credentials record, clears temporary lockouts, **revokes all active sessions**, and logs `AUTH_OWNER_RECOVERY_RESET`.

---

## Project Structure

```text
secret-vault/
├── public/
│   ├── index.html                  # Disguised shopping blog ONLY
│   ├── css/
│   │   ├── public.css
│   │   ├── dashboard.css           # Served ONLY via auth-gated /private-assets/
│   │   ├── components.css
│   │   └── responsive.css
│   └── js/
│       ├── app.js
│       ├── auth-ui.js
│       ├── dashboard.js            # Served ONLY via auth-gated /private-assets/
│       ├── file-manager.js         # Served ONLY via auth-gated /private-assets/
│       ├── notes.js                # Served ONLY via auth-gated /private-assets/
│       ├── storage.js              # Served ONLY via auth-gated /private-assets/
│       └── ui.js
├── server/
│   ├── server.js
│   ├── config/environment.js
│   ├── database/
│   │   ├── database.js
│   │   └── schema.sql
│   ├── middleware/
│   │   ├── authentication.js
│   │   ├── rate-limiter.js
│   │   ├── csrf.js
│   │   └── validation.js
│   ├── routes/
│   │   ├── auth.js
│   │   ├── pages.js
│   │   ├── files.js
│   │   ├── notes.js
│   │   ├── folders.js
│   │   └── storage.js
│   ├── services/
│   │   ├── imagekit.js
│   │   ├── sessions.js
│   │   └── security.js
│   ├── views/vault.html            # Private dashboard HTML (outside public/)
│   └── scripts/
│       ├── setup-passcode.js
│       └── security-audit.js
├── .env.example
├── .gitignore
├── package.json
└── README.md
```

---

## Security Checklist (15 Audit Scenarios)

All 15 items below passed in `npm run audit:security` (15/15 passing) against an isolated ephemeral SQLite + AES-256-GCM test instance. Re-run `npm run audit:security` after any code change, and also verify live ImageKit upload/preview/download/delete with real credentials in staging before production launch:

- [x] **01.** Unauthenticated access to `/vault`, `/dashboard`, `/files`, `/documents`, `/images`, `/videos`, `/notes`, `/favorites`, `/recent`, `/trash`, `/settings`, `/storage`, `/folders` denied & redirected (`302` to `/`). Private assets blocked (`401` / `403`).
- [x] **02.** Unauthenticated requests to private APIs return `401`.
- [x] **03.** Unauthenticated file preview/download attempts return `401`.
- [x] **04.** Unauthenticated file upload attempts return `401`.
- [x] **05.** Unauthenticated file delete attempts return `401`.
- [x] **06.** Cross-user IDOR attempts return `404` (ownership enforced on every query).
- [x] **07.** Brute-force login protection enforces progressive delays, generic error messages, and temporary (never permanent) `429` lockouts with `Retry-After`.
- [x] **08.** SQL injection payloads neutralized by parameterized queries.
- [x] **09.** XSS neutralized via safe `textContent`/`.value` rendering, extension/magic-byte allowlisting, double-extension blocking, `nosniff`, and sandboxed preview CSP.
- [x] **10.** CSRF blocked via session-bound Synchronizer Token (`X-CSRF-Token`) + `Origin`/`Referer` verification.
- [x] **11.** Session fixation prevented via regeneration on login and `HttpOnly; SameSite=Strict` cookies.
- [x] **12.** Direct private storage access & path traversal blocked; ImageKit files marked `isPrivateFile=true` (local dev driver encrypts blobs with AES-256-GCM).
- [x] **13.** 10 GB server-side storage quota enforced transactionally (`413` on overflow).
- [x] **14.** Logout revokes the server session; post-logout access fails.
- [x] **15.** Expired sessions rejected; passcode changes revoke all active sessions; secrets/notes never appear in security logs.

---

## Production Deployment Checklist

- Serve behind HTTPS with a valid TLS certificate and set `NODE_ENV=production`, `COOKIE_SECURE=true`, `FORCE_HTTPS=true`.
- Use persistent, backed-up disk storage for `data/vault.sqlite`.
- Verify your ImageKit account has private files enabled and test live upload/preview/download/delete flows with real ImageKit credentials before launch.
- Restrict OS file permissions on `.env` and `data/` so only the service user can read them.
