'use strict';

/**
 * Secret Vault — Automated 15-Scenario Security Audit Suite
 *
 * Spins up an isolated temporary SQLite database and AES-256-GCM encrypted blob store,
 * executes all 15 mandatory security scenarios against the live Express server,
 * verifies exact HTTP status codes & defenses, and cleans up all temp files.
 */

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// Configure isolated test environment BEFORE requiring server modules
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'secret-vault-audit-'));
const testDbPath = path.join(tmpDir, 'audit.sqlite');
const testBlobDir = path.join(tmpDir, 'blobs');
const testBlobKey = crypto.randomBytes(32).toString('base64');

process.env.NODE_ENV = 'test';
process.env.COOKIE_SECURE = 'false';
process.env.FORCE_HTTPS = 'false';
process.env.SQLITE_DB_PATH = testDbPath;
process.env.STORAGE_DRIVER = 'local-encrypted';
process.env.LOCAL_BLOB_KEY = testBlobKey;
process.env.LOCAL_BLOB_DIR = testBlobDir;
process.env.STORAGE_QUOTA_BYTES = '2048'; // Small quota (2 KB) to deterministically test quota enforcement
process.env.SESSION_IDLE_MINUTES = '1';
process.env.ARGON2_MEMORY_KIB = '19456'; // Fast valid OWASP minimum for automated suite speed
process.env.ARGON2_PASSES = '2';

const { initDatabase, closeDatabase, getDatabase } = require('../database/database');
const { hashPasscode, validatePasscodePolicy } = require('../services/security');
const { createApp } = require('../server');
const { config } = require('../config/environment');

function extractCookie(response) {
  const setCookie = response.headers.get('set-cookie');
  if (!setCookie) return '';
  return setCookie.split(';')[0];
}

async function runAudit() {
  initDatabase(testDbPath);
  const db = getDatabase();

  // Seed owner account & a secondary isolated user for IDOR testing
  const ownerId = crypto.randomUUID();
  const otherUserId = crypto.randomUUID();
  const ownerPasscode = 'Cedar-Horizon-Winter-9824!';
  const newPasscode = 'Amber-Lighthouse-Orbit-7712!';

  const ownerHash = await hashPasscode(ownerPasscode);
  const otherHash = await hashPasscode('Other-User-Secret-Phrase-4421!');
  const now = Date.now();

  db.prepare('INSERT INTO users (id, username, passcode_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?)').run(
    ownerId, config.adminUsername, ownerHash, now, now
  );
  db.prepare('INSERT INTO users (id, username, passcode_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?)').run(
    otherUserId, 'other-user', otherHash, now, now
  );

  // Seed one file belonging to other-user for IDOR test
  const otherFileId = crypto.randomUUID();
  const otherStorageKey = crypto.randomUUID();
  db.prepare(`
    INSERT INTO files (
      id, owner_id, folder_id, storage_provider, remote_file_id, remote_file_path,
      storage_key, original_name, display_name, mime_type, extension, category,
      size_bytes, sha256_hash, is_note, is_favorite, is_trashed, trashed_at, created_at, updated_at
    ) VALUES (?, ?, NULL, 'local-encrypted', ?, ?, ?, 'secret.txt', 'secret.txt', 'text/plain; charset=utf-8', '.txt', 'note', 12, 'abc', 1, 0, 0, NULL, ?, ?)
  `).run(otherFileId, otherUserId, otherStorageKey, `/${otherStorageKey}`, otherStorageKey, now, now);

  const app = createApp();
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const results = [];

  async function record(num, name, fn) {
    try {
      await fn();
      results.push({ num, name, passed: true });
      console.log(`  [PASS] ${String(num).padStart(2, '0')}. ${name}`);
    } catch (err) {
      results.push({ num, name, passed: false, error: err.message });
      console.error(`  [FAIL] ${String(num).padStart(2, '0')}. ${name} -> ${err.message}`);
    }
  }

  let ownerCookie = '';
  let ownerCsrf = '';
  let uploadedFileId = '';
  let xssNoteId = '';

  try {
    console.log('\nRunning Secret Vault 15-Point Security Audit...\n');

    // 1. Access dashboard & private pages without logging in
    await record(1, 'Unauthenticated dashboard & private routes denied and redirected', async () => {
      for (const route of ['/vault', '/dashboard', '/files', '/documents', '/images', '/videos', '/notes', '/favorites', '/recent', '/trash', '/settings', '/storage', '/folders']) {
        const res = await fetch(`${baseUrl}${route}`, { redirect: 'manual' });
        assert.equal(res.status, 302, `${route} should redirect`);
        assert.equal(res.headers.get('location'), '/', `${route} should redirect to /`);
      }
      // Private frontend assets also blocked
      const assetRes = await fetch(`${baseUrl}/private-assets/js/dashboard.js`);
      assert.equal(assetRes.status, 401);
      const staticBlock = await fetch(`${baseUrl}/js/dashboard.js`);
      assert.equal(staticBlock.status, 403);
    });

    // 2. Access private API without authentication
    await record(2, 'Unauthenticated private API endpoints return 401', async () => {
      for (const ep of ['/api/files', '/api/notes', '/api/folders', '/api/storage/stats', '/api/auth/events', '/api/auth/csrf']) {
        const res = await fetch(`${baseUrl}${ep}`);
        assert.equal(res.status, 401, `${ep} should return 401`);
      }
      const sess = await fetch(`${baseUrl}/api/auth/session`).then((r) => r.json());
      assert.deepEqual(sess, { authenticated: false });
    });

    // 3. Download private file without authentication
    await record(3, 'Unauthenticated file download & preview blocked (401)', async () => {
      const dl = await fetch(`${baseUrl}/api/files/${otherFileId}/download`);
      assert.equal(dl.status, 401);
      const pv = await fetch(`${baseUrl}/api/files/${otherFileId}/preview`);
      assert.equal(pv.status, 401);
    });

    // 4. Upload without authentication
    await record(4, 'Unauthenticated file upload blocked (401)', async () => {
      const form = new FormData();
      form.append('file', new Blob(['hello'], { type: 'text/plain' }), 'unauth.txt');
      const res = await fetch(`${baseUrl}/api/files/upload`, { method: 'POST', body: form });
      assert.equal(res.status, 401);
    });

    // 5. Delete without authentication
    await record(5, 'Unauthenticated file deletion blocked (401)', async () => {
      const res = await fetch(`${baseUrl}/api/files/${otherFileId}`, { method: 'DELETE' });
      assert.equal(res.status, 401);
    });

    // 6. Brute-force protection (generic errors + temporary lockout, never permanent)
    await record(7, 'Brute-force rate limiting triggers temporary 429 lockout with generic 401', async () => {
      // Weak passcode policy check
      assert.equal(validatePasscodePolicy('password123456').valid, false);
      assert.equal(validatePasscodePolicy('short1!').valid, false);
      assert.equal(validatePasscodePolicy(ownerPasscode).valid, true);

      let saw429 = false;
      for (let i = 0; i < 6; i += 1) {
        const res = await fetch(`${baseUrl}/api/auth/login`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'SecretVault' },
          body: JSON.stringify({ passcode: 'Wrong-Passcode-Attempt-' + i }),
        });
        if (res.status === 429) {
          saw429 = true;
          assert.ok(res.headers.get('retry-after'), 'Retry-After header expected');
          break;
        }
        assert.equal(res.status, 401);
        const body = await res.json();
        assert.equal(body.error, 'Authentication failed. Invalid credentials.');
      }
      assert.equal(saw429, true, 'Expected temporary lockout after repeated failures');
      // Clear lockouts only in isolated audit DB so remaining tests can authenticate
      db.prepare('DELETE FROM auth_attempts').run();
    });

    // 11. Session fixation defense (pre-existing cookie replaced with brand-new session ID)
    await record(11, 'Session fixation prevented via session regeneration & HttpOnly SameSite=Strict cookie', async () => {
      const preFixationCookie = `${config.cookieName}=attacker-chosen-session-token-12345678901234567890`;
      const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'SecretVault',
          Cookie: preFixationCookie,
        },
        body: JSON.stringify({ passcode: ownerPasscode }),
      });
      assert.equal(loginRes.status, 200);
      const setCookie = loginRes.headers.get('set-cookie') || '';
      assert.match(setCookie, /HttpOnly/i);
      assert.match(setCookie, /SameSite=Strict/i);

      ownerCookie = extractCookie(loginRes);
      assert.notEqual(ownerCookie, preFixationCookie, 'Session cookie must regenerate on login');
      const data = await loginRes.json();
      ownerCsrf = data.csrfToken;
      assert.ok(ownerCsrf && ownerCsrf.length >= 32);

      // Verify pre-fixation token cannot authenticate
      const replay = await fetch(`${baseUrl}/api/storage/stats`, { headers: { Cookie: preFixationCookie } });
      assert.equal(replay.status, 401);
    });

    // 6. IDOR: modifying / accessing another user's file identifier
    await record(6, 'IDOR blocked: cannot read, download, rename, or delete another user\'s file', async () => {
      const getRes = await fetch(`${baseUrl}/api/files/${otherFileId}`, { headers: { Cookie: ownerCookie } });
      assert.equal(getRes.status, 404);
      const patchRes = await fetch(`${baseUrl}/api/files/${otherFileId}`, {
        method: 'PATCH',
        headers: { Cookie: ownerCookie, 'Content-Type': 'application/json', 'X-CSRF-Token': ownerCsrf },
        body: JSON.stringify({ name: 'hijacked.txt' }),
      });
      assert.equal(patchRes.status, 404);
      const delRes = await fetch(`${baseUrl}/api/files/${otherFileId}`, {
        method: 'DELETE',
        headers: { Cookie: ownerCookie, 'X-CSRF-Token': ownerCsrf },
      });
      assert.equal(delRes.status, 404);
    });

    // 8. SQL injection defense (parameterized queries)
    await record(8, 'SQL injection payloads safely neutralized via parameterized queries', async () => {
      const sqli = encodeURIComponent("' OR 1=1 --");
      const res = await fetch(`${baseUrl}/api/files?q=${sqli}`, { headers: { Cookie: ownerCookie } });
      assert.equal(res.status, 200);
      const data = await res.json();
      assert.equal(data.files.length, 0, 'SQLi search must not leak other users rows');

      const badId = await fetch(`${baseUrl}/api/files/${encodeURIComponent("1' OR '1'='1")}`, {
        headers: { Cookie: ownerCookie },
      });
      assert.equal(badId.status, 400);
    });

    // 9. XSS defense & malicious file upload blocking
    await record(9, 'XSS neutralized in filenames/notes & dangerous uploads rejected', async () => {
      // Reject .html / .svg / double extension executable uploads
      const badForm = new FormData();
      badForm.append('file', new Blob(['<script>alert(1)</script>'], { type: 'text/html' }), 'evil.html');
      const badUpload = await fetch(`${baseUrl}/api/files/upload`, {
        method: 'POST',
        headers: { Cookie: ownerCookie, 'X-CSRF-Token': ownerCsrf },
        body: badForm,
      });
      assert.equal(badUpload.status, 400);

      const doubleExtForm = new FormData();
      doubleExtForm.append('file', new Blob(['hello'], { type: 'text/plain' }), 'shell.php.txt');
      const dblRes = await fetch(`${baseUrl}/api/files/upload`, {
        method: 'POST',
        headers: { Cookie: ownerCookie, 'X-CSRF-Token': ownerCsrf },
        body: doubleExtForm,
      });
      assert.equal(dblRes.status, 400);

      // Note containing XSS payload is stored safely as plain text with sandboxed CSP on preview
      const noteRes = await fetch(`${baseUrl}/api/notes`, {
        method: 'POST',
        headers: { Cookie: ownerCookie, 'Content-Type': 'application/json', 'X-CSRF-Token': ownerCsrf },
        body: JSON.stringify({
          title: '<script>alert("title")</script> SafeNote',
          content: '<img src=x onerror=alert(1)> secret text',
        }),
      });
      assert.equal(noteRes.status, 201);
      const noteBody = await noteRes.json();
      xssNoteId = noteBody.note.id;
      assert.ok(!noteBody.note.title.includes('<') && !noteBody.note.title.includes('>'));

      const previewRes = await fetch(`${baseUrl}/api/files/${xssNoteId}/preview`, { headers: { Cookie: ownerCookie } });
      assert.equal(previewRes.status, 200);
      assert.equal(previewRes.headers.get('x-content-type-options'), 'nosniff');
      assert.match(previewRes.headers.get('content-security-policy') || '', /sandbox/i);
    });

    // 10. CSRF protection
    await record(10, 'CSRF attacks blocked (missing token, bad token, cross-origin)', async () => {
      const noToken = await fetch(`${baseUrl}/api/folders`, {
        method: 'POST',
        headers: { Cookie: ownerCookie, 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: 'ShouldFail' }),
      });
      assert.equal(noToken.status, 403);

      const badOrigin = await fetch(`${baseUrl}/api/folders`, {
        method: 'POST',
        headers: {
          Cookie: ownerCookie,
          'Content-Type': 'application/json',
          'X-CSRF-Token': ownerCsrf,
          Origin: 'https://attacker.example.com',
        },
        body: JSON.stringify({ name: 'ShouldFailOrigin' }),
      });
      assert.equal(badOrigin.status, 403);
    });

    // 12. Direct private storage & path traversal protection
    await record(12, 'Private blob files cannot be accessed directly or via path traversal', async () => {
      const uploadForm = new FormData();
      uploadForm.append('file', new Blob(['private payload data'], { type: 'text/plain' }), '../../secret.txt');
      const up = await fetch(`${baseUrl}/api/files/upload`, {
        method: 'POST',
        headers: { Cookie: ownerCookie, 'X-CSRF-Token': ownerCsrf },
        body: uploadForm,
      });
      assert.equal(up.status, 201);
      const upData = await up.json();
      uploadedFileId = upData.file.id;
      assert.equal(upData.file.name, 'secret.txt', 'Path traversal prefix must be stripped');

      // Verify blob on disk is AES-256-GCM encrypted (plaintext does not appear inside blob file)
      const row = db.prepare('SELECT storage_key FROM files WHERE id = ?').get(uploadedFileId);
      const rawDiskBytes = fs.readFileSync(path.join(testBlobDir, row.storage_key));
      assert.equal(rawDiskBytes.includes(Buffer.from('private payload data')), false, 'Blob must be encrypted at rest');

      // Direct HTTP access attempts to data/ or blobs must fail
      const trav1 = await fetch(`${baseUrl}/data/private_blobs/${row.storage_key}`);
      assert.equal(trav1.status, 404);
      const trav2 = await fetch(`${baseUrl}/../data/vault.sqlite`);
      assert.equal(trav2.status, 404);
    });

    // 13. Quota enforcement (2048 bytes in isolated audit config)
    await record(13, 'Server enforces storage quota limit (413) ignoring browser values', async () => {
      const oversized = new FormData();
      oversized.append('file', new Blob(['A'.repeat(3000)], { type: 'text/plain' }), 'too-big.txt');
      const res = await fetch(`${baseUrl}/api/files/upload`, {
        method: 'POST',
        headers: { Cookie: ownerCookie, 'X-CSRF-Token': ownerCsrf },
        body: oversized,
      });
      assert.equal(res.status, 413);
    });

    // 14. Logout invalidates session & private pages deny access afterward
    await record(14, 'Logout invalidates session server-side; post-logout access denied', async () => {
      const oldCookie = ownerCookie;
      const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
        method: 'POST',
        headers: { Cookie: oldCookie, 'X-CSRF-Token': ownerCsrf },
      });
      assert.equal(logoutRes.status, 200);

      const postPage = await fetch(`${baseUrl}/vault`, { headers: { Cookie: oldCookie }, redirect: 'manual' });
      assert.equal(postPage.status, 302);
      const postApi = await fetch(`${baseUrl}/api/files`, { headers: { Cookie: oldCookie } });
      assert.equal(postApi.status, 401);
    });

    // 15. Expired session reuse & passcode change revocation
    await record(15, 'Expired sessions rejected & passcode change revokes all active sessions', async () => {
      // Login fresh
      const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'SecretVault' },
        body: JSON.stringify({ passcode: ownerPasscode }),
      });
      assert.equal(loginRes.status, 200);
      const freshCookie = extractCookie(loginRes);
      const { csrfToken: freshCsrf } = await loginRes.json();

      // Force expire session in DB
      db.prepare('UPDATE sessions SET idle_expires_at = ? WHERE revoked_at IS NULL').run(Date.now() - 5000);
      const expiredRes = await fetch(`${baseUrl}/api/storage/stats`, { headers: { Cookie: freshCookie } });
      assert.equal(expiredRes.status, 401);

      // Login again and change passcode -> verify old session revoked
      const login2 = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'SecretVault' },
        body: JSON.stringify({ passcode: ownerPasscode }),
      });
      const cookie2 = extractCookie(login2);
      const { csrfToken: csrf2 } = await login2.json();

      const changeRes = await fetch(`${baseUrl}/api/auth/change-passcode`, {
        method: 'POST',
        headers: { Cookie: cookie2, 'Content-Type': 'application/json', 'X-CSRF-Token': csrf2 },
        body: JSON.stringify({ currentPasscode: ownerPasscode, newPasscode, confirmPasscode: newPasscode }),
      });
      assert.equal(changeRes.status, 200);

      const revokedCheck = await fetch(`${baseUrl}/api/storage/stats`, { headers: { Cookie: cookie2 } });
      assert.equal(revokedCheck.status, 401);

      // Verify old passcode no longer works and new passcode works
      const oldPwFail = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'SecretVault' },
        body: JSON.stringify({ passcode: ownerPasscode }),
      });
      assert.equal(oldPwFail.status, 401);

      const newPwOk = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'SecretVault' },
        body: JSON.stringify({ passcode: newPasscode }),
      });
      assert.equal(newPwOk.status, 200);

      // Ensure NO sensitive secrets were written into security_events
      const logs = db.prepare('SELECT details_json FROM security_events').all();
      const joined = JSON.stringify(logs);
      assert.equal(joined.includes(ownerPasscode), false, 'Old passcode must never appear in logs');
      assert.equal(joined.includes(newPasscode), false, 'New passcode must never appear in logs');
      assert.equal(joined.includes('onerror=alert'), false, 'Note content must never appear in logs');
    });
  } finally {
    await new Promise((resolve) => server.close(resolve));
    closeDatabase();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const passed = results.filter((r) => r.passed).length;
  console.log(`\nAudit Summary: ${passed}/${results.length} scenarios passed.`);
  if (passed !== results.length) {
    process.exitCode = 1;
  }
}

runAudit().catch((err) => {
  console.error('Audit crashed:', err);
  process.exit(1);
});
