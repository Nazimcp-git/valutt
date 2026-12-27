'use strict';

const express = require('express');
const { config } = require('../config/environment');
const { getDatabase } = require('../database/database');
const {
  verifyPasscode,
  hashPasscode,
  validatePasscodePolicy,
  logSecurityEvent,
} = require('../services/security');
const {
  createSession,
  setSessionCookie,
  clearSessionCookie,
  revokeSessionByToken,
  revokeAllUserSessions,
} = require('../services/sessions');
const {
  attachValidatedSession,
  requireApiAuth,
  getSessionTokenFromRequest,
  setNoStoreHeaders,
} = require('../middleware/authentication');
const {
  loginRateLimitMiddleware,
  recordAuthFailure,
  clearAuthFailures,
} = require('../middleware/rate-limiter');
const { verifyCsrf, verifyLoginOrigin } = require('../middleware/csrf');
const { requireJsonBody } = require('../middleware/validation');

const router = express.Router();

const GENERIC_AUTH_FAILURE = 'Authentication failed. Invalid credentials.';

// Dummy Argon2id hash generated lazily only to keep failure timing consistent when no user row exists
let dummyHashPromise = null;
function getDummyHash() {
  if (!dummyHashPromise) {
    dummyHashPromise = hashPasscode('Dummy-Timing-Equalizer-Value-99!').catch(() => '');
  }
  return dummyHashPromise;
}

// Public session status probe — NEVER returns sensitive data or private metadata
router.get('/session', (req, res) => {
  setNoStoreHeaders(res);
  const result = attachValidatedSession(req, { touch: false });
  if (!result.valid) {
    return res.json({ authenticated: false });
  }
  return res.json({
    authenticated: true,
    user: { username: req.user.username },
    csrfToken: req.session.csrfToken,
    session: {
      idleExpiresAt: req.session.idleExpiresAt,
      absoluteExpiresAt: req.session.absoluteExpiresAt,
    },
  });
});

// Login endpoint
router.post(
  '/login',
  verifyLoginOrigin,
  requireJsonBody,
  loginRateLimitMiddleware((req) => config.adminUsername),
  async (req, res) => {
    setNoStoreHeaders(res);
    const db = getDatabase();
    const passcode = typeof req.body.passcode === 'string' ? req.body.passcode : '';

    if (!passcode || passcode.length > 1024) {
      recordAuthFailure(db, req, config.adminUsername);
      logSecurityEvent(db, {
        eventType: 'AUTH_LOGIN_FAILED',
        severity: 'warn',
        req,
        details: { reason: 'empty_or_oversized_input' },
      });
      return res.status(401).json({ error: GENERIC_AUTH_FAILURE });
    }

    const user = db.prepare(`
      SELECT id, username, passcode_hash
      FROM users
      WHERE username = ?
    `).get(config.adminUsername);

    if (!user) {
      // Constant-work dummy Argon2id check so timing does not reveal uninitialized state
      const dummy = await getDummyHash();
      if (dummy) await verifyPasscode(passcode, dummy);
      recordAuthFailure(db, req, config.adminUsername);
      logSecurityEvent(db, {
        eventType: 'AUTH_SETUP_MISSING',
        severity: 'critical',
        req,
        details: { message: 'Run npm run setup-passcode to initialize master passcode.' },
      });
      return res.status(401).json({ error: GENERIC_AUTH_FAILURE });
    }

    const valid = await verifyPasscode(passcode, user.passcode_hash);
    if (!valid) {
      recordAuthFailure(db, req, user.username);
      logSecurityEvent(db, {
        eventType: 'AUTH_LOGIN_FAILED',
        severity: 'warn',
        userId: user.id,
        req,
        details: { reason: 'invalid_passcode' },
      });
      return res.status(401).json({ error: GENERIC_AUTH_FAILURE });
    }

    // Success: reset failure counters, regenerate session (prevents session fixation)
    clearAuthFailures(db, req, user.username);
    const previousToken = getSessionTokenFromRequest(req) || null;
    const session = createSession(db, user.id, req, previousToken);

    db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(Date.now(), user.id);
    setSessionCookie(res, session.token);

    logSecurityEvent(db, {
      eventType: 'AUTH_LOGIN_SUCCESS',
      severity: 'info',
      userId: user.id,
      req,
    });

    return res.json({
      authenticated: true,
      redirectTo: '/vault',
      csrfToken: session.csrfToken,
      user: { username: user.username },
    });
  }
);

// Authenticated CSRF token retrieval
router.get('/csrf', requireApiAuth, (req, res) => {
  return res.json({ csrfToken: req.session.csrfToken });
});

// Logout endpoint — invalidates server session and clears cookie
router.post('/logout', requireApiAuth, verifyCsrf, (req, res) => {
  const db = getDatabase();
  const userId = req.user.id;
  if (req.sessionToken) {
    revokeSessionByToken(db, req.sessionToken);
  }
  clearSessionCookie(res);
  logSecurityEvent(db, {
    eventType: 'AUTH_LOGOUT',
    severity: 'info',
    userId,
    req,
  });
  return res.json({ loggedOut: true, redirectTo: '/' });
});

// Passcode change — requires current passcode, validates new policy, revokes ALL sessions
router.post(
  '/change-passcode',
  requireApiAuth,
  verifyCsrf,
  requireJsonBody,
  loginRateLimitMiddleware((req) => req.user.username),
  async (req, res) => {
    const db = getDatabase();
    const currentPasscode = typeof req.body.currentPasscode === 'string' ? req.body.currentPasscode : '';
    const newPasscode = typeof req.body.newPasscode === 'string' ? req.body.newPasscode : '';
    const confirmPasscode = typeof req.body.confirmPasscode === 'string' ? req.body.confirmPasscode : '';

    if (!currentPasscode || !newPasscode) {
      return res.status(400).json({ error: 'Current passcode and new passcode are required.' });
    }
    if (confirmPasscode && newPasscode !== confirmPasscode) {
      return res.status(400).json({ error: 'New passcode confirmation does not match.' });
    }

    const user = db.prepare('SELECT id, username, passcode_hash FROM users WHERE id = ?').get(req.user.id);
    if (!user) {
      return res.status(401).json({ error: 'Authentication required.' });
    }

    const currentOk = await verifyPasscode(currentPasscode, user.passcode_hash);
    if (!currentOk) {
      recordAuthFailure(db, req, user.username);
      logSecurityEvent(db, {
        eventType: 'AUTH_PASSCODE_CHANGE_FAILED',
        severity: 'warn',
        userId: user.id,
        req,
        details: { reason: 'current_passcode_invalid' },
      });
      return res.status(401).json({ error: GENERIC_AUTH_FAILURE });
    }

    const policy = validatePasscodePolicy(newPasscode);
    if (!policy.valid) {
      return res.status(400).json({ error: policy.error });
    }

    if (currentPasscode === newPasscode) {
      return res.status(400).json({ error: 'New passcode must differ from the current passcode.' });
    }

    const newHash = await hashPasscode(newPasscode);
    db.prepare(`
      UPDATE users
      SET passcode_hash = ?, updated_at = ?
      WHERE id = ?
    `).run(newHash, Date.now(), user.id);

    // Revoke every active session so all devices must re-authenticate
    revokeAllUserSessions(db, user.id);
    clearAuthFailures(db, req, user.username);
    clearSessionCookie(res);

    logSecurityEvent(db, {
      eventType: 'AUTH_PASSCODE_CHANGED',
      severity: 'info',
      userId: user.id,
      req,
      details: { sessionsRevoked: true },
    });

    return res.json({
      changed: true,
      message: 'Master passcode updated. Please sign in again.',
      redirectTo: '/',
    });
  }
);

// Security event audit log (authenticated owner only)
router.get('/events', requireApiAuth, (req, res) => {
  const db = getDatabase();
  const rawLimit = Number.parseInt(String(req.query.limit ?? '40'), 10);
  const limit = Number.isFinite(rawLimit) ? Math.min(100, Math.max(1, rawLimit)) : 40;

  const events = db.prepare(`
    SELECT id, event_type, severity, ip_address, path, method, details_json, created_at
    FROM security_events
    WHERE user_id = ? OR user_id IS NULL
    ORDER BY id DESC
    LIMIT ?
  `).all(req.user.id, limit);

  return res.json({
    events: events.map((ev) => ({
      id: ev.id,
      eventType: ev.event_type,
      severity: ev.severity,
      ipAddress: ev.ip_address,
      path: ev.path,
      method: ev.method,
      details: ev.details_json ? JSON.parse(ev.details_json) : null,
      createdAt: ev.created_at,
    })),
  });
});

module.exports = router;
