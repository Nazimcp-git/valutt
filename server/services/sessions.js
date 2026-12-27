'use strict';

const crypto = require('node:crypto');
const { config } = require('../config/environment');
const { sha256Hex, getClientIp, getUserAgent } = require('./security');

function generateSecureToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

function getCookieOptions(maxAgeMs = null) {
  const opts = {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: 'strict',
    path: '/',
  };
  if (maxAgeMs !== null) {
    opts.maxAge = maxAgeMs;
  }
  return opts;
}

function setSessionCookie(res, token) {
  res.cookie(config.cookieName, token, getCookieOptions(config.sessionAbsoluteMs));
}

function clearSessionCookie(res) {
  res.clearCookie(config.cookieName, getCookieOptions());
}

function createSession(db, userId, req, existingTokenToRevoke = null) {
  // Always revoke any pre-existing session ID on authentication to prevent session fixation
  if (existingTokenToRevoke) {
    revokeSessionByToken(db, existingTokenToRevoke);
  }

  const now = Date.now();
  const token = generateSecureToken(32);
  const idHash = sha256Hex(token);
  const csrfToken = generateSecureToken(32);
  const idleExpiresAt = now + config.sessionIdleMs;
  const absoluteExpiresAt = now + config.sessionAbsoluteMs;

  db.prepare(`
    INSERT INTO sessions
      (id_hash, user_id, csrf_token, ip_address, user_agent, created_at, last_seen_at, idle_expires_at, absolute_expires_at, revoked_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
  `).run(
    idHash,
    userId,
    csrfToken,
    getClientIp(req),
    getUserAgent(req),
    now,
    now,
    idleExpiresAt,
    absoluteExpiresAt
  );

  return {
    token,
    idHash,
    csrfToken,
    idleExpiresAt,
    absoluteExpiresAt,
  };
}

function validateSessionToken(db, token, { touch = true } = {}) {
  if (typeof token !== 'string' || token.length < 32 || token.length > 200) {
    return { valid: false, reason: 'missing_or_malformed' };
  }

  const idHash = sha256Hex(token);
  const row = db.prepare(`
    SELECT
      s.id_hash,
      s.user_id,
      s.csrf_token,
      s.created_at,
      s.last_seen_at,
      s.idle_expires_at,
      s.absolute_expires_at,
      s.revoked_at,
      u.username
    FROM sessions s
    INNER JOIN users u ON u.id = s.user_id
    WHERE s.id_hash = ?
  `).get(idHash);

  if (!row) {
    return { valid: false, reason: 'not_found' };
  }
  if (row.revoked_at !== null) {
    return { valid: false, reason: 'revoked' };
  }

  const now = Date.now();
  if (now >= row.absolute_expires_at) {
    revokeSessionByHash(db, idHash);
    return { valid: false, reason: 'absolute_expired' };
  }
  if (now >= row.idle_expires_at) {
    revokeSessionByHash(db, idHash);
    return { valid: false, reason: 'idle_expired' };
  }

  let newIdleExpiresAt = row.idle_expires_at;
  if (touch) {
    newIdleExpiresAt = Math.min(now + config.sessionIdleMs, row.absolute_expires_at);
    db.prepare(`
      UPDATE sessions
      SET last_seen_at = ?, idle_expires_at = ?
      WHERE id_hash = ?
    `).run(now, newIdleExpiresAt, idHash);
  }

  return {
    valid: true,
    session: {
      idHash: row.id_hash,
      userId: row.user_id,
      username: row.username,
      csrfToken: row.csrf_token,
      createdAt: row.created_at,
      idleExpiresAt: newIdleExpiresAt,
      absoluteExpiresAt: row.absolute_expires_at,
    },
  };
}

function revokeSessionByHash(db, idHash) {
  if (!idHash) return;
  db.prepare(`
    UPDATE sessions
    SET revoked_at = ?
    WHERE id_hash = ? AND revoked_at IS NULL
  `).run(Date.now(), idHash);
}

function revokeSessionByToken(db, token) {
  if (typeof token !== 'string' || !token) return;
  revokeSessionByHash(db, sha256Hex(token));
}

function revokeAllUserSessions(db, userId) {
  db.prepare(`
    UPDATE sessions
    SET revoked_at = ?
    WHERE user_id = ? AND revoked_at IS NULL
  `).run(Date.now(), userId);
}

function cleanupExpiredSessions(db) {
  const now = Date.now();
  const result = db.prepare(`
    DELETE FROM sessions
    WHERE revoked_at IS NOT NULL
       OR idle_expires_at <= ?
       OR absolute_expires_at <= ?
  `).run(now, now);
  return result.changes || 0;
}

module.exports = {
  generateSecureToken,
  getCookieOptions,
  setSessionCookie,
  clearSessionCookie,
  createSession,
  validateSessionToken,
  revokeSessionByHash,
  revokeSessionByToken,
  revokeAllUserSessions,
  cleanupExpiredSessions,
};
