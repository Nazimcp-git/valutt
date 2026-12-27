'use strict';

const { config } = require('../config/environment');
const { getDatabase } = require('../database/database');
const { timingSafeStringEqual, logSecurityEvent } = require('../services/security');

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function isOriginAllowed(req) {
  const origin = req.get('origin');
  const referer = req.get('referer');

  // Direct API clients without Origin/Referer (e.g., curl/server tests) rely on Synchronizer Token.
  if (!origin && !referer) return true;

  const allowedSet = new Set(config.allowedOrigins.map((o) => o.toLowerCase()));
  const host = req.get('host');
  if (host) {
    allowedSet.add(`${req.protocol}://${host}`.toLowerCase());
  }

  if (origin) {
    return allowedSet.has(origin.trim().replace(/\/+$/, '').toLowerCase());
  }

  try {
    const parsed = new URL(referer);
    return allowedSet.has(parsed.origin.toLowerCase());
  } catch (_) {
    return false;
  }
}

/**
 * CSRF protection for authenticated state-changing requests.
 * Requires matching Origin/Referer (if sent) AND valid X-CSRF-Token bound to the server session.
 */
function verifyCsrf(req, res, next) {
  if (SAFE_METHODS.has(req.method)) return next();

  const db = getDatabase();
  if (!isOriginAllowed(req)) {
    logSecurityEvent(db, {
      eventType: 'CSRF_ORIGIN_REJECTED',
      severity: 'warn',
      userId: req.user?.id || null,
      req,
    });
    return res.status(403).json({ error: 'Cross-origin request blocked.' });
  }

  if (!req.session || !req.session.csrfToken) {
    return res.status(403).json({ error: 'Invalid security token.' });
  }

  const submittedToken = req.get('x-csrf-token') || '';
  if (!submittedToken || !timingSafeStringEqual(submittedToken, req.session.csrfToken)) {
    logSecurityEvent(db, {
      eventType: 'CSRF_TOKEN_INVALID',
      severity: 'warn',
      userId: req.user?.id || null,
      req,
    });
    return res.status(403).json({ error: 'Invalid or missing CSRF token.' });
  }

  return next();
}

/**
 * Login CSRF defense (runs before a session exists).
 * Blocks cross-origin HTML form submissions via Origin verification + custom header / JSON check.
 */
function verifyLoginOrigin(req, res, next) {
  const db = getDatabase();
  if (!isOriginAllowed(req)) {
    logSecurityEvent(db, {
      eventType: 'CSRF_LOGIN_BLOCKED',
      severity: 'warn',
      req,
    });
    return res.status(403).json({ error: 'Cross-origin request blocked.' });
  }

  const contentType = String(req.get('content-type') || '').toLowerCase();
  const hasCustomHeader = req.get('x-requested-with') === 'SecretVault';
  if (!contentType.includes('application/json') && !hasCustomHeader) {
    return res.status(403).json({ error: 'Invalid request format.' });
  }
  return next();
}

module.exports = { verifyCsrf, verifyLoginOrigin, isOriginAllowed };
