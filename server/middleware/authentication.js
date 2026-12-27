'use strict';

const { config } = require('../config/environment');
const { getDatabase } = require('../database/database');
const { validateSessionToken, clearSessionCookie } = require('../services/sessions');
const { logSecurityEvent } = require('../services/security');

function setNoStoreHeaders(res) {
  res.setHeader('Cache-Control', 'private, no-store, no-cache, must-revalidate, proxy-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.setHeader('Surrogate-Control', 'no-store');
}

function getSessionTokenFromRequest(req) {
  return req.cookies ? req.cookies[config.cookieName] : undefined;
}

function attachValidatedSession(req, { touch = true } = {}) {
  const token = getSessionTokenFromRequest(req);
  if (!token) {
    return { valid: false, reason: 'missing' };
  }
  const db = getDatabase();
  const result = validateSessionToken(db, token, { touch });
  if (result.valid) {
    req.sessionToken = token;
    req.session = result.session;
    req.user = {
      id: result.session.userId,
      username: result.session.username,
    };
  }
  return result;
}

function requireApiAuth(req, res, next) {
  setNoStoreHeaders(res);
  const result = attachValidatedSession(req, { touch: true });
  if (!result.valid) {
    const db = getDatabase();
    if (result.reason !== 'missing') {
      clearSessionCookie(res);
    }
    logSecurityEvent(db, {
      eventType: 'AUTH_UNAUTHORIZED_ACCESS',
      severity: 'warn',
      req,
      details: { reason: result.reason, targetType: 'api' },
    });
    return res.status(401).json({ error: 'Authentication required.' });
  }
  return next();
}

function requirePageAuth(req, res, next) {
  setNoStoreHeaders(res);
  const result = attachValidatedSession(req, { touch: true });
  if (!result.valid) {
    const db = getDatabase();
    if (result.reason !== 'missing') {
      clearSessionCookie(res);
    }
    logSecurityEvent(db, {
      eventType: 'AUTH_UNAUTHORIZED_ACCESS',
      severity: 'warn',
      req,
      details: { reason: result.reason, targetType: 'page' },
    });
    return res.redirect(302, '/');
  }
  return next();
}

module.exports = {
  setNoStoreHeaders,
  getSessionTokenFromRequest,
  attachValidatedSession,
  requireApiAuth,
  requirePageAuth,
};
