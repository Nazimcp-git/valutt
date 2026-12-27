'use strict';

const { getDatabase } = require('../database/database');
const { getClientIp, sha256Hex, logSecurityEvent } = require('../services/security');

const MAX_ATTEMPTS_BEFORE_LOCK = 5;
const ATTEMPT_WINDOW_MS = 30 * 60 * 1000; // 30 minutes sliding reset

function getLockDurationMs(failCount) {
  if (failCount < MAX_ATTEMPTS_BEFORE_LOCK) return 0;
  if (failCount < 8) return 60 * 1000;         // 1 minute temporary lockout
  if (failCount < 12) return 5 * 60 * 1000;    // 5 minutes temporary lockout
  return 15 * 60 * 1000;                       // 15 minutes max — NEVER permanent lockout
}

function getProgressiveDelayMs(failCount) {
  if (failCount <= 1) return 0;
  if (failCount === 2) return 250;
  if (failCount === 3) return 600;
  return Math.min(2000, failCount * 350);
}

function sleep(ms) {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function getBuckets(req, accountName) {
  const ip = getClientIp(req);
  const safeAccount = String(accountName || 'owner').trim().toLowerCase().slice(0, 64);
  return [
    { key: `ip:${sha256Hex(ip)}`, type: 'ip', multiplier: 2 },
    { key: `account:${sha256Hex(safeAccount)}`, type: 'account', multiplier: 2 },
    { key: `ip_account:${sha256Hex(ip + '|' + safeAccount)}`, type: 'ip_account', multiplier: 1 },
  ];
}

function readBucket(db, key, now) {
  const row = db.prepare(`
    SELECT bucket_key, fail_count, last_failed_at, locked_until
    FROM auth_attempts
    WHERE bucket_key = ?
  `).get(key);

  if (!row) return null;
  if (now - row.last_failed_at > ATTEMPT_WINDOW_MS && now >= row.locked_until) {
    db.prepare('DELETE FROM auth_attempts WHERE bucket_key = ?').run(key);
    return null;
  }
  return row;
}

function checkAuthLockout(db, req, accountName) {
  const now = Date.now();
  const buckets = getBuckets(req, accountName);
  let maxLockedUntil = 0;
  let maxFailCount = 0;

  for (const bucket of buckets) {
    const row = readBucket(db, bucket.key, now);
    if (!row) continue;
    if (row.locked_until > maxLockedUntil) {
      maxLockedUntil = row.locked_until;
    }
    const effectiveFails = Math.floor(row.fail_count / bucket.multiplier);
    if (effectiveFails > maxFailCount) {
      maxFailCount = effectiveFails;
    }
  }

  if (maxLockedUntil > now) {
    const retryAfterSec = Math.ceil((maxLockedUntil - now) / 1000);
    return { locked: true, retryAfterSec, failCount: maxFailCount };
  }

  return { locked: false, retryAfterSec: 0, failCount: maxFailCount };
}

function recordAuthFailure(db, req, accountName) {
  const now = Date.now();
  const buckets = getBuckets(req, accountName);
  let longestLockMs = 0;

  for (const bucket of buckets) {
    const existing = readBucket(db, bucket.key, now);
    const nextCount = existing ? existing.fail_count + 1 : 1;
    const thresholdCount = Math.floor(nextCount / bucket.multiplier);
    const lockMs = getLockDurationMs(thresholdCount);
    const lockedUntil = lockMs > 0 ? Math.max(existing?.locked_until || 0, now + lockMs) : 0;

    if (lockMs > longestLockMs) {
      longestLockMs = lockMs;
    }

    db.prepare(`
      INSERT INTO auth_attempts (bucket_key, bucket_type, fail_count, last_failed_at, locked_until, updated_at)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(bucket_key) DO UPDATE SET
        fail_count = excluded.fail_count,
        last_failed_at = excluded.last_failed_at,
        locked_until = excluded.locked_until,
        updated_at = excluded.updated_at
    `).run(bucket.key, bucket.type, nextCount, now, lockedUntil, now);
  }

  if (longestLockMs > 0) {
    logSecurityEvent(db, {
      eventType: 'AUTH_TEMP_LOCKOUT',
      severity: 'warn',
      req,
      details: { lockDurationSeconds: Math.round(longestLockMs / 1000) },
    });
  }
}

function clearAuthFailures(db, req, accountName) {
  const buckets = getBuckets(req, accountName);
  const del = db.prepare('DELETE FROM auth_attempts WHERE bucket_key = ?');
  for (const bucket of buckets) {
    del.run(bucket.key);
  }
}

function loginRateLimitMiddleware(accountResolver) {
  return async (req, res, next) => {
    const db = getDatabase();
    const account = accountResolver(req);
    const status = checkAuthLockout(db, req, account);

    if (status.locked) {
      res.setHeader('Retry-After', String(status.retryAfterSec));
      logSecurityEvent(db, {
        eventType: 'AUTH_RATE_LIMITED',
        severity: 'warn',
        req,
        details: { retryAfterSec: status.retryAfterSec },
      });
      return res.status(429).json({
        error: 'Too many authentication attempts. Please try again later.',
        retryAfterSeconds: status.retryAfterSec,
      });
    }

    const delayMs = getProgressiveDelayMs(status.failCount);
    if (delayMs > 0) {
      await sleep(delayMs);
    }
    return next();
  };
}

function createApiRateLimiter({ windowMs = 60 * 1000, maxRequests = 120, keyPrefix = 'api' } = {}) {
  const store = new Map();

  // Periodic cleanup to prevent memory growth
  const cleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [k, entry] of store.entries()) {
      if (now >= entry.resetAt) store.delete(k);
    }
  }, Math.max(windowMs, 60 * 1000));
  if (typeof cleanupTimer.unref === 'function') cleanupTimer.unref();

  return (req, res, next) => {
    const now = Date.now();
    const key = `${keyPrefix}:${getClientIp(req)}`;
    let entry = store.get(key);
    if (!entry || now >= entry.resetAt) {
      entry = { count: 0, resetAt: now + windowMs };
      store.set(key, entry);
    }
    entry.count += 1;

    if (entry.count > maxRequests) {
      const retryAfter = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfter));
      return res.status(429).json({ error: 'Rate limit exceeded. Please slow down.' });
    }
    return next();
  };
}

module.exports = {
  checkAuthLockout,
  recordAuthFailure,
  clearAuthFailures,
  loginRateLimitMiddleware,
  createApiRateLimiter,
  getProgressiveDelayMs,
};
