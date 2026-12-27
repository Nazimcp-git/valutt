'use strict';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function isValidUuid(value) {
  return typeof value === 'string' && UUID_REGEX.test(value);
}

function validateUuidParam(paramName = 'id') {
  return (req, res, next) => {
    const val = req.params[paramName];
    if (!isValidUuid(val)) {
      return res.status(400).json({ error: 'Invalid resource identifier.' });
    }
    return next();
  };
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function requireJsonBody(req, res, next) {
  if (!isPlainObject(req.body)) {
    return res.status(400).json({ error: 'Request body must be a valid JSON object.' });
  }
  return next();
}

function sanitizeSearchQuery(raw) {
  if (typeof raw !== 'string') return '';
  return raw.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 120);
}

function parsePositiveInt(raw, fallback, { min = 1, max = 500 } = {}) {
  const num = Number.parseInt(String(raw ?? ''), 10);
  if (!Number.isFinite(num)) return fallback;
  return Math.min(max, Math.max(min, num));
}

function safeErrorHandler(err, req, res, next) {
  if (res.headersSent) {
    return next(err);
  }

  // Malformed JSON syntax error from express.json()
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Malformed JSON payload.' });
  }
  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Request payload is too large.' });
  }
  // Multer upload limit errors
  if (err && err.name === 'MulterError') {
    if (err.code === 'LIMIT_FILE_SIZE') {
      return res.status(413).json({ error: 'File exceeds the maximum allowed upload size.' });
    }
    return res.status(400).json({ error: 'Invalid file upload request.' });
  }

  const statusCode = Number.isInteger(err?.statusCode) && err.statusCode >= 400 && err.statusCode < 600
    ? err.statusCode
    : 500;

  if (statusCode >= 500) {
    console.error('[server-error]', req.method, req.originalUrl?.split('?')[0], err?.message || 'Unknown error');
  }

  const publicMessage = statusCode < 500 && err?.message
    ? err.message
    : statusCode === 503
      ? (err?.message || 'Service temporarily unavailable.')
      : 'An unexpected error occurred.';

  return res.status(statusCode).json({ error: publicMessage });
}

module.exports = {
  isValidUuid,
  validateUuidParam,
  isPlainObject,
  requireJsonBody,
  sanitizeSearchQuery,
  parsePositiveInt,
  safeErrorHandler,
};
