'use strict';

const crypto = require('node:crypto');
const path = require('node:path');
const { config } = require('../config/environment');

// Extensive denylist of commonly breached / weak passwords & passphrases
const COMPROMISED_PASSWORDS = new Set([
  'password', 'password1', 'password12', 'password123', 'password1234', 'password12345',
  'password123456', 'password!123', 'p@ssword1234', 'p@ssw0rd1234', 'passw0rd1234',
  '123456789012', '1234567890123', '12345678901234', '098765432109', '111111111111',
  '000000000000', 'qwertyuiop12', 'qwerty123456', 'qwerty12345678', 'letmein12345',
  'welcome12345', 'admin1234567', 'administrator', 'secretvault1', 'secretvault123',
  'secret123456', 'changeme1234', 'iloveyou1234', 'monkey123456', 'dragon123456',
  'sunshine1234', 'football1234', 'princess1234', 'baseball1234', 'trustno11234',
  'abc123456789', 'abcdef123456', 'zxcvbnm12345', 'asdfghjkl123', 'default12345',
  'master123456', 'masterpassword', 'vaultpassword', 'mysecretvault', 'supersecret1',
  'correcthorsebatterystaple', 'passphrase12', 'testing12345', 'demo12345678',
]);

const SENSITIVE_LOG_KEYS = new Set([
  'passcode', 'password', 'newpasscode', 'currentpasscode', 'oldpasscode',
  'hash', 'passcodehash', 'passcode_hash', 'token', 'csrftoken', 'csrf_token',
  'cookie', 'cookies', 'set-cookie', 'authorization', 'privatekey', 'private_key',
  'secret', 'signature', 'content', 'notecontent', 'apikey', 'api_key', 'recovery',
  'recoverytoken', 'sessionid', 'sessiontoken',
]);

const DANGEROUS_EXTENSIONS = new Set([
  '.exe', '.dll', '.sys', '.drv', '.com', '.scr', '.msi', '.msp', '.mst', '.cpl',
  '.bat', '.cmd', '.ps1', '.psm1', '.psd1', '.vbs', '.vbe', '.js', '.jse', '.mjs',
  '.cjs', '.ts', '.wsf', '.wsh', '.hta', '.sh', '.bash', '.zsh', '.csh', '.ksh',
  '.php', '.phtml', '.php5', '.asp', '.aspx', '.jsp', '.jspx', '.cgi', '.pl', '.py',
  '.pyc', '.rb', '.go', '.jar', '.war', '.class', '.html', '.htm', '.xhtml', '.shtml',
  '.svg', '.svgz', '.xml', '.xsl', '.xslt', '.swf', '.lnk', '.url', '.reg', '.inf',
  '.iso', '.img', '.dmg', '.pkg', '.deb', '.rpm', '.app', '.apk', '.elf', '.so', '.dylib',
]);

const ALLOWED_EXTENSION_MAP = Object.freeze({
  // Images
  '.jpg': { mime: 'image/jpeg', category: 'image', inlineSafe: true },
  '.jpeg': { mime: 'image/jpeg', category: 'image', inlineSafe: true },
  '.png': { mime: 'image/png', category: 'image', inlineSafe: true },
  '.gif': { mime: 'image/gif', category: 'image', inlineSafe: true },
  '.webp': { mime: 'image/webp', category: 'image', inlineSafe: true },
  '.bmp': { mime: 'image/bmp', category: 'image', inlineSafe: true },
  // Documents
  '.pdf': { mime: 'application/pdf', category: 'document', inlineSafe: true },
  '.doc': { mime: 'application/msword', category: 'document', inlineSafe: false },
  '.docx': { mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', category: 'document', inlineSafe: false },
  '.xls': { mime: 'application/vnd.ms-excel', category: 'document', inlineSafe: false },
  '.xlsx': { mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', category: 'document', inlineSafe: false },
  '.ppt': { mime: 'application/vnd.ms-powerpoint', category: 'document', inlineSafe: false },
  '.pptx': { mime: 'application/vnd.openxmlformats-officedocument.presentationml.presentation', category: 'document', inlineSafe: false },
  '.zip': { mime: 'application/zip', category: 'document', inlineSafe: false },
  '.rtf': { mime: 'application/rtf', category: 'document', inlineSafe: false },
  // Videos
  '.mp4': { mime: 'video/mp4', category: 'video', inlineSafe: true },
  '.webm': { mime: 'video/webm', category: 'video', inlineSafe: true },
  '.mov': { mime: 'video/quicktime', category: 'video', inlineSafe: true },
  '.mkv': { mime: 'video/x-matroska', category: 'video', inlineSafe: false },
  '.avi': { mime: 'video/x-msvideo', category: 'video', inlineSafe: false },
  // Audio
  '.mp3': { mime: 'audio/mpeg', category: 'other', inlineSafe: true },
  '.wav': { mime: 'audio/wav', category: 'other', inlineSafe: true },
  '.ogg': { mime: 'audio/ogg', category: 'other', inlineSafe: true },
  // Text & notes
  '.txt': { mime: 'text/plain; charset=utf-8', category: 'note', inlineSafe: true },
  '.md': { mime: 'text/plain; charset=utf-8', category: 'note', inlineSafe: true },
  '.csv': { mime: 'text/csv; charset=utf-8', category: 'document', inlineSafe: false },
  '.json': { mime: 'application/json; charset=utf-8', category: 'document', inlineSafe: false },
});

function toBase64NoPad(buffer) {
  return buffer.toString('base64').replace(/=+$/, '');
}

function fromBase64NoPad(str) {
  const padded = str + '='.repeat((4 - (str.length % 4)) % 4);
  return Buffer.from(padded, 'base64');
}

function deriveArgon2id(message, salt, { memoryKiB, passes, parallelism, tagLength }) {
  return new Promise((resolve, reject) => {
    crypto.argon2(
      'argon2id',
      {
        message,
        nonce: salt,
        memory: memoryKiB,
        passes,
        parallelism,
        tagLength,
      },
      (err, derivedKey) => {
        if (err) return reject(err);
        resolve(derivedKey);
      }
    );
  });
}

async function hashPasscode(passcode) {
  if (typeof passcode !== 'string' || passcode.length === 0) {
    throw new Error('Passcode must be a non-empty string.');
  }
  const { memoryKiB, passes, parallelism, tagLength, saltLength } = config.argon2;
  const salt = crypto.randomBytes(saltLength);
  const tag = await deriveArgon2id(passcode, salt, { memoryKiB, passes, parallelism, tagLength });
  return `$argon2id$v=19$m=${memoryKiB},t=${passes},p=${parallelism}$${toBase64NoPad(salt)}$${toBase64NoPad(tag)}`;
}

async function verifyPasscode(passcode, storedHash) {
  if (typeof passcode !== 'string' || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  // Expected: ["", "argon2id", "v=19", "m=...,t=...,p=...", "<salt>", "<tag>"]
  if (parts.length !== 6 || parts[1] !== 'argon2id' || parts[2] !== 'v=19') {
    return false;
  }

  const paramMatch = /^m=(\d+),t=(\d+),p=(\d+)$/.exec(parts[3]);
  if (!paramMatch) return false;

  const memoryKiB = Number.parseInt(paramMatch[1], 10);
  const passes = Number.parseInt(paramMatch[2], 10);
  const parallelism = Number.parseInt(paramMatch[3], 10);
  if (memoryKiB < 8192 || memoryKiB > 524288 || passes < 1 || passes > 20 || parallelism < 1 || parallelism > 16) {
    return false;
  }

  const salt = fromBase64NoPad(parts[4]);
  const expectedTag = fromBase64NoPad(parts[5]);
  if (salt.length < 8 || expectedTag.length < 16) return false;

  try {
    const derived = await deriveArgon2id(passcode, salt, {
      memoryKiB,
      passes,
      parallelism,
      tagLength: expectedTag.length,
    });
    if (derived.length !== expectedTag.length) return false;
    return crypto.timingSafeEqual(derived, expectedTag);
  } catch (_) {
    return false;
  }
}

function validatePasscodePolicy(passcode) {
  if (typeof passcode !== 'string') {
    return { valid: false, error: 'Passcode must be text.' };
  }
  if (passcode.length < 12) {
    return { valid: false, error: 'Passcode must be at least 12 characters long.' };
  }
  // High memory-DoS safety ceiling only; allows arbitrarily long passphrases
  if (passcode.length > 1024) {
    return { valid: false, error: 'Passcode exceeds maximum supported input length.' };
  }
  if (passcode.trim().length < 12) {
    return { valid: false, error: 'Passcode cannot rely on leading or trailing spaces.' };
  }
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(passcode)) {
    return { valid: false, error: 'Passcode contains invalid control characters.' };
  }

  const normalized = passcode.toLowerCase().replace(/[\s_-]+/g, '');
  if (COMPROMISED_PASSWORDS.has(normalized) || COMPROMISED_PASSWORDS.has(passcode.toLowerCase())) {
    return { valid: false, error: 'This passcode appears in common compromised password lists. Choose a stronger passphrase.' };
  }

  // Reject single-character repetition (e.g., "aaaaaaaaaaaa")
  if (new Set(passcode).size < 5) {
    return { valid: false, error: 'Passcode is too repetitive. Use more varied characters or words.' };
  }

  // Reject simple sequential runs covering the entire passcode
  const lower = passcode.toLowerCase();
  const sequences = '01234567890abcdefghijklmnopqrstuvwxyz';
  let isSequential = true;
  for (let i = 1; i < lower.length; i += 1) {
    const prevIdx = sequences.indexOf(lower[i - 1]);
    const currIdx = sequences.indexOf(lower[i]);
    if (prevIdx === -1 || currIdx === -1 || (currIdx !== prevIdx + 1 && currIdx !== prevIdx - 1)) {
      isSequential = false;
      break;
    }
  }
  if (isSequential) {
    return { valid: false, error: 'Passcode cannot be a simple keyboard or alphanumeric sequence.' };
  }

  return { valid: true };
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function timingSafeStringEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function sanitizeFilename(rawName, fallback = 'untitled') {
  if (typeof rawName !== 'string') return fallback;
  let cleaned = rawName.normalize('NFC');
  // Remove path traversal / separators / null bytes / control characters
  cleaned = cleaned.replace(/[\u0000-\u001f\u007f]/g, '');
  cleaned = path.basename(cleaned.replace(/\\/g, '/'));
  cleaned = cleaned.replace(/[<>:"/\\|?*]/g, '_');
  cleaned = cleaned.replace(/^\.+/, '');
  cleaned = cleaned.trim();
  if (!cleaned) return fallback;
  if (cleaned.length > 160) {
    const ext = path.extname(cleaned);
    const base = cleaned.slice(0, 160 - ext.length);
    cleaned = base + ext;
  }
  return cleaned;
}

function sanitizeDisplayName(rawName, maxLen = 140) {
  if (typeof rawName !== 'string') return '';
  return rawName
    .normalize('NFC')
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .replace(/[<>]/g, '')
    .trim()
    .slice(0, maxLen);
}

function matchesMagicBytes(buffer, ext) {
  if (!buffer || buffer.length === 0) return false;
  const len = buffer.length;
  const startsWith = (bytes, offset = 0) => {
    if (len < offset + bytes.length) return false;
    return bytes.every((b, idx) => buffer[offset + idx] === b);
  };
  const ascii = (start, end) => buffer.subarray(start, Math.min(len, end)).toString('ascii');

  switch (ext) {
    case '.jpg':
    case '.jpeg':
      return startsWith([0xff, 0xd8, 0xff]);
    case '.png':
      return startsWith([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    case '.gif':
      return ascii(0, 6) === 'GIF87a' || ascii(0, 6) === 'GIF89a';
    case '.webp':
      return ascii(0, 4) === 'RIFF' && ascii(8, 12) === 'WEBP';
    case '.bmp':
      return startsWith([0x42, 0x4d]);
    case '.pdf':
      return ascii(0, 5) === '%PDF-';
    case '.zip':
    case '.docx':
    case '.xlsx':
    case '.pptx':
      return (
        startsWith([0x50, 0x4b, 0x03, 0x04]) ||
        startsWith([0x50, 0x4b, 0x05, 0x06]) ||
        startsWith([0x50, 0x4b, 0x07, 0x08])
      );
    case '.doc':
    case '.xls':
    case '.ppt':
      return startsWith([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
    case '.rtf':
      return ascii(0, 5) === '{\\rtf';
    case '.mp4':
    case '.mov':
      return len >= 12 && ascii(4, 8) === 'ftyp';
    case '.webm':
    case '.mkv':
      return startsWith([0x1a, 0x45, 0xdf, 0xa3]);
    case '.avi':
      return ascii(0, 4) === 'RIFF' && ascii(8, 12) === 'AVI ';
    case '.mp3':
      return ascii(0, 3) === 'ID3' || (len >= 2 && buffer[0] === 0xff && (buffer[1] & 0xe0) === 0xe0);
    case '.wav':
      return ascii(0, 4) === 'RIFF' && ascii(8, 12) === 'WAVE';
    case '.ogg':
      return ascii(0, 4) === 'OggS';
    case '.txt':
    case '.md':
    case '.csv':
    case '.json': {
      // Ensure printable UTF-8 text without null bytes or binary executable signatures
      if (buffer.includes(0x00)) return false;
      if (startsWith([0x4d, 0x5a]) || startsWith([0x7f, 0x45, 0x4c, 0x46])) return false;
      if (ext === '.json') {
        try {
          JSON.parse(buffer.toString('utf8'));
        } catch (_) {
          return false;
        }
      }
      return true;
    }
    default:
      return false;
  }
}

function validateUploadedFile(buffer, originalName) {
  const safeName = sanitizeFilename(originalName, '');
  if (!safeName) {
    return { valid: false, error: 'Invalid filename.' };
  }

  // Block double-extension attacks such as "invoice.php.jpg" or "payload.exe.txt"
  const parts = safeName.toLowerCase().split('.');
  if (parts.length > 2) {
    for (let i = 1; i < parts.length - 1; i += 1) {
      if (DANGEROUS_EXTENSIONS.has(`.${parts[i]}`)) {
        return { valid: false, error: 'Filename contains a disallowed executable or script extension.' };
      }
    }
  }

  const ext = path.extname(safeName).toLowerCase();
  if (!ext || DANGEROUS_EXTENSIONS.has(ext)) {
    return { valid: false, error: 'This file type is blocked for security reasons.' };
  }

  const spec = ALLOWED_EXTENSION_MAP[ext];
  if (!spec) {
    return { valid: false, error: `Unsupported file extension: ${ext}` };
  }

  if (!buffer || buffer.length === 0) {
    return { valid: false, error: 'Uploaded file is empty.' };
  }

  if (!matchesMagicBytes(buffer, ext)) {
    return { valid: false, error: 'File content does not match its declared file type.' };
  }

  return {
    valid: true,
    safeName,
    extension: ext,
    mimeType: spec.mime,
    category: spec.category,
    inlineSafe: spec.inlineSafe,
    sha256: sha256Hex(buffer),
  };
}

function redactDetails(value, depth = 0) {
  if (depth > 4 || value === null || value === undefined) return value;
  if (typeof value !== 'object') return typeof value === 'string' ? value.slice(0, 500) : value;
  if (Array.isArray(value)) return value.slice(0, 20).map((item) => redactDetails(item, depth + 1));

  const out = {};
  for (const [key, val] of Object.entries(value)) {
    if (SENSITIVE_LOG_KEYS.has(key.toLowerCase())) {
      out[key] = '[REDACTED]';
    } else {
      out[key] = redactDetails(val, depth + 1);
    }
  }
  return out;
}

function getClientIp(req) {
  if (!req) return 'unknown';
  return String(req.ip || req.socket?.remoteAddress || 'unknown').slice(0, 128);
}

function getUserAgent(req) {
  if (!req) return '';
  return String(req.get?.('user-agent') || '').slice(0, 300);
}

function logSecurityEvent(db, {
  eventType,
  severity = 'info',
  userId = null,
  req = null,
  ipAddress = null,
  userAgent = null,
  path: reqPath = null,
  method = null,
  details = null,
}) {
  try {
    const safeSeverity = ['info', 'warn', 'critical'].includes(severity) ? severity : 'info';
    const ip = ipAddress || (req ? getClientIp(req) : null);
    const ua = userAgent || (req ? getUserAgent(req) : null);
    const p = reqPath || (req ? String(req.originalUrl || req.path || '').split('?')[0].slice(0, 200) : null);
    const m = method || (req ? String(req.method || '').slice(0, 16) : null);
    const detailsJson = details ? JSON.stringify(redactDetails(details)) : null;

    db.prepare(`
      INSERT INTO security_events
        (event_type, severity, user_id, ip_address, user_agent, path, method, details_json, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(eventType, safeSeverity, userId, ip, ua, p, m, detailsJson, Date.now());
  } catch (err) {
    // Logging must never crash a request or leak details
    console.error('[security-log] Failed to persist event:', eventType, err.message);
  }
}

module.exports = {
  hashPasscode,
  verifyPasscode,
  validatePasscodePolicy,
  sha256Hex,
  timingSafeStringEqual,
  sanitizeFilename,
  sanitizeDisplayName,
  validateUploadedFile,
  DANGEROUS_EXTENSIONS,
  ALLOWED_EXTENSION_MAP,
  getClientIp,
  getUserAgent,
  logSecurityEvent,
};
