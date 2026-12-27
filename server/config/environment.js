'use strict';

const path = require('node:path');
const crypto = require('node:crypto');
const dotenv = require('dotenv');

dotenv.config({ quiet: true });

function parseBoolean(value, fallback = false) {
  if (value === undefined || value === null || value === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(String(value).trim().toLowerCase());
}

function parseInteger(value, fallback, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  const parsed = Number.parseInt(String(value ?? ''), 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(max, Math.max(min, parsed));
}

function parseOrigins(raw) {
  const defaultOrigins = ['http://localhost:3000', 'http://127.0.0.1:3000'];
  if (!raw || !String(raw).trim()) return defaultOrigins;
  return String(raw)
    .split(',')
    .map((s) => s.trim().replace(/\/+$/, ''))
    .filter(Boolean);
}

const rootDir = path.resolve(__dirname, '../..');
const nodeEnv = process.env.NODE_ENV || 'development';
const isProduction = nodeEnv === 'production';
const cookieSecure = parseBoolean(process.env.COOKIE_SECURE, isProduction);

const rawStorageDriver = (process.env.STORAGE_DRIVER || 'imagekit').trim().toLowerCase();
if (!['imagekit', 'local-encrypted'].includes(rawStorageDriver)) {
  throw new Error('Invalid STORAGE_DRIVER. Must be "imagekit" or "local-encrypted".');
}

const rawLocalBlobKey = (process.env.LOCAL_BLOB_KEY || '').trim();
let localBlobKeyBuffer = null;
if (rawLocalBlobKey) {
  const candidate = Buffer.from(rawLocalBlobKey, 'base64');
  if (candidate.length === 32) {
    localBlobKeyBuffer = candidate;
  } else if (rawStorageDriver === 'local-encrypted') {
    throw new Error('LOCAL_BLOB_KEY must decode to exactly 32 bytes (base64).');
  }
} else if (rawStorageDriver === 'local-encrypted' && !isProduction) {
  // Deterministic only inside a single ephemeral dev process unless configured in .env
  localBlobKeyBuffer = null;
}

const imagekitPublicKey = (process.env.IMAGEKIT_PUBLIC_KEY || '').trim();
const imagekitPrivateKey = (process.env.IMAGEKIT_PRIVATE_KEY || '').trim();
const imagekitUrlEndpoint = (process.env.IMAGEKIT_URL_ENDPOINT || '').trim().replace(/\/+$/, '');
const imagekitFolder = '/' + (process.env.IMAGEKIT_FOLDER || '/secret-vault-private').replace(/^\/+|\/+$/g, '');

const config = Object.freeze({
  rootDir,
  publicDir: path.join(rootDir, 'public'),
  privateViewsDir: path.join(rootDir, 'server', 'views'),
  nodeEnv,
  isProduction,
  port: parseInteger(process.env.PORT, 3000, { min: 1, max: 65535 }),
  host: (process.env.HOST || '127.0.0.1').trim(),
  trustProxy: parseBoolean(process.env.TRUST_PROXY, false),
  forceHttps: parseBoolean(process.env.FORCE_HTTPS, isProduction),
  allowedOrigins: Object.freeze(parseOrigins(process.env.ALLOWED_ORIGINS)),

  cookieSecure,
  cookieName: cookieSecure ? '__Host-sv_sid' : 'sv_sid',
  sessionIdleMs: parseInteger(process.env.SESSION_IDLE_MINUTES, 30, { min: 1, max: 1440 }) * 60 * 1000,
  sessionAbsoluteMs: parseInteger(process.env.SESSION_ABSOLUTE_HOURS, 12, { min: 1, max: 168 }) * 60 * 60 * 1000,

  sqliteDbPath: path.resolve(rootDir, process.env.SQLITE_DB_PATH || './data/vault.sqlite'),
  storageQuotaBytes: parseInteger(process.env.STORAGE_QUOTA_BYTES, 10 * 1024 * 1024 * 1024, { min: 1024 }),
  maxUploadBytes: parseInteger(process.env.MAX_UPLOAD_BYTES, 50 * 1024 * 1024, { min: 1024, max: 200 * 1024 * 1024 }),
  maxNoteBytes: parseInteger(process.env.MAX_NOTE_BYTES, 2 * 1024 * 1024, { min: 1024, max: 10 * 1024 * 1024 }),

  storageDriver: rawStorageDriver,
  imagekit: Object.freeze({
    publicKey: imagekitPublicKey,
    privateKey: imagekitPrivateKey,
    urlEndpoint: imagekitUrlEndpoint,
    folder: imagekitFolder,
    signedUrlTtlSeconds: parseInteger(process.env.IMAGEKIT_SIGNED_URL_TTL, 120, { min: 15, max: 3600 }),
    configured: Boolean(imagekitPublicKey && imagekitPrivateKey && imagekitUrlEndpoint),
  }),
  localBlob: Object.freeze({
    dir: path.resolve(rootDir, process.env.LOCAL_BLOB_DIR || './data/private_blobs'),
    key: localBlobKeyBuffer,
  }),

  adminUsername: (process.env.ADMIN_USERNAME || 'owner').trim().toLowerCase(),
  argon2: Object.freeze({
    memoryKiB: parseInteger(process.env.ARGON2_MEMORY_KIB, 65536, { min: 19456, max: 262144 }),
    passes: parseInteger(process.env.ARGON2_PASSES, 3, { min: 2, max: 10 }),
    parallelism: parseInteger(process.env.ARGON2_PARALLELISM, 1, { min: 1, max: 4 }),
    tagLength: 32,
    saltLength: 16,
  }),
  recoveryTokenHash: (process.env.RECOVERY_TOKEN_HASH || '').trim(),
});

function validateRuntimeConfig() {
  if (typeof crypto.argon2 !== 'function') {
    throw new Error('This Node.js runtime does not support built-in crypto.argon2 (requires Node.js >= 24.7.0).');
  }
  if (config.isProduction && config.storageDriver === 'imagekit' && !config.imagekit.configured) {
    console.warn('[config] WARNING: ImageKit credentials are incomplete. File uploads/previews will return 503 until configured.');
  }
  if (config.storageDriver === 'local-encrypted' && !config.localBlob.key) {
    throw new Error('LOCAL_BLOB_KEY (32-byte base64) is required when STORAGE_DRIVER=local-encrypted.');
  }
  if (config.isProduction && !config.cookieSecure) {
    console.warn('[config] WARNING: COOKIE_SECURE is false in production mode. Enable HTTPS and set COOKIE_SECURE=true.');
  }
}

module.exports = { config, validateRuntimeConfig };
