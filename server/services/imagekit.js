'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { config } = require('../config/environment');

function assertImageKitConfigured() {
  if (!config.imagekit.configured) {
    const err = new Error('ImageKit cloud storage is not configured on this server.');
    err.statusCode = 503;
    err.code = 'STORAGE_UNCONFIGURED';
    throw err;
  }
}

function getBasicAuthHeader() {
  return 'Basic ' + Buffer.from(`${config.imagekit.privateKey}:`).toString('base64');
}

function ensureLocalBlobDir() {
  if (!fs.existsSync(config.localBlob.dir)) {
    fs.mkdirSync(config.localBlob.dir, { recursive: true, mode: 0o700 });
  }
}

function resolveSafeBlobPath(storageKey) {
  if (!/^[a-f0-9-]{36}$/i.test(storageKey)) {
    const err = new Error('Invalid storage identifier.');
    err.statusCode = 400;
    throw err;
  }
  ensureLocalBlobDir();
  const resolved = path.resolve(config.localBlob.dir, storageKey);
  if (!resolved.startsWith(path.resolve(config.localBlob.dir) + path.sep)) {
    const err = new Error('Blocked unsafe storage path.');
    err.statusCode = 400;
    throw err;
  }
  return resolved;
}

function encryptBlob(buffer) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', config.localBlob.key, iv);
  const encrypted = Buffer.concat([cipher.update(buffer), cipher.final()]);
  const authTag = cipher.getAuthTag();
  // Format: [12-byte IV][16-byte GCM authTag][ciphertext]
  return Buffer.concat([iv, authTag, encrypted]);
}

function decryptBlob(payload) {
  if (!payload || payload.length < 28) {
    throw new Error('Corrupted encrypted blob.');
  }
  const iv = payload.subarray(0, 12);
  const authTag = payload.subarray(12, 28);
  const ciphertext = payload.subarray(28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', config.localBlob.key, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

/**
 * Generates short-lived ImageKit client upload authentication parameters.
 * Private key NEVER leaves the backend.
 */
function generateUploadAuthParams({ expireSeconds = 300 } = {}) {
  if (config.storageDriver !== 'imagekit') {
    const err = new Error('Direct ImageKit upload signatures are only available when STORAGE_DRIVER=imagekit.');
    err.statusCode = 503;
    throw err;
  }
  assertImageKitConfigured();

  const token = crypto.randomUUID();
  const clampedTtl = Math.min(900, Math.max(60, Number(expireSeconds) || 300));
  const expire = Math.floor(Date.now() / 1000) + clampedTtl;
  const signature = crypto
    .createHmac('sha1', config.imagekit.privateKey)
    .update(token + expire)
    .digest('hex');

  return {
    token,
    expire,
    signature,
    publicKey: config.imagekit.publicKey,
    folder: config.imagekit.folder,
    useUniqueFileName: true,
    isPrivateFile: true,
  };
}

/**
 * Generates a short-lived HMAC-SHA1 signed ImageKit delivery URL for private files.
 */
function generateSignedUrl(remoteFilePath, ttlSeconds = config.imagekit.signedUrlTtlSeconds) {
  assertImageKitConfigured();
  const endpointWithSlash = config.imagekit.urlEndpoint.endsWith('/')
    ? config.imagekit.urlEndpoint
    : config.imagekit.urlEndpoint + '/';

  const relativePath = String(remoteFilePath || '').replace(/^\/+/, '');
  const encodedPath = relativePath
    .split('/')
    .map((segment) => encodeURIComponent(segment))
    .join('/');

  const expiry = Math.floor(Date.now() / 1000) + Math.min(3600, Math.max(15, Number(ttlSeconds) || 120));
  const stringToSign = encodedPath + expiry;
  const signature = crypto
    .createHmac('sha1', config.imagekit.privateKey)
    .update(stringToSign)
    .digest('hex');

  return {
    url: `${endpointWithSlash}${encodedPath}?ik-t=${expiry}&ik-s=${signature}`,
    expiresAt: expiry * 1000,
  };
}

/**
 * Uploads a validated buffer to the configured private storage backend.
 * Always marks ImageKit uploads with isPrivateFile=true and uses a randomized storage key.
 */
async function uploadPrivateFile({ buffer, storageKey, extension }) {
  const remoteFileName = `${storageKey}${extension}`;

  if (config.storageDriver === 'local-encrypted') {
    const filePath = resolveSafeBlobPath(storageKey);
    const encrypted = encryptBlob(buffer);
    fs.writeFileSync(filePath, encrypted, { mode: 0o600 });
    return {
      provider: 'local-encrypted',
      remoteFileId: storageKey,
      remoteFilePath: `/${storageKey}`,
      sizeBytes: buffer.length,
    };
  }

  assertImageKitConfigured();

  const form = new FormData();
  form.append('file', buffer.toString('base64'));
  form.append('fileName', remoteFileName);
  form.append('folder', config.imagekit.folder);
  form.append('useUniqueFileName', 'false');
  form.append('isPrivateFile', 'true');

  const response = await fetch('https://upload.imagekit.io/api/v1/files/upload', {
    method: 'POST',
    headers: {
      Authorization: getBasicAuthHeader(),
    },
    body: form,
    signal: AbortSignal.timeout(60000),
  });

  if (!response.ok) {
    const errText = await response.text().catch(() => '');
    console.error('[imagekit] Upload failed:', response.status, errText.slice(0, 200));
    const err = new Error('Cloud storage upload failed.');
    err.statusCode = 502;
    throw err;
  }

  const data = await response.json();
  if (!data || !data.fileId || !data.filePath) {
    const err = new Error('Cloud storage returned an invalid upload response.');
    err.statusCode = 502;
    throw err;
  }

  return {
    provider: 'imagekit',
    remoteFileId: String(data.fileId),
    remoteFilePath: String(data.filePath),
    sizeBytes: Number.isFinite(data.size) ? data.size : buffer.length,
  };
}

/**
 * Fetches private file bytes strictly server-side using a signed ImageKit URL
 * or AES-256-GCM decryption for local-encrypted driver.
 */
async function readPrivateFile(fileRecord) {
  if (fileRecord.storage_provider === 'local-encrypted') {
    const blobPath = resolveSafeBlobPath(fileRecord.storage_key);
    if (!fs.existsSync(blobPath)) {
      const err = new Error('Stored file payload was not found.');
      err.statusCode = 404;
      throw err;
    }
    const encrypted = fs.readFileSync(blobPath);
    return decryptBlob(encrypted);
  }

  const { url } = generateSignedUrl(fileRecord.remote_file_path, 60);
  const response = await fetch(url, {
    method: 'GET',
    signal: AbortSignal.timeout(60000),
  });

  if (!response.ok) {
    const err = new Error('Unable to retrieve file from private cloud storage.');
    err.statusCode = response.status === 404 ? 404 : 502;
    throw err;
  }

  const arrayBuffer = await response.arrayBuffer();
  return Buffer.from(arrayBuffer);
}

async function deletePrivateFile(fileRecord) {
  if (fileRecord.storage_provider === 'local-encrypted') {
    const blobPath = resolveSafeBlobPath(fileRecord.storage_key);
    if (fs.existsSync(blobPath)) {
      fs.unlinkSync(blobPath);
    }
    return true;
  }

  assertImageKitConfigured();
  const safeId = encodeURIComponent(fileRecord.remote_file_id);
  const response = await fetch(`https://api.imagekit.io/v1/files/${safeId}`, {
    method: 'DELETE',
    headers: {
      Authorization: getBasicAuthHeader(),
    },
    signal: AbortSignal.timeout(30000),
  });

  if (response.status === 404) {
    return true; // Already absent on ImageKit
  }
  if (!response.ok) {
    const errText = await response.text().catch(() => '');
    console.error('[imagekit] Delete failed:', response.status, errText.slice(0, 200));
    const err = new Error('Unable to delete file from cloud storage.');
    err.statusCode = 502;
    throw err;
  }
  return true;
}

module.exports = {
  generateUploadAuthParams,
  generateSignedUrl,
  uploadPrivateFile,
  readPrivateFile,
  deletePrivateFile,
};
