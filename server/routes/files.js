'use strict';

const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const multer = require('multer');
const { config } = require('../config/environment');
const { getDatabase, withTransaction } = require('../database/database');
const {
  validateUploadedFile,
  sanitizeDisplayName,
  sanitizeFilename,
  ALLOWED_EXTENSION_MAP,
  logSecurityEvent,
} = require('../services/security');
const {
  generateUploadAuthParams,
  generateSignedUrl,
  uploadPrivateFile,
  readPrivateFile,
  deletePrivateFile,
} = require('../services/imagekit');
const { requireApiAuth, setNoStoreHeaders } = require('../middleware/authentication');
const { verifyCsrf } = require('../middleware/csrf');
const {
  isValidUuid,
  validateUuidParam,
  requireJsonBody,
  sanitizeSearchQuery,
  parsePositiveInt,
} = require('../middleware/validation');

const router = express.Router();

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: config.maxUploadBytes,
    files: 1,
    fields: 10,
  },
});

router.use(requireApiAuth);
router.use(verifyCsrf);

function formatFileRecord(row) {
  return {
    id: row.id,
    folderId: row.folder_id,
    folderName: row.folder_name || null,
    name: row.display_name,
    originalName: row.original_name,
    mimeType: row.mime_type,
    extension: row.extension,
    category: row.category,
    sizeBytes: Number(row.size_bytes),
    isNote: Boolean(row.is_note),
    isFavorite: Boolean(row.is_favorite),
    isTrashed: Boolean(row.is_trashed),
    trashedAt: row.trashed_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    inlineSafe: Boolean(ALLOWED_EXTENSION_MAP[row.extension]?.inlineSafe),
    storageProvider: row.storage_provider,
  };
}

function getOwnedFile(db, fileId, ownerId) {
  return db.prepare(`
    SELECT
      f.*,
      fo.name AS folder_name
    FROM files f
    LEFT JOIN folders fo ON fo.id = f.folder_id
    WHERE f.id = ? AND f.owner_id = ?
  `).get(fileId, ownerId);
}

function getCurrentUsedBytes(db, ownerId) {
  const row = db.prepare('SELECT COALESCE(SUM(size_bytes), 0) AS used FROM files WHERE owner_id = ?').get(ownerId);
  return Number(row?.used || 0);
}

function buildContentDisposition(disposition, filename) {
  const safeAscii = sanitizeFilename(filename, 'download').replace(/[^\x20-\x7e]/g, '_').replace(/["\\;]/g, '_');
  const encoded = encodeURIComponent(sanitizeFilename(filename, 'download'));
  return `${disposition}; filename="${safeAscii}"; filename*=UTF-8''${encoded}`;
}

// Authenticated ImageKit upload signature endpoint (validates quota & type first)
router.get('/upload-auth', (req, res) => {
  const db = getDatabase();
  const requestedSize = Number.parseInt(String(req.query.sizeBytes ?? '0'), 10);
  const requestedName = String(req.query.fileName ?? '');

  if (requestedName) {
    const safeName = sanitizeFilename(requestedName, '');
    const ext = path.extname(safeName).toLowerCase();
    if (!ALLOWED_EXTENSION_MAP[ext]) {
      return res.status(400).json({ error: 'Requested file type is not permitted.' });
    }
  }

  if (Number.isFinite(requestedSize) && requestedSize > 0) {
    if (requestedSize > config.maxUploadBytes) {
      return res.status(413).json({ error: 'File exceeds the maximum allowed upload size.' });
    }
    const usedBytes = getCurrentUsedBytes(db, req.user.id);
    if (usedBytes + requestedSize > config.storageQuotaBytes) {
      return res.status(413).json({ error: 'Insufficient storage quota (10 GB limit).' });
    }
  }

  const params = generateUploadAuthParams();
  return res.json(params);
});

// List files with strict parameterized filtering
router.get('/', (req, res) => {
  const db = getDatabase();
  const view = String(req.query.view || 'all').toLowerCase();
  const category = String(req.query.category || '').toLowerCase();
  const folderId = req.query.folderId ? String(req.query.folderId) : null;
  const search = sanitizeSearchQuery(req.query.q);
  const limit = parsePositiveInt(req.query.limit, 100, { min: 1, max: 300 });
  const offset = parsePositiveInt(req.query.offset, 0, { min: 0, max: 100000 });

  const clauses = ['f.owner_id = ?'];
  const params = [req.user.id];

  if (view === 'trash') {
    clauses.push('f.is_trashed = 1');
  } else {
    clauses.push('f.is_trashed = 0');
    if (view === 'favorites') {
      clauses.push('f.is_favorite = 1');
    } else if (view === 'notes') {
      clauses.push('f.is_note = 1');
    } else if (view === 'documents') {
      clauses.push("f.category = 'document'");
    } else if (view === 'images') {
      clauses.push("f.category = 'image'");
    } else if (view === 'videos') {
      clauses.push("f.category = 'video'");
    }
  }

  if (category && ['document', 'image', 'video', 'note', 'other'].includes(category)) {
    clauses.push('f.category = ?');
    params.push(category);
  }

  if (folderId === 'root') {
    clauses.push('f.folder_id IS NULL');
  } else if (folderId) {
    if (!isValidUuid(folderId)) {
      return res.status(400).json({ error: 'Invalid folder identifier.' });
    }
    clauses.push('f.folder_id = ?');
    params.push(folderId);
  }

  if (search) {
    clauses.push('(f.display_name LIKE ? ESCAPE \'\\\' OR f.original_name LIKE ? ESCAPE \'\\\')');
    const escaped = search.replace(/[\\%_]/g, '\\$&');
    const pattern = `%${escaped}%`;
    params.push(pattern, pattern);
  }

  const orderBy = view === 'trash'
    ? 'f.trashed_at DESC, f.updated_at DESC'
    : view === 'recent'
      ? 'f.created_at DESC'
      : 'f.updated_at DESC, f.created_at DESC';

  const sql = `
    SELECT
      f.*,
      fo.name AS folder_name
    FROM files f
    LEFT JOIN folders fo ON fo.id = f.folder_id
    WHERE ${clauses.join(' AND ')}
    ORDER BY ${orderBy}
    LIMIT ? OFFSET ?
  `;
  const rows = db.prepare(sql).all(...params, limit, offset);

  return res.json({
    files: rows.map(formatFileRecord),
  });
});

// Secure server-side upload endpoint
router.post('/upload', upload.single('file'), async (req, res) => {
  const db = getDatabase();

  if (!req.file || !req.file.buffer) {
    return res.status(400).json({ error: 'No file provided.' });
  }

  const validation = validateUploadedFile(req.file.buffer, req.file.originalname);
  if (!validation.valid) {
    logSecurityEvent(db, {
      eventType: 'FILE_UPLOAD_REJECTED',
      severity: 'warn',
      userId: req.user.id,
      req,
      details: { reason: validation.error },
    });
    return res.status(400).json({ error: validation.error });
  }

  let folderId = req.body?.folderId ? String(req.body.folderId).trim() : null;
  if (folderId === '' || folderId === 'null' || folderId === 'root') folderId = null;
  if (folderId !== null) {
    if (!isValidUuid(folderId)) {
      return res.status(400).json({ error: 'Invalid folder identifier.' });
    }
    const folder = db.prepare('SELECT id FROM folders WHERE id = ? AND owner_id = ?').get(folderId, req.user.id);
    if (!folder) {
      return res.status(404).json({ error: 'Target folder not found.' });
    }
  }

  // Pre-check quota (server-calculated, never trusting browser headers)
  const preUsed = getCurrentUsedBytes(db, req.user.id);
  if (preUsed + req.file.buffer.length > config.storageQuotaBytes) {
    logSecurityEvent(db, {
      eventType: 'STORAGE_QUOTA_EXCEEDED',
      severity: 'warn',
      userId: req.user.id,
      req,
      details: { attemptedBytes: req.file.buffer.length, usedBytes: preUsed },
    });
    return res.status(413).json({ error: 'Upload exceeds the 10 GB storage quota.' });
  }

  const fileId = crypto.randomUUID();
  const storageKey = crypto.randomUUID();
  const uploaded = await uploadPrivateFile({
    buffer: req.file.buffer,
    storageKey,
    extension: validation.extension,
  });

  // Final authoritative quota check & metadata write inside SQLite transaction
  const now = Date.now();
  const actualSize = uploaded.sizeBytes;
  const displayName = sanitizeDisplayName(validation.safeName, 140) || validation.safeName;

  let record;
  try {
    record = withTransaction((tx) => {
      const used = getCurrentUsedBytes(tx, req.user.id);
      if (used + actualSize > config.storageQuotaBytes) {
        const err = new Error('Upload exceeds the 10 GB storage quota.');
        err.statusCode = 413;
        throw err;
      }

      tx.prepare(`
        INSERT INTO files (
          id, owner_id, folder_id, storage_provider, remote_file_id, remote_file_path,
          storage_key, original_name, display_name, mime_type, extension, category,
          size_bytes, sha256_hash, is_note, is_favorite, is_trashed, trashed_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, NULL, ?, ?)
      `).run(
        fileId,
        req.user.id,
        folderId,
        uploaded.provider,
        uploaded.remoteFileId,
        uploaded.remoteFilePath,
        storageKey,
        validation.safeName,
        displayName,
        validation.mimeType,
        validation.extension,
        validation.category,
        actualSize,
        validation.sha256,
        validation.extension === '.txt' || validation.extension === '.md' ? 1 : 0,
        now,
        now
      );

      return getOwnedFile(tx, fileId, req.user.id);
    }, db);
  } catch (err) {
    // Clean up orphaned remote object if quota transaction failed
    await deletePrivateFile({
      storage_provider: uploaded.provider,
      remote_file_id: uploaded.remoteFileId,
      storage_key: storageKey,
    }).catch(() => {});
    throw err;
  }

  logSecurityEvent(db, {
    eventType: 'FILE_UPLOADED',
    severity: 'info',
    userId: req.user.id,
    req,
    details: { fileId, category: validation.category, sizeBytes: actualSize, provider: uploaded.provider },
  });

  return res.status(201).json({ file: formatFileRecord(record) });
});

// Get single file metadata
router.get('/:id', validateUuidParam('id'), (req, res) => {
  const db = getDatabase();
  const file = getOwnedFile(db, req.params.id, req.user.id);
  if (!file) {
    return res.status(404).json({ error: 'File not found.' });
  }
  return res.json({ file: formatFileRecord(file) });
});

// Short-lived signed URL (only for ImageKit driver & authenticated owner)
router.get('/:id/signed-url', validateUuidParam('id'), (req, res) => {
  const db = getDatabase();
  const file = getOwnedFile(db, req.params.id, req.user.id);
  if (!file || file.is_trashed) {
    return res.status(404).json({ error: 'File not found.' });
  }
  if (file.storage_provider !== 'imagekit') {
    return res.json({
      url: `/api/files/${encodeURIComponent(file.id)}/preview`,
      expiresAt: Date.now() + 60 * 1000,
    });
  }
  const signed = generateSignedUrl(file.remote_file_path, 60);
  return res.json(signed);
});

// Authenticated file preview (streams private content strictly through backend)
router.get('/:id/preview', validateUuidParam('id'), async (req, res) => {
  setNoStoreHeaders(res);
  const db = getDatabase();
  const file = getOwnedFile(db, req.params.id, req.user.id);
  if (!file || file.is_trashed) {
    return res.status(404).json({ error: 'File not found.' });
  }

  const buffer = await readPrivateFile(file);
  const spec = ALLOWED_EXTENSION_MAP[file.extension];
  const isInline = Boolean(spec && spec.inlineSafe);

  res.setHeader('Content-Type', file.mime_type);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Length', String(buffer.length));
  res.setHeader(
    'Content-Disposition',
    buildContentDisposition(isInline ? 'inline' : 'attachment', file.display_name)
  );
  if (file.category === 'note' || file.extension === '.pdf') {
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
  }
  return res.send(buffer);
});

// Authenticated file download
router.get('/:id/download', validateUuidParam('id'), async (req, res) => {
  setNoStoreHeaders(res);
  const db = getDatabase();
  const file = getOwnedFile(db, req.params.id, req.user.id);
  if (!file) {
    return res.status(404).json({ error: 'File not found.' });
  }

  const buffer = await readPrivateFile(file);
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Length', String(buffer.length));
  res.setHeader('Content-Disposition', buildContentDisposition('attachment', file.display_name));

  logSecurityEvent(db, {
    eventType: 'FILE_DOWNLOADED',
    severity: 'info',
    userId: req.user.id,
    req,
    details: { fileId: file.id },
  });

  return res.send(buffer);
});

// Rename, favorite, or move file
router.patch('/:id', validateUuidParam('id'), requireJsonBody, (req, res) => {
  const db = getDatabase();
  const file = getOwnedFile(db, req.params.id, req.user.id);
  if (!file) {
    return res.status(404).json({ error: 'File not found.' });
  }

  let nextName = file.display_name;
  let nextFavorite = file.is_favorite;
  let nextFolderId = file.folder_id;

  if (req.body.name !== undefined) {
    const cleaned = sanitizeDisplayName(req.body.name, 140);
    if (!cleaned) {
      return res.status(400).json({ error: 'File name cannot be empty.' });
    }
    // Preserve original safe extension so users cannot rename a file to .exe / .html
    const baseWithoutExt = cleaned.toLowerCase().endsWith(file.extension)
      ? cleaned.slice(0, cleaned.length - file.extension.length)
      : cleaned.replace(/\.[a-z0-9]{1,8}$/i, '');
    const safeBase = sanitizeDisplayName(baseWithoutExt, 120);
    if (!safeBase) {
      return res.status(400).json({ error: 'Invalid file name.' });
    }
    nextName = safeBase + file.extension;
  }

  if (req.body.isFavorite !== undefined) {
    nextFavorite = req.body.isFavorite ? 1 : 0;
  }

  if (req.body.folderId !== undefined) {
    if (req.body.folderId === null || req.body.folderId === '' || req.body.folderId === 'root') {
      nextFolderId = null;
    } else {
      if (!isValidUuid(req.body.folderId)) {
        return res.status(400).json({ error: 'Invalid folder identifier.' });
      }
      const folder = db.prepare('SELECT id FROM folders WHERE id = ? AND owner_id = ?').get(req.body.folderId, req.user.id);
      if (!folder) {
        return res.status(404).json({ error: 'Target folder not found.' });
      }
      nextFolderId = folder.id;
    }
  }

  db.prepare(`
    UPDATE files
    SET display_name = ?, is_favorite = ?, folder_id = ?, updated_at = ?
    WHERE id = ? AND owner_id = ?
  `).run(nextName, nextFavorite, nextFolderId, Date.now(), file.id, req.user.id);

  const updated = getOwnedFile(db, file.id, req.user.id);
  return res.json({ file: formatFileRecord(updated) });
});

// Move file to trash
router.post('/:id/trash', validateUuidParam('id'), (req, res) => {
  const db = getDatabase();
  const file = getOwnedFile(db, req.params.id, req.user.id);
  if (!file) {
    return res.status(404).json({ error: 'File not found.' });
  }

  const now = Date.now();
  db.prepare(`
    UPDATE files
    SET is_trashed = 1, trashed_at = ?, updated_at = ?
    WHERE id = ? AND owner_id = ?
  `).run(now, now, file.id, req.user.id);

  logSecurityEvent(db, {
    eventType: 'FILE_TRASHED',
    severity: 'info',
    userId: req.user.id,
    req,
    details: { fileId: file.id },
  });

  return res.json({ trashed: true });
});

// Restore file from trash
router.post('/:id/restore', validateUuidParam('id'), (req, res) => {
  const db = getDatabase();
  const file = getOwnedFile(db, req.params.id, req.user.id);
  if (!file) {
    return res.status(404).json({ error: 'File not found.' });
  }

  db.prepare(`
    UPDATE files
    SET is_trashed = 0, trashed_at = NULL, updated_at = ?
    WHERE id = ? AND owner_id = ?
  `).run(Date.now(), file.id, req.user.id);

  logSecurityEvent(db, {
    eventType: 'FILE_RESTORED',
    severity: 'info',
    userId: req.user.id,
    req,
    details: { fileId: file.id },
  });

  return res.json({ restored: true });
});

// Permanently delete file from cloud storage + database
router.delete('/:id', validateUuidParam('id'), async (req, res) => {
  const db = getDatabase();
  const file = getOwnedFile(db, req.params.id, req.user.id);
  if (!file) {
    return res.status(404).json({ error: 'File not found.' });
  }

  await deletePrivateFile(file);
  db.prepare('DELETE FROM files WHERE id = ? AND owner_id = ?').run(file.id, req.user.id);

  logSecurityEvent(db, {
    eventType: 'FILE_DELETED_PERMANENT',
    severity: 'warn',
    userId: req.user.id,
    req,
    details: { fileId: file.id, sizeBytes: file.size_bytes },
  });

  return res.json({ deleted: true });
});

module.exports = router;
