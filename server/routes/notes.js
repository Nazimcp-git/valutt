'use strict';

const crypto = require('node:crypto');
const express = require('express');
const { config } = require('../config/environment');
const { getDatabase, withTransaction } = require('../database/database');
const {
  sanitizeDisplayName,
  sanitizeFilename,
  sha256Hex,
  logSecurityEvent,
} = require('../services/security');
const {
  uploadPrivateFile,
  readPrivateFile,
  deletePrivateFile,
} = require('../services/imagekit');
const { requireApiAuth } = require('../middleware/authentication');
const { verifyCsrf } = require('../middleware/csrf');
const { isValidUuid, validateUuidParam, requireJsonBody } = require('../middleware/validation');

const router = express.Router();

// Dedicated slightly larger JSON parser bounded strictly by MAX_NOTE_BYTES (+ metadata margin)
router.use(express.json({ limit: config.maxNoteBytes + 32 * 1024 }));
router.use(requireApiAuth);
router.use(verifyCsrf);

function getCurrentUsedBytes(db, ownerId) {
  const row = db.prepare('SELECT COALESCE(SUM(size_bytes), 0) AS used FROM files WHERE owner_id = ?').get(ownerId);
  return Number(row?.used || 0);
}

function getOwnedNote(db, id, ownerId) {
  return db.prepare(`
    SELECT * FROM files
    WHERE id = ? AND owner_id = ? AND is_note = 1
  `).get(id, ownerId);
}

function normalizeNoteTitle(rawTitle) {
  let clean = sanitizeDisplayName(rawTitle, 110);
  if (!clean) clean = 'Untitled Note';
  if (clean.toLowerCase().endsWith('.txt') || clean.toLowerCase().endsWith('.md')) {
    clean = clean.slice(0, clean.lastIndexOf('.')).trim() || 'Untitled Note';
  }
  return clean;
}

function validateNotePayload(title, content) {
  if (typeof content !== 'string') {
    return { valid: false, error: 'Note content must be text.' };
  }
  const normalizedTitle = normalizeNoteTitle(title);
  const buffer = Buffer.from(content, 'utf8');
  if (buffer.length > config.maxNoteBytes) {
    return {
      valid: false,
      error: `Note exceeds the maximum allowed size (${Math.round(config.maxNoteBytes / 1024 / 1024)} MB).`,
    };
  }
  if (buffer.includes(0x00)) {
    return { valid: false, error: 'Note content contains invalid null bytes.' };
  }
  return {
    valid: true,
    title: normalizedTitle,
    displayName: `${normalizedTitle}.txt`,
    buffer,
    sizeBytes: buffer.length,
    sha256: sha256Hex(buffer),
  };
}

// List notes (metadata only)
router.get('/', (req, res) => {
  const db = getDatabase();
  const rows = db.prepare(`
    SELECT
      f.id, f.folder_id, fo.name AS folder_name, f.display_name, f.size_bytes,
      f.is_favorite, f.is_trashed, f.created_at, f.updated_at
    FROM files f
    LEFT JOIN folders fo ON fo.id = f.folder_id
    WHERE f.owner_id = ? AND f.is_note = 1 AND f.is_trashed = 0
    ORDER BY f.updated_at DESC
  `).all(req.user.id);

  return res.json({
    notes: rows.map((r) => ({
      id: r.id,
      folderId: r.folder_id,
      folderName: r.folder_name || null,
      title: r.display_name.replace(/\.(txt|md)$/i, ''),
      name: r.display_name,
      sizeBytes: Number(r.size_bytes),
      isFavorite: Boolean(r.is_favorite),
      createdAt: r.created_at,
      updatedAt: r.updated_at,
    })),
  });
});

// Read single note (decodes UTF-8 server-side; frontend MUST render via textContent/value)
router.get('/:id', validateUuidParam('id'), async (req, res) => {
  const db = getDatabase();
  const note = getOwnedNote(db, req.params.id, req.user.id);
  if (!note || note.is_trashed) {
    return res.status(404).json({ error: 'Note not found.' });
  }
  const buffer = await readPrivateFile(note);
  return res.json({
    note: {
      id: note.id,
      folderId: note.folder_id,
      title: note.display_name.replace(/\.(txt|md)$/i, ''),
      name: note.display_name,
      content: buffer.toString('utf8'),
      sizeBytes: Number(note.size_bytes),
      isFavorite: Boolean(note.is_favorite),
      createdAt: note.created_at,
      updatedAt: note.updated_at,
    },
  });
});

// Create secure TXT note -> upload to private ImageKit / encrypted store -> save metadata
router.post('/', requireJsonBody, async (req, res) => {
  const db = getDatabase();
  const validation = validateNotePayload(req.body.title, req.body.content ?? '');
  if (!validation.valid) {
    return res.status(400).json({ error: validation.error });
  }

  let folderId = req.body.folderId ? String(req.body.folderId).trim() : null;
  if (!folderId || folderId === 'root' || folderId === 'null') folderId = null;
  if (folderId !== null) {
    if (!isValidUuid(folderId)) {
      return res.status(400).json({ error: 'Invalid folder identifier.' });
    }
    const folder = db.prepare('SELECT id FROM folders WHERE id = ? AND owner_id = ?').get(folderId, req.user.id);
    if (!folder) {
      return res.status(404).json({ error: 'Folder not found.' });
    }
  }

  const usedBefore = getCurrentUsedBytes(db, req.user.id);
  if (usedBefore + validation.sizeBytes > config.storageQuotaBytes) {
    return res.status(413).json({ error: 'Creating this note would exceed the 10 GB storage quota.' });
  }

  const noteId = crypto.randomUUID();
  const storageKey = crypto.randomUUID();
  const uploaded = await uploadPrivateFile({
    buffer: validation.buffer,
    storageKey,
    extension: '.txt',
  });

  const now = Date.now();
  try {
    withTransaction((tx) => {
      const used = getCurrentUsedBytes(tx, req.user.id);
      if (used + uploaded.sizeBytes > config.storageQuotaBytes) {
        const err = new Error('Storage quota exceeded (10 GB limit).');
        err.statusCode = 413;
        throw err;
      }
      tx.prepare(`
        INSERT INTO files (
          id, owner_id, folder_id, storage_provider, remote_file_id, remote_file_path,
          storage_key, original_name, display_name, mime_type, extension, category,
          size_bytes, sha256_hash, is_note, is_favorite, is_trashed, trashed_at, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'text/plain; charset=utf-8', '.txt', 'note', ?, ?, 1, 0, 0, NULL, ?, ?)
      `).run(
        noteId,
        req.user.id,
        folderId,
        uploaded.provider,
        uploaded.remoteFileId,
        uploaded.remoteFilePath,
        storageKey,
        sanitizeFilename(validation.displayName, 'note.txt'),
        validation.displayName,
        uploaded.sizeBytes,
        validation.sha256,
        now,
        now
      );
    }, db);
  } catch (err) {
    await deletePrivateFile({
      storage_provider: uploaded.provider,
      remote_file_id: uploaded.remoteFileId,
      storage_key: storageKey,
    }).catch(() => {});
    throw err;
  }

  // Never log note content!
  logSecurityEvent(db, {
    eventType: 'NOTE_CREATED',
    severity: 'info',
    userId: req.user.id,
    req,
    details: { noteId, sizeBytes: uploaded.sizeBytes },
  });

  return res.status(201).json({
    note: {
      id: noteId,
      folderId,
      title: validation.title,
      name: validation.displayName,
      sizeBytes: uploaded.sizeBytes,
      isFavorite: false,
      createdAt: now,
      updatedAt: now,
    },
  });
});

// Update existing secure TXT note (uploads new private object, swaps metadata, removes old object)
router.put('/:id', validateUuidParam('id'), requireJsonBody, async (req, res) => {
  const db = getDatabase();
  const existing = getOwnedNote(db, req.params.id, req.user.id);
  if (!existing || existing.is_trashed) {
    return res.status(404).json({ error: 'Note not found.' });
  }

  const nextTitle = req.body.title !== undefined ? req.body.title : existing.display_name;
  const validation = validateNotePayload(nextTitle, req.body.content ?? '');
  if (!validation.valid) {
    return res.status(400).json({ error: validation.error });
  }

  const usedWithoutCurrent = Math.max(0, getCurrentUsedBytes(db, req.user.id) - Number(existing.size_bytes));
  if (usedWithoutCurrent + validation.sizeBytes > config.storageQuotaBytes) {
    return res.status(413).json({ error: 'Updating this note would exceed the 10 GB storage quota.' });
  }

  const newStorageKey = crypto.randomUUID();
  const uploaded = await uploadPrivateFile({
    buffer: validation.buffer,
    storageKey: newStorageKey,
    extension: '.txt',
  });

  const now = Date.now();
  try {
    withTransaction((tx) => {
      const used = Math.max(0, getCurrentUsedBytes(tx, req.user.id) - Number(existing.size_bytes));
      if (used + uploaded.sizeBytes > config.storageQuotaBytes) {
        const err = new Error('Storage quota exceeded (10 GB limit).');
        err.statusCode = 413;
        throw err;
      }
      tx.prepare(`
        UPDATE files
        SET storage_provider = ?, remote_file_id = ?, remote_file_path = ?,
            storage_key = ?, display_name = ?, size_bytes = ?, sha256_hash = ?, updated_at = ?
        WHERE id = ? AND owner_id = ?
      `).run(
        uploaded.provider,
        uploaded.remoteFileId,
        uploaded.remoteFilePath,
        newStorageKey,
        validation.displayName,
        uploaded.sizeBytes,
        validation.sha256,
        now,
        existing.id,
        req.user.id
      );
    }, db);
  } catch (err) {
    await deletePrivateFile({
      storage_provider: uploaded.provider,
      remote_file_id: uploaded.remoteFileId,
      storage_key: newStorageKey,
    }).catch(() => {});
    throw err;
  }

  // Delete superseded object from private cloud storage
  await deletePrivateFile(existing).catch(() => {});

  logSecurityEvent(db, {
    eventType: 'NOTE_UPDATED',
    severity: 'info',
    userId: req.user.id,
    req,
    details: { noteId: existing.id, sizeBytes: uploaded.sizeBytes },
  });

  return res.json({
    note: {
      id: existing.id,
      folderId: existing.folder_id,
      title: validation.title,
      name: validation.displayName,
      sizeBytes: uploaded.sizeBytes,
      isFavorite: Boolean(existing.is_favorite),
      createdAt: existing.created_at,
      updatedAt: now,
    },
  });
});

module.exports = router;
