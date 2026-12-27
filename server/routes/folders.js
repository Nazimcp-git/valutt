'use strict';

const crypto = require('node:crypto');
const express = require('express');
const { getDatabase } = require('../database/database');
const { sanitizeDisplayName, logSecurityEvent } = require('../services/security');
const { requireApiAuth } = require('../middleware/authentication');
const { verifyCsrf } = require('../middleware/csrf');
const { isValidUuid, validateUuidParam, requireJsonBody } = require('../middleware/validation');

const router = express.Router();

router.use(requireApiAuth);
router.use(verifyCsrf);

function formatFolder(row) {
  return {
    id: row.id,
    name: row.name,
    parentId: row.parent_id,
    itemCount: Number(row.item_count || 0),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

// List folders for the authenticated owner
router.get('/', (req, res) => {
  const db = getDatabase();
  const rows = db.prepare(`
    SELECT
      f.id,
      f.name,
      f.parent_id,
      f.created_at,
      f.updated_at,
      (
        SELECT COUNT(*) FROM files fi
        WHERE fi.folder_id = f.id AND fi.owner_id = f.owner_id AND fi.is_trashed = 0
      ) AS item_count
    FROM folders f
    WHERE f.owner_id = ?
    ORDER BY f.name COLLATE NOCASE ASC
  `).all(req.user.id);

  return res.json({ folders: rows.map(formatFolder) });
});

// Create folder
router.post('/', requireJsonBody, (req, res) => {
  const db = getDatabase();
  const name = sanitizeDisplayName(req.body.name, 80);
  const parentId = req.body.parentId || null;

  if (!name) {
    return res.status(400).json({ error: 'Folder name is required.' });
  }
  if (name.includes('/') || name.includes('\\') || name === '.' || name === '..') {
    return res.status(400).json({ error: 'Folder name contains invalid characters.' });
  }

  if (parentId !== null) {
    if (!isValidUuid(parentId)) {
      return res.status(400).json({ error: 'Invalid parent folder identifier.' });
    }
    const parent = db.prepare('SELECT id FROM folders WHERE id = ? AND owner_id = ?').get(parentId, req.user.id);
    if (!parent) {
      return res.status(404).json({ error: 'Parent folder not found.' });
    }
  }

  const duplicate = parentId
    ? db.prepare('SELECT id FROM folders WHERE owner_id = ? AND parent_id = ? AND LOWER(name) = LOWER(?)').get(req.user.id, parentId, name)
    : db.prepare('SELECT id FROM folders WHERE owner_id = ? AND parent_id IS NULL AND LOWER(name) = LOWER(?)').get(req.user.id, name);

  if (duplicate) {
    return res.status(409).json({ error: 'A folder with this name already exists here.' });
  }

  const id = crypto.randomUUID();
  const now = Date.now();
  db.prepare(`
    INSERT INTO folders (id, owner_id, name, parent_id, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(id, req.user.id, name, parentId, now, now);

  logSecurityEvent(db, {
    eventType: 'FOLDER_CREATED',
    severity: 'info',
    userId: req.user.id,
    req,
    details: { folderId: id },
  });

  return res.status(201).json({
    folder: formatFolder({ id, name, parent_id: parentId, item_count: 0, created_at: now, updated_at: now }),
  });
});

// Rename folder
router.patch('/:id', validateUuidParam('id'), requireJsonBody, (req, res) => {
  const db = getDatabase();
  const name = sanitizeDisplayName(req.body.name, 80);
  if (!name || name.includes('/') || name.includes('\\') || name === '.' || name === '..') {
    return res.status(400).json({ error: 'Please provide a valid folder name.' });
  }

  const folder = db.prepare('SELECT id, parent_id FROM folders WHERE id = ? AND owner_id = ?').get(req.params.id, req.user.id);
  if (!folder) {
    return res.status(404).json({ error: 'Folder not found.' });
  }

  const duplicate = folder.parent_id
    ? db.prepare('SELECT id FROM folders WHERE owner_id = ? AND parent_id = ? AND LOWER(name) = LOWER(?) AND id != ?').get(req.user.id, folder.parent_id, name, folder.id)
    : db.prepare('SELECT id FROM folders WHERE owner_id = ? AND parent_id IS NULL AND LOWER(name) = LOWER(?) AND id != ?').get(req.user.id, name, folder.id);

  if (duplicate) {
    return res.status(409).json({ error: 'Another folder already uses that name.' });
  }

  const now = Date.now();
  db.prepare('UPDATE folders SET name = ?, updated_at = ? WHERE id = ? AND owner_id = ?').run(name, now, folder.id, req.user.id);

  return res.json({
    folder: {
      id: folder.id,
      name,
      parentId: folder.parent_id,
      updatedAt: now,
    },
  });
});

// Delete folder (files inside move back to root so nothing is accidentally destroyed)
router.delete('/:id', validateUuidParam('id'), (req, res) => {
  const db = getDatabase();
  const folder = db.prepare('SELECT id FROM folders WHERE id = ? AND owner_id = ?').get(req.params.id, req.user.id);
  if (!folder) {
    return res.status(404).json({ error: 'Folder not found.' });
  }

  db.prepare('UPDATE files SET folder_id = NULL, updated_at = ? WHERE folder_id = ? AND owner_id = ?').run(Date.now(), folder.id, req.user.id);
  db.prepare('DELETE FROM folders WHERE id = ? AND owner_id = ?').run(folder.id, req.user.id);

  logSecurityEvent(db, {
    eventType: 'FOLDER_DELETED',
    severity: 'info',
    userId: req.user.id,
    req,
    details: { folderId: folder.id },
  });

  return res.json({ deleted: true });
});

module.exports = router;
