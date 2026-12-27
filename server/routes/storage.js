'use strict';

const express = require('express');
const { config } = require('../config/environment');
const { getDatabase } = require('../database/database');
const { requireApiAuth } = require('../middleware/authentication');

const router = express.Router();

router.use(requireApiAuth);

function computeStorageStats(db, ownerId) {
  const totals = db.prepare(`
    SELECT
      COALESCE(SUM(size_bytes), 0) AS used_bytes,
      COALESCE(SUM(CASE WHEN is_trashed = 0 THEN size_bytes ELSE 0 END), 0) AS active_bytes,
      COALESCE(SUM(CASE WHEN is_trashed = 1 THEN size_bytes ELSE 0 END), 0) AS trashed_bytes,
      COUNT(*) AS total_count,
      COALESCE(SUM(CASE WHEN is_trashed = 0 THEN 1 ELSE 0 END), 0) AS active_count,
      COALESCE(SUM(CASE WHEN is_trashed = 1 THEN 1 ELSE 0 END), 0) AS trashed_count,
      COALESCE(SUM(CASE WHEN is_trashed = 0 AND is_favorite = 1 THEN 1 ELSE 0 END), 0) AS favorite_count
    FROM files
    WHERE owner_id = ?
  `).get(ownerId);

  const byCategoryRows = db.prepare(`
    SELECT
      category,
      COUNT(*) AS file_count,
      COALESCE(SUM(size_bytes), 0) AS bytes
    FROM files
    WHERE owner_id = ? AND is_trashed = 0
    GROUP BY category
  `).all(ownerId);

  const categories = {
    document: { count: 0, bytes: 0 },
    image: { count: 0, bytes: 0 },
    video: { count: 0, bytes: 0 },
    note: { count: 0, bytes: 0 },
    other: { count: 0, bytes: 0 },
  };
  for (const row of byCategoryRows) {
    if (categories[row.category]) {
      categories[row.category] = {
        count: Number(row.file_count || 0),
        bytes: Number(row.bytes || 0),
      };
    }
  }

  const folderCount = db.prepare('SELECT COUNT(*) AS cnt FROM folders WHERE owner_id = ?').get(ownerId)?.cnt || 0;
  const quotaBytes = config.storageQuotaBytes;
  const usedBytes = Number(totals.used_bytes || 0);
  const remainingBytes = Math.max(0, quotaBytes - usedBytes);
  const percentUsed = quotaBytes > 0 ? Math.min(100, Number(((usedBytes / quotaBytes) * 100).toFixed(2))) : 0;

  return {
    quotaBytes,
    usedBytes,
    activeBytes: Number(totals.active_bytes || 0),
    trashedBytes: Number(totals.trashed_bytes || 0),
    remainingBytes,
    percentUsed,
    totalCount: Number(totals.total_count || 0),
    activeCount: Number(totals.active_count || 0),
    trashedCount: Number(totals.trashed_count || 0),
    favoriteCount: Number(totals.favorite_count || 0),
    folderCount: Number(folderCount),
    maxUploadBytes: config.maxUploadBytes,
    maxNoteBytes: config.maxNoteBytes,
    storageDriver: config.storageDriver,
    imagekitConfigured: config.imagekit.configured,
    categories,
  };
}

// Authenticated storage statistics — NEVER trusts browser-reported usage
router.get('/stats', (req, res) => {
  const db = getDatabase();
  const stats = computeStorageStats(db, req.user.id);
  return res.json(stats);
});

module.exports = { router, computeStorageStats };
