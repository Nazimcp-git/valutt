'use strict';

const path = require('node:path');
const express = require('express');
const { config } = require('../config/environment');
const { requirePageAuth, requireApiAuth, setNoStoreHeaders } = require('../middleware/authentication');

const router = express.Router();

const PROTECTED_PAGES = [
  '/vault',
  '/dashboard',
  '/files',
  '/documents',
  '/images',
  '/videos',
  '/notes',
  '/favorites',
  '/recent',
  '/trash',
  '/settings',
  '/storage',
  '/folders',
];

const PRIVATE_ASSET_FILES = new Map([
  ['/private-assets/css/dashboard.css', { rel: 'css/dashboard.css', type: 'text/css; charset=utf-8' }],
  ['/private-assets/js/dashboard.js', { rel: 'js/dashboard.js', type: 'application/javascript; charset=utf-8' }],
  ['/private-assets/js/file-manager.js', { rel: 'js/file-manager.js', type: 'application/javascript; charset=utf-8' }],
  ['/private-assets/js/notes.js', { rel: 'js/notes.js', type: 'application/javascript; charset=utf-8' }],
  ['/private-assets/js/storage.js', { rel: 'js/storage.js', type: 'application/javascript; charset=utf-8' }],
]);

// Protect private dashboard assets so unauthenticated visitors cannot even download vault code
for (const [routePath, asset] of PRIVATE_ASSET_FILES.entries()) {
  router.get(routePath, requireApiAuth, (req, res) => {
    setNoStoreHeaders(res);
    res.setHeader('Content-Type', asset.type);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    return res.sendFile(path.join(config.publicDir, asset.rel));
  });
}

// Server-side protected vault pages — unauthenticated requests redirect 302 to '/'
const vaultHtmlPath = path.join(config.privateViewsDir, 'vault.html');

router.get(PROTECTED_PAGES, requirePageAuth, (req, res) => {
  setNoStoreHeaders(res);
  return res.sendFile(vaultHtmlPath);
});

router.get('/folders/:id', requirePageAuth, (req, res) => {
  setNoStoreHeaders(res);
  return res.sendFile(vaultHtmlPath);
});

module.exports = router;
