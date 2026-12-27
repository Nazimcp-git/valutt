'use strict';

const path = require('node:path');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const cookieParser = require('cookie-parser');

const { config, validateRuntimeConfig } = require('./config/environment');
const { initDatabase, getDatabase, closeDatabase } = require('./database/database');
const { cleanupExpiredSessions } = require('./services/sessions');
const { createApiRateLimiter } = require('./middleware/rate-limiter');
const { safeErrorHandler } = require('./middleware/validation');

const authRoutes = require('./routes/auth');
const pageRoutes = require('./routes/pages');
const folderRoutes = require('./routes/folders');
const { router: storageRoutes } = require('./routes/storage');
const fileRoutes = require('./routes/files');
const noteRoutes = require('./routes/notes');

function createApp() {
  const app = express();

  app.disable('x-powered-by');
  if (config.trustProxy) {
    app.set('trust proxy', 1);
  }

  // Optional HTTPS enforcement in production / behind TLS proxy
  if (config.forceHttps) {
    app.use((req, res, next) => {
      if (req.secure || req.get('x-forwarded-proto') === 'https') {
        return next();
      }
      const host = req.get('host');
      if (!host) return res.status(400).end();
      return res.redirect(301, `https://${host}${req.originalUrl}`);
    });
  }

  // Strict Helmet security headers + Content Security Policy (zero unsafe-inline scripts)
  app.use(
    helmet({
      contentSecurityPolicy: {
        useDefaults: false,
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
          imgSrc: ["'self'", 'data:', 'blob:'],
          mediaSrc: ["'self'", 'blob:'],
          fontSrc: ["'self'"],
          connectSrc: ["'self'"],
          objectSrc: ["'none'"],
          frameSrc: ["'self'", 'blob:'],
          frameAncestors: ["'none'"],
          baseUri: ["'self'"],
          formAction: ["'self'"],
          upgradeInsecureRequests: config.isProduction && config.forceHttps ? [] : null,
        },
      },
      crossOriginEmbedderPolicy: false,
      crossOriginOpenerPolicy: { policy: 'same-origin' },
      crossOriginResourcePolicy: { policy: 'same-origin' },
      referrerPolicy: { policy: 'no-referrer' },
      hsts: config.isProduction ? { maxAge: 31536000, includeSubDomains: true, preload: true } : false,
    })
  );

  app.use((req, res, next) => {
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=()');
    next();
  });

  // Strict CORS configuration (only exact configured origins)
  const allowedOriginSet = new Set(config.allowedOrigins.map((o) => o.toLowerCase()));
  app.use(
    cors({
      origin(origin, callback) {
        if (!origin) return callback(null, true);
        if (allowedOriginSet.has(origin.trim().replace(/\/+$/, '').toLowerCase())) {
          return callback(null, true);
        }
        return callback(null, false);
      },
      credentials: true,
      methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'X-CSRF-Token', 'X-Requested-With'],
      maxAge: 600,
    })
  );

  app.use(cookieParser());
  app.use(express.json({ limit: '512kb' }));
  app.use(express.urlencoded({ extended: false, limit: '256kb' }));

  // General API rate limiting (auth route also has dedicated brute-force lockout limiter)
  app.use('/api', createApiRateLimiter({ windowMs: 60 * 1000, maxRequests: 180, keyPrefix: 'api' }));

  // Block direct unauthenticated static access to private dashboard CSS/JS inside /public
  app.use(['/css/dashboard.css', '/js/dashboard.js', '/js/file-manager.js', '/js/notes.js', '/js/storage.js'], (req, res) => {
    return res.status(403).json({ error: 'Access denied.' });
  });

  // API Routes
  app.use('/api/auth', authRoutes);
  app.use('/api/folders', folderRoutes);
  app.use('/api/storage', storageRoutes);
  app.use('/api/files', fileRoutes);
  app.use('/api/notes', noteRoutes);

  // Protected private pages & protected private assets
  app.use('/', pageRoutes);

  // Public disguised editorial storefront (strictly public assets only)
  app.use(
    express.static(config.publicDir, {
      index: 'index.html',
      dotfiles: 'ignore',
      etag: true,
      maxAge: config.isProduction ? '1h' : 0,
    })
  );

  // Clean 404 for unknown API routes
  app.use('/api', (req, res) => {
    return res.status(404).json({ error: 'Endpoint not found.' });
  });

  // Unknown non-API routes redirect gently to the public editorial homepage
  app.get('/{*splat}', (req, res) => {
    return res.status(404).sendFile(path.join(config.publicDir, 'index.html'));
  });

  // Global safe error handler (no stack traces or secrets leaked)
  app.use(safeErrorHandler);

  return app;
}

function startServer() {
  validateRuntimeConfig();
  initDatabase();
  const db = getDatabase();
  cleanupExpiredSessions(db);

  // Clean expired sessions every 10 minutes
  const cleanupTimer = setInterval(() => {
    try {
      cleanupExpiredSessions(getDatabase());
    } catch (_) {
      // ignore transient cleanup failure
    }
  }, 10 * 60 * 1000);
  if (typeof cleanupTimer.unref === 'function') cleanupTimer.unref();

  const app = createApp();
  const server = app.listen(config.port, config.host, () => {
    const userCount = db.prepare('SELECT COUNT(*) AS cnt FROM users').get()?.cnt || 0;
    console.log(`[secret-vault] Server listening at http://${config.host}:${config.port} (${config.nodeEnv})`);
    console.log(`[secret-vault] Storage driver: ${config.storageDriver} | Quota: ${(config.storageQuotaBytes / (1024 ** 3)).toFixed(2)} GB`);
    if (userCount === 0) {
      console.log('[secret-vault] No master passcode configured yet. Run: npm run setup-passcode');
    }
  });

  const shutdown = () => {
    server.close(() => {
      closeDatabase();
      process.exit(0);
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  return server;
}

if (require.main === module) {
  startServer();
}

module.exports = { createApp, startServer };
