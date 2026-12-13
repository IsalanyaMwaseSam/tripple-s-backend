'use strict';

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
require('dotenv').config();

const {
  getDb,
  saveDb,
  queryAll,
  queryOne,
  getSiteSettingsMap,
  logAudit,
  DEFAULT_SITE_SETTINGS,
} = require('./database/db');
const {
  isR2Configured,
  R2_BUCKET_NAME,
  R2_PREFIX,
  uploadBufferToR2,
  getObjectFromR2,
  deleteFromR2,
} = require('./services/r2Storage');
const {
  sanitizeText,
  isValidEmail,
  isValidHexColor,
  validatePasswordStrength,
  detectVerifiedImage,
  detectVerifiedMedia,
  getClientIp,
  sendAlertEmail,
} = require('./utils/security');
const createPortalRouter = require('./routes/portalRoutes');
const createCmsRouter = require('./routes/cmsRoutes');

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');

const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-only-jwt-secret-change-in-production';

if (!process.env.JWT_SECRET) {
  console.warn('Warning: JWT_SECRET is not set. Set JWT_SECRET in production environment.');
}

app.use(
  helmet({
    crossOriginResourcePolicy: { policy: 'cross-origin' },
    contentSecurityPolicy: false,
  })
);

const corsOptions = process.env.CORS_ORIGIN
  ? {
      origin: process.env.CORS_ORIGIN.split(',').map((o) => o.trim()).filter(Boolean),
    }
  : {};
app.use(cors(corsOptions));
app.use(express.json({ limit: '50kb' }));

// Rate limiters
const generalLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 140,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'Too many requests. Please slow down and try again shortly.' },
});

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'Too many login attempts from this network. Please wait 15 minutes.' },
});

const inquiryLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 6,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'You have sent several requests recently. Please wait 15 minutes or WhatsApp us.' },
});

const visitLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
});

app.use('/api/', generalLimiter);

// Local uploads cache directory
const publicDir = path.join(__dirname, 'public');
const uploadsDir = path.join(publicDir, 'uploads');
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir, { recursive: true });
}

const storeVerifiedImage = async (file) => {
  const verified = detectVerifiedImage(file.buffer);
  if (!verified) throw new Error('INVALID_IMAGE_BYTES');

  const randomHex = crypto.randomBytes(8).toString('hex');
  const filename = `${Date.now()}-${randomHex}${verified.ext}`;
  const relativeKey = `uploads/${filename}`;
  const imageUrl = `/uploads/${filename}`;

  if (isR2Configured) {
    await uploadBufferToR2(file.buffer, relativeKey, verified.mime);
  } else {
    fs.writeFileSync(path.join(uploadsDir, filename), file.buffer);
  }
  return { filename, relativeKey, imageUrl, kind: 'image' };
};

const storeVerifiedMedia = async (file) => {
  const verified = detectVerifiedMedia(file.buffer);
  if (!verified) throw new Error('INVALID_MEDIA_BYTES');

  const randomHex = crypto.randomBytes(8).toString('hex');
  const filename = `${Date.now()}-${randomHex}${verified.ext}`;
  const relativeKey = `uploads/${filename}`;
  const imageUrl = `/uploads/${filename}`;

  if (isR2Configured) {
    await uploadBufferToR2(file.buffer, relativeKey, verified.mime);
  } else {
    fs.writeFileSync(path.join(uploadsDir, filename), file.buffer);
  }
  return { filename, relativeKey, imageUrl, kind: verified.kind };
};

const removeStoredMedia = async (relativeKey) => {
  if (!relativeKey || !relativeKey.startsWith('uploads/')) return;
  const filename = path.basename(relativeKey);
  if (isR2Configured) {
    await deleteFromR2(`uploads/${filename}`);
  }
  const localPath = path.join(uploadsDir, filename);
  fs.unlink(localPath, (err) => {
    if (err && err.code !== 'ENOENT') {
      console.error('Failed to delete local media:', err);
    }
  });
};

// Image-only uploader (6MB max)
const ALLOWED_IMAGE_MIMES = new Set(['image/jpeg', 'image/png', 'image/gif', 'image/webp']);
const imageUpload = multer({
  storage: multer.memoryStorage(),
  fileFilter: (req, file, cb) => {
    if (file.mimetype && ALLOWED_IMAGE_MIMES.has(file.mimetype.toLowerCase())) {
      cb(null, true);
    } else {
      cb(new Error('Only JPG, PNG, GIF, or WebP images are allowed'), false);
    }
  },
  limits: { fileSize: 6 * 1024 * 1024, files: 1 },
});

const handleImageUpload = (req, res, next) => {
  imageUpload.single('image')(req, res, (err) => {
    if (!err) return next();
    if (err.code === 'LIMIT_FILE_SIZE') {
      return res.status(400).json({ message: 'Image is too large. Maximum size is 6MB.' });
    }
    return res.status(400).json({ message: err.message || 'Image upload failed' });
  });
};

// Multi-image uploader for Projects CMS (up to 15 photos at once, 6MB each)
const projectMultiUpload = multer({
  storage: multer.memoryStorage(),
  fileFilter: (req, file, cb) => {
    if (file.mimetype && ALLOWED_IMAGE_MIMES.has(file.mimetype.toLowerCase())) {
      cb(null, true);
    } else {
      cb(new Error('Only JPG, PNG, GIF, or WebP images are allowed'), false);
    }
  },
  limits: { fileSize: 6 * 1024 * 1024, files: 15 },
});

const handleProjectImagesUpload = (req, res, next) => {
  projectMultiUpload.fields([
    { name: 'images', maxCount: 15 },
    { name: 'image', maxCount: 1 },
  ])(req, res, (err) => {
    if (!err) return next();
    if (err.code === 'LIMIT_FILE_SIZE') {
      return res.status(400).json({ message: 'One of the photos is too large. Maximum size is 6MB per photo.' });
    }
    if (err.code === 'LIMIT_FILE_COUNT' || err.code === 'LIMIT_UNEXPECTED_FILE') {
      return res.status(400).json({ message: 'You can upload up to 15 photos at once per project.' });
    }
    return res.status(400).json({ message: err.message || 'Photo upload failed' });
  });
};

// Photo + Video uploader for Progress Updates (50MB max)
const ALLOWED_MEDIA_MIMES = new Set([
  'image/jpeg',
  'image/png',
  'image/gif',
  'image/webp',
  'video/mp4',
  'video/webm',
  'video/quicktime',
]);
const mediaUpload = multer({
  storage: multer.memoryStorage(),
  fileFilter: (req, file, cb) => {
    if (file.mimetype && ALLOWED_MEDIA_MIMES.has(file.mimetype.toLowerCase())) {
      cb(null, true);
    } else {
      cb(new Error('Only JPG, PNG, WebP, GIF photos or MP4, WebM, MOV videos are allowed'), false);
    }
  },
  limits: { fileSize: 50 * 1024 * 1024, files: 1 },
});

const handleMediaUpload = (req, res, next) => {
  mediaUpload.single('media')(req, res, (err) => {
    if (!err) return next();
    if (err.code === 'LIMIT_FILE_SIZE') {
      return res.status(400).json({ message: 'File is too large. Maximum size is 50MB.' });
    }
    return res.status(400).json({ message: err.message || 'Media upload failed' });
  });
};

// Strict Admin JWT middleware (rejects client tokens!)
const authenticateToken = async (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  if (!token) {
    return res.status(401).json({ message: 'Authentication required' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    if (decoded.role && decoded.role !== 'admin') {
      return res.status(403).json({ message: 'Admin privileges required.' });
    }

    const db = await getDb();
    const admin = queryOne(
      db,
      'SELECT id, username, token_version FROM admins WHERE id = ?',
      [decoded.id]
    );

    if (!admin || admin.token_version !== decoded.tv) {
      return res.status(401).json({ message: 'Session expired. Please sign in again.' });
    }

    req.user = { id: admin.id, username: admin.username, tv: admin.token_version };
    return next();
  } catch (err) {
    return res.status(403).json({ message: 'Invalid or expired session token' });
  }
};

// Serve uploaded images & videos with HTTP Range support (for mobile video playback)
const serveUploadHandler = async (req, res) => {
  const filename = path.basename(req.params.filename || '');
  if (!filename || !/^[a-zA-Z0-9._-]+$/.test(filename)) {
    return res.status(400).json({ message: 'Invalid filename' });
  }

  const localPath = path.join(uploadsDir, filename);
  if (fs.existsSync(localPath)) {
    res.set('Cache-Control', 'public, max-age=31536000, immutable');
    res.set('X-Content-Type-Options', 'nosniff');
    return res.sendFile(localPath);
  }

  if (isR2Configured) {
    const obj = await getObjectFromR2(`uploads/${filename}`);
    if (obj && obj.buffer) {
      const total = obj.buffer.length;
      const contentType = obj.contentType || 'application/octet-stream';
      res.set('Accept-Ranges', 'bytes');
      res.set('Cache-Control', 'public, max-age=31536000, immutable');
      res.set('X-Content-Type-Options', 'nosniff');

      const rangeHeader = req.headers.range;
      if (rangeHeader && rangeHeader.startsWith('bytes=')) {
        const [startStr, endStr] = rangeHeader.replace('bytes=', '').split('-');
        const start = parseInt(startStr, 10) || 0;
        const end = endStr ? Math.min(total - 1, parseInt(endStr, 10)) : total - 1;
        if (start >= total || start > end) {
          res.status(416).set('Content-Range', `bytes */${total}`);
          return res.end();
        }
        const chunk = obj.buffer.subarray(start, end + 1);
        res.status(206).set({
          'Content-Range': `bytes ${start}-${end}/${total}`,
          'Content-Length': chunk.length,
          'Content-Type': contentType,
        });
        return res.send(chunk);
      }

      res.set('Content-Type', contentType);
      res.set('Content-Length', total);
      return res.send(obj.buffer);
    }
  }

  return res.status(404).json({ message: 'Media file not found' });
};

app.get('/uploads/:filename', serveUploadHandler);
app.get('/api/uploads/:filename', serveUploadHandler);
app.use(express.static(publicDir));

// Mount Client Portal + Admin CRM routes and CMS routes
app.use(
  '/api',
  createPortalRouter({
    JWT_SECRET,
    authenticateAdmin: authenticateToken,
    handleMediaUpload,
    storeVerifiedMedia,
    removeStoredMedia,
  })
);
app.use(
  '/api',
  createCmsRouter({
    authenticateAdmin: authenticateToken,
    handleImageUpload,
    storeVerifiedImage,
    removeStoredMedia,
  })
);

// ============================================================
// ADMIN AUTHENTICATION & SECURITY
// ============================================================

app.post('/api/login', loginLimiter, async (req, res) => {
  try {
    const username = sanitizeText(req.body?.username, 64);
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const ip = getClientIp(req);

    if (!username || !password) {
      return res.status(400).json({ message: 'Username and password are required.' });
    }

    const db = await getDb();
    const admin = queryOne(db, 'SELECT * FROM admins WHERE username = ?', [username]);

    if (!admin) {
      logAudit(db, 'login_failed', username, ip, 'Unknown username');
      await saveDb();
      return res.status(401).json({ message: 'Invalid username or password.' });
    }

    if (admin.locked_until && new Date(admin.locked_until) > new Date()) {
      const minsLeft = Math.ceil((new Date(admin.locked_until) - new Date()) / 60000);
      return res.status(423).json({
        message: `Account temporarily locked for security. Try again in ${minsLeft} minute(s).`,
      });
    }

    const isMatch = bcrypt.compareSync(password, admin.password_hash);
    if (!isMatch) {
      const attempts = (admin.failed_attempts || 0) + 1;
      const lockedUntil =
        attempts >= 5 ? new Date(Date.now() + 15 * 60 * 1000).toISOString() : null;

      db.run('UPDATE admins SET failed_attempts = ?, locked_until = ? WHERE id = ?', [
        attempts,
        lockedUntil,
        admin.id,
      ]);
      logAudit(
        db,
        'login_failed',
        username,
        ip,
        lockedUntil ? 'Locked after 5 failed attempts' : `Failed attempt #${attempts}`
      );
      await saveDb();

      return res.status(401).json({
        message: lockedUntil
          ? 'Too many wrong passwords. Account locked for 15 minutes.'
          : 'Invalid username or password.',
      });
    }

    db.run('UPDATE admins SET failed_attempts = 0, locked_until = NULL WHERE id = ?', [admin.id]);
    logAudit(db, 'login_success', admin.username, ip, 'Signed in');
    await saveDb();

    const token = jwt.sign(
      { id: admin.id, username: admin.username, role: 'admin', tv: admin.token_version },
      JWT_SECRET,
      { algorithm: 'HS256', expiresIn: '6h' }
    );

    return res.json({ message: 'Login successful', token, username: admin.username });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({ message: 'Login failed due to a server error.' });
  }
});

app.get('/api/verify', authenticateToken, (req, res) => {
  res.json({ valid: true, user: { id: req.user.id, username: req.user.username } });
});

app.post('/api/admin/change-password', authenticateToken, async (req, res) => {
  try {
    const currentPassword =
      typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
    const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';
    const newUsername = sanitizeText(req.body?.newUsername, 64);

    if (!currentPassword || !newPassword) {
      return res.status(400).json({ message: 'Current password and new password are required.' });
    }

    const strengthError = validatePasswordStrength(newPassword, 10);
    if (strengthError) {
      return res.status(400).json({ message: strengthError });
    }

    const db = await getDb();
    const admin = queryOne(db, 'SELECT * FROM admins WHERE id = ?', [req.user.id]);
    if (!admin || !bcrypt.compareSync(currentPassword, admin.password_hash)) {
      return res.status(401).json({ message: 'Current password is incorrect.' });
    }

    const nextUsername = newUsername && newUsername.length >= 3 ? newUsername : admin.username;
    const nextHash = bcrypt.hashSync(newPassword, 12);
    const nextVersion = (admin.token_version || 1) + 1;

    db.run(
      `UPDATE admins
       SET username = ?, password_hash = ?, token_version = ?, failed_attempts = 0, locked_until = NULL, updated_at = ?
       WHERE id = ?`,
      [nextUsername, nextHash, nextVersion, new Date().toISOString(), admin.id]
    );
    logAudit(db, 'password_changed', nextUsername, getClientIp(req), 'Password/credentials updated');
    await saveDb();

    const freshToken = jwt.sign(
      { id: admin.id, username: nextUsername, role: 'admin', tv: nextVersion },
      JWT_SECRET,
      { algorithm: 'HS256', expiresIn: '6h' }
    );

    return res.json({
      message: 'Admin credentials updated. All older sessions have been signed out.',
      token: freshToken,
      username: nextUsername,
    });
  } catch (err) {
    return res.status(500).json({ message: 'Could not update password.' });
  }
});

app.get('/api/admin/audit-logs', authenticateToken, async (req, res) => {
  try {
    const db = await getDb();
    const logs = queryAll(db, 'SELECT * FROM audit_logs ORDER BY id DESC LIMIT 40');
    res.json(logs);
  } catch (err) {
    res.status(500).json({ message: 'Failed to load security logs' });
  }
});

// ============================================================
// SITE SETTINGS & LIVE THEME CMS
// ============================================================

const ALLOWED_SETTING_KEYS = new Set(Object.keys(DEFAULT_SITE_SETTINGS));

app.get('/api/settings', async (req, res) => {
  try {
    const db = await getDb();
    res.json(getSiteSettingsMap(db));
  } catch (err) {
    res.status(500).json({ message: 'Failed to load site settings' });
  }
});

app.put('/api/settings', authenticateToken, async (req, res) => {
  try {
    const incoming = req.body || {};
    const db = await getDb();
    const now = new Date().toISOString();
    const updatedKeys = [];

    for (const [key, rawVal] of Object.entries(incoming)) {
      if (!ALLOWED_SETTING_KEYS.has(key)) continue;

      const value = sanitizeText(
        String(rawVal ?? ''),
        key.includes('Body') || key.includes('Description') ? 1000 : 220
      );

      if ((key === 'primaryColor' || key === 'darkColor') && !isValidHexColor(value)) {
        return res.status(400).json({ message: `Invalid color code for ${key}.` });
      }
      if (key === 'email' && value && !isValidEmail(value)) {
        return res.status(400).json({ message: 'Please enter a valid email address.' });
      }

      db.run(
        `INSERT INTO site_settings (key, value, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
        [key, value, now]
      );
      updatedKeys.push(key);
    }

    if (incoming.phoneDisplay) {
      const digits = String(incoming.phoneDisplay).replace(/[^+\d]/g, '');
      if (digits) {
        db.run(
          `INSERT INTO site_settings (key, value, updated_at) VALUES ('phoneHref', ?, ?)
           ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
          [`tel:${digits}`, now]
        );
      }
    }

    logAudit(db, 'settings_updated', req.user.username, getClientIp(req), `Updated: ${updatedKeys.join(', ')}`);
    await saveDb();

    res.json({ message: 'Website settings & theme saved!', settings: getSiteSettingsMap(db) });
  } catch (err) {
    res.status(500).json({ message: 'Failed to save settings' });
  }
});

// ============================================================
// ANALYTICS
// ============================================================

app.post('/api/analytics/visit', visitLimiter, async (req, res) => {
  try {
    const rawPath = sanitizeText(req.body?.path || '/', 120);
    if (!rawPath.startsWith('/') || rawPath.startsWith('/admin')) {
      return res.json({ tracked: false });
    }

    const device = req.body?.device === 'mobile' ? 'mobile' : 'desktop';
    const referrer = sanitizeText(req.body?.referrer || '', 120);
    const now = new Date();
    const visitDate = now.toISOString().slice(0, 10);

    const db = await getDb();
    db.run(
      `INSERT INTO page_views (path, device, referrer, visit_date, created_at)
       VALUES (?, ?, ?, ?, ?)`,
      [rawPath, device, referrer, visitDate, now.toISOString()]
    );
    await saveDb();
    res.status(201).json({ tracked: true });
  } catch (err) {
    res.status(200).json({ tracked: false });
  }
});

app.get('/api/analytics/summary', authenticateToken, async (req, res) => {
  try {
    const db = await getDb();
    const today = new Date().toISOString().slice(0, 10);
    const sevenDaysAgo = new Date(Date.now() - 6 * 86400000).toISOString().slice(0, 10);

    const totalVisits = queryOne(db, 'SELECT COUNT(*) AS count FROM page_views')?.count || 0;
    const todayVisits =
      queryOne(db, 'SELECT COUNT(*) AS count FROM page_views WHERE visit_date = ?', [today])
        ?.count || 0;
    const last7DaysVisits =
      queryOne(db, 'SELECT COUNT(*) AS count FROM page_views WHERE visit_date >= ?', [
        sevenDaysAgo,
      ])?.count || 0;
    const mobileCount =
      queryOne(db, "SELECT COUNT(*) AS count FROM page_views WHERE device = 'mobile'")?.count || 0;
    const desktopCount = Math.max(0, totalVisits - mobileCount);

    const topPages = queryAll(
      db,
      `SELECT path, COUNT(*) AS views FROM page_views GROUP BY path ORDER BY views DESC LIMIT 8`
    );

    const rawDaily = queryAll(
      db,
      `SELECT visit_date AS date, COUNT(*) AS views FROM page_views WHERE visit_date >= ? GROUP BY visit_date ORDER BY visit_date ASC`,
      [sevenDaysAgo]
    );
    const dailyMap = new Map(rawDaily.map((r) => [r.date, r.views]));
    const dailySeries = [];
    for (let i = 6; i >= 0; i -= 1) {
      const d = new Date(Date.now() - i * 86400000).toISOString().slice(0, 10);
      dailySeries.push({ date: d, views: dailyMap.get(d) || 0 });
    }

    res.json({
      totalVisits,
      todayVisits,
      last7DaysVisits,
      mobileCount,
      desktopCount,
      topPages,
      dailySeries,
    });
  } catch (err) {
    res.status(500).json({ message: 'Failed to load analytics' });
  }
});

// ============================================================
// PORTFOLIO PROJECTS CMS (Supports Multiple Photos Per Project)
// ============================================================

const parseProjectMedia = (row) => {
  let list = [];
  if (row.images_json) {
    try {
      const parsed = JSON.parse(row.images_json);
      if (Array.isArray(parsed)) {
        list = parsed
          .filter((item) => item && typeof item.url === 'string' && item.url.trim())
          .map((item) => ({ key: item.key || '', url: item.url }));
      }
    } catch (e) {
      list = [];
    }
  }
  if (list.length === 0 && row.image_url) {
    list = [{ key: row.image_key || '', url: row.image_url }];
  }
  return list;
};

const extractUploadedFiles = (req) => {
  const files = [];
  if (req.files && typeof req.files === 'object') {
    if (Array.isArray(req.files.images)) files.push(...req.files.images);
    if (Array.isArray(req.files.image)) files.push(...req.files.image);
  } else if (req.file) {
    files.push(req.file);
  }
  return files;
};

const formatProjectRow = (row) => {
  const mediaList = parseProjectMedia(row);
  const urls = mediaList.map((m) => m.url);
  return {
    id: row.id,
    title: row.title,
    location: row.location || '',
    category: row.category || 'Construction',
    description: row.description || '',
    image: urls[0] || row.image_url || '/img/IMG-20240623-WA0157.jpg',
    images: urls.length > 0 ? urls : [row.image_url || '/img/IMG-20240623-WA0157.jpg'],
    featured: Boolean(row.featured),
    createdAt: row.created_at,
  };
};

app.get('/api/projects', async (req, res) => {
  try {
    const db = await getDb();
    res.json(queryAll(db, 'SELECT * FROM projects ORDER BY id DESC').map(formatProjectRow));
  } catch (err) {
    res.status(500).json({ message: 'Failed to fetch projects' });
  }
});

app.post('/api/projects', authenticateToken, handleProjectImagesUpload, async (req, res) => {
  try {
    const title = sanitizeText(req.body?.title, 120);
    const location = sanitizeText(req.body?.location, 120);
    const category = sanitizeText(req.body?.category || 'Construction', 60);
    const description = sanitizeText(req.body?.description, 600);
    if (!title) return res.status(400).json({ message: 'Project title is required.' });

    const uploadedFiles = extractUploadedFiles(req);
    const storedList = [];

    for (const file of uploadedFiles) {
      try {
        const stored = await storeVerifiedImage(file);
        storedList.push({ key: stored.relativeKey, url: stored.imageUrl });
      } catch (e) {
        for (const s of storedList) await removeStoredMedia(s.key);
        return res.status(400).json({
          message: 'One of the uploaded files is not a valid JPG, PNG, GIF, or WebP image.',
        });
      }
    }

    if (storedList.length === 0) {
      storedList.push({ key: '', url: '/img/IMG-20240623-WA0157.jpg' });
    }

    const cover = storedList[0];
    const db = await getDb();
    db.run(
      `INSERT INTO projects (title, location, category, description, image_key, image_url, images_json, featured, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)`,
      [
        title,
        location,
        category,
        description,
        cover.key,
        cover.url,
        JSON.stringify(storedList),
        new Date().toISOString(),
      ]
    );
    const inserted = queryOne(db, 'SELECT * FROM projects ORDER BY id DESC LIMIT 1');
    logAudit(
      db,
      'project_created',
      req.user.username,
      getClientIp(req),
      `${title} (${storedList.length} photo${storedList.length === 1 ? '' : 's'})`
    );
    await saveDb();
    res.status(201).json({
      message: `Project added with ${storedList.length} photo${storedList.length === 1 ? '' : 's'}!`,
      project: formatProjectRow(inserted),
    });
  } catch (err) {
    console.error('Create project error:', err);
    res.status(500).json({ message: 'Failed to create project' });
  }
});

app.put('/api/projects/:id', authenticateToken, handleProjectImagesUpload, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const db = await getDb();
    const existing = queryOne(db, 'SELECT * FROM projects WHERE id = ?', [id]);
    if (!existing) return res.status(404).json({ message: 'Project not found' });

    const title = sanitizeText(req.body?.title, 120) || existing.title;
    const location =
      typeof req.body?.location === 'string'
        ? sanitizeText(req.body.location, 120)
        : existing.location;
    const category = sanitizeText(req.body?.category, 60) || existing.category;
    const description =
      typeof req.body?.description === 'string'
        ? sanitizeText(req.body.description, 600)
        : existing.description;

    const currentMedia = parseProjectMedia(existing);
    let keptMedia = [...currentMedia];

    if (typeof req.body?.keepImages === 'string') {
      try {
        const keepUrls = JSON.parse(req.body.keepImages);
        if (Array.isArray(keepUrls)) {
          const byUrl = new Map(currentMedia.map((m) => [m.url, m]));
          keptMedia = keepUrls
            .filter((u) => typeof u === 'string' && byUrl.has(u))
            .map((u) => byUrl.get(u));
        }
      } catch (e) {
        // Ignore malformed keepImages and keep existing
      }
    }

    const uploadedFiles = extractUploadedFiles(req);
    const newlyStored = [];
    for (const file of uploadedFiles) {
      if (keptMedia.length + newlyStored.length >= 20) break;
      try {
        const stored = await storeVerifiedImage(file);
        newlyStored.push({ key: stored.relativeKey, url: stored.imageUrl });
      } catch (e) {
        for (const s of newlyStored) await removeStoredMedia(s.key);
        return res.status(400).json({
          message: 'One of the uploaded files is not a valid JPG, PNG, GIF, or WebP image.',
        });
      }
    }

    let finalMedia = [...keptMedia, ...newlyStored];
    if (finalMedia.length === 0) {
      finalMedia = [{ key: '', url: '/img/IMG-20240623-WA0157.jpg' }];
    }

    // Delete any removed R2/local images
    const finalKeys = new Set(finalMedia.map((m) => m.key).filter(Boolean));
    for (const oldItem of currentMedia) {
      if (oldItem.key && !finalKeys.has(oldItem.key)) {
        await removeStoredMedia(oldItem.key);
      }
    }

    const cover = finalMedia[0];
    db.run(
      `UPDATE projects
       SET title = ?, location = ?, category = ?, description = ?, image_key = ?, image_url = ?, images_json = ?
       WHERE id = ?`,
      [
        title,
        location,
        category,
        description,
        cover.key,
        cover.url,
        JSON.stringify(finalMedia),
        id,
      ]
    );
    const updated = queryOne(db, 'SELECT * FROM projects WHERE id = ?', [id]);
    await saveDb();
    res.json({
      message: `Project updated (${finalMedia.length} photo${finalMedia.length === 1 ? '' : 's'})!`,
      project: formatProjectRow(updated),
    });
  } catch (err) {
    console.error('Update project error:', err);
    res.status(500).json({ message: 'Failed to update project' });
  }
});

app.delete('/api/projects/:id', authenticateToken, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const db = await getDb();
    const existing = queryOne(db, 'SELECT * FROM projects WHERE id = ?', [id]);
    if (!existing) return res.status(404).json({ message: 'Project not found' });

    const allMedia = parseProjectMedia(existing);
    db.run('DELETE FROM projects WHERE id = ?', [id]);
    for (const m of allMedia) {
      if (m.key) await removeStoredMedia(m.key);
    }
    if (existing.image_key && !allMedia.some((m) => m.key === existing.image_key)) {
      await removeStoredMedia(existing.image_key);
    }
    await saveDb();
    res.json({ message: 'Project deleted.' });
  } catch (err) {
    res.status(500).json({ message: 'Failed to delete project' });
  }
});

// ============================================================
// GALLERY CMS (Supports Grouped Multi-Photo Albums)
// ============================================================

const formatGalleryRow = (row) => {
  const mediaList = parseProjectMedia(row);
  const urls = mediaList.map((m) => m.url);
  return {
    id: row.id,
    title: row.title,
    description: row.description || '',
    category: row.category || 'Construction',
    imageUrl: urls[0] || row.image_url,
    images: urls.length > 0 ? urls : [row.image_url],
    createdAt: row.created_at,
  };
};

app.get('/api/gallery', async (req, res) => {
  try {
    const db = await getDb();
    res.json(queryAll(db, 'SELECT * FROM gallery_items ORDER BY id DESC').map(formatGalleryRow));
  } catch (error) {
    res.status(500).json({ message: 'Could not load gallery items' });
  }
});

app.post('/api/gallery', authenticateToken, handleProjectImagesUpload, async (req, res) => {
  const uploadedFiles = extractUploadedFiles(req);
  if (uploadedFiles.length === 0) {
    return res.status(400).json({ message: 'Please choose at least one image to upload.' });
  }
  try {
    const title = sanitizeText(req.body?.title, 120);
    const description = sanitizeText(req.body?.description, 500);
    const category = sanitizeText(req.body?.category || 'Construction', 60);
    if (!title) return res.status(400).json({ message: 'Title is required.' });

    const storedList = [];
    for (const file of uploadedFiles) {
      try {
        const stored = await storeVerifiedImage(file);
        storedList.push({ key: stored.relativeKey, url: stored.imageUrl });
      } catch (e) {
        for (const s of storedList) await removeStoredMedia(s.key);
        return res.status(400).json({
          message: 'One of the uploaded files is not a valid JPG, PNG, GIF, or WebP image.',
        });
      }
    }

    const cover = storedList[0];
    const db = await getDb();
    db.run(
      `INSERT INTO gallery_items (title, description, category, image_key, image_url, images_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        title,
        description,
        category,
        cover.key,
        cover.url,
        JSON.stringify(storedList),
        new Date().toISOString(),
      ]
    );
    const inserted = queryOne(db, 'SELECT * FROM gallery_items ORDER BY id DESC LIMIT 1');
    logAudit(
      db,
      'gallery_created',
      req.user.username,
      getClientIp(req),
      `${title} (${storedList.length} photo${storedList.length === 1 ? '' : 's'})`
    );
    await saveDb();
    res.status(201).json({
      message: `Gallery album uploaded with ${storedList.length} photo${storedList.length === 1 ? '' : 's'}!`,
      item: formatGalleryRow(inserted),
    });
  } catch (error) {
    console.error('Create gallery error:', error);
    res.status(500).json({ message: 'Could not upload gallery photos.' });
  }
});

app.put('/api/gallery/:id', authenticateToken, handleProjectImagesUpload, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const db = await getDb();
    const existing = queryOne(db, 'SELECT * FROM gallery_items WHERE id = ?', [id]);
    if (!existing) return res.status(404).json({ message: 'Gallery item not found' });

    const nextTitle = sanitizeText(req.body?.title, 120) || existing.title;
    const nextDescription =
      typeof req.body?.description === 'string'
        ? sanitizeText(req.body.description, 500)
        : existing.description;
    const nextCategory = sanitizeText(req.body?.category, 60) || existing.category;

    const currentMedia = parseProjectMedia(existing);
    let keptMedia = [...currentMedia];

    if (typeof req.body?.keepImages === 'string') {
      try {
        const keepUrls = JSON.parse(req.body.keepImages);
        if (Array.isArray(keepUrls)) {
          const byUrl = new Map(currentMedia.map((m) => [m.url, m]));
          keptMedia = keepUrls
            .filter((u) => typeof u === 'string' && byUrl.has(u))
            .map((u) => byUrl.get(u));
        }
      } catch (e) {
        // Keep existing on malformed keepImages
      }
    }

    const uploadedFiles = extractUploadedFiles(req);
    const newlyStored = [];
    for (const file of uploadedFiles) {
      if (keptMedia.length + newlyStored.length >= 20) break;
      try {
        const stored = await storeVerifiedImage(file);
        newlyStored.push({ key: stored.relativeKey, url: stored.imageUrl });
      } catch (e) {
        for (const s of newlyStored) await removeStoredMedia(s.key);
        return res.status(400).json({
          message: 'One of the uploaded files is not a valid JPG, PNG, GIF, or WebP image.',
        });
      }
    }

    const finalMedia = [...keptMedia, ...newlyStored];
    if (finalMedia.length === 0) {
      return res.status(400).json({
        message: 'A gallery album must keep at least one photo (or upload a new photo).',
      });
    }

    // Delete any removed R2/local images
    const finalKeys = new Set(finalMedia.map((m) => m.key).filter(Boolean));
    for (const oldItem of currentMedia) {
      if (oldItem.key && !finalKeys.has(oldItem.key)) {
        await removeStoredMedia(oldItem.key);
      }
    }

    const cover = finalMedia[0];
    db.run(
      `UPDATE gallery_items
       SET title = ?, description = ?, category = ?, image_key = ?, image_url = ?, images_json = ?
       WHERE id = ?`,
      [
        nextTitle,
        nextDescription,
        nextCategory,
        cover.key,
        cover.url,
        JSON.stringify(finalMedia),
        id,
      ]
    );
    const updated = queryOne(db, 'SELECT * FROM gallery_items WHERE id = ?', [id]);
    await saveDb();
    res.json({
      message: `Gallery album updated (${finalMedia.length} photo${finalMedia.length === 1 ? '' : 's'})!`,
      item: formatGalleryRow(updated),
    });
  } catch (error) {
    console.error('Update gallery error:', error);
    res.status(500).json({ message: 'Could not update gallery album.' });
  }
});

app.delete('/api/gallery/:id', authenticateToken, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const db = await getDb();
    const existing = queryOne(db, 'SELECT * FROM gallery_items WHERE id = ?', [id]);
    if (!existing) return res.status(404).json({ message: 'Gallery item not found' });

    const allMedia = parseProjectMedia(existing);
    db.run('DELETE FROM gallery_items WHERE id = ?', [id]);
    for (const m of allMedia) {
      if (m.key) await removeStoredMedia(m.key);
    }
    if (existing.image_key && !allMedia.some((m) => m.key === existing.image_key)) {
      await removeStoredMedia(existing.image_key);
    }
    await saveDb();
    res.json({ message: 'Gallery album deleted.' });
  } catch (error) {
    res.status(500).json({ message: 'Could not delete gallery album.' });
  }
});

// ============================================================
// CONSULTATIONS & INQUIRIES
// ============================================================

app.post('/api/inquiries', inquiryLimiter, async (req, res) => {
  try {
    if (req.body?.website && String(req.body.website).trim() !== '') {
      return res.status(201).json({ message: 'Thank you! We received your message.' });
    }

    const name = sanitizeText(req.body?.name, 100);
    const email = sanitizeText(req.body?.email, 150);
    const phone = sanitizeText(req.body?.phone, 40);
    const subject = sanitizeText(req.body?.subject || 'Consultation Request', 120);
    const serviceType = sanitizeText(req.body?.serviceType || '', 80);
    const location = sanitizeText(req.body?.location || '', 120);
    const preferredDate = sanitizeText(req.body?.preferredDate || '', 40);
    const budgetRange = sanitizeText(req.body?.budgetRange || '', 80);
    const contactMethod = sanitizeText(req.body?.contactMethod || 'WhatsApp', 30);
    const message = sanitizeText(req.body?.message, 1500);

    if (!name || !message) {
      return res.status(400).json({ message: 'Please enter your name and tell us what you need.' });
    }
    if (!phone && (!email || !isValidEmail(email))) {
      return res.status(400).json({ message: 'Please provide a phone number or valid email address.' });
    }
    if (email && !isValidEmail(email)) {
      return res.status(400).json({ message: 'Please enter a valid email address.' });
    }

    const db = await getDb();
    db.run(
      `INSERT INTO inquiries
        (name, email, phone, subject, service_type, location, preferred_date, budget_range, contact_method, message, status, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?)`,
      [
        name,
        email,
        phone,
        subject,
        serviceType,
        location,
        preferredDate,
        budgetRange,
        contactMethod,
        message,
        new Date().toISOString(),
      ]
    );
    const inserted = queryOne(db, 'SELECT * FROM inquiries ORDER BY id DESC LIMIT 1');
    await saveDb();

    sendAlertEmail(
      `New Consultation Request from ${name} (${serviceType || 'General'})`,
      `<h3>New Triple S Consultation Request</h3>
       <p><strong>Name:</strong> ${name}<br/>
       <strong>Phone:</strong> ${phone || '—'}<br/>
       <strong>Email:</strong> ${email || '—'}<br/>
       <strong>Service:</strong> ${serviceType || '—'}<br/>
       <strong>Location:</strong> ${location || '—'}<br/>
       <strong>Budget:</strong> ${budgetRange || '—'}<br/>
       <strong>Prefers:</strong> ${contactMethod}</p>
       <p>${message}</p>`
    );

    res.status(201).json({
      message: 'Thank you! We received your request and our engineer will contact you shortly.',
      inquiry: inserted,
    });
  } catch (error) {
    res.status(500).json({ message: 'Could not send request right now. Please try WhatsApp or call us.' });
  }
});

app.get('/api/inquiries', authenticateToken, async (req, res) => {
  try {
    const db = await getDb();
    res.json(queryAll(db, 'SELECT * FROM inquiries ORDER BY id DESC'));
  } catch (error) {
    res.status(500).json({ message: 'Failed to load inquiries' });
  }
});

app.patch('/api/inquiries/:id', authenticateToken, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const status = sanitizeText(req.body?.status, 30);
    if (!['new', 'reviewed', 'scheduled', 'replied'].includes(status)) {
      return res.status(400).json({ message: 'Invalid status' });
    }
    const db = await getDb();
    db.run('UPDATE inquiries SET status = ? WHERE id = ?', [status, id]);
    const updated = queryOne(db, 'SELECT * FROM inquiries WHERE id = ?', [id]);
    await saveDb();
    res.json({ message: 'Inquiry updated', inquiry: updated });
  } catch (error) {
    res.status(500).json({ message: 'Failed to update inquiry' });
  }
});

app.delete('/api/inquiries/:id', authenticateToken, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const db = await getDb();
    db.run('DELETE FROM inquiries WHERE id = ?', [id]);
    await saveDb();
    res.json({ message: 'Inquiry deleted' });
  } catch (error) {
    res.status(500).json({ message: 'Failed to delete inquiry' });
  }
});

// ============================================================
// HEALTH CHECK
// ============================================================

app.get('/api/health', async (req, res) => {
  try {
    await getDb();
    res.json({
      status: 'ok',
      db: 'sqlite',
      storage: isR2Configured ? 'cloudflare-r2' : 'local',
      bucket: isR2Configured ? R2_BUCKET_NAME : null,
      prefix: isR2Configured ? R2_PREFIX : null,
      emailAlerts: Boolean(process.env.RESEND_API_KEY && process.env.ALERT_EMAIL),
    });
  } catch (err) {
    res.status(500).json({ status: 'error', message: err.message });
  }
});

app.get('/', (req, res) => {
  res.send('Backend API is running!');
});

app.use((err, req, res, next) => {
  console.error('Unhandled error:', err.message);
  res.status(err.status || 500).json({ message: 'Something went wrong on the server.' });
});

getDb()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Server running on port ${PORT} (storage: ${isR2Configured ? 'Cloudflare R2' : 'local'})`);
    });
  })
  .catch((err) => {
    console.error('Fatal: failed to initialize database:', err);
    process.exit(1);
  });
