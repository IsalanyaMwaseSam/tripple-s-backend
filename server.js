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
  getClientIp,
} = require('./utils/security');

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');

const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-only-jwt-secret-change-in-production';

if (!process.env.JWT_SECRET) {
  console.warn('Warning: JWT_SECRET is not set. Set JWT_SECRET in production environment.');
}

// Security headers (allow cross-origin images for separate frontend domain)
app.use(
  helmet({
    crossOriginResourcePolicy: { policy: 'cross-origin' },
    contentSecurityPolicy: false,
  })
);

// CORS configuration
const corsOptions = process.env.CORS_ORIGIN
  ? {
      origin: process.env.CORS_ORIGIN.split(',').map((o) => o.trim()).filter(Boolean),
    }
  : {};
app.use(cors(corsOptions));

// Strict JSON body size cap to block payload flooding
app.use(express.json({ limit: '50kb' }));

// Rate limiters
const generalLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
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
  message: { message: 'You have sent several inquiries recently. Please wait 15 minutes or contact us on WhatsApp.' },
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
  if (!verified) {
    throw new Error('INVALID_IMAGE_BYTES');
  }

  const randomHex = crypto.randomBytes(8).toString('hex');
  const filename = `${Date.now()}-${randomHex}${verified.ext}`;
  const relativeKey = `uploads/${filename}`;
  const imageUrl = `/uploads/${filename}`;

  if (isR2Configured) {
    await uploadBufferToR2(file.buffer, relativeKey, verified.mime);
  } else {
    fs.writeFileSync(path.join(uploadsDir, filename), file.buffer);
  }

  return { filename, relativeKey, imageUrl };
};

const removeStoredImage = async (relativeKey) => {
  if (!relativeKey || !relativeKey.startsWith('uploads/')) return;
  const filename = path.basename(relativeKey);

  if (isR2Configured) {
    await deleteFromR2(`uploads/${filename}`);
  }

  const localPath = path.join(uploadsDir, filename);
  fs.unlink(localPath, (err) => {
    if (err && err.code !== 'ENOENT') {
      console.error('Failed to delete local image:', err);
    }
  });
};

// Multer memory storage (blocks non-image MIME types & caps file size at 6MB)
const ALLOWED_MIMES = new Set(['image/jpeg', 'image/png', 'image/gif', 'image/webp']);
const upload = multer({
  storage: multer.memoryStorage(),
  fileFilter: (req, file, cb) => {
    if (file.mimetype && ALLOWED_MIMES.has(file.mimetype.toLowerCase())) {
      cb(null, true);
    } else {
      cb(new Error('Only JPG, PNG, GIF, or WebP images are allowed'), false);
    }
  },
  limits: {
    fileSize: 6 * 1024 * 1024,
    files: 1,
  },
});

const handleImageUpload = (req, res, next) => {
  upload.single('image')(req, res, (err) => {
    if (!err) return next();
    if (err.code === 'LIMIT_FILE_SIZE') {
      return res.status(400).json({ message: 'Image is too large. Maximum size is 6MB.' });
    }
    return res.status(400).json({ message: err.message || 'Image upload failed' });
  });
};

// Strict JWT + DB token_version middleware
const authenticateToken = async (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;

  if (!token) {
    return res.status(401).json({ message: 'Authentication required' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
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

// Serve uploaded images from R2 or local disk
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
      res.set('Content-Type', obj.contentType || 'application/octet-stream');
      res.set('Cache-Control', 'public, max-age=31536000, immutable');
      res.set('X-Content-Type-Options', 'nosniff');
      return res.send(obj.buffer);
    }
  }

  return res.status(404).json({ message: 'Image not found' });
};

app.get('/uploads/:filename', serveUploadHandler);
app.get('/api/uploads/:filename', serveUploadHandler);
app.use(express.static(publicDir));

// ============================================================
// AUTHENTICATION & SECURITY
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

    // Account lockout check (5 consecutive failed attempts = 15-min lock)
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

      db.run(
        'UPDATE admins SET failed_attempts = ?, locked_until = ? WHERE id = ?',
        [attempts, lockedUntil, admin.id]
      );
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

    // Reset failed counter on success
    db.run('UPDATE admins SET failed_attempts = 0, locked_until = NULL WHERE id = ?', [admin.id]);
    logAudit(db, 'login_success', admin.username, ip, 'Signed in');
    await saveDb();

    const token = jwt.sign(
      { id: admin.id, username: admin.username, tv: admin.token_version },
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

    const strengthError = validatePasswordStrength(newPassword);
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
      { id: admin.id, username: nextUsername, tv: nextVersion },
      JWT_SECRET,
      { algorithm: 'HS256', expiresIn: '6h' }
    );

    return res.json({
      message: 'Admin credentials updated. All older sessions have been signed out.',
      token: freshToken,
      username: nextUsername,
    });
  } catch (err) {
    console.error('Change password error:', err);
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
// SITE SETTINGS, CONTACTS & LIVE THEME CMS
// ============================================================

const ALLOWED_SETTING_KEYS = new Set(Object.keys(DEFAULT_SITE_SETTINGS));

app.get('/api/settings', async (req, res) => {
  try {
    const db = await getDb();
    res.json(getSiteSettingsMap(db));
  } catch (err) {
    console.error('Get settings error:', err);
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

      const value = sanitizeText(String(rawVal ?? ''), key.includes('Body') || key.includes('Description') ? 1000 : 220);

      if ((key === 'primaryColor' || key === 'darkColor') && !isValidHexColor(value)) {
        return res.status(400).json({ message: `Invalid color code for ${key}. Use hex like #d97706.` });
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

    // Keep phoneHref automatically in sync with phoneDisplay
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

    res.json({
      message: 'Website settings & theme saved!',
      settings: getSiteSettingsMap(db),
    });
  } catch (err) {
    console.error('Update settings error:', err);
    res.status(500).json({ message: 'Failed to save settings' });
  }
});

// ============================================================
// WEBSITE VISITS ANALYTICS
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
      `SELECT path, COUNT(*) AS views
       FROM page_views
       GROUP BY path
       ORDER BY views DESC
       LIMIT 8`
    );

    const rawDaily = queryAll(
      db,
      `SELECT visit_date AS date, COUNT(*) AS views
       FROM page_views
       WHERE visit_date >= ?
       GROUP BY visit_date
       ORDER BY visit_date ASC`,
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
    console.error('Analytics summary error:', err);
    res.status(500).json({ message: 'Failed to load analytics' });
  }
});

// ============================================================
// PROJECTS CMS
// ============================================================

const formatProjectRow = (row) => ({
  id: row.id,
  title: row.title,
  location: row.location || '',
  category: row.category || 'Construction',
  description: row.description || '',
  image: row.image_url,
  featured: Boolean(row.featured),
  createdAt: row.created_at,
});

app.get('/api/projects', async (req, res) => {
  try {
    const db = await getDb();
    const rows = queryAll(db, 'SELECT * FROM projects ORDER BY id DESC');
    res.json(rows.map(formatProjectRow));
  } catch (err) {
    res.status(500).json({ message: 'Failed to fetch projects' });
  }
});

app.post('/api/projects', authenticateToken, handleImageUpload, async (req, res) => {
  try {
    const title = sanitizeText(req.body?.title, 120);
    const location = sanitizeText(req.body?.location, 120);
    const category = sanitizeText(req.body?.category || 'Construction', 60);
    const description = sanitizeText(req.body?.description, 600);
    const fallbackUrl = sanitizeText(req.body?.imageUrl, 300);

    if (!title) {
      return res.status(400).json({ message: 'Project title is required.' });
    }

    let imageKey = '';
    let imageUrl = fallbackUrl && fallbackUrl.startsWith('/img/') ? fallbackUrl : '/img/IMG-20240623-WA0157.jpg';

    if (req.file) {
      try {
        const stored = await storeVerifiedImage(req.file);
        imageKey = stored.relativeKey;
        imageUrl = stored.imageUrl;
      } catch (imgErr) {
        return res.status(400).json({ message: 'File is not a valid JPG, PNG, GIF, or WebP image.' });
      }
    }

    const db = await getDb();
    db.run(
      `INSERT INTO projects (title, location, category, description, image_key, image_url, featured, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 1, ?)`,
      [title, location, category, description, imageKey, imageUrl, new Date().toISOString()]
    );
    const inserted = queryOne(db, 'SELECT * FROM projects ORDER BY id DESC LIMIT 1');
    logAudit(db, 'project_created', req.user.username, getClientIp(req), title);
    await saveDb();

    res.status(201).json({ message: 'Project added!', project: formatProjectRow(inserted) });
  } catch (err) {
    console.error('Create project error:', err);
    res.status(500).json({ message: 'Failed to create project' });
  }
});

app.put('/api/projects/:id', authenticateToken, handleImageUpload, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const db = await getDb();
    const existing = queryOne(db, 'SELECT * FROM projects WHERE id = ?', [id]);
    if (!existing) {
      return res.status(404).json({ message: 'Project not found' });
    }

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

    let imageKey = existing.image_key;
    let imageUrl = existing.image_url;

    if (req.file) {
      try {
        const stored = await storeVerifiedImage(req.file);
        await removeStoredImage(existing.image_key);
        imageKey = stored.relativeKey;
        imageUrl = stored.imageUrl;
      } catch (imgErr) {
        return res.status(400).json({ message: 'File is not a valid JPG, PNG, GIF, or WebP image.' });
      }
    }

    db.run(
      `UPDATE projects
       SET title = ?, location = ?, category = ?, description = ?, image_key = ?, image_url = ?
       WHERE id = ?`,
      [title, location, category, description, imageKey, imageUrl, id]
    );
    const updated = queryOne(db, 'SELECT * FROM projects WHERE id = ?', [id]);
    logAudit(db, 'project_updated', req.user.username, getClientIp(req), title);
    await saveDb();

    res.json({ message: 'Project updated!', project: formatProjectRow(updated) });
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
    if (!existing) {
      return res.status(404).json({ message: 'Project not found' });
    }

    db.run('DELETE FROM projects WHERE id = ?', [id]);
    await removeStoredImage(existing.image_key);
    logAudit(db, 'project_deleted', req.user.username, getClientIp(req), existing.title);
    await saveDb();

    res.json({ message: 'Project deleted.' });
  } catch (err) {
    res.status(500).json({ message: 'Failed to delete project' });
  }
});

// ============================================================
// GALLERY CMS
// ============================================================

const formatGalleryRow = (row) => ({
  id: row.id,
  title: row.title,
  description: row.description || '',
  category: row.category || 'Construction',
  imageUrl: row.image_url,
  createdAt: row.created_at,
});

app.get('/api/gallery', async (req, res) => {
  try {
    const db = await getDb();
    const rows = queryAll(db, 'SELECT * FROM gallery_items ORDER BY id DESC');
    res.json(rows.map(formatGalleryRow));
  } catch (error) {
    res.status(500).json({ message: 'Could not load gallery items' });
  }
});

app.post('/api/gallery', authenticateToken, handleImageUpload, async (req, res) => {
  if (!req.file) {
    return res.status(400).json({ message: 'Please choose an image to upload.' });
  }

  try {
    const title = sanitizeText(req.body?.title, 120);
    const description = sanitizeText(req.body?.description, 500);
    const category = sanitizeText(req.body?.category || 'Construction', 60);

    if (!title) {
      return res.status(400).json({ message: 'Title is required.' });
    }

    let stored;
    try {
      stored = await storeVerifiedImage(req.file);
    } catch (imgErr) {
      return res.status(400).json({ message: 'File is not a valid JPG, PNG, GIF, or WebP image.' });
    }

    const db = await getDb();
    db.run(
      `INSERT INTO gallery_items (title, description, category, image_key, image_url, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [title, description, category, stored.relativeKey, stored.imageUrl, new Date().toISOString()]
    );

    const inserted = queryOne(db, 'SELECT * FROM gallery_items ORDER BY id DESC LIMIT 1');
    logAudit(db, 'gallery_uploaded', req.user.username, getClientIp(req), title);
    await saveDb();

    res.status(201).json({
      message: 'Photo uploaded successfully!',
      item: formatGalleryRow(inserted),
    });
  } catch (error) {
    console.error('Error creating gallery item:', error);
    res.status(500).json({ message: 'Could not upload photo.' });
  }
});

app.put('/api/gallery/:id', authenticateToken, handleImageUpload, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const db = await getDb();
    const existing = queryOne(db, 'SELECT * FROM gallery_items WHERE id = ?', [id]);
    if (!existing) {
      return res.status(404).json({ message: 'Gallery item not found' });
    }

    let nextImageKey = existing.image_key;
    let nextImageUrl = existing.image_url;

    if (req.file) {
      try {
        const stored = await storeVerifiedImage(req.file);
        await removeStoredImage(existing.image_key);
        nextImageKey = stored.relativeKey;
        nextImageUrl = stored.imageUrl;
      } catch (imgErr) {
        return res.status(400).json({ message: 'File is not a valid JPG, PNG, GIF, or WebP image.' });
      }
    }

    const nextTitle = sanitizeText(req.body?.title, 120) || existing.title;
    const nextDescription =
      typeof req.body?.description === 'string'
        ? sanitizeText(req.body.description, 500)
        : existing.description;
    const nextCategory = sanitizeText(req.body?.category, 60) || existing.category;

    db.run(
      `UPDATE gallery_items
       SET title = ?, description = ?, category = ?, image_key = ?, image_url = ?
       WHERE id = ?`,
      [nextTitle, nextDescription, nextCategory, nextImageKey, nextImageUrl, id]
    );

    const updated = queryOne(db, 'SELECT * FROM gallery_items WHERE id = ?', [id]);
    await saveDb();

    res.json({ message: 'Gallery photo updated!', item: formatGalleryRow(updated) });
  } catch (error) {
    console.error('Error updating gallery item:', error);
    res.status(500).json({ message: 'Could not update photo.' });
  }
});

app.delete('/api/gallery/:id', authenticateToken, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const db = await getDb();
    const existing = queryOne(db, 'SELECT * FROM gallery_items WHERE id = ?', [id]);
    if (!existing) {
      return res.status(404).json({ message: 'Gallery item not found' });
    }

    db.run('DELETE FROM gallery_items WHERE id = ?', [id]);
    await removeStoredImage(existing.image_key);
    logAudit(db, 'gallery_deleted', req.user.username, getClientIp(req), existing.title);
    await saveDb();

    res.json({ message: 'Gallery photo deleted.' });
  } catch (error) {
    res.status(500).json({ message: 'Could not delete photo.' });
  }
});

// ============================================================
// CONSULTATIONS & CLIENT INQUIRIES
// ============================================================

app.post('/api/inquiries', inquiryLimiter, async (req, res) => {
  try {
    // Silent spam honeypot field
    if (req.body?.website && String(req.body.website).trim() !== '') {
      return res.status(201).json({
        message: 'Thank you! We have received your message.',
      });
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
      return res.status(400).json({ message: 'Please provide a phone number or a valid email address.' });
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

    res.status(201).json({
      message: 'Thank you! We received your request and our engineer will contact you shortly.',
      inquiry: inserted,
    });
  } catch (error) {
    console.error('Error submitting inquiry:', error);
    res.status(500).json({ message: 'Could not send your request right now. Please try WhatsApp or call us.' });
  }
});

app.get('/api/inquiries', authenticateToken, async (req, res) => {
  try {
    const db = await getDb();
    const rows = queryAll(db, 'SELECT * FROM inquiries ORDER BY id DESC');
    res.json(rows);
  } catch (error) {
    res.status(500).json({ message: 'Failed to load inquiries' });
  }
});

app.patch('/api/inquiries/:id', authenticateToken, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const status = sanitizeText(req.body?.status, 30);
    const allowed = new Set(['new', 'reviewed', 'scheduled', 'replied']);
    if (!allowed.has(status)) {
      return res.status(400).json({ message: 'Invalid status' });
    }

    const db = await getDb();
    const existing = queryOne(db, 'SELECT * FROM inquiries WHERE id = ?', [id]);
    if (!existing) {
      return res.status(404).json({ message: 'Inquiry not found' });
    }

    db.run('UPDATE inquiries SET status = ? WHERE id = ?', [status, id]);
    const updated = queryOne(db, 'SELECT * FROM inquiries WHERE id = ?', [id]);
    await saveDb();

    res.json({ message: 'Inquiry status updated', inquiry: updated });
  } catch (error) {
    res.status(500).json({ message: 'Failed to update inquiry' });
  }
});

app.delete('/api/inquiries/:id', authenticateToken, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const db = await getDb();
    const existing = queryOne(db, 'SELECT * FROM inquiries WHERE id = ?', [id]);
    if (!existing) {
      return res.status(404).json({ message: 'Inquiry not found' });
    }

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
    });
  } catch (err) {
    res.status(500).json({ status: 'error', message: err.message });
  }
});

app.get('/', (req, res) => {
  res.send('Backend API is running!');
});

// Global JSON error fallback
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
