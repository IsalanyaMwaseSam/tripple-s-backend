'use strict';

const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
require('dotenv').config();

const { getDb, saveDb, queryAll, queryOne } = require('./database/db');
const {
  isR2Configured,
  R2_BUCKET_NAME,
  R2_PREFIX,
  uploadBufferToR2,
  getObjectFromR2,
  deleteFromR2,
} = require('./services/r2Storage');

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-only-jwt-secret-change-in-production';

if (!process.env.JWT_SECRET) {
  console.warn('Warning: JWT_SECRET is not set. Using fallback secret for local development only.');
}

// Local uploads cache directory (used for local fallback & local caching)
const publicDir = path.join(__dirname, 'public');
const uploadsDir = path.join(publicDir, 'uploads');
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir, { recursive: true });
}

const MIME_BY_EXT = {
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
};

const getMimeType = (filename) => {
  const ext = path.extname(filename).toLowerCase();
  return MIME_BY_EXT[ext] || 'application/octet-stream';
};

const sanitizeFilename = (originalName) => {
  const safe = originalName.replace(/[^a-zA-Z0-9._-]/g, '_');
  return `${Date.now()}-${safe}`;
};

const storeUploadedImage = async (file) => {
  const filename = sanitizeFilename(file.originalname);
  const relativeKey = `uploads/${filename}`;
  const imageUrl = `/uploads/${filename}`;

  if (isR2Configured) {
    await uploadBufferToR2(file.buffer, relativeKey, file.mimetype || getMimeType(filename));
  } else {
    fs.writeFileSync(path.join(uploadsDir, filename), file.buffer);
  }

  return { filename, relativeKey, imageUrl };
};

const removeStoredImage = async (relativeKey) => {
  if (!relativeKey) return;
  const filename = path.basename(relativeKey);

  if (isR2Configured) {
    await deleteFromR2(`uploads/${filename}`);
  }

  const localPath = path.join(uploadsDir, filename);
  fs.unlink(localPath, (err) => {
    if (err && err.code !== 'ENOENT') {
      console.error('Failed to delete local image cache:', err);
    }
  });
};

// Multer memory storage (supports both R2 cloud upload and local disk fallback)
const upload = multer({
  storage: multer.memoryStorage(),
  fileFilter: (req, file, cb) => {
    if (file.mimetype && file.mimetype.startsWith('image/')) {
      cb(null, true);
    } else {
      cb(new Error('Only image files are allowed'), false);
    }
  },
  limits: {
    fileSize: 8 * 1024 * 1024, // 8MB limit
    files: 1,
  },
});

const handleImageUpload = (req, res, next) => {
  upload.single('image')(req, res, (err) => {
    if (!err) return next();
    console.error('File upload error:', err);
    if (err.code === 'LIMIT_FILE_SIZE') {
      return res.status(400).json({ message: 'File too large. Maximum size is 8MB.' });
    }
    if (err.message === 'Only image files are allowed') {
      return res.status(400).json({ message: 'Only image files are allowed' });
    }
    return res.status(400).json({ message: 'File upload failed', error: err.message });
  });
};

// Middleware to verify JWT token
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ message: 'Authentication required' });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ message: 'Invalid or expired token' });
    }
    req.user = user;
    next();
  });
};

// CORS configuration
const corsOptions = process.env.CORS_ORIGIN
  ? {
      origin: process.env.CORS_ORIGIN.split(',').map((o) => o.trim()).filter(Boolean),
    }
  : {};

app.use(cors(corsOptions));
app.use(express.json());

// Serve uploaded images from R2 (when configured) or local disk
const serveUploadHandler = async (req, res) => {
  const filename = path.basename(req.params.filename || '');
  if (!filename) {
    return res.status(400).json({ message: 'Invalid filename' });
  }

  const localPath = path.join(uploadsDir, filename);
  if (fs.existsSync(localPath)) {
    res.set('Cache-Control', 'public, max-age=31536000, immutable');
    return res.sendFile(localPath);
  }

  if (isR2Configured) {
    const obj = await getObjectFromR2(`uploads/${filename}`);
    if (obj && obj.buffer) {
      res.set('Content-Type', obj.contentType || getMimeType(filename));
      res.set('Cache-Control', 'public, max-age=31536000, immutable');
      return res.send(obj.buffer);
    }
  }

  return res.status(404).json({ message: 'Image not found' });
};

app.get('/uploads/:filename', serveUploadHandler);
app.get('/api/uploads/:filename', serveUploadHandler);
app.use(express.static(publicDir));

// Admin user (configurable via ADMIN_USERNAME and ADMIN_PASSWORD env vars)
const users = [
  {
    id: 1,
    username: process.env.ADMIN_USERNAME || 'admin',
    password: bcrypt.hashSync(process.env.ADMIN_PASSWORD || '@admin123.', 10),
  },
];

// Login endpoint
app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};

  if (!username || !password) {
    return res.status(400).json({ message: 'Username and password are required' });
  }

  const user = users.find((u) => u.username === username);
  if (!user || !bcrypt.compareSync(password, user.password)) {
    return res.status(401).json({ message: 'Invalid credentials' });
  }

  const token = jwt.sign(
    { id: user.id, username: user.username },
    JWT_SECRET,
    { expiresIn: '4h' }
  );

  res.json({ message: 'Login successful', token });
});

// Verify token endpoint
app.get('/api/verify', authenticateToken, (req, res) => {
  res.json({ valid: true, user: { id: req.user.id, username: req.user.username } });
});

// Format gallery row for API consumers
const formatGalleryRow = (row) => ({
  id: row.id,
  title: row.title,
  description: row.description || '',
  category: row.category || 'Construction',
  imageUrl: row.image_url,
  createdAt: row.created_at,
});

// Get all gallery items
app.get('/api/gallery', async (req, res) => {
  try {
    const db = await getDb();
    const rows = queryAll(db, 'SELECT * FROM gallery_items ORDER BY id DESC');
    res.json(rows.map(formatGalleryRow));
  } catch (error) {
    console.error('Error fetching gallery items:', error);
    res.status(500).json({ message: 'Internal server error while fetching gallery items' });
  }
});

// Add a new gallery item
app.post('/api/gallery', authenticateToken, handleImageUpload, async (req, res) => {
  if (!req.file) {
    return res.status(400).json({ message: 'No image file provided' });
  }

  try {
    const { title, description, category } = req.body;

    if (!title || !title.trim()) {
      return res.status(400).json({ message: 'Title is required' });
    }

    const stored = await storeUploadedImage(req.file);
    const db = await getDb();
    const now = new Date().toISOString();

    db.run(
      `INSERT INTO gallery_items (title, description, category, image_key, image_url, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [
        title.trim(),
        description ? description.trim() : '',
        category && category.trim() ? category.trim() : 'Construction',
        stored.relativeKey,
        stored.imageUrl,
        now,
      ]
    );

    const inserted = queryOne(db, 'SELECT * FROM gallery_items ORDER BY id DESC LIMIT 1');
    await saveDb();

    res.status(201).json({
      message: 'Image uploaded successfully',
      item: formatGalleryRow(inserted),
    });
  } catch (error) {
    console.error('Error creating gallery item:', error);
    res.status(500).json({ message: 'Internal server error while creating gallery item' });
  }
});

// Update a gallery item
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
      const stored = await storeUploadedImage(req.file);
      await removeStoredImage(existing.image_key);
      nextImageKey = stored.relativeKey;
      nextImageUrl = stored.imageUrl;
    }

    const nextTitle = req.body.title && req.body.title.trim() ? req.body.title.trim() : existing.title;
    const nextDescription =
      typeof req.body.description === 'string' ? req.body.description.trim() : existing.description;
    const nextCategory =
      req.body.category && req.body.category.trim() ? req.body.category.trim() : existing.category;

    db.run(
      `UPDATE gallery_items
       SET title = ?, description = ?, category = ?, image_key = ?, image_url = ?
       WHERE id = ?`,
      [nextTitle, nextDescription, nextCategory, nextImageKey, nextImageUrl, id]
    );

    const updated = queryOne(db, 'SELECT * FROM gallery_items WHERE id = ?', [id]);
    await saveDb();

    res.json({
      message: 'Gallery item updated successfully',
      item: formatGalleryRow(updated),
    });
  } catch (error) {
    console.error('Error updating gallery item:', error);
    res.status(500).json({ message: 'Internal server error while updating gallery item' });
  }
});

// Delete a gallery item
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
    await saveDb();

    res.json({ message: 'Gallery item deleted successfully' });
  } catch (error) {
    console.error('Error deleting gallery item:', error);
    res.status(500).json({ message: 'Internal server error while deleting gallery item' });
  }
});

// Submit a contact / quote inquiry (public)
app.post('/api/inquiries', async (req, res) => {
  try {
    const { name, email, phone, subject, message } = req.body || {};

    if (!name || !name.trim() || !email || !email.trim() || !message || !message.trim()) {
      return res.status(400).json({ message: 'Name, email, and message are required.' });
    }

    const db = await getDb();
    const now = new Date().toISOString();

    db.run(
      `INSERT INTO inquiries (name, email, phone, subject, message, status, created_at)
       VALUES (?, ?, ?, ?, ?, 'new', ?)`,
      [
        name.trim(),
        email.trim(),
        phone ? phone.trim() : '',
        subject ? subject.trim() : 'General Inquiry',
        message.trim(),
        now,
      ]
    );

    const inserted = queryOne(db, 'SELECT * FROM inquiries ORDER BY id DESC LIMIT 1');
    await saveDb();

    res.status(201).json({
      message: 'Thank you! Your message has been received. Our team will get back to you shortly.',
      inquiry: inserted,
    });
  } catch (error) {
    console.error('Error submitting inquiry:', error);
    res.status(500).json({ message: 'Could not submit inquiry. Please try again later.' });
  }
});

// List inquiries (admin)
app.get('/api/inquiries', authenticateToken, async (req, res) => {
  try {
    const db = await getDb();
    const rows = queryAll(db, 'SELECT * FROM inquiries ORDER BY id DESC');
    res.json(rows);
  } catch (error) {
    console.error('Error fetching inquiries:', error);
    res.status(500).json({ message: 'Failed to fetch inquiries' });
  }
});

// Update inquiry status (admin)
app.patch('/api/inquiries/:id', authenticateToken, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const { status } = req.body || {};
    const allowed = new Set(['new', 'reviewed', 'replied']);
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

    res.json({ message: 'Inquiry updated', inquiry: updated });
  } catch (error) {
    console.error('Error updating inquiry:', error);
    res.status(500).json({ message: 'Failed to update inquiry' });
  }
});

// Delete inquiry (admin)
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
    console.error('Error deleting inquiry:', error);
    res.status(500).json({ message: 'Failed to delete inquiry' });
  }
});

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
