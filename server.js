const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-only-jwt-secret-change-in-production';

if (!process.env.JWT_SECRET) {
  console.warn('Warning: JWT_SECRET is not set. Using fallback secret for local development only.');
}

// Ensure uploads directory exists inside the backend project
const publicDir = path.join(__dirname, 'public');
const uploadsDir = path.join(publicDir, 'uploads');
if (!fs.existsSync(uploadsDir)) {
  fs.mkdirSync(uploadsDir, { recursive: true });
  console.log('Created uploads directory:', uploadsDir);
}

// Helper to safely delete an uploaded file from disk
const removeUploadedFile = (imageUrl) => {
  if (!imageUrl || !imageUrl.startsWith('/uploads/')) return;
  const filename = path.basename(imageUrl);
  const filePath = path.join(uploadsDir, filename);
  fs.unlink(filePath, (err) => {
    if (err && err.code !== 'ENOENT') {
      console.error('Failed to delete old image file:', err);
    }
  });
};

// Multer storage configuration
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, uploadsDir);
  },
  filename: (req, file, cb) => {
    const safeName = file.originalname.replace(/[^a-zA-Z0-9._-]/g, '_');
    cb(null, `${Date.now()}-${safeName}`);
  },
});

// File filter for image uploads
const fileFilter = (req, file, cb) => {
  if (file.mimetype.startsWith('image/')) {
    cb(null, true);
  } else {
    cb(new Error('Only image files are allowed'), false);
  }
};

const upload = multer({
  storage,
  fileFilter,
  limits: {
    fileSize: 5 * 1024 * 1024, // 5MB limit
    files: 1,
  },
});

const handleImageUpload = (req, res, next) => {
  upload.single('image')(req, res, (err) => {
    if (!err) return next();
    console.error('File upload error:', err);
    if (err.code === 'LIMIT_FILE_SIZE') {
      return res.status(400).json({ message: 'File too large. Maximum size is 5MB.' });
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

// CORS configuration (supports optional comma-separated CORS_ORIGIN env var)
const corsOptions = process.env.CORS_ORIGIN
  ? {
      origin: process.env.CORS_ORIGIN.split(',').map((o) => o.trim()).filter(Boolean),
    }
  : {};

app.use(cors(corsOptions));
app.use(express.json());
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
    { expiresIn: '2h' }
  );

  res.json({ message: 'Login successful', token });
});

// Verify token endpoint
app.get('/api/verify', authenticateToken, (req, res) => {
  res.json({ valid: true, user: { id: req.user.id, username: req.user.username } });
});

// In-memory array for gallery items
let galleryItems = [];
let nextGalleryId = 1;

// Get all gallery items
app.get('/api/gallery', (req, res) => {
  try {
    res.json(galleryItems);
  } catch (error) {
    console.error('Error fetching gallery items:', error);
    res.status(500).json({ message: 'Internal server error while fetching gallery items' });
  }
});

// Add a new gallery item (image upload)
app.post('/api/gallery', authenticateToken, handleImageUpload, (req, res) => {
  if (!req.file) {
    return res.status(400).json({ message: 'No image file provided' });
  }

  try {
    const { title, description } = req.body;

    if (!title || !title.trim()) {
      removeUploadedFile(`/uploads/${req.file.filename}`);
      return res.status(400).json({ message: 'Title is required' });
    }

    const newGalleryItem = {
      id: nextGalleryId++,
      title: title.trim(),
      description: description ? description.trim() : '',
      imageUrl: `/uploads/${req.file.filename}`,
    };

    galleryItems.push(newGalleryItem);
    console.log('Gallery item created:', newGalleryItem);
    res.status(201).json({ message: 'Image uploaded successfully', item: newGalleryItem });
  } catch (error) {
    console.error('Error creating gallery item:', error);
    res.status(500).json({ message: 'Internal server error while creating gallery item' });
  }
});

// Update a gallery item
app.put('/api/gallery/:id', authenticateToken, handleImageUpload, (req, res) => {
  const { id } = req.params;
  const { title, description } = req.body;

  const itemIndex = galleryItems.findIndex((item) => item.id === parseInt(id, 10));

  if (itemIndex === -1) {
    if (req.file) removeUploadedFile(`/uploads/${req.file.filename}`);
    return res.status(404).json({ message: 'Gallery item not found' });
  }

  if (req.file) {
    removeUploadedFile(galleryItems[itemIndex].imageUrl);
    galleryItems[itemIndex].imageUrl = `/uploads/${req.file.filename}`;
  }

  if (title && title.trim()) {
    galleryItems[itemIndex].title = title.trim();
  }
  if (typeof description === 'string') {
    galleryItems[itemIndex].description = description.trim();
  }

  res.json({ message: 'Gallery item updated successfully', item: galleryItems[itemIndex] });
});

// Delete a gallery item
app.delete('/api/gallery/:id', authenticateToken, (req, res) => {
  const { id } = req.params;
  const itemIndex = galleryItems.findIndex((item) => item.id === parseInt(id, 10));

  if (itemIndex === -1) {
    return res.status(404).json({ message: 'Gallery item not found' });
  }

  const [removed] = galleryItems.splice(itemIndex, 1);
  removeUploadedFile(removed.imageUrl);

  res.json({ message: 'Gallery item deleted successfully' });
});

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok' });
});

app.get('/', (req, res) => {
  res.send('Backend API is running!');
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
