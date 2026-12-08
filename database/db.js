'use strict';

const initSqlJs = require('sql.js');
const bcrypt = require('bcryptjs');
const path = require('path');
const fs = require('fs');
const {
  isR2Configured,
  uploadBufferToR2,
  downloadBufferFromR2,
} = require('../services/r2Storage');

const DATA_DIR = process.env.DATA_DIR || path.resolve(__dirname, '../data');
const DB_PATH = process.env.DB_PATH || path.join(DATA_DIR, 'tripple_s.db');
const DB_R2_RELATIVE_KEY = 'db/tripple_s.db';

const DEFAULT_SITE_SETTINGS = {
  companyName: 'Triple S Expendable Civil Engineers Ltd',
  shortName: 'Triple S Civil Engineers',
  tagline: 'You dream it, we build it — strong, neat, and on time.',
  location: 'Nansana, Wakiso District, Uganda',
  phoneDisplay: '+256 751 299 834',
  phoneHref: 'tel:+256751299834',
  whatsappNumber: '256787881296',
  whatsappDisplay: '+256 787 881 296',
  email: 'isalanyamwasesam@gmail.com',
  hours: 'Mon – Sat: 8:00 AM – 6:00 PM',
  heroEyebrow: 'Trusted Builders & Civil Engineers in Uganda',
  heroTitle: 'We Build Strong Homes & Commercial Buildings Across Uganda.',
  heroDescription:
    'From house plans and foundations to roofing, plumbing, electrical work, and renovations — our engineers supervise your site honestly and finish on time.',
  aboutHeading: 'Honest Builders You Can Trust With Your Money and Plot',
  aboutBody:
    'Whether you are living in Uganda or building back home from abroad, we keep everything clear. Our engineers guide you on the right materials, give you an honest budget before starting, and share regular site updates until we hand over your keys.',
  themePreset: 'navy-amber',
  primaryColor: '#d97706',
  darkColor: '#0b1221',
};

const DEFAULT_PROJECTS = [
  {
    title: 'Family Home in Gayaza',
    location: 'Nakanako, Gayaza',
    category: 'Construction',
    image_url: '/img/IMG-20240623-WA0157.jpg',
    description:
      'Complete family house built from foundation to roofing, plastering, tiling, and outside painting.',
  },
  {
    title: 'Cipla Quality Chemicals Upgrade',
    location: 'Luzira, Kampala',
    category: 'Renovation',
    image_url: '/img/IMG-20240623-WA0001.jpg',
    description:
      'Commercial building upgrade, neat wall finishing, and paved compound improvements.',
  },
  {
    title: 'Two-Storey Residential House',
    location: 'Wakiso District',
    category: 'Construction',
    image_url: '/img/IMG-20240623-WA0018.jpg',
    description:
      'Strong concrete slab structure, modern windows, balconies, and clean outside finishing.',
  },
  {
    title: 'Compound Paving & Outside Facelift',
    location: 'Nansana, Wakiso',
    category: 'Renovation',
    image_url: '/img/IMG-20240623-WA0183.jpg',
    description:
      'Fresh exterior makeover with natural stone cladding, compound pavers, and weatherproof paint.',
  },
  {
    title: 'Rentals & Apartment Block',
    location: 'Kampala Metropolitan',
    category: 'Construction',
    image_url: '/img/IMG-20240623-WA0081.jpg',
    description:
      'Multi-unit rental building with full plumbing, safe electrical wiring, and durable roofing.',
  },
  {
    title: 'Interior Ceiling & Roof Refurbishment',
    location: 'Entebbe Road',
    category: 'Design & Finishing',
    image_url: '/img/IMG-20240623-WA0070.jpg',
    description:
      'Modern gypsum ceiling, lighting, fresh wall paint, and leak-free roof replacement.',
  },
];

let _db = null;
let _syncPromise = Promise.resolve();

function writeLocalSnapshot() {
  if (!_db) return null;
  const dir = path.dirname(DB_PATH);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  const buffer = Buffer.from(_db.export());
  fs.writeFileSync(DB_PATH, buffer);
  return buffer;
}

async function saveDb() {
  const buffer = writeLocalSnapshot();
  if (!buffer || !isR2Configured) return;

  _syncPromise = _syncPromise
    .catch(() => {})
    .then(async () => {
      try {
        await uploadBufferToR2(buffer, DB_R2_RELATIVE_KEY, 'application/x-sqlite3');
        console.log('[DB] SQLite snapshot synced to Cloudflare R2');
      } catch (err) {
        console.warn('[DB] Failed to sync snapshot to R2:', err.message);
      }
    });

  await _syncPromise;
}

function queryAll(db, sql, params = []) {
  const stmt = db.prepare(sql);
  stmt.bind(params);
  const rows = [];
  while (stmt.step()) {
    rows.push(stmt.getAsObject());
  }
  stmt.free();
  return rows;
}

function queryOne(db, sql, params = []) {
  const rows = queryAll(db, sql, params);
  return rows.length > 0 ? rows[0] : null;
}

function ensureColumn(db, tableName, colName, colDef) {
  const cols = queryAll(db, `PRAGMA table_info(${tableName})`);
  const exists = cols.some((c) => c.name === colName);
  if (!exists) {
    db.run(`ALTER TABLE ${tableName} ADD COLUMN ${colName} ${colDef}`);
  }
}

function initSchemaAndSeeds() {
  _db.run(`
    CREATE TABLE IF NOT EXISTS admins (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      token_version INTEGER DEFAULT 1,
      failed_attempts INTEGER DEFAULT 0,
      locked_until TEXT,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS gallery_items (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      description TEXT DEFAULT '',
      category TEXT DEFAULT 'Construction',
      image_key TEXT NOT NULL,
      image_url TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS projects (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      location TEXT DEFAULT '',
      category TEXT DEFAULT 'Construction',
      description TEXT DEFAULT '',
      image_key TEXT DEFAULT '',
      image_url TEXT NOT NULL,
      featured INTEGER DEFAULT 1,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS inquiries (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT NOT NULL,
      phone TEXT DEFAULT '',
      subject TEXT DEFAULT '',
      service_type TEXT DEFAULT '',
      location TEXT DEFAULT '',
      preferred_date TEXT DEFAULT '',
      budget_range TEXT DEFAULT '',
      contact_method TEXT DEFAULT 'WhatsApp',
      message TEXT NOT NULL,
      status TEXT DEFAULT 'new',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS site_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS page_views (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      path TEXT NOT NULL,
      device TEXT DEFAULT 'desktop',
      referrer TEXT DEFAULT '',
      visit_date TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      event TEXT NOT NULL,
      actor TEXT DEFAULT '',
      ip TEXT DEFAULT '',
      details TEXT DEFAULT '',
      created_at TEXT NOT NULL
    );
  `);

  // Safe migrations for older DB snapshots
  ensureColumn(_db, 'inquiries', 'service_type', "TEXT DEFAULT ''");
  ensureColumn(_db, 'inquiries', 'location', "TEXT DEFAULT ''");
  ensureColumn(_db, 'inquiries', 'preferred_date', "TEXT DEFAULT ''");
  ensureColumn(_db, 'inquiries', 'budget_range', "TEXT DEFAULT ''");
  ensureColumn(_db, 'inquiries', 'contact_method', "TEXT DEFAULT 'WhatsApp'");

  const now = new Date().toISOString();

  // Seed default admin if none exists
  const adminCount = queryOne(_db, 'SELECT COUNT(*) AS count FROM admins')?.count || 0;
  if (adminCount === 0) {
    const initialUser = (process.env.ADMIN_USERNAME || 'admin').trim();
    const initialPass = process.env.ADMIN_PASSWORD || '@admin123.';
    const hash = bcrypt.hashSync(initialPass, 12);
    _db.run(
      `INSERT INTO admins (username, password_hash, token_version, failed_attempts, updated_at)
       VALUES (?, ?, 1, 0, ?)`,
      [initialUser, hash, now]
    );
    console.log(`[DB] Seeded initial admin account: ${initialUser}`);
  }

  // Seed missing default site settings
  for (const [key, value] of Object.entries(DEFAULT_SITE_SETTINGS)) {
    const existing = queryOne(_db, 'SELECT key FROM site_settings WHERE key = ?', [key]);
    if (!existing) {
      _db.run(
        'INSERT INTO site_settings (key, value, updated_at) VALUES (?, ?, ?)',
        [key, String(value), now]
      );
    }
  }

  // Seed default projects if table is empty
  const projectCount = queryOne(_db, 'SELECT COUNT(*) AS count FROM projects')?.count || 0;
  if (projectCount === 0) {
    for (const p of DEFAULT_PROJECTS) {
      _db.run(
        `INSERT INTO projects (title, location, category, description, image_key, image_url, featured, created_at)
         VALUES (?, ?, ?, ?, '', ?, 1, ?)`,
        [p.title, p.location, p.category, p.description, p.image_url, now]
      );
    }
  }
}

async function getDb() {
  if (_db) return _db;

  const SQL = await initSqlJs();
  const dir = path.dirname(DB_PATH);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }

  if ((!fs.existsSync(DB_PATH) || fs.statSync(DB_PATH).size === 0) && isR2Configured) {
    console.log('[DB] Checking Cloudflare R2 for existing SQLite snapshot...');
    const r2Buffer = await downloadBufferFromR2(DB_R2_RELATIVE_KEY);
    if (r2Buffer && r2Buffer.length > 0) {
      fs.writeFileSync(DB_PATH, r2Buffer);
      console.log(`[DB] Restored SQLite database from Cloudflare R2 (${r2Buffer.length} bytes)`);
    }
  }

  if (fs.existsSync(DB_PATH) && fs.statSync(DB_PATH).size > 0) {
    const fileBuffer = fs.readFileSync(DB_PATH);
    _db = new SQL.Database(fileBuffer);
    console.log('[DB] Loaded SQLite database from disk');
  } else {
    _db = new SQL.Database();
    console.log('[DB] Initialized new SQLite database');
  }

  initSchemaAndSeeds();
  writeLocalSnapshot();
  return _db;
}

function getSiteSettingsMap(db) {
  const rows = queryAll(db, 'SELECT key, value FROM site_settings');
  const settings = { ...DEFAULT_SITE_SETTINGS };
  for (const row of rows) {
    settings[row.key] = row.value;
  }
  return settings;
}

function logAudit(db, event, actor, ip, details = '') {
  db.run(
    `INSERT INTO audit_logs (event, actor, ip, details, created_at) VALUES (?, ?, ?, ?, ?)`,
    [event, actor || '', ip || '', String(details).slice(0, 300), new Date().toISOString()]
  );
  // Keep last 200 audit entries to keep DB compact
  db.run(
    `DELETE FROM audit_logs WHERE id NOT IN (SELECT id FROM audit_logs ORDER BY id DESC LIMIT 200)`
  );
}

module.exports = {
  getDb,
  saveDb,
  queryAll,
  queryOne,
  getSiteSettingsMap,
  logAudit,
  DEFAULT_SITE_SETTINGS,
};
