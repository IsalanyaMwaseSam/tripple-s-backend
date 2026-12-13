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
  companyName: 'Expendables Civil Engineers Ltd',
  shortName: 'EXPENDABLES',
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

const DEFAULT_HOUSE_PLANS = [
  {
    title: '3-Bedroom Family Bungalow',
    bedrooms: '3 Bedrooms • 2 Bathrooms',
    plot_size: 'Fits 50 × 100 ft plot',
    estimated_time: '4 – 6 Months',
    estimated_budget: 'UGX 110M – 160M',
    image_url: '/img/IMG-20240623-WA0157.jpg',
    description:
      'Smart, practical single-storey home with spacious sitting room, open kitchen, master ensuite, and front veranda.',
  },
  {
    title: '4-Bedroom Modern Two-Storey Home',
    bedrooms: '4 Bedrooms • 4 Bathrooms',
    plot_size: 'Fits 50 × 100 ft or 100 × 100 ft',
    estimated_time: '7 – 10 Months',
    estimated_budget: 'UGX 240M – 360M',
    image_url: '/img/IMG-20240623-WA0018.jpg',
    description:
      'Executive double-storey residence with upstairs family lounge, wide balconies, and parking space for 3 cars.',
  },
  {
    title: '6-Unit Rental / Apartment Block',
    bedrooms: '6 Self-Contained Units (1–2 Bed)',
    plot_size: 'Fits 50 × 100 ft plot',
    estimated_time: '6 – 9 Months',
    estimated_budget: 'UGX 220M – 320M',
    image_url: '/img/IMG-20240623-WA0081.jpg',
    description:
      'Steady rental-income design with separate water/Yaka meters, neat tiled kitchens, and secure perimeter wall.',
  },
  {
    title: '2-Bedroom Starter / Retirement Home',
    bedrooms: '2 Bedrooms • 2 Bathrooms',
    plot_size: 'Fits 50 × 50 ft or 50 × 100 ft',
    estimated_time: '3 – 4 Months',
    estimated_budget: 'UGX 70M – 105M',
    image_url: '/img/IMG-20240623-WA0248.jpg',
    description:
      'Budget-friendly, strong home built for easy future extension without wasting land or materials.',
  },
];

const DEFAULT_TESTIMONIALS = [
  {
    name: 'Waligo Betty',
    project: 'Family House — Gayaza',
    rating: 5,
    image_url: '/img/Client2.jpeg',
    quote:
      'A very honest and hardworking company to trust with your house. They kept me updated at every stage and did very neat work.',
  },
  {
    name: 'Eng. Mutalya Paul',
    project: 'Civil Engineer & Partner',
    rating: 5,
    image_url: '/img/Client3.jpeg',
    quote:
      'Expendables Civil Engineers Ltd has skilled workers and disciplined site supervision. They deliver exactly what they promise.',
  },
];

const DEFAULT_TEAM = [
  {
    name: 'Eng. Sowade Sharif',
    role: 'CEO & Founder',
    image_url: '/img/IMG-20240623-WA0016.jpg',
    image_position: 'center 35%',
    bio: 'Leads all construction sites, meets clients personally, and makes sure every building is safe and well finished.',
    whatsapp: 'https://wa.me/256787881296',
  },
  {
    name: 'Eng. Mutalya Paul',
    role: 'Consultant Engineer',
    image_url: '/img/Eng-Mutly.jpeg',
    image_position: 'top center',
    bio: 'Checks building drawings, inspects plots before construction, and advises clients on strong, safe structures.',
    whatsapp: '',
  },
  {
    name: 'Eng. Fred',
    role: 'Site Civil Engineer',
    image_url: '/img/Eng-Fred.jpeg',
    image_position: 'top center',
    bio: 'Supervises builders on site every day — checking cement mixes, steel work, walls, and roofing quality.',
    whatsapp: '',
  },
  {
    name: 'Eng. Isalanya Sam Mwase',
    role: 'Software & Systems Engineer',
    image_url: '/img/photo.jpg',
    image_position: 'top center',
    bio: 'Manages our website, client portal, and digital tools so clients at home and abroad stay informed.',
    whatsapp: 'https://wa.me/256746022116',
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

    CREATE TABLE IF NOT EXISTS clients (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      phone TEXT DEFAULT '',
      location TEXT DEFAULT '',
      password_hash TEXT NOT NULL,
      token_version INTEGER DEFAULT 1,
      failed_attempts INTEGER DEFAULT 0,
      locked_until TEXT,
      notes TEXT DEFAULT '',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS client_projects (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      tracking_code TEXT UNIQUE NOT NULL,
      client_id INTEGER,
      client_name TEXT DEFAULT '',
      title TEXT NOT NULL,
      location TEXT DEFAULT '',
      stage TEXT DEFAULT 'Planning & Site Prep',
      progress INTEGER DEFAULT 10,
      status TEXT DEFAULT 'active',
      lead_engineer TEXT DEFAULT 'Eng. Sowade Sharif',
      budget_summary TEXT DEFAULT '',
      start_date TEXT DEFAULT '',
      target_date TEXT DEFAULT '',
      notes TEXT DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (client_id) REFERENCES clients(id)
    );

    CREATE TABLE IF NOT EXISTS progress_updates (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      project_id INTEGER NOT NULL,
      title TEXT NOT NULL,
      note TEXT DEFAULT '',
      stage TEXT DEFAULT '',
      media_type TEXT DEFAULT 'none',
      media_key TEXT DEFAULT '',
      media_url TEXT DEFAULT '',
      posted_by TEXT DEFAULT 'Triple S Engineer',
      created_at TEXT NOT NULL,
      FOREIGN KEY (project_id) REFERENCES client_projects(id)
    );

    CREATE TABLE IF NOT EXISTS client_meetings (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      project_id INTEGER,
      client_id INTEGER,
      client_name TEXT DEFAULT '',
      title TEXT NOT NULL,
      meeting_type TEXT DEFAULT 'Site Visit',
      scheduled_date TEXT NOT NULL,
      scheduled_time TEXT DEFAULT '',
      location_or_link TEXT DEFAULT '',
      status TEXT DEFAULT 'scheduled',
      notes TEXT DEFAULT '',
      requested_by TEXT DEFAULT 'admin',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS project_messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      project_id INTEGER NOT NULL,
      sender_role TEXT NOT NULL,
      sender_name TEXT NOT NULL,
      message TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (project_id) REFERENCES client_projects(id)
    );

    CREATE TABLE IF NOT EXISTS gallery_items (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      description TEXT DEFAULT '',
      category TEXT DEFAULT 'Construction',
      image_key TEXT NOT NULL,
      image_url TEXT NOT NULL,
      images_json TEXT DEFAULT '[]',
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
      images_json TEXT DEFAULT '[]',
      featured INTEGER DEFAULT 1,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS house_plans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      bedrooms TEXT DEFAULT '',
      plot_size TEXT DEFAULT '',
      estimated_time TEXT DEFAULT '',
      estimated_budget TEXT DEFAULT '',
      description TEXT DEFAULT '',
      image_key TEXT DEFAULT '',
      image_url TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS testimonials (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      project TEXT DEFAULT '',
      rating INTEGER DEFAULT 5,
      quote TEXT NOT NULL,
      image_key TEXT DEFAULT '',
      image_url TEXT DEFAULT '/img/Client2.jpeg',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS team_members (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      role TEXT NOT NULL,
      bio TEXT DEFAULT '',
      whatsapp TEXT DEFAULT '',
      image_key TEXT DEFAULT '',
      image_url TEXT DEFAULT '/img/IMG-20240623-WA0016.jpg',
      image_position TEXT DEFAULT 'top center',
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

  ensureColumn(_db, 'inquiries', 'service_type', "TEXT DEFAULT ''");
  ensureColumn(_db, 'inquiries', 'location', "TEXT DEFAULT ''");
  ensureColumn(_db, 'inquiries', 'preferred_date', "TEXT DEFAULT ''");
  ensureColumn(_db, 'inquiries', 'budget_range', "TEXT DEFAULT ''");
  ensureColumn(_db, 'inquiries', 'contact_method', "TEXT DEFAULT 'WhatsApp'");
  ensureColumn(_db, 'projects', 'images_json', "TEXT DEFAULT '[]'");
  ensureColumn(_db, 'gallery_items', 'images_json', "TEXT DEFAULT '[]'");

  const now = new Date().toISOString();

  // Seed default admin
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
  }

  // Seed default settings
  for (const [key, value] of Object.entries(DEFAULT_SITE_SETTINGS)) {
    const existing = queryOne(_db, 'SELECT key, value FROM site_settings WHERE key = ?', [key]);
    if (!existing) {
      _db.run(
        'INSERT INTO site_settings (key, value, updated_at) VALUES (?, ?, ?)',
        [key, String(value), now]
      );
    } else if (
      (key === 'companyName' &&
        (existing.value === 'Triple S Expendable Civil Engineers Ltd' ||
          existing.value === 'Triple S Expendables Civil Engineers Ltd')) ||
      (key === 'shortName' &&
        (existing.value === 'Triple S Civil Engineers' ||
          existing.value === 'EXPENDABLES CIVIL ENGINEERS LTD'))
    ) {
      _db.run('UPDATE site_settings SET value = ?, updated_at = ? WHERE key = ?', [
        String(value),
        now,
        key,
      ]);
    }
  }

  // Seed default projects
  if ((queryOne(_db, 'SELECT COUNT(*) AS count FROM projects')?.count || 0) === 0) {
    for (const p of DEFAULT_PROJECTS) {
      _db.run(
        `INSERT INTO projects (title, location, category, description, image_key, image_url, featured, created_at)
         VALUES (?, ?, ?, ?, '', ?, 1, ?)`,
        [p.title, p.location, p.category, p.description, p.image_url, now]
      );
    }
  }

  // Seed default house plans
  if ((queryOne(_db, 'SELECT COUNT(*) AS count FROM house_plans')?.count || 0) === 0) {
    for (const hp of DEFAULT_HOUSE_PLANS) {
      _db.run(
        `INSERT INTO house_plans (title, bedrooms, plot_size, estimated_time, estimated_budget, description, image_key, image_url, created_at)
         VALUES (?, ?, ?, ?, ?, ?, '', ?, ?)`,
        [hp.title, hp.bedrooms, hp.plot_size, hp.estimated_time, hp.estimated_budget, hp.description, hp.image_url, now]
      );
    }
  }

  // Seed default testimonials
  if ((queryOne(_db, 'SELECT COUNT(*) AS count FROM testimonials')?.count || 0) === 0) {
    for (const t of DEFAULT_TESTIMONIALS) {
      _db.run(
        `INSERT INTO testimonials (name, project, rating, quote, image_key, image_url, created_at)
         VALUES (?, ?, ?, ?, '', ?, ?)`,
        [t.name, t.project, t.rating, t.quote, t.image_url, now]
      );
    }
  }

  // Seed default team
  if ((queryOne(_db, 'SELECT COUNT(*) AS count FROM team_members')?.count || 0) === 0) {
    for (const m of DEFAULT_TEAM) {
      _db.run(
        `INSERT INTO team_members (name, role, bio, whatsapp, image_key, image_url, image_position, created_at)
         VALUES (?, ?, ?, ?, '', ?, ?, ?)`,
        [m.name, m.role, m.bio, m.whatsapp, m.image_url, m.image_position, now]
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
