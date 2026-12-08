'use strict';

const initSqlJs = require('sql.js');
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

  // Serialize R2 uploads so concurrent writes never race out of order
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

function initSchema() {
  _db.run(`
    CREATE TABLE IF NOT EXISTS gallery_items (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      description TEXT DEFAULT '',
      category TEXT DEFAULT 'Construction',
      image_key TEXT NOT NULL,
      image_url TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS inquiries (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT NOT NULL,
      phone TEXT DEFAULT '',
      subject TEXT DEFAULT '',
      message TEXT NOT NULL,
      status TEXT DEFAULT 'new',
      created_at TEXT NOT NULL
    );
  `);
}

async function getDb() {
  if (_db) return _db;

  const SQL = await initSqlJs();
  const dir = path.dirname(DB_PATH);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }

  // On cold boot (e.g., Render restart), restore SQLite database snapshot from Cloudflare R2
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

  initSchema();
  writeLocalSnapshot();
  return _db;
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

module.exports = {
  getDb,
  saveDb,
  queryAll,
  queryOne,
};
