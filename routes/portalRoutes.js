'use strict';

const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const rateLimit = require('express-rate-limit');
const { getDb, saveDb, queryAll, queryOne, logAudit } = require('../database/db');
const {
  sanitizeText,
  isValidEmail,
  validatePasswordStrength,
  getClientIp,
  sendAlertEmail,
} = require('../utils/security');

const VALID_STAGES = new Set([
  'Planning & Site Prep',
  'Foundation',
  'Walling & Slab',
  'Roofing',
  'Plumbing & Wiring',
  'Finishing & Painting',
  'Completed & Handover',
]);

function generateTrackingCode() {
  const num = crypto.randomInt(1000, 9999);
  const letters = crypto.randomBytes(2).toString('hex').toUpperCase().slice(0, 2);
  return `TS-${letters}${num}`;
}

module.exports = function createPortalRouter({
  JWT_SECRET,
  authenticateAdmin,
  handleMediaUpload,
  storeVerifiedMedia,
  removeStoredMedia,
}) {
  const router = express.Router();

  const clientAuthLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 12,
    standardHeaders: true,
    legacyHeaders: false,
    message: { message: 'Too many attempts. Please wait 15 minutes and try again.' },
  });

  const trackLimiter = rateLimit({
    windowMs: 5 * 60 * 1000,
    max: 25,
    standardHeaders: true,
    legacyHeaders: false,
    message: { message: 'Too many code lookups. Please wait a few minutes.' },
  });

  // Strict client-only JWT middleware
  const authenticateClient = async (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
    if (!token) {
      return res.status(401).json({ message: 'Please sign in to your client account.' });
    }

    try {
      const decoded = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
      if (decoded.role !== 'client') {
        return res.status(403).json({ message: 'Invalid client session.' });
      }

      const db = await getDb();
      const client = queryOne(
        db,
        'SELECT id, name, email, phone, location, token_version FROM clients WHERE id = ?',
        [decoded.id]
      );
      if (!client || client.token_version !== decoded.tv) {
        return res.status(401).json({ message: 'Session expired. Please sign in again.' });
      }

      req.client = client;
      return next();
    } catch (err) {
      return res.status(403).json({ message: 'Invalid or expired client session.' });
    }
  };

  // ============================================================
  // CLIENT AUTHENTICATION
  // ============================================================

  router.post('/client/register', clientAuthLimiter, async (req, res) => {
    try {
      if (req.body?.website && String(req.body.website).trim() !== '') {
        return res.status(201).json({ message: 'Account created.' });
      }

      const name = sanitizeText(req.body?.name, 100);
      const email = sanitizeText(req.body?.email, 150).toLowerCase();
      const phone = sanitizeText(req.body?.phone, 40);
      const location = sanitizeText(req.body?.location, 120);
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      const trackingCode = sanitizeText(req.body?.trackingCode, 30).toUpperCase();

      if (!name || !email || !password) {
        return res.status(400).json({ message: 'Name, email, and password are required.' });
      }
      if (!isValidEmail(email)) {
        return res.status(400).json({ message: 'Please enter a valid email address.' });
      }

      const pwErr = validatePasswordStrength(password, 8);
      if (pwErr) {
        return res.status(400).json({ message: pwErr });
      }

      const db = await getDb();
      const existing = queryOne(db, 'SELECT id FROM clients WHERE email = ?', [email]);
      if (existing) {
        return res.status(409).json({ message: 'An account with this email already exists. Please sign in.' });
      }

      const hash = bcrypt.hashSync(password, 12);
      const now = new Date().toISOString();

      db.run(
        `INSERT INTO clients (name, email, phone, location, password_hash, token_version, failed_attempts, created_at)
         VALUES (?, ?, ?, ?, ?, 1, 0, ?)`,
        [name, email, phone, location, hash, now]
      );
      const created = queryOne(
        db,
        'SELECT id, name, email, phone, location, token_version FROM clients WHERE email = ?',
        [email]
      );

      // Auto-link project if user provided their tracking code during registration
      if (trackingCode) {
        const proj = queryOne(
          db,
          'SELECT id, client_id FROM client_projects WHERE UPPER(tracking_code) = ?',
          [trackingCode]
        );
        if (proj && !proj.client_id) {
          db.run('UPDATE client_projects SET client_id = ?, client_name = ? WHERE id = ?', [
            created.id,
            created.name,
            proj.id,
          ]);
        }
      }

      logAudit(db, 'client_registered', email, getClientIp(req), name);
      await saveDb();

      const token = jwt.sign(
        { id: created.id, email: created.email, role: 'client', tv: created.token_version },
        JWT_SECRET,
        { algorithm: 'HS256', expiresIn: '7d' }
      );

      return res.status(201).json({
        message: 'Welcome! Your client account is ready.',
        token,
        client: {
          id: created.id,
          name: created.name,
          email: created.email,
          phone: created.phone,
          location: created.location,
        },
      });
    } catch (err) {
      console.error('Client register error:', err);
      return res.status(500).json({ message: 'Could not create account right now.' });
    }
  });

  router.post('/client/login', clientAuthLimiter, async (req, res) => {
    try {
      const email = sanitizeText(req.body?.email, 150).toLowerCase();
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      const ip = getClientIp(req);

      if (!email || !password) {
        return res.status(400).json({ message: 'Email and password are required.' });
      }

      const db = await getDb();
      const client = queryOne(db, 'SELECT * FROM clients WHERE email = ?', [email]);
      if (!client) {
        return res.status(401).json({ message: 'Invalid email or password.' });
      }

      if (client.locked_until && new Date(client.locked_until) > new Date()) {
        const minsLeft = Math.ceil((new Date(client.locked_until) - new Date()) / 60000);
        return res.status(423).json({
          message: `Account locked for security. Please try again in ${minsLeft} minute(s).`,
        });
      }

      if (!bcrypt.compareSync(password, client.password_hash)) {
        const attempts = (client.failed_attempts || 0) + 1;
        const lockedUntil =
          attempts >= 5 ? new Date(Date.now() + 15 * 60 * 1000).toISOString() : null;
        db.run('UPDATE clients SET failed_attempts = ?, locked_until = ? WHERE id = ?', [
          attempts,
          lockedUntil,
          client.id,
        ]);
        logAudit(db, 'client_login_failed', email, ip, `Attempt #${attempts}`);
        await saveDb();
        return res.status(401).json({ message: 'Invalid email or password.' });
      }

      db.run('UPDATE clients SET failed_attempts = 0, locked_until = NULL WHERE id = ?', [client.id]);
      await saveDb();

      const token = jwt.sign(
        { id: client.id, email: client.email, role: 'client', tv: client.token_version },
        JWT_SECRET,
        { algorithm: 'HS256', expiresIn: '7d' }
      );

      return res.json({
        message: 'Signed in successfully.',
        token,
        client: {
          id: client.id,
          name: client.name,
          email: client.email,
          phone: client.phone,
          location: client.location,
        },
      });
    } catch (err) {
      console.error('Client login error:', err);
      return res.status(500).json({ message: 'Login failed.' });
    }
  });

  router.get('/client/me', authenticateClient, (req, res) => {
    res.json({
      client: {
        id: req.client.id,
        name: req.client.name,
        email: req.client.email,
        phone: req.client.phone,
        location: req.client.location,
      },
    });
  });

  // ============================================================
  // CLIENT PORTAL: PROJECTS, UPDATES, MEETINGS, MESSAGES
  // ============================================================

  router.get('/client/dashboard', authenticateClient, async (req, res) => {
    try {
      const db = await getDb();
      const projects = queryAll(
        db,
        'SELECT * FROM client_projects WHERE client_id = ? ORDER BY updated_at DESC',
        [req.client.id]
      );

      const enriched = projects.map((p) => ({
        ...p,
        updates: queryAll(
          db,
          'SELECT * FROM progress_updates WHERE project_id = ? ORDER BY id DESC',
          [p.id]
        ),
        messages: queryAll(
          db,
          'SELECT * FROM project_messages WHERE project_id = ? ORDER BY id ASC',
          [p.id]
        ),
      }));

      const meetings = queryAll(
        db,
        `SELECT * FROM client_meetings
         WHERE client_id = ?
         ORDER BY scheduled_date DESC, id DESC`,
        [req.client.id]
      );

      res.json({
        client: {
          id: req.client.id,
          name: req.client.name,
          email: req.client.email,
          phone: req.client.phone,
          location: req.client.location,
        },
        projects: enriched,
        meetings,
      });
    } catch (err) {
      console.error('Client dashboard error:', err);
      res.status(500).json({ message: 'Could not load your portal right now.' });
    }
  });

  router.post('/client/link-project', authenticateClient, async (req, res) => {
    try {
      const code = sanitizeText(req.body?.trackingCode, 30).toUpperCase();
      if (!code) {
        return res.status(400).json({ message: 'Please enter your project tracking code.' });
      }

      const db = await getDb();
      const project = queryOne(
        db,
        'SELECT * FROM client_projects WHERE UPPER(tracking_code) = ?',
        [code]
      );

      if (!project) {
        return res.status(404).json({ message: 'No project found with that tracking code.' });
      }
      if (project.client_id && project.client_id !== req.client.id) {
        return res.status(403).json({
          message: 'This project is already linked to another client account. Contact our office for help.',
        });
      }

      db.run(
        'UPDATE client_projects SET client_id = ?, client_name = ?, updated_at = ? WHERE id = ?',
        [req.client.id, req.client.name, new Date().toISOString(), project.id]
      );
      await saveDb();

      res.json({ message: `Linked project "${project.title}" to your account!` });
    } catch (err) {
      res.status(500).json({ message: 'Could not link project.' });
    }
  });

  router.post('/client/projects/:id/messages', authenticateClient, async (req, res) => {
    try {
      const projectId = parseInt(req.params.id, 10);
      const message = sanitizeText(req.body?.message, 1000);
      if (!message) {
        return res.status(400).json({ message: 'Please write a message.' });
      }

      const db = await getDb();
      const project = queryOne(
        db,
        'SELECT id, title FROM client_projects WHERE id = ? AND client_id = ?',
        [projectId, req.client.id]
      );
      if (!project) {
        return res.status(404).json({ message: 'Project not found.' });
      }

      const now = new Date().toISOString();
      db.run(
        `INSERT INTO project_messages (project_id, sender_role, sender_name, message, created_at)
         VALUES (?, 'client', ?, ?, ?)`,
        [projectId, req.client.name, message, now]
      );
      const inserted = queryOne(db, 'SELECT * FROM project_messages ORDER BY id DESC LIMIT 1');
      await saveDb();

      sendAlertEmail(
        `Client Message on ${project.title} — ${req.client.name}`,
        `<p><strong>${req.client.name}</strong> sent a message on <strong>${project.title}</strong>:</p><p>${message}</p>`
      );

      res.status(201).json({ message: 'Message sent to your engineer.', item: inserted });
    } catch (err) {
      res.status(500).json({ message: 'Could not send message.' });
    }
  });

  router.post('/client/meetings', authenticateClient, async (req, res) => {
    try {
      const projectId = req.body?.projectId ? parseInt(req.body.projectId, 10) : null;
      const title = sanitizeText(req.body?.title || 'Project Follow-Up Meeting', 120);
      const meetingType = sanitizeText(req.body?.meetingType || 'WhatsApp Video', 40);
      const scheduledDate = sanitizeText(req.body?.scheduledDate, 30);
      const scheduledTime = sanitizeText(req.body?.scheduledTime, 30);
      const notes = sanitizeText(req.body?.notes, 500);

      if (!scheduledDate) {
        return res.status(400).json({ message: 'Please choose a preferred date.' });
      }

      const db = await getDb();
      if (projectId) {
        const owned = queryOne(
          db,
          'SELECT id FROM client_projects WHERE id = ? AND client_id = ?',
          [projectId, req.client.id]
        );
        if (!owned) {
          return res.status(403).json({ message: 'Invalid project selected.' });
        }
      }

      db.run(
        `INSERT INTO client_meetings
          (project_id, client_id, client_name, title, meeting_type, scheduled_date, scheduled_time, location_or_link, status, notes, requested_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, '', 'requested', ?, 'client', ?)`,
        [
          projectId,
          req.client.id,
          req.client.name,
          title,
          meetingType,
          scheduledDate,
          scheduledTime,
          notes,
          new Date().toISOString(),
        ]
      );
      const inserted = queryOne(db, 'SELECT * FROM client_meetings ORDER BY id DESC LIMIT 1');
      await saveDb();

      sendAlertEmail(
        `Meeting Request from ${req.client.name} (${scheduledDate})`,
        `<p><strong>${req.client.name}</strong> requested a <strong>${meetingType}</strong> on ${scheduledDate} ${scheduledTime}.</p><p>${notes}</p>`
      );

      res.status(201).json({
        message: 'Meeting request sent! Our engineer will confirm the time.',
        meeting: inserted,
      });
    } catch (err) {
      res.status(500).json({ message: 'Could not request meeting.' });
    }
  });

  // ============================================================
  // PUBLIC QUICK TRACKING CODE LOOKUP (READ-ONLY)
  // ============================================================

  router.get('/track/:code', trackLimiter, async (req, res) => {
    try {
      const code = sanitizeText(req.params.code, 30).toUpperCase();
      if (!code || !/^[A-Z0-9-]{4,24}$/.test(code)) {
        return res.status(400).json({ message: 'Please enter a valid tracking code (e.g. TS-AB1234).' });
      }

      const db = await getDb();
      const project = queryOne(
        db,
        `SELECT id, tracking_code, title, location, stage, progress, status, lead_engineer, start_date, target_date, updated_at
         FROM client_projects WHERE UPPER(tracking_code) = ?`,
        [code]
      );

      if (!project) {
        return res.status(404).json({ message: 'No project found for that tracking code.' });
      }

      const updates = queryAll(
        db,
        'SELECT id, title, note, stage, media_type, media_url, posted_by, created_at FROM progress_updates WHERE project_id = ? ORDER BY id DESC',
        [project.id]
      );

      res.json({ project, updates });
    } catch (err) {
      res.status(500).json({ message: 'Could not look up project progress.' });
    }
  });

  // ============================================================
  // ADMIN CRM: CLIENTS, CLIENT PROJECTS, PHOTO/VIDEO UPDATES, MEETINGS
  // ============================================================

  router.get('/admin/clients', authenticateAdmin, async (req, res) => {
    try {
      const db = await getDb();
      const clients = queryAll(
        db,
        'SELECT id, name, email, phone, location, notes, created_at FROM clients ORDER BY id DESC'
      );
      res.json(clients);
    } catch (err) {
      res.status(500).json({ message: 'Failed to load clients' });
    }
  });

  router.patch('/admin/clients/:id', authenticateAdmin, async (req, res) => {
    try {
      const id = parseInt(req.params.id, 10);
      const notes = sanitizeText(req.body?.notes, 1000);
      const phone = typeof req.body?.phone === 'string' ? sanitizeText(req.body.phone, 40) : null;
      const location =
        typeof req.body?.location === 'string' ? sanitizeText(req.body.location, 120) : null;

      const db = await getDb();
      const existing = queryOne(db, 'SELECT * FROM clients WHERE id = ?', [id]);
      if (!existing) return res.status(404).json({ message: 'Client not found' });

      db.run('UPDATE clients SET notes = ?, phone = ?, location = ? WHERE id = ?', [
        notes,
        phone !== null ? phone : existing.phone,
        location !== null ? location : existing.location,
        id,
      ]);
      await saveDb();
      res.json({ message: 'Client record updated.' });
    } catch (err) {
      res.status(500).json({ message: 'Failed to update client record' });
    }
  });

  router.get('/admin/client-projects', authenticateAdmin, async (req, res) => {
    try {
      const db = await getDb();
      const projects = queryAll(db, 'SELECT * FROM client_projects ORDER BY updated_at DESC');
      const enriched = projects.map((p) => ({
        ...p,
        updates: queryAll(
          db,
          'SELECT * FROM progress_updates WHERE project_id = ? ORDER BY id DESC',
          [p.id]
        ),
        messages: queryAll(
          db,
          'SELECT * FROM project_messages WHERE project_id = ? ORDER BY id ASC',
          [p.id]
        ),
      }));
      res.json(enriched);
    } catch (err) {
      res.status(500).json({ message: 'Failed to load client projects' });
    }
  });

  router.post('/admin/client-projects', authenticateAdmin, async (req, res) => {
    try {
      const title = sanitizeText(req.body?.title, 140);
      const location = sanitizeText(req.body?.location, 120);
      const clientId = req.body?.clientId ? parseInt(req.body.clientId, 10) : null;
      let clientName = sanitizeText(req.body?.clientName, 100);
      const stage = VALID_STAGES.has(req.body?.stage) ? req.body.stage : 'Planning & Site Prep';
      const progress = Math.min(100, Math.max(0, parseInt(req.body?.progress, 10) || 10));
      const leadEngineer = sanitizeText(req.body?.leadEngineer || 'Eng. Sowade Sharif', 80);
      const budgetSummary = sanitizeText(req.body?.budgetSummary, 160);
      const startDate = sanitizeText(req.body?.startDate, 30);
      const targetDate = sanitizeText(req.body?.targetDate, 30);
      const notes = sanitizeText(req.body?.notes, 1000);

      if (!title) {
        return res.status(400).json({ message: 'Project title is required.' });
      }

      const db = await getDb();
      if (clientId) {
        const c = queryOne(db, 'SELECT name FROM clients WHERE id = ?', [clientId]);
        if (c && !clientName) clientName = c.name;
      }

      const trackingCode = generateTrackingCode();
      const now = new Date().toISOString();

      db.run(
        `INSERT INTO client_projects
          (tracking_code, client_id, client_name, title, location, stage, progress, status, lead_engineer, budget_summary, start_date, target_date, notes, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?)`,
        [
          trackingCode,
          clientId,
          clientName,
          title,
          location,
          stage,
          progress,
          leadEngineer,
          budgetSummary,
          startDate,
          targetDate,
          notes,
          now,
          now,
        ]
      );

      const inserted = queryOne(db, 'SELECT * FROM client_projects ORDER BY id DESC LIMIT 1');
      logAudit(db, 'client_project_created', req.user.username, getClientIp(req), `${trackingCode} - ${title}`);
      await saveDb();

      res.status(201).json({
        message: `Client project created! Tracking Code: ${trackingCode}`,
        project: inserted,
      });
    } catch (err) {
      console.error('Create client project error:', err);
      res.status(500).json({ message: 'Failed to create client project' });
    }
  });

  router.put('/admin/client-projects/:id', authenticateAdmin, async (req, res) => {
    try {
      const id = parseInt(req.params.id, 10);
      const db = await getDb();
      const existing = queryOne(db, 'SELECT * FROM client_projects WHERE id = ?', [id]);
      if (!existing) return res.status(404).json({ message: 'Client project not found' });

      const title = sanitizeText(req.body?.title, 140) || existing.title;
      const location =
        typeof req.body?.location === 'string'
          ? sanitizeText(req.body.location, 120)
          : existing.location;
      const stage = VALID_STAGES.has(req.body?.stage) ? req.body.stage : existing.stage;
      const progress =
        req.body?.progress !== undefined
          ? Math.min(100, Math.max(0, parseInt(req.body.progress, 10) || 0))
          : existing.progress;
      const status = ['active', 'paused', 'completed'].includes(req.body?.status)
        ? req.body.status
        : existing.status;
      const leadEngineer = sanitizeText(req.body?.leadEngineer, 80) || existing.lead_engineer;
      const budgetSummary =
        typeof req.body?.budgetSummary === 'string'
          ? sanitizeText(req.body.budgetSummary, 160)
          : existing.budget_summary;
      const targetDate =
        typeof req.body?.targetDate === 'string'
          ? sanitizeText(req.body.targetDate, 30)
          : existing.target_date;
      const notes =
        typeof req.body?.notes === 'string' ? sanitizeText(req.body.notes, 1000) : existing.notes;
      const clientId =
        req.body?.clientId !== undefined
          ? req.body.clientId
            ? parseInt(req.body.clientId, 10)
            : null
          : existing.client_id;

      let clientName =
        typeof req.body?.clientName === 'string'
          ? sanitizeText(req.body.clientName, 100)
          : existing.client_name;
      if (clientId) {
        const c = queryOne(db, 'SELECT name FROM clients WHERE id = ?', [clientId]);
        if (c) clientName = c.name;
      }

      db.run(
        `UPDATE client_projects
         SET title = ?, location = ?, stage = ?, progress = ?, status = ?, lead_engineer = ?, budget_summary = ?, target_date = ?, notes = ?, client_id = ?, client_name = ?, updated_at = ?
         WHERE id = ?`,
        [
          title,
          location,
          stage,
          progress,
          status,
          leadEngineer,
          budgetSummary,
          targetDate,
          notes,
          clientId,
          clientName,
          new Date().toISOString(),
          id,
        ]
      );
      await saveDb();
      res.json({ message: 'Client project updated!' });
    } catch (err) {
      res.status(500).json({ message: 'Failed to update client project' });
    }
  });

  router.delete('/admin/client-projects/:id', authenticateAdmin, async (req, res) => {
    try {
      const id = parseInt(req.params.id, 10);
      const db = await getDb();
      const updates = queryAll(db, 'SELECT media_key FROM progress_updates WHERE project_id = ?', [id]);
      for (const u of updates) {
        if (u.media_key) await removeStoredMedia(u.media_key);
      }
      db.run('DELETE FROM progress_updates WHERE project_id = ?', [id]);
      db.run('DELETE FROM project_messages WHERE project_id = ?', [id]);
      db.run('DELETE FROM client_projects WHERE id = ?', [id]);
      await saveDb();
      res.json({ message: 'Client project deleted.' });
    } catch (err) {
      res.status(500).json({ message: 'Failed to delete client project' });
    }
  });

  // Post a progress update (with optional Photo OR Video uploaded to R2)
  router.post(
    '/admin/client-projects/:id/updates',
    authenticateAdmin,
    handleMediaUpload,
    async (req, res) => {
      try {
        const projectId = parseInt(req.params.id, 10);
        const title = sanitizeText(req.body?.title, 140);
        const note = sanitizeText(req.body?.note, 1500);
        const stage = VALID_STAGES.has(req.body?.stage) ? req.body.stage : '';
        const newProgress =
          req.body?.progress !== undefined && req.body.progress !== ''
            ? Math.min(100, Math.max(0, parseInt(req.body.progress, 10) || 0))
            : null;

        if (!title) {
          return res.status(400).json({ message: 'Update title is required.' });
        }

        const db = await getDb();
        const project = queryOne(db, 'SELECT * FROM client_projects WHERE id = ?', [projectId]);
        if (!project) return res.status(404).json({ message: 'Client project not found' });

        let mediaType = 'none';
        let mediaKey = '';
        let mediaUrl = '';

        if (req.file) {
          try {
            const stored = await storeVerifiedMedia(req.file);
            mediaType = stored.kind; // 'image' or 'video'
            mediaKey = stored.relativeKey;
            mediaUrl = stored.imageUrl;
          } catch (mediaErr) {
            return res.status(400).json({
              message: 'Invalid file. Please upload a valid JPG, PNG, WebP, GIF photo or MP4/WebM/MOV video.',
            });
          }
        }

        const now = new Date().toISOString();
        db.run(
          `INSERT INTO progress_updates (project_id, title, note, stage, media_type, media_key, media_url, posted_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            projectId,
            title,
            note,
            stage || project.stage,
            mediaType,
            mediaKey,
            mediaUrl,
            req.user.username,
            now,
          ]
        );

        // Also update parent project stage / progress if provided
        if (stage || newProgress !== null) {
          db.run(
            'UPDATE client_projects SET stage = ?, progress = ?, updated_at = ? WHERE id = ?',
            [
              stage || project.stage,
              newProgress !== null ? newProgress : project.progress,
              now,
              projectId,
            ]
          );
        }

        const inserted = queryOne(db, 'SELECT * FROM progress_updates ORDER BY id DESC LIMIT 1');
        logAudit(db, 'progress_posted', req.user.username, getClientIp(req), `${project.tracking_code}: ${title}`);
        await saveDb();

        res.status(201).json({ message: 'Progress update posted!', update: inserted });
      } catch (err) {
        console.error('Post progress update error:', err);
        res.status(500).json({ message: 'Could not post progress update.' });
      }
    }
  );

  router.delete('/admin/progress-updates/:updateId', authenticateAdmin, async (req, res) => {
    try {
      const updateId = parseInt(req.params.updateId, 10);
      const db = await getDb();
      const existing = queryOne(db, 'SELECT * FROM progress_updates WHERE id = ?', [updateId]);
      if (!existing) return res.status(404).json({ message: 'Update not found' });

      if (existing.media_key) await removeStoredMedia(existing.media_key);
      db.run('DELETE FROM progress_updates WHERE id = ?', [updateId]);
      await saveDb();
      res.json({ message: 'Progress update deleted.' });
    } catch (err) {
      res.status(500).json({ message: 'Failed to delete progress update' });
    }
  });

  // Admin reply on client project message thread
  router.post('/admin/client-projects/:id/messages', authenticateAdmin, async (req, res) => {
    try {
      const projectId = parseInt(req.params.id, 10);
      const message = sanitizeText(req.body?.message, 1000);
      if (!message) return res.status(400).json({ message: 'Message cannot be empty.' });

      const db = await getDb();
      const project = queryOne(db, 'SELECT id FROM client_projects WHERE id = ?', [projectId]);
      if (!project) return res.status(404).json({ message: 'Project not found' });

      db.run(
        `INSERT INTO project_messages (project_id, sender_role, sender_name, message, created_at)
         VALUES (?, 'admin', ?, ?, ?)`,
        [projectId, `Triple S (${req.user.username})`, message, new Date().toISOString()]
      );
      const inserted = queryOne(db, 'SELECT * FROM project_messages ORDER BY id DESC LIMIT 1');
      await saveDb();

      res.status(201).json({ message: 'Reply sent to client!', item: inserted });
    } catch (err) {
      res.status(500).json({ message: 'Could not send reply.' });
    }
  });

  // Admin Meetings management
  router.get('/admin/meetings', authenticateAdmin, async (req, res) => {
    try {
      const db = await getDb();
      const rows = queryAll(db, 'SELECT * FROM client_meetings ORDER BY scheduled_date DESC, id DESC');
      res.json(rows);
    } catch (err) {
      res.status(500).json({ message: 'Failed to load meetings' });
    }
  });

  router.post('/admin/meetings', authenticateAdmin, async (req, res) => {
    try {
      const projectId = req.body?.projectId ? parseInt(req.body.projectId, 10) : null;
      const clientId = req.body?.clientId ? parseInt(req.body.clientId, 10) : null;
      let clientName = sanitizeText(req.body?.clientName, 100);
      const title = sanitizeText(req.body?.title, 120);
      const meetingType = sanitizeText(req.body?.meetingType || 'Site Visit', 40);
      const scheduledDate = sanitizeText(req.body?.scheduledDate, 30);
      const scheduledTime = sanitizeText(req.body?.scheduledTime, 30);
      const locationOrLink = sanitizeText(req.body?.locationOrLink, 240);
      const notes = sanitizeText(req.body?.notes, 600);

      if (!title || !scheduledDate) {
        return res.status(400).json({ message: 'Meeting title and date are required.' });
      }

      const db = await getDb();
      if (clientId && !clientName) {
        const c = queryOne(db, 'SELECT name FROM clients WHERE id = ?', [clientId]);
        if (c) clientName = c.name;
      }

      db.run(
        `INSERT INTO client_meetings
          (project_id, client_id, client_name, title, meeting_type, scheduled_date, scheduled_time, location_or_link, status, notes, requested_by, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'scheduled', ?, 'admin', ?)`,
        [
          projectId,
          clientId,
          clientName,
          title,
          meetingType,
          scheduledDate,
          scheduledTime,
          locationOrLink,
          notes,
          new Date().toISOString(),
        ]
      );
      const inserted = queryOne(db, 'SELECT * FROM client_meetings ORDER BY id DESC LIMIT 1');
      await saveDb();
      res.status(201).json({ message: 'Meeting scheduled!', meeting: inserted });
    } catch (err) {
      res.status(500).json({ message: 'Failed to schedule meeting' });
    }
  });

  router.patch('/admin/meetings/:id', authenticateAdmin, async (req, res) => {
    try {
      const id = parseInt(req.params.id, 10);
      const status = sanitizeText(req.body?.status, 30);
      if (!['requested', 'scheduled', 'completed', 'cancelled'].includes(status)) {
        return res.status(400).json({ message: 'Invalid meeting status' });
      }
      const db = await getDb();
      db.run('UPDATE client_meetings SET status = ? WHERE id = ?', [status, id]);
      await saveDb();
      res.json({ message: 'Meeting updated.' });
    } catch (err) {
      res.status(500).json({ message: 'Failed to update meeting' });
    }
  });

  router.delete('/admin/meetings/:id', authenticateAdmin, async (req, res) => {
    try {
      const id = parseInt(req.params.id, 10);
      const db = await getDb();
      db.run('DELETE FROM client_meetings WHERE id = ?', [id]);
      await saveDb();
      res.json({ message: 'Meeting deleted.' });
    } catch (err) {
      res.status(500).json({ message: 'Failed to delete meeting' });
    }
  });

  return router;
};
