'use strict';

const express = require('express');
const { getDb, saveDb, queryAll, queryOne, logAudit } = require('../database/db');
const { sanitizeText, getClientIp } = require('../utils/security');

module.exports = function createCmsRouter({
  authenticateAdmin,
  handleImageUpload,
  storeVerifiedImage,
  removeStoredMedia,
}) {
  const router = express.Router();

  // ============================================================
  // HOUSE PLANS CMS
  // ============================================================

  router.get('/house-plans', async (req, res) => {
    try {
      const db = await getDb();
      const rows = queryAll(db, 'SELECT * FROM house_plans ORDER BY id DESC');
      res.json(
        rows.map((r) => ({
          id: r.id,
          title: r.title,
          bedrooms: r.bedrooms,
          plotSize: r.plot_size,
          estimatedTime: r.estimated_time,
          estimatedBudget: r.estimated_budget,
          description: r.description,
          image: r.image_url,
        }))
      );
    } catch (err) {
      res.status(500).json({ message: 'Failed to load house plans' });
    }
  });

  router.post('/house-plans', authenticateAdmin, handleImageUpload, async (req, res) => {
    try {
      const title = sanitizeText(req.body?.title, 120);
      const bedrooms = sanitizeText(req.body?.bedrooms, 80);
      const plotSize = sanitizeText(req.body?.plotSize, 80);
      const estimatedTime = sanitizeText(req.body?.estimatedTime, 60);
      const estimatedBudget = sanitizeText(req.body?.estimatedBudget, 80);
      const description = sanitizeText(req.body?.description, 600);
      if (!title) return res.status(400).json({ message: 'Plan title is required.' });

      let imageKey = '';
      let imageUrl = '/img/IMG-20240623-WA0248.jpg';
      if (req.file) {
        try {
          const stored = await storeVerifiedImage(req.file);
          imageKey = stored.relativeKey;
          imageUrl = stored.imageUrl;
        } catch (e) {
          return res.status(400).json({ message: 'Invalid image file.' });
        }
      }

      const db = await getDb();
      db.run(
        `INSERT INTO house_plans (title, bedrooms, plot_size, estimated_time, estimated_budget, description, image_key, image_url, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [title, bedrooms, plotSize, estimatedTime, estimatedBudget, description, imageKey, imageUrl, new Date().toISOString()]
      );
      logAudit(db, 'house_plan_added', req.user.username, getClientIp(req), title);
      await saveDb();
      res.status(201).json({ message: 'House plan added!' });
    } catch (err) {
      res.status(500).json({ message: 'Failed to add house plan' });
    }
  });

  router.delete('/house-plans/:id', authenticateAdmin, async (req, res) => {
    try {
      const id = parseInt(req.params.id, 10);
      const db = await getDb();
      const existing = queryOne(db, 'SELECT * FROM house_plans WHERE id = ?', [id]);
      if (!existing) return res.status(404).json({ message: 'House plan not found' });
      if (existing.image_key) await removeStoredMedia(existing.image_key);
      db.run('DELETE FROM house_plans WHERE id = ?', [id]);
      await saveDb();
      res.json({ message: 'House plan removed.' });
    } catch (err) {
      res.status(500).json({ message: 'Failed to delete house plan' });
    }
  });

  // ============================================================
  // CLIENT REVIEWS / TESTIMONIALS CMS
  // ============================================================

  router.get('/testimonials', async (req, res) => {
    try {
      const db = await getDb();
      const rows = queryAll(db, 'SELECT * FROM testimonials ORDER BY id DESC');
      res.json(
        rows.map((r) => ({
          id: r.id,
          name: r.name,
          project: r.project,
          rating: r.rating || 5,
          quote: r.quote,
          image: r.image_url,
        }))
      );
    } catch (err) {
      res.status(500).json({ message: 'Failed to load reviews' });
    }
  });

  router.post('/testimonials', authenticateAdmin, handleImageUpload, async (req, res) => {
    try {
      const name = sanitizeText(req.body?.name, 100);
      const project = sanitizeText(req.body?.project, 120);
      const rating = Math.min(5, Math.max(1, parseInt(req.body?.rating, 10) || 5));
      const quote = sanitizeText(req.body?.quote, 600);
      if (!name || !quote) {
        return res.status(400).json({ message: 'Client name and review text are required.' });
      }

      let imageKey = '';
      let imageUrl = '/img/Client2.jpeg';
      if (req.file) {
        try {
          const stored = await storeVerifiedImage(req.file);
          imageKey = stored.relativeKey;
          imageUrl = stored.imageUrl;
        } catch (e) {
          return res.status(400).json({ message: 'Invalid image file.' });
        }
      }

      const db = await getDb();
      db.run(
        `INSERT INTO testimonials (name, project, rating, quote, image_key, image_url, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [name, project, rating, quote, imageKey, imageUrl, new Date().toISOString()]
      );
      await saveDb();
      res.status(201).json({ message: 'Client review added!' });
    } catch (err) {
      res.status(500).json({ message: 'Failed to add review' });
    }
  });

  router.delete('/testimonials/:id', authenticateAdmin, async (req, res) => {
    try {
      const id = parseInt(req.params.id, 10);
      const db = await getDb();
      const existing = queryOne(db, 'SELECT * FROM testimonials WHERE id = ?', [id]);
      if (!existing) return res.status(404).json({ message: 'Review not found' });
      if (existing.image_key) await removeStoredMedia(existing.image_key);
      db.run('DELETE FROM testimonials WHERE id = ?', [id]);
      await saveDb();
      res.json({ message: 'Review deleted.' });
    } catch (err) {
      res.status(500).json({ message: 'Failed to delete review' });
    }
  });

  // ============================================================
  // TEAM MEMBERS CMS
  // ============================================================

  router.get('/team', async (req, res) => {
    try {
      const db = await getDb();
      const rows = queryAll(db, 'SELECT * FROM team_members ORDER BY id ASC');
      res.json(
        rows.map((r) => ({
          id: r.id,
          name: r.name,
          role: r.role,
          bio: r.bio,
          whatsapp: r.whatsapp || null,
          image: r.image_url,
          imagePosition: r.image_position || 'top center',
        }))
      );
    } catch (err) {
      res.status(500).json({ message: 'Failed to load team members' });
    }
  });

  router.post('/team', authenticateAdmin, handleImageUpload, async (req, res) => {
    try {
      const name = sanitizeText(req.body?.name, 100);
      const role = sanitizeText(req.body?.role, 80);
      const bio = sanitizeText(req.body?.bio, 400);
      const rawWa = sanitizeText(req.body?.whatsapp, 80);
      const whatsapp =
        rawWa && rawWa.startsWith('https://wa.me/')
          ? rawWa
          : rawWa
          ? `https://wa.me/${rawWa.replace(/[^\d]/g, '')}`
          : '';
      if (!name || !role) return res.status(400).json({ message: 'Name and role are required.' });

      let imageKey = '';
      let imageUrl = '/img/IMG-20240623-WA0016.jpg';
      if (req.file) {
        try {
          const stored = await storeVerifiedImage(req.file);
          imageKey = stored.relativeKey;
          imageUrl = stored.imageUrl;
        } catch (e) {
          return res.status(400).json({ message: 'Invalid image file.' });
        }
      }

      const db = await getDb();
      db.run(
        `INSERT INTO team_members (name, role, bio, whatsapp, image_key, image_url, image_position, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 'top center', ?)`,
        [name, role, bio, whatsapp, imageKey, imageUrl, new Date().toISOString()]
      );
      await saveDb();
      res.status(201).json({ message: 'Team member added!' });
    } catch (err) {
      res.status(500).json({ message: 'Failed to add team member' });
    }
  });

  router.delete('/team/:id', authenticateAdmin, async (req, res) => {
    try {
      const id = parseInt(req.params.id, 10);
      const db = await getDb();
      const existing = queryOne(db, 'SELECT * FROM team_members WHERE id = ?', [id]);
      if (!existing) return res.status(404).json({ message: 'Team member not found' });
      if (existing.image_key) await removeStoredMedia(existing.image_key);
      db.run('DELETE FROM team_members WHERE id = ?', [id]);
      await saveDb();
      res.json({ message: 'Team member removed.' });
    } catch (err) {
      res.status(500).json({ message: 'Failed to remove team member' });
    }
  });

  return router;
};
