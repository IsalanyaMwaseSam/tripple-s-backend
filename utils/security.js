'use strict';

function sanitizeText(value, maxLen = 500) {
  if (typeof value !== 'string') return '';
  return value
    .replace(/<[^>]*>/g, '')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .trim()
    .slice(0, maxLen);
}

function isValidEmail(email) {
  if (typeof email !== 'string') return false;
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email.trim()) && email.length <= 160;
}

function isValidHexColor(color) {
  if (typeof color !== 'string') return false;
  return /^#[0-9a-fA-F]{6}$/.test(color.trim());
}

function validatePasswordStrength(password, minLen = 10) {
  if (typeof password !== 'string' || password.length < minLen) {
    return `Password must be at least ${minLen} characters long.`;
  }
  if (password.length > 128) {
    return 'Password is too long.';
  }
  if (!/[A-Z]/.test(password)) {
    return 'Password must include at least one uppercase letter.';
  }
  if (!/[a-z]/.test(password)) {
    return 'Password must include at least one lowercase letter.';
  }
  if (!/[0-9]/.test(password)) {
    return 'Password must include at least one number.';
  }
  if (minLen >= 10 && !/[^A-Za-z0-9]/.test(password)) {
    return 'Password must include at least one symbol (e.g. ! @ # $).';
  }
  return null;
}

/**
 * Verify uploaded image magic bytes (JPEG, PNG, GIF, WebP only — blocks SVG/HTML XSS)
 */
function detectVerifiedImage(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 12) return null;

  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return { ext: '.jpg', mime: 'image/jpeg', kind: 'image' };
  }
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return { ext: '.png', mime: 'image/png', kind: 'image' };
  }
  const gifHeader = buffer.slice(0, 6).toString('ascii');
  if (gifHeader === 'GIF87a' || gifHeader === 'GIF89a') {
    return { ext: '.gif', mime: 'image/gif', kind: 'image' };
  }
  if (
    buffer.slice(0, 4).toString('ascii') === 'RIFF' &&
    buffer.slice(8, 12).toString('ascii') === 'WEBP'
  ) {
    return { ext: '.webp', mime: 'image/webp', kind: 'image' };
  }
  return null;
}

/**
 * Verify uploaded video magic bytes (MP4, MOV, WebM)
 */
function detectVerifiedVideo(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 12) return null;

  // MP4 / QuickTime MOV: bytes 4..7 === 'ftyp'
  if (buffer.slice(4, 8).toString('ascii') === 'ftyp') {
    const brand = buffer.slice(8, 12).toString('ascii');
    if (brand === 'qt  ') {
      return { ext: '.mov', mime: 'video/quicktime', kind: 'video' };
    }
    return { ext: '.mp4', mime: 'video/mp4', kind: 'video' };
  }

  // WebM / Matroska EBML header: 1A 45 DF A3
  if (
    buffer[0] === 0x1a &&
    buffer[1] === 0x45 &&
    buffer[2] === 0xdf &&
    buffer[3] === 0xa3
  ) {
    return { ext: '.webm', mime: 'video/webm', kind: 'video' };
  }

  return null;
}

function detectVerifiedMedia(buffer) {
  return detectVerifiedImage(buffer) || detectVerifiedVideo(buffer);
}

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim().slice(0, 64);
  }
  return (req.ip || req.socket?.remoteAddress || 'unknown').slice(0, 64);
}

/**
 * Optional email alert via Resend API when RESEND_API_KEY + ALERT_EMAIL are configured in Render
 */
async function sendAlertEmail(subject, html) {
  const apiKey = process.env.RESEND_API_KEY;
  const toEmail = process.env.ALERT_EMAIL;
  if (!apiKey || !toEmail) return false;

  try {
    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: process.env.ALERT_FROM_EMAIL || 'Triple S Website <onboarding@resend.dev>',
        to: [toEmail],
        subject,
        html,
      }),
    });
    return res.ok;
  } catch (err) {
    console.warn('[AlertEmail] Failed to send email alert:', err.message);
    return false;
  }
}

module.exports = {
  sanitizeText,
  isValidEmail,
  isValidHexColor,
  validatePasswordStrength,
  detectVerifiedImage,
  detectVerifiedVideo,
  detectVerifiedMedia,
  getClientIp,
  sendAlertEmail,
};
