'use strict';

require('dotenv').config();

const {
  S3Client,
  PutObjectCommand,
  GetObjectCommand,
  DeleteObjectCommand,
} = require('@aws-sdk/client-s3');

const R2_ACCOUNT_ID = process.env.R2_ACCOUNT_ID;
const R2_ACCESS_KEY_ID = process.env.R2_ACCESS_KEY_ID;
const R2_SECRET_ACCESS_KEY = process.env.R2_SECRET_ACCESS_KEY;
const R2_BUCKET_NAME = process.env.R2_BUCKET_NAME || 'business';
const R2_PREFIX = (process.env.R2_PREFIX || 'tripple-s').replace(/^\/+|\/+$/g, '');

const isR2Configured = Boolean(
  R2_ACCOUNT_ID && R2_ACCESS_KEY_ID && R2_SECRET_ACCESS_KEY && R2_BUCKET_NAME
);

let s3Client = null;

if (isR2Configured) {
  s3Client = new S3Client({
    region: 'auto',
    endpoint: `https://${R2_ACCOUNT_ID}.r2.cloudflarestorage.com`,
    credentials: {
      accessKeyId: R2_ACCESS_KEY_ID,
      secretAccessKey: R2_SECRET_ACCESS_KEY,
    },
  });
  console.log(`[R2] Cloudflare R2 initialized (bucket: ${R2_BUCKET_NAME}, prefix: ${R2_PREFIX})`);
} else {
  console.log('[R2] R2 credentials not fully set. Running in local disk fallback mode.');
}

function buildKey(relativeKey) {
  const clean = relativeKey.replace(/^\/+/, '');
  return R2_PREFIX ? `${R2_PREFIX}/${clean}` : clean;
}

async function uploadBufferToR2(buffer, relativeKey, contentType = 'application/octet-stream') {
  if (!isR2Configured) return null;
  const fullKey = buildKey(relativeKey);
  const command = new PutObjectCommand({
    Bucket: R2_BUCKET_NAME,
    Key: fullKey,
    Body: buffer,
    ContentType: contentType,
  });
  await s3Client.send(command);
  return fullKey;
}

async function getObjectFromR2(relativeKey) {
  if (!isR2Configured) return null;
  const fullKey = buildKey(relativeKey);
  try {
    const command = new GetObjectCommand({
      Bucket: R2_BUCKET_NAME,
      Key: fullKey,
    });
    const res = await s3Client.send(command);
    const chunks = [];
    for await (const chunk of res.Body) {
      chunks.push(chunk);
    }
    return {
      buffer: Buffer.concat(chunks),
      contentType: res.ContentType || 'application/octet-stream',
    };
  } catch (err) {
    if (err.name === 'NoSuchKey' || err.$metadata?.httpStatusCode === 404) {
      return null;
    }
    console.warn(`[R2] Could not fetch ${fullKey} from R2:`, err.message);
    return null;
  }
}

async function downloadBufferFromR2(relativeKey) {
  const obj = await getObjectFromR2(relativeKey);
  return obj ? obj.buffer : null;
}

async function deleteFromR2(relativeKey) {
  if (!isR2Configured || !relativeKey) return;
  const fullKey = buildKey(relativeKey);
  try {
    const command = new DeleteObjectCommand({
      Bucket: R2_BUCKET_NAME,
      Key: fullKey,
    });
    await s3Client.send(command);
  } catch (err) {
    console.warn(`[R2] Failed to delete object ${fullKey}:`, err.message);
  }
}

module.exports = {
  isR2Configured,
  R2_BUCKET_NAME,
  R2_PREFIX,
  uploadBufferToR2,
  downloadBufferFromR2,
  getObjectFromR2,
  deleteFromR2,
};
