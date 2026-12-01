'use strict';

const { createHash } = require('node:crypto');

const MAX_ASSET_BYTES = 1024 * 1024;
const ASSET_PATH = /^[a-z0-9][a-z0-9_-]{0,62}\.(png|jpe?g|webp)$/;
const PNG_HEADER = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

function validGameId(id) {
  return Number.isSafeInteger(id) && id > 0;
}

function assetUpload(slug, value) {
  if (!ASSET_PATH.test(slug)) return null;
  if (typeof value !== 'string' || value.length > 4 * Math.ceil(MAX_ASSET_BYTES / 3)
      || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return null;
  const bytes = Buffer.from(value, 'base64');
  if (bytes.length > MAX_ASSET_BYTES || bytes.toString('base64') !== value) return null;
  let mime;
  if (slug.endsWith('.png') && bytes.length >= 33 && bytes.subarray(0, 8).equals(PNG_HEADER)
      && bytes.toString('ascii', 12, 16) === 'IHDR') mime = 'image/png';
  if (/\.jpe?g$/.test(slug) && bytes.length > 4 && bytes[0] === 255 && bytes[1] === 216 && bytes[2] === 255
      && bytes[bytes.length - 2] === 255 && bytes[bytes.length - 1] === 217) mime = 'image/jpeg';
  if (slug.endsWith('.webp') && bytes.length >= 20 && bytes.toString('ascii', 0, 4) === 'RIFF'
      && bytes.toString('ascii', 8, 12) === 'WEBP' && bytes.readUInt32LE(4) + 8 === bytes.length
      && ['VP8 ', 'VP8L', 'VP8X'].includes(bytes.toString('ascii', 12, 16))) mime = 'image/webp';
  if (!mime) return null;
  return { mime, size: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') };
}

function sendAsset(res, asset, slug) {
  res.set({
    'Cache-Control': 'private, no-store',
    'Content-Type': asset.mime,
    'X-Content-Type-Options': 'nosniff',
    'Content-Disposition': `attachment; filename="${slug}"`,
  });
  return res.send(Buffer.from(asset.data, 'base64'));
}

module.exports = { ASSET_PATH, MAX_ASSET_BYTES, validGameId, assetUpload, sendAsset };
