'use strict';

const { gunzipSync } = require('node:zlib');
const { createHash } = require('node:crypto');

// Pin the exact UTF-8 bytes that were reviewed for this release.
const hashes = Object.freeze({
  ZeninUi: 'cf62132f2b81a31d041e9b6a2fdcb87d501ec910bf6495720ba9dfb3f83c2c36',
  LucideIcons: 'b9cc6decf0ce0a296b230cdcac42288426ea10fd0361dec0782dd7a23b1c37b0',
});

function unpack(rows) {
  return Object.fromEntries(Object.entries(hashes).map(([name, hash]) => {
    const row = rows.find(item => item.name === name);
    if (!row) throw new Error('Missing UI file');
    const bytes = gunzipSync(Buffer.from(row.data, 'base64'), { maxOutputLength: 1048576 });
    const digest = createHash('sha256').update(bytes).digest('hex');
    // Accept both reviewed releases while the database switches themes.
    const nextTheme = name === 'ZeninUi' && digest === '8ca61786ae523a76b0d8a27164d63312f40b6044418ccb4b2fe69ee0ecd0ead2';
    if (digest !== hash && !nextTheme) {
      throw new Error('UI file integrity check failed');
    }
    return [name, bytes.toString('utf8')];
  }));
}

function uiFiles(db) {
  let pending;
  return function read() {
    // Share one request per server instance. Retry after transient errors.
    if (!pending) pending = db.q('asset_ui_files').then(unpack).catch(error => {
      pending = undefined;
      throw error;
    });
    return pending;
  };
}

module.exports = { uiFiles };
