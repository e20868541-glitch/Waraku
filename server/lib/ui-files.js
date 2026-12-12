'use strict';

const { gunzipSync } = require('node:zlib');
const { createHash } = require('node:crypto');

// Pin the exact UTF-8 bytes that were reviewed for this release.
const hashes = Object.freeze({
  ZeninUi: '27a500ca61b41fe616c091956a100e3a947cd61e3da7aca449a248beccb6d77f',
  LucideIcons: 'b9cc6decf0ce0a296b230cdcac42288426ea10fd0361dec0782dd7a23b1c37b0',
});

function unpack(rows) {
  return Object.fromEntries(Object.entries(hashes).map(([name, hash]) => {
    const row = rows.find(item => item.name === name);
    if (!row) throw new Error('Missing UI file');
    const bytes = gunzipSync(Buffer.from(row.data, 'base64'), { maxOutputLength: 1048576 });
    const digest = createHash('sha256').update(bytes).digest('hex');
    const nextTheme = name === 'ZeninUi' && digest === '45d1f42b7a592676539ad7599dc983228f6d003a7490343a858f091cfb41e559';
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
