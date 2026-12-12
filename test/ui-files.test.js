'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { gzipSync } = require('node:zlib');
const { uiFiles } = require('../server/lib/ui-files');

test('UI reads reject missing and changed bytes and retry after failure', async () => {
  let calls = 0;
  const read = uiFiles({ async q(name) {
    assert.equal(name, 'asset_ui_files');
    if (++calls === 1) return [];
    return [{ name: 'ZeninUi', data: gzipSync('changed').toString('base64') }];
  } });
  await assert.rejects(read(), /Missing/);
  await assert.rejects(read(), /integrity/);
  assert.equal(calls, 2);
});
