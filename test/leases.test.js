'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { hmac, sign } = require('../server/lib/security');
const { createLeases } = require('../server/lib/leases');
const { sqliteAdapter } = require('../server/db');

test('server leases enforce signature, device, destination and expiry', () => {
  const leases = createLeases('server-secret');
  const scope = { keyId: 7, gameId: 10, version: 3, place: '142823291', hwid: 'device-A' };
  const time = 10_000;
  const { token, ttl } = leases.issue({ ...scope, keyExpiresAt: time + 24_000 }, time);
  assert.equal(ttl, 24_000);
  assert.match(token, /^v2\.[\w-]+$/);
  assert.notEqual(leases.issue({ ...scope, keyExpiresAt: time + 24_000 }, time).token, token);
  const signingKey = hmac('server-secret', 'waraku:runtime-lease:v1');
  const v1Claims = [7, 10, 3, '142823291', hmac(signingKey, 'device-A'), time + ttl];
  const previous = sign(signingKey, Buffer.from(JSON.stringify(v1Claims)).toString('base64url'));
  assert.deepEqual(leases.verify(previous, 'device-A', time), scope);
  assert.equal(leases.verify(previous, 'device-A', time + ttl), null);
  const tamperedCiphertext = Buffer.from(token.slice(3), 'base64url');
  tamperedCiphertext[tamperedCiphertext.length - 1] ^= 1;
  assert.equal(leases.verify('v2.' + tamperedCiphertext.toString('base64url'), 'device-A', time), null);
  assert.deepEqual(leases.verify(token, 'device-A', time), scope);
  assert.equal(leases.verify(token, 'device-B', time), null);
  const tampered = (token[0] === 'A' ? 'B' : 'A') + token.slice(1);
  assert.equal(leases.verify(tampered, 'device-A', time), null);
  assert.equal(leases.verify(token, 'device-A', time + ttl), null);
  assert.equal(createLeases('another-secret').verify(token, 'device-A', time), null);
  assert.equal(leases.issue({ ...scope, keyExpiresAt: time }, time), null);
});

test('session renewals and asset reads recheck game version, key, device and revocation', async () => {
  const db = sqliteAdapter(':memory:');
  const time = 2000;
  const hwid = 'device-A';
  const [{ id: gameId }] = await db.q('game_insert', ['Demo', '123', 'working', '', '-- script', 0, time]);
  await db.q('key_insert', ['TESTKEY', 'premium', hwid, null, 1000, 9000, 1000, 10_000, null]);
  const [{ id: keyId }] = await db.q('key_get', ['TESTKEY']);
  await db.q('asset_put', [gameId, 'logo.png', 'image/png', 'YWJj', 'hash', 3, time]);
  const check = (args = {}) => db.q('runtime_access', [
    args.place ?? '123', args.gameId ?? gameId, args.version ?? 1, args.keyId ?? keyId,
    args.hwid ?? hwid, args.time ?? time, args.slug ?? null,
  ]);

  assert.equal((await check())[0].expires_at, 10_000);
  assert.equal((await check({ slug: 'logo.png' }))[0].data, 'YWJj');
  for (const bad of [{ place: '124' }, { gameId: 999 }, { version: 7 }, { keyId: 999 },
    { hwid: 'device-B' }, { time: 10_000 }, { slug: 'missing.png' }]) {
    assert.equal((await check(bad)).length, 0);
  }
  await db.q('asset_enabled', [gameId, 'logo.png', false, time]);
  assert.equal((await check({ slug: 'logo.png' })).length, 0);
  assert.equal((await check()).length, 1);
  await db.q('key_revoke', [true, 'TESTKEY']);
  assert.equal((await check()).length, 0);
  await db.q('key_revoke', [false, 'TESTKEY']);
  await db.q('bl_add', [hwid, 'test', time]);
  assert.equal((await check()).length, 0);
  await db.q('bl_delete', [hwid]);
  await db.q('game_set_script', [gameId, '-- updated', time]);
  assert.equal((await check()).length, 0);
  assert.equal((await check({ version: 2 })).length, 1);
});
