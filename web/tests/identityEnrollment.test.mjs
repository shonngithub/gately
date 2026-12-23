import { test } from 'node:test'
import assert from 'node:assert/strict'
import { expiryAfter, identityDate, serviceMatches, prepareMTLSEnrollment } from '../src/identityEnrollment.ts'

const now = Date.parse('2026-12-22T03:00:00Z')
const expires = expiryAfter(24, now)
const device = { id: 'pc-1', name: 'PC', owner: 'user-1', revoked: false }
const base = { revision: 7, devices: [], credentials: [], grants: [] }

test('local dates and explicit quick periods serialize to UTC', () => {
  assert.equal(expires, '2026-12-23T03:00:00.000Z')
  assert.equal(identityDate(expires).toISOString(), expires)
  assert.equal(identityDate('invalid'), undefined)
  assert.equal(serviceMatches('mtls', 'listener:web'), true)
  assert.equal(serviceMatches('mtls', 'site:web/site'), false)
})

test('register device and multiple explicit listener grants without mutating policy', () => {
  const next = prepareMTLSEnrollment(base, device, true, ['listener:a','listener:b','listener:a'], ['listener:a','listener:b'], expires, now)
  assert.equal(next.revision, 7)
  assert.deepEqual(next.devices, [device])
  assert.deepEqual(next.grants.map(g => g.serviceId), ['listener:a','listener:b'])
  assert.equal(next.grants.every(g => g.method === 'mtls' && g.expiresAt === expires), true)
  assert.deepEqual(base.devices, [])
  assert.deepEqual(base.grants, [])
})

test('renew only selected grant, including removal of duplicate old grants; retain other devices, credentials and permissions', () => {
  const old = { deviceId: device.id, serviceId: 'listener:a', method: 'mtls', expiresAt: expiryAfter(1, now) }
  const other = { ...old, serviceId: 'listener:b' }
  const passkey = { ...old, method: 'webauthn', serviceId: 'site:a/b' }
  const otherDevice = { ...old, deviceId: 'pc-2' }
  const credential = { id: 'abc', deviceId: device.id, method: 'mtls', revoked: false }
  const policy = { ...base, devices: [device], credentials: [credential], grants: [old, old, other, passkey, otherDevice] }
  const next = prepareMTLSEnrollment(policy, device, false, ['listener:a'], ['listener:a'], expires, now)
  assert.deepEqual(next.grants, [other, passkey, otherDevice, { ...old, expiresAt: expires }])
  assert.deepEqual(next.credentials, [credential])
  assert.equal(policy.grants.length, 5)
})

test('reject invalid identities, duplicate devices, revoked device, unavailable listeners and expired grants', () => {
  const run = (policy, d, create, ids = ['listener:a'], expiry = expires) =>
    prepareMTLSEnrollment(policy, d, create, ids, ['listener:a'], expiry, now)
  assert.throws(() => run(base, { ...device, id: 'a/b' }, true), /设备 ID/)
  assert.throws(() => run(base, { ...device, owner: ' ' }, true), /所有者/)
  assert.throws(() => run({ ...base, devices: [device] }, device, true), /设备已存在/)
  assert.throws(() => run(base, device, false), /设备已存在/)
  assert.throws(() => run({ ...base, devices: [{ ...device, revoked: true }] }, device, false), /撤销/)
  assert.throws(() => run(base, device, true, ['listener:b']), /mTLS/)
  assert.throws(() => run(base, device, true, ['site:a/b']), /mTLS/)
  assert.throws(() => run(base, device, true, []), /mTLS/)
  assert.throws(() => run(base, device, true, ['listener:a'], new Date(now).toISOString()), /到期/)
})
