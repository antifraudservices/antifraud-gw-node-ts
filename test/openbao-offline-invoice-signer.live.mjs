// Flow contract: 1. Send both invoice status profiles to one loopback OpenBao Transit key version.
// 2. Verify the returned detached proof independently, including a snapshot larger than 64 KiB.
// 3. Deny a changed payload, an unrelated purpose or key, an unprovisioned key version and a token without signing authority.
// 4. The signing token cannot read key metadata or export key material.
// This gate uses a disposable OpenBao instance and a token scoped to its dedicated signing path.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {verifyPinnedDetachedJws} from 'antifraud-data-utils-ts/clearing-house'
import {CryptographyService} from 'antifraud-data-utils-ts/cryptography'
import {createOpenBaoOfflineInvoiceSigner} from '../dist/index.js'

test('receives a pinned ML-DSA-65 detached signature from real OpenBao Transit', {timeout: 15_000}, async () => {
  const origin = process.env.OPENBAO_TEST_ORIGIN
  assert.match(origin || '', /^http:\/\/127\.0\.0\.1:[0-9]+$/u)
  const key = JSON.parse(process.env.OPENBAO_TEST_JWK || 'null')
  const credential = process.env.OPENBAO_TEST_TOKEN
  const unrelatedCredential = process.env.OPENBAO_TEST_UNASSIGNED_TOKEN
  assert.ok(key?.kid && credential && unrelatedCredential)
  const cryptography = new CryptographyService({
    async getRandomBytes(length) {return randomBytes(length)},
    async digestString(value, algorithm) {return createHash(algorithm.replaceAll('-', '').toLowerCase()).update(value).digest('hex')},
    randomUUID,
  })
  const config = {origin, mount: 'transit', keyName: 'invoice-status', keyVersion: 1, keyId: key.kid, allowLoopbackTest: true}
  const signDetached = createOpenBaoOfflineInvoiceSigner(config, async () => credential)
  const issuer = Buffer.from(JSON.stringify({profile: 'offline-invoice-issuer-status-v1', fixture: 'issuer status'}))
  const fulfillment = Buffer.from(JSON.stringify({profile: 'offline-invoice-fulfillment-trust-v1', fixture: 'x'.repeat(190_000)}))
  for (const bytes of [issuer, fulfillment]) {
    const proof = await signDetached(key.kid, bytes)
    await verifyPinnedDetachedJws(bytes, proof, key, cryptography)
    await assert.rejects(verifyPinnedDetachedJws(Buffer.concat([bytes, Buffer.from(' ')]), proof, key, cryptography))
  }
  await assert.rejects(signDetached('key:wrong', issuer), /status signing input/u)
  await assert.rejects(signDetached(key.kid, Buffer.from('{"profile":"unrelated"}')), /status signing input/u)
  const otherSigner = createOpenBaoOfflineInvoiceSigner(config, async () => unrelatedCredential)
  await assert.rejects(otherSigner(key.kid, issuer), /signing is unavailable/u)
  const wrongResource = createOpenBaoOfflineInvoiceSigner({...config, keyName: 'unrelated-key'}, async () => credential)
  await assert.rejects(wrongResource(key.kid, issuer), /signing is unavailable/u)
  const wrongVersion = createOpenBaoOfflineInvoiceSigner({...config, keyVersion: 2}, async () => credential)
  await assert.rejects(wrongVersion(key.kid, issuer), /signing is unavailable/u)
  for (const path of ['/v1/transit/keys/invoice-status', '/v1/transit/export/signing-key/invoice-status/1']) {
    const response = await fetch(origin + path, {headers: {'x-vault-token': credential}, redirect: 'error'})
    assert.equal(response.status, 403)
    await response.body?.cancel()
  }
})
