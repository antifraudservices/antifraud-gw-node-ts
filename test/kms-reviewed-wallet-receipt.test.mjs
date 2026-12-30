// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// Pin the dedicated KMS key version and public key before signing. Send a digest only and withhold
// compact tokens whenever the signed bytes, returned key version or expected issuer disagree.
// Managed document access tokens are typed for the source-token verifier and carry the exact approved claims.
import assert from 'node:assert/strict'
import {createHash, generateKeyPairSync, randomUUID, sign, verify} from 'node:crypto'
import test from 'node:test'
import {toJwkThumbprintSha256Urn} from 'antifraud-data-utils-ts/jwk-thumbprints'
import * as runtime from '../dist/index.js'

test('signs and verifies an exact RS256 receipt through the managed KMS transport contract', async () => {
  const keys = generateKeyPairSync('rsa', {modulusLength: 2048})
  const publicKeyThumbprint = toJwkThumbprintSha256Urn(keys.publicKey.export({format: 'jwk'}))
  const keyVersion = 'projects/example-project/locations/global/keyRings/test/cryptoKeys/receipt/cryptoKeyVersions/1'
  const issuer = 'did:web:example.invalid:review-authority'
  const kid = randomUUID()
  const scope = {issuer, kid, keyVersion, publicKeyThumbprint}
  const payload = {iss: issuer, sub: 'did:web:example.invalid:employee', aud: 'did:web:example.invalid:tenant', jti: randomUUID()}
  const part = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  let transcript = Buffer.from(part({alg: 'RS256', kid, typ: 'JWT'}) + '.' + part(payload))
  let behavior = 'valid'
  const transport = {
    getAccessToken: async () => 'synthetic-workload-token',
    async fetch(input, options) {
      const expected = 'https://cloudkms.googleapis.com/v1/' + keyVersion
      assert.equal(options.headers.authorization, 'Bearer synthetic-workload-token')
      assert.equal(options.redirect, 'error')
      if (options.method === 'GET') {
        assert.equal(input, expected + '/publicKey')
        return Response.json({name: keyVersion, algorithm: 'RSA_SIGN_PKCS1_2048_SHA256', pem: keys.publicKey.export({type: 'spki', format: 'pem'})})
      }
      assert.equal(options.method, 'POST')
      assert.equal(input, expected + ':asymmetricSign')
      assert.deepEqual(JSON.parse(options.body), {digest: {sha256: createHash('sha256').update(transcript).digest('base64')}})
      const signature = sign('sha256', behavior === 'bad-signature' ? Buffer.from('another receipt') : transcript, keys.privateKey)
      return Response.json({name: behavior === 'another-version' ? keyVersion.replace(/1$/, '2') : keyVersion, signature: signature.toString('base64')})
    },
  }
  const signer = await runtime.createKmsReviewedWalletReceiptSigner(scope, transport)
  const compact = await signer.signReceipt(payload)
  const [header, claims, signature] = compact.split('.')
  assert.equal(verify('sha256', Buffer.from(header + '.' + claims), keys.publicKey, Buffer.from(signature, 'base64url')), true)
  assert.deepEqual(JSON.parse(Buffer.from(claims, 'base64url')), payload)
  assert.deepEqual(signer.jwk, {...keys.publicKey.export({format: 'jwk'}), alg: 'RS256', kid, use: 'sig'})
  await assert.rejects(() => signer.signReceipt({...payload, iss: payload.aud}), /issuer/i)
  behavior = 'another-version'
  await assert.rejects(() => signer.signReceipt(payload), /key version/i)
  behavior = 'bad-signature'
  await assert.rejects(() => signer.signReceipt(payload), /signature/i)
  behavior = 'valid'
  const tokenSigner = await runtime.createKmsDocumentAccessTokenSigner(scope, transport)
  transcript = Buffer.from(part({alg: 'RS256', kid, typ: 'at+jwt'}) + '.' + part(payload))
  const accessToken = await tokenSigner.signAccessToken(payload)
  const [accessHeader, accessClaims, accessSignature] = accessToken.split('.')
  assert.equal(JSON.parse(Buffer.from(accessHeader, 'base64url')).typ, 'at+jwt')
  assert.deepEqual(JSON.parse(Buffer.from(accessClaims, 'base64url')), payload)
  assert.ok(verify('sha256', transcript, keys.publicKey, Buffer.from(accessSignature, 'base64url')))
  await assert.rejects(() => tokenSigner.signAccessToken({...payload, iss: payload.aud}), /issuer/i)
  behavior = 'another-version'
  await assert.rejects(() => tokenSigner.signAccessToken(payload), /key version/i)
  behavior = 'bad-signature'
  await assert.rejects(() => tokenSigner.signAccessToken(payload), /signature/i)
  const untrustedKey = generateKeyPairSync('rsa', {modulusLength: 2048}).publicKey.export({format: 'jwk'})
  await assert.rejects(() => runtime.createKmsReviewedWalletReceiptSigner({...scope,
    publicKeyThumbprint: toJwkThumbprintSha256Urn(untrustedKey)}, transport), /public key/i)
})
