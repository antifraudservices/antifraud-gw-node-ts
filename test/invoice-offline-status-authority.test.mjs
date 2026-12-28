// Flow contract: issue issuer and fulfillment status only for an exact registered scope, key and manifest.
// Verify the managed signature against the pinned authority, and recheck trust, revision and expiry before
// releasing it. A key withdrawal, changed fulfillment authority, or stale signing result emits no snapshot.
import assert from 'node:assert/strict'
import {createHash, generateKeyPairSync, sign} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {verifyPinnedDetachedJws} from 'antifraud-data-utils-ts/clearing-house'
import {createInvoiceOfflineStatusAuthority} from '../dist/index.js'

const scope = {tenantId: 'tenant:buyer', organizationReference: 'org:buyer'}
const issuer = 'org:supplier'
const cid = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
const keyPair = kid => {
  const {publicKey, privateKey} = generateKeyPairSync('ed25519')
  return {publicKey: {...publicKey.export({format: 'jwk'}), kid}, privateKey}
}

test('issues exact bounded status and rejects authority changes during managed signing', async () => {
  const authority = keyPair('offline-status-authority')
  const annual = {scope: 'offline:buyer', revision: 7, validUntil: 8_000, key: authority.publicKey}
  const supplierKey = {kty: 'AKP', alg: 'ML-DSA-65', kid: 'supplier', pub: 'c3VwcGxpZXI'}
  const receiverKey = {kty: 'AKP', alg: 'ML-DSA-65', kid: 'receiver', pub: 'cmVjZWl2ZXI'}
  const requirements = [{contentId: cid('receipt'), receiverReference: 'org:receiving-party', key: receiverKey}]
  const request = {manifestVersion: cid('manifest'), requirements}
  const trustedIssuer = {reference: issuer, key: supplierKey}
  let now = 2_000
  let currentPolicy = annual
  let currentIssuer = trustedIssuer
  let currentRequirements = requirements
  let whileSigning
  let signatureCount = 0
  let signingKey = authority.privateKey
  const sameBuyer = candidate => candidate.tenantId === scope.tenantId && candidate.organizationReference === scope.organizationReference
  const create = createInvoiceOfflineStatusAuthority({
    now: () => now, lifetimeMs: 4000,
    async resolvePolicy(buyer) {return sameBuyer(buyer) ? currentPolicy : undefined},
    async resolveTrustedIssuerKey(reference, buyer, keyId) {
      return sameBuyer(buyer) && reference === issuer && keyId === supplierKey.kid ? currentIssuer : undefined
    },
    async resolveFulfillment(buyer, version) {
      return sameBuyer(buyer) && version === request.manifestVersion ? currentRequirements : undefined
    },
    encodeIssuer: claims => Buffer.from(JSON.stringify(claims)),
    encodeFulfillment: claims => Buffer.from(JSON.stringify(claims)),
    async signDetached(kid, bytes) {
      signatureCount++
      assert.equal(kid, authority.publicKey.kid)
      whileSigning?.()
      const header = Buffer.from(JSON.stringify({alg: 'EdDSA', kid, b64: false, crit: ['b64']})).toString('base64url')
      return header + '..' + sign(null, Buffer.concat([Buffer.from(header + '.'), bytes]), signingKey).toString('base64url')
    },
  })
  const envelope = await create.readOfflineStatus(scope, trustedIssuer)
  await verifyPinnedDetachedJws(envelope.bytes, envelope.proof, authority.publicKey)
  assert.deepEqual(JSON.parse(Buffer.from(envelope.bytes)), {scope: 'offline:buyer', revision: 7,
    issuedAt: 2000, validUntil: 6000, issuerReference: issuer, status: 'active', key: supplierKey})
  const fulfillment = await create.readOfflineFulfillmentStatus(scope, request)
  assert.deepEqual(JSON.parse(Buffer.from(fulfillment.bytes)), {scope: 'offline:buyer', revision: 7,
    issuedAt: 2000, validUntil: 6000, manifestVersion: request.manifestVersion, requirements})
  assert.equal(await create.readOfflineStatus({...scope, tenantId: 'tenant:other'}, trustedIssuer), undefined)
  assert.equal(await create.readOfflineStatus(scope, {...trustedIssuer, reference: 'org:unapproved'}), undefined)
  assert.equal(await create.readOfflineFulfillmentStatus(scope, {...request, requirements: []}), undefined)
  assert.equal(signatureCount, 2)

  whileSigning = () => {currentIssuer = undefined}
  assert.equal(await create.readOfflineStatus(scope, trustedIssuer), undefined)
  currentIssuer = trustedIssuer
  whileSigning = () => {currentRequirements = []}
  assert.equal(await create.readOfflineFulfillmentStatus(scope, request), undefined)
  currentRequirements = requirements
  whileSigning = () => {currentPolicy = {...annual, revision: 8}}
  assert.equal(await create.readOfflineStatus(scope, trustedIssuer), undefined)
  currentPolicy = annual
  whileSigning = () => {now = 6000}
  assert.equal(await create.readOfflineStatus(scope, trustedIssuer), undefined)
  now = 2000
  whileSigning = undefined
  signingKey = keyPair('other-authority').privateKey
  assert.equal(await create.readOfflineStatus(scope, trustedIssuer), undefined)

  signingKey = authority.privateKey
  currentPolicy = {...annual, validUntil: 2500}
  const short = await create.readOfflineStatus(scope, trustedIssuer)
  assert.equal(JSON.parse(Buffer.from(short.bytes)).validUntil, 2500)
})
