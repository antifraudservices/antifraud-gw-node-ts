// Flow contract: the owner authorizes future invoices from the issuer of a verified seed invoice for an exact accounting installation. Durable issuance expands the rule only for a newly filed, complete invoice pair. Late acceptance makes the pair visible. The owner can recover active rules by exact seed even when its proof becomes unavailable. Replays are idempotent, and withdrawal, wrong installations, wrong issuers and older filings never disclose either original.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {DocumentDisclosureManager, InMemoryDocumentDisclosureRepository} from '../dist/index.js'

const scope = {tenantId: 'tenant:buyer', organizationReference: 'org:buyer'}
const owner = {...scope, active: true, employeeReference: 'employee:owner', assignmentReference: 'assignment:owner',
  groupReferences: ['group:billing'], capabilities: ['confidential-artifact:read', 'document-disclosure:manage', 'document-disclosure:authorize-future']}
const recipient = {tenantId: 'tenant:accounting', organizationReference: 'org:accounting', employeeReference: 'employee:accountant',
  assignmentReference: 'assignment:accountant', roleReference: 'role:accountant', installationReference: 'installation:erp'}
const cid = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const version = cid('signed manifest')
const approvedIssuer = 'issuer:approved'
const fixedNow = 1800000000000
const funding = new Map()
const makeOriginal = (suffix, indexedAt) => {
  const bytes = Buffer.from(suffix)
  const artifactId = cid(bytes)
  funding.set(artifactId, bytes)
  return {artifactId, origin: 'uploaded', indexedAt: new Date(indexedAt).toISOString()}
}

test('applies and withdraws standing access without granting unrelated or already filed originals', async () => {
  const seed = makeOriginal('seed', fixedNow - 1000)
  const pdf = makeOriginal('new pdf', fixedNow + 1000)
  const xml = makeOriginal('new xml', fixedNow + 1000)
  const old = makeOriginal('old original', fixedNow - 1000)
  const indexed = [seed, pdf, xml, old]
  let now = fixedNow
  let accepted = false
  let seedReads = 0
  let seedTrust = true
  let issuer = approvedIssuer
  const repository = new InMemoryDocumentDisclosureRepository()
  const manager = new DocumentDisclosureManager({
    repository, now: () => now,
    resolveRecipient: async id => id === 'connection:erp' ? recipient : undefined,
    artifacts: {async get(id) {return {bytes: funding.get(id), mediaType: 'application/pdf', fileName: 'fixture.pdf'}}},
    standingInvoices: {
      async getRegisteredIssuer(source, id) {
        return source.tenantId === scope.tenantId && id === seed.artifactId ? approvedIssuer : undefined
      },
      async getIndexedInvoice(source, id) {
        if (id === seed.artifactId) seedReads++
        assert.deepEqual(source, scope)
        return indexed.find(row => row.artifactId === id)
      },
      async verifyForGrant(source, artifactId, origin) {
        assert.deepEqual(source, scope)
        assert.equal(origin, 'uploaded')
        if ((artifactId === seed.artifactId && !seedTrust) || (artifactId !== seed.artifactId && !accepted)) return {status: 'verification-failed', artifactId}
        return {status: 'verified', artifactId, issuerReference: artifactId === seed.artifactId ? approvedIssuer : issuer,
          manifestVersion: artifactId === seed.artifactId ? cid('seed version') : version, acceptedFulfillmentOriginals: 1}
      },
    },
  })
  const create = actor => manager.createStandingInvoiceRule(actor, {
    artifactId: seed.artifactId, recipientReference: 'connection:erp', expiresAt: fixedNow + 60000,
  })
  await assert.rejects(create({...owner, capabilities: ['document-disclosure:manage']}), {code: 'forbidden'})
  await assert.rejects(create({...owner, capabilities: owner.capabilities.slice(1)}), {code: 'forbidden'})
  assert.equal(seedReads, 0)
  const rule = await create(owner)
  assert.equal(rule.issuerReference, approvedIssuer)
  seedTrust = false
  assert.deepEqual(await manager.listStandingInvoiceRules(owner, seed.artifactId), [{...rule, recipientReference: 'connection:erp'}])
  assert.deepEqual(await manager.listStandingInvoiceRules({...owner, tenantId: 'tenant:other'}, seed.artifactId), [])
  assert.deepEqual(await manager.listForInvoice(owner, seed.artifactId), {entries: []})
  assert.deepEqual(await manager.listStandingInvoiceRules(owner, pdf.artifactId), [])
  await assert.rejects(manager.revokeStandingInvoiceRule(owner, pdf.artifactId, rule.id), {code: 'unavailable'})
  assert.deepEqual(await manager.list(recipient), [])
  assert.equal(await manager.applyStandingInvoiceRules(scope, approvedIssuer, version, [pdf, xml]), 0)
  now += 1000
  assert.equal(await manager.applyStandingInvoiceRules(scope, 'issuer:unrelated', version, [pdf, xml]), 0)
  assert.equal(await manager.applyStandingInvoiceRules(scope, approvedIssuer, version, [pdf, old]), 0)
  assert.equal(await manager.applyStandingInvoiceRules(scope, approvedIssuer, version, [pdf]), 0)
  await Promise.all([
    manager.applyStandingInvoiceRules(scope, approvedIssuer, version, [pdf, xml]),
    manager.applyStandingInvoiceRules(scope, approvedIssuer, version, [xml, pdf]),
  ])
  assert.deepEqual(await manager.list(recipient), [])
  accepted = true
  const grants = await manager.list(recipient)
  assert.deepEqual(grants.map(grant => grant.artifactId).toSorted(), [pdf.artifactId, xml.artifactId].toSorted())
  assert.deepEqual(await manager.list({...recipient, installationReference: 'installation:other'}), [])
  assert.equal((await manager.read(recipient, grants[0].id)).bytes.length > 0, true)
  issuer = 'issuer:unrelated'
  await assert.rejects(manager.read(recipient, grants[0].id), {code: 'unavailable'})
  issuer = approvedIssuer
  await assert.rejects(manager.revoke({...owner, tenantId: 'tenant:other'}, rule.id), {code: 'unavailable'})
  await manager.revokeStandingInvoiceRule(owner, seed.artifactId, rule.id)
  await manager.revokeStandingInvoiceRule(owner, seed.artifactId, rule.id)
  assert.deepEqual(await manager.listStandingInvoiceRules(owner, seed.artifactId), [])
  assert.deepEqual(await manager.list(recipient), [])
  await assert.rejects(manager.read(recipient, grants[0].id), {code: 'unavailable'})
  assert.equal(await manager.applyStandingInvoiceRules(scope, approvedIssuer, version, [pdf, xml]), 0)
})
