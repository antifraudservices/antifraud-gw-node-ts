// Flow contract: the owner authorizes future invoices from the issuer of a verified seed invoice for an exact accounting installation. Current issuer authority gates each new pair. Durable issuance expands the rule only for a newly filed, complete invoice pair. Late acceptance makes the pair visible. The owner can recover active rules by exact seed even when its proof becomes unavailable. Replays are idempotent, and withdrawal, wrong installations, wrong issuers and older filings never disclose either original. A workload can use only an explicit invoice grant for its assigned source, including current proof, acceptance and session. Standing rule withdrawal during discovery removes already checked children.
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
  let duringProof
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
        await duringProof?.(artifactId)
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
  const command = {artifactId: seed.artifactId, recipientReference: 'connection:erp', expiresAt: fixedNow + 60000}
  const id = 'e86ee307-04cc-45bb-8dd5-7bb8e8c72210'
  const refreshed = async () => owner
  const write = () => manager.createStandingInvoiceRule(owner, command, refreshed, id)
  const [rule, replayed] = await Promise.all([write(), write()])
  assert.equal(rule.id, id)
  assert.deepEqual(rule, replayed)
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
  accepted = true
  await assert.rejects(manager.applyStandingInvoiceRules(scope, approvedIssuer, version, [pdf, xml], async () => {
    throw Object.assign(new Error('Issuer authority withdrawn'), {code: 'unavailable'})
  }), {code: 'unavailable'})
  assert.deepEqual(await manager.list(recipient), [])
  accepted = false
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
  await assert.rejects(manager.revoke(owner, rule.id), {code: 'unavailable'})
  duringProof = async id => {
    if (id === xml.artifactId) await manager.revokeStandingInvoiceRule(owner, seed.artifactId, rule.id)
  }
  assert.deepEqual(await manager.list(recipient), [])
  duringProof = undefined
  await manager.revokeStandingInvoiceRule(owner, seed.artifactId, rule.id)
  assert.deepEqual(await manager.listStandingInvoiceRules(owner, seed.artifactId), [])
  assert.deepEqual(await manager.list(recipient), [])
  await assert.rejects(manager.read(recipient, grants[0].id), {code: 'unavailable'})
  assert.equal(await manager.applyStandingInvoiceRules(scope, approvedIssuer, version, [pdf, xml]), 0)
})

test('limits an automated accounting workload to verified invoices from its approved source', async () => {
  const invoice = makeOriginal('workload invoice', fixedNow - 1000)
  const newPDF = makeOriginal('new workload PDF', fixedNow + 1000)
  const newXML = makeOriginal('new workload XML', fixedNow + 1000)
  let workloadNow = fixedNow
  const workload = {principalType:'workload', tenantId:recipient.tenantId,
    organizationReference:recipient.organizationReference, serviceReference:'service:accountant',
    installationReference:recipient.installationReference, assignmentReference:'assignment:automatic-bookkeeping',
    purpose:'invoice-accounting', operations: ['discover', 'verify', 'download'], sourceTenantId:scope.tenantId, sourceOrganizationReference:scope.organizationReference}
  let live = workload
  let accepted = true
  let auditAvailable = true
  let duringWorkloadProof
  const audited = []
  const manager = new DocumentDisclosureManager({
    now: () => workloadNow, repository: new InMemoryDocumentDisclosureRepository(),
    resolveRecipient: async id => id === 'connection:workload' ? live : recipient,
    async recordWorkloadAccess(event) {
      if (!auditAvailable) throw new Error('Audit unavailable.')
      audited.push(event)
    },
    artifacts: {async get(id) {return {bytes:funding.get(id), mediaType:'application/pdf', fileName:'invoice.pdf'}}},
    standingInvoices: {
      async getRegisteredIssuer() {return approvedIssuer},
      async getIndexedInvoice(_scope, id) {return [invoice, newPDF, newXML].find(row => row.artifactId === id)},
      async verifyForGrant(_scope, artifactId) {
        await duringWorkloadProof?.()
        return {status:'verified', artifactId, manifestVersion:version,
          issuerReference:approvedIssuer, ...(accepted ? {acceptedFulfillmentOriginals:1} : {})}
      },
    },
  })
  const command = {artifactId:invoice.artifactId, recipientReference:'connection:workload', expiresAt:fixedNow+60000}
  await assert.rejects(manager.create(owner,command),{code:'unavailable'})
  await assert.rejects(manager.createForInvoice({...owner,tenantId:'tenant:another'},command,'uploaded'),{code:'unavailable'})
  const manual = await manager.createForInvoice(owner,{...command,recipientReference:'connection:employee'},'uploaded')
  const automated = await manager.createForInvoice(owner,command,'uploaded')
  assert.deepEqual(await manager.list(workload),[automated])
  live = {...workload, operations: ['discover']}
  assert.deepEqual(await manager.list(workload),[automated])
  await assert.rejects(manager.read(workload,automated.id),{code:'unavailable'})
  live = workload

  assert.deepEqual(await manager.list(recipient),[manual])
  await assert.rejects(manager.read(workload,manual.id),{code:'unavailable'})
  await assert.rejects(manager.read(recipient,automated.id),{code:'unavailable'})
  assert.deepEqual((await manager.read(workload,automated.id)).bytes,funding.get(invoice.artifactId))
  assert.deepEqual(audited.at(-1), {actor:workload, action:'download', attemptedAt:fixedNow,
    disclosureId:automated.id, artifactId:invoice.artifactId})
  let sessionValid = true
  let proofReads = 0
  duringWorkloadProof = () => {
    if (++proofReads === 2) sessionValid = false
  }
  await assert.rejects(manager.read(workload, automated.id, async () => sessionValid ? workload : undefined), {code:'unavailable'})
  duringWorkloadProof = undefined
  auditAvailable = false
  await assert.rejects(manager.read(workload,automated.id),{code:'unavailable'})
  auditAvailable = true
  accepted = false
  assert.deepEqual(await manager.list(workload),[])
  await assert.rejects(manager.read(workload,automated.id),{code:'unavailable'})
  accepted = true
  live = {...workload, serviceReference:'service:other'}
  assert.deepEqual(await manager.list(workload),[])

  live = {...workload, operations:['discover', 'verify']}
  await manager.createStandingInvoiceRule(owner,command)
  live = workload
  workloadNow += 1000
  assert.equal(await manager.applyStandingInvoiceRules(scope,approvedIssuer,version,[newPDF,newXML]),1)
  const standing = (await manager.list(workload)).find(entry => entry.artifactId === newPDF.artifactId)
  assert.ok(standing)
  await assert.rejects(manager.read(workload,standing.id),{code:'unavailable'})
})
