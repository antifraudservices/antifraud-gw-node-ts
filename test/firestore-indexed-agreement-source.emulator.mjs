// Flow contract: trusted agreement intake binds a canonical manifest to one exact filed original. After reconnecting, reading by signing version uses the same private index entry. Another tenant, a different document reference, withdrawn filing rights and replacement bytes are refused.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {NodeManagedWallet} from 'antifraud-sdk-node-ts'
import * as gw from '../dist/index.js'

const owner = {tenantId: 'tenant:contract', organizationReference: 'org:contract'}
const participant = {...owner, employeeReference: 'employee:steward', assignmentReference: 'assignment:contracts'}
const actor = {...participant, active: true, groupReferences: ['group:contracts'],
  capabilities: ['document-section:read', 'document-section:write', 'linked-document:register']}
const otherSigner = {tenantId: 'tenant:supplier', organizationReference: 'org:supplier',
  employeeReference: 'employee:supplier', assignmentReference: 'assignment:supplier'}
const classification = 'https://schema.org/DigitalDocument'
const original = Buffer.from('%PDF-1.4\nApproved agreement\n%%EOF')
const alternate = Buffer.from('%PDF-1.4\nReplacement agreement\n%%EOF')
const cid = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())

test('binds the agreement version to one approved indexing entry', {timeout: 20000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const prefix = 'antifraud_indexed_agreement_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const clients = []
  t.after(() => Promise.all(clients.map(db => db.terminate())))
  const wallet = new NodeManagedWallet()
  await wallet.provision(owner.organizationReference)
  const objects = new gw.InMemoryGatewayObjectBackend()
  const artifacts = new gw.ConfidentialArtifactStore({objects, objectPrefix: prefix, wallet: {
    protectArtifact: (...args) => wallet.protectArtifactBytes(...args),
    unprotectArtifact: (...args) => wallet.unprotectArtifactBytes(...args),
  }})
  let providerBytes = original
  let canRead = true
  const open = () => {
    const db = new Firestore({projectId: 'gudi-disclosures-emulator'})
    clients.push(db)
    const index = new gw.SectionDocumentIndex({
      repository: gw.createFirestoreSectionDocumentIndexRepository(db, prefix, keys),
      artifactsForTenant: tenant => artifacts.forTenant(tenant),
      resolvePolicy: async () => [{id: 'agreements', classifications: [{id: classification, mediaTypes: ['application/pdf']}],
        read: canRead, write: true}],
      linkedDocuments: new gw.LinkedDocumentManager({
        repository: gw.createFirestoreLinkedDocumentRepository(db, prefix, keys),
        async resolveProvider() { return {async read() { return {bytes: providerBytes, mediaType: 'application/pdf', fileName: 'original.pdf'} }} },
      }),
    })
    const source = gw.createFirestoreIndexedAgreementSource(db, prefix, keys, {
      index, decodeManifest: bytes => JSON.parse(Buffer.from(bytes).toString()),
      resolveFilingActor: async scope => scope.tenantId === owner.tenantId && scope.organizationReference === owner.organizationReference ? actor : undefined,
    })
    return {db, index, source}
  }
  const first = open()
  const link = await first.index.link(actor, 'agreements', {documentReference: 'agreement:approved', classification,
    providerReference: 'provider:approved', providerDocumentReference: 'provider:contract'})
  const manifestBytes = Buffer.from(JSON.stringify({agreementReference: link.documentReference, documentContentId: cid(original),
    signing: 'ordered', requiredSigners: [owner.organizationReference, otherSigner.organizationReference]}))
  const version = cid(manifestBytes)
  const filing = {...owner, section: 'agreements', entryId: link.entryId}
  const draft = {manifestBytes, participants: [participant, otherSigner], filing}
  const second = open()
  assert.deepEqual(await Promise.all([first.source.record(draft), second.source.record(draft)]), [version, version])
  const alternateEntry = await first.index.upload(actor, 'agreements', {documentReference: 'agreement:another', classification,
    artifactId: cid(original), bytes: original, mediaType: 'application/pdf', fileName: 'other.pdf'})
  await assert.rejects(first.source.record({...draft, filing: {...filing, entryId: alternateEntry.entryId}}), {code: 'unavailable'})
  await assert.rejects(first.source.record({...draft, participants: [{...participant, employeeReference: 'employee:replacement'}, otherSigner]}), {code: 'conflict'})
  await assert.rejects(first.source.record({...draft, filing: {...filing, tenantId: 'tenant:other'}}), {code: 'unavailable'})

  const restarted = open()
  assert.deepEqual(await restarted.source.resolveAgreement(version), {manifestBytes, original: owner, participants: draft.participants})
  assert.equal(await restarted.source.readOriginal({...owner, tenantId: 'tenant:other'}, cid(original), version), undefined)
  assert.equal(await restarted.source.readOriginal(owner, cid(alternate), version), undefined)
  assert.deepEqual(Buffer.from(await restarted.source.readOriginal(owner, cid(original), version)), original)
  providerBytes = alternate
  assert.equal(await restarted.source.readOriginal(owner, cid(original), version), undefined)
  providerBytes = original
  canRead = false
  assert.equal(await restarted.source.readOriginal(owner, cid(original), version), undefined)
  const rows = await restarted.db.collection(prefix + 'indexed_agreement_approvals').get()
  assert.equal(rows.size, 1)
  const sealed = rows.docs[0].data()
  assert.deepEqual(Object.keys(sealed).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
  for (const value of [...Object.values(filing), manifestBytes.toString(), owner.organizationReference, version]) {
    if (value === 'agreements') continue
    assert.equal(JSON.stringify(sealed).includes(value), false)
  }
})
