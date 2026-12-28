// Flow contract: 1. File exact holder-bound PDF and linked JSON through the section index.
// 2. Verify the source qualification for the authorized holder before writing a private discovery entry.
// 3. Retry an exact verified filing and recover the same credential version from a new storage client.
// Authorization and persistence invariants: pending or failed verification, a substituted original, and
// in-flight withdrawal cannot publish discovery. Stored evidence remains confidential and live rights govern readback.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as gateway from '../dist/index.js'
import {createFirestoreProtectedDocumentIndex} from '../dist/firestore-protected-document-index.js'

const holder = {tenantId: 'tenant:holder', organizationReference: 'org:holder', subjectReference: 'subject:holder'}
const actor = {...holder, active: true, employeeReference: 'employee:holder', assignmentReference: 'assignment:holder',
  groupReferences: ['group:education'], capabilities: ['document-section:read', 'document-section:write', 'linked-document:register']}
const section = 'education'
const qualificationReference = 'qualification:training'
const classification = 'https://schema.org/DigitalDocument'
const pdf = Buffer.from('%PDF-1.4\nTraining record\n%%EOF')
const json = Buffer.from('{"type":"training"}')
const cid = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())

test('reopens a holder booklet backed by exact filed qualification representations', {timeout: 20000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const prefix = 'antifraud_booklet_filing_' + randomUUID().replaceAll('-', '') + '_'
  const clients = []
  const stored = new Map()
  let allowed = true
  let provider = json
  let withdrawDuringProof = false
  let evidenceReads = 0
  let verificationStatus = 'incomplete'
  let withdrawDuringVerification = false
  let replaceDuringVerification = false
  t.after(() => Promise.all(clients.map(client => client.terminate())))
  const open = () => {
    const db = new Firestore({projectId: 'gudi-disclosures-emulator'})
    clients.push(db)
    const index = new gateway.SectionDocumentIndex({
      repository: gateway.createFirestoreSectionDocumentIndexRepository(db, prefix, keys),
      linkedDocuments: new gateway.LinkedDocumentManager({
        repository: gateway.createFirestoreLinkedDocumentRepository(db, prefix, keys),
        resolveProvider: async () => ({async read() {return {bytes: provider, mediaType: 'application/json', fileName: 'training.json'}}}),
      }),
      artifactsForTenant: tenant => ({
        async put(row) { stored.set(tenant + row.artifactId, row) },
        async get(id) { return stored.get(tenant + id) },
      }),
      resolvePolicy: async () => [{id: section, classifications: [{id: classification, mediaTypes: ['application/pdf', 'application/json']}],
        read: allowed, write: true}],
    })
    const source = gateway.createFirestoreIndexedEducationBookletSource(db, prefix, keys, {
      index,
      resolveFilingActor: async owner => owner.tenantId === holder.tenantId && owner.organizationReference === holder.organizationReference ? actor : undefined,
      decodeManifest: manifest => JSON.parse(Buffer.from(manifest).toString()),
      authorize: async () => allowed,
      encodeIndex: input => Buffer.from(JSON.stringify(input)),
      async verify({holder: owner, index, bookletVersion, credentials}) {
        const selection = JSON.parse(Buffer.from(index).toString())
        assert.equal(selection.subjectReference, owner.subjectReference)
        assert.equal(selection.credentialVersions.length, 1)
        assert.equal(bookletVersion, cid(index))
        assert.deepEqual(credentials[0].originals.map(item => Buffer.from(item.bytes)), [pdf, json])
        if (withdrawDuringVerification) allowed = false
        if (replaceDuringVerification) provider = Buffer.from('replacement')
        return {status: verificationStatus, bookletVersion,
          entries: [{status: verificationStatus, credentialVersion: selection.credentialVersions[0]}]}
      },
      async resolveProof() {
        evidenceReads++
        if (withdrawDuringProof) allowed = false
        return {qrParts: ['fixture:one', 'fixture:two'], snapshot: {bytes: Buffer.from('fixture'), proof: 'fixture'} }
      },
    })
    return {db, index, source}
  }
  const first = open()
  const upload = await first.index.upload(actor, section, {documentReference: qualificationReference, classification,
    artifactId: cid(pdf), bytes: pdf, mediaType: 'application/pdf', fileName: 'training.pdf'})
  const linked = await first.index.link(actor, section, {documentReference: qualificationReference, classification,
    providerReference: 'provider:training', providerDocumentReference: 'training:structured'})
  const filed = [upload, linked].map(row => ({tenantId: holder.tenantId, organizationReference: holder.organizationReference,
    section, entryId: row.entryId}))
  const manifest = Buffer.from(JSON.stringify({qualificationReference, subjectReference: holder.subjectReference,
    type: 'training', issuerReference: 'org:issuer', documents: [{contentId: cid(pdf), mediaType: 'application/pdf'},
      {contentId: cid(json), mediaType: 'application/json'}]}))
  const version = cid(manifest)
  await assert.rejects(first.source.record({...holder, subjectReference: 'subject:other'}, {manifest, filings: filed}), {code: 'invalid'})
  await assert.rejects(first.source.record(holder, {manifest, filings: [filed[0], filed[0]]}), {code: 'unavailable'})
  const filing = {manifest, filings: filed, label: 'Training'}
  await assert.rejects(first.source.record(holder, filing), {code: 'unavailable'})
  assert.deepEqual(await first.source.list(holder), {entries: []})
  const legacy = createFirestoreProtectedDocumentIndex(first.db, prefix, keys, {
    collection: 'indexed_education_booklet', domain: 'antifraud.indexed-education-booklet.v1',
    scope: owner => [owner.tenantId, owner.organizationReference, owner.subjectReference],
    entryId: row => row.item.credentialVersion, pageSize: 25, invalidCursor: () => new Error('Invalid cursor'),
  })
  await legacy.record(holder, {item: {credentialVersion: version, qualificationReference, type: 'training', label: 'Training'},
    manifest: manifest.toString('base64'), issuerReference: 'org:issuer',
    originals: [{filing: filed[0], contentId: cid(pdf), mediaType: 'application/pdf'},
      {filing: filed[1], contentId: cid(json), mediaType: 'application/json'}]})
  assert.deepEqual(await first.source.list(holder), {entries: []})
  assert.equal(await first.source.authorize(holder, version), false)
  assert.equal(await first.source.readCredential(holder, version), undefined)
  verificationStatus = 'verified'
  withdrawDuringVerification = true
  await assert.rejects(first.source.record(holder, filing), {code: 'unavailable'})
  assert.deepEqual(await first.source.list(holder), {entries: []})
  withdrawDuringVerification = false
  allowed = true
  replaceDuringVerification = true
  await assert.rejects(first.source.record(holder, filing), {code: 'unavailable'})
  assert.deepEqual(await first.source.list(holder), {entries: []})
  replaceDuringVerification = false
  provider = json
  assert.deepEqual(await Promise.all([first.source.record(holder, {manifest, filings: filed, label: 'Training'}),
    open().source.record(holder, {manifest, filings: filed, label: 'Training'})]), [version, version])
  const reopened = open()
  assert.deepEqual(await reopened.source.list(holder), {entries: [{credentialVersion: version, qualificationReference, type: 'training', label: 'Training'}]})
  assert.deepEqual(await reopened.source.list({...holder, subjectReference: 'subject:other'}), {entries: []})
  assert.equal(await reopened.source.readCredential({...holder, tenantId: 'tenant:other'}, version), undefined)
  const readsAtExport = evidenceReads
  const loaded = await reopened.source.readCredential(holder, version)
  assert.deepEqual(Buffer.from(loaded.manifest), manifest)
  assert.equal(evidenceReads, readsAtExport + 1)
  assert.deepEqual(loaded.originals.map(row => Buffer.from(row.bytes)), [pdf, json])
  provider = Buffer.from('replacement')
  assert.equal(await reopened.source.readCredential(holder, version), undefined)
  provider = json
  withdrawDuringProof = true
  assert.equal(await reopened.source.readCredential(holder, version), undefined)
  assert.equal(evidenceReads, readsAtExport + 2)
  assert.equal(await reopened.source.authorize(holder, version), false)
  withdrawDuringProof = false
  allowed = false
  assert.equal(await reopened.source.readCredential(holder, version), undefined)
  const rows = await reopened.db.collection(prefix + 'indexed_education_booklet').get()
  assert.equal(rows.size, 1)
  assert.deepEqual(Object.keys(rows.docs[0].data()).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
})
