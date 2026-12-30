// Flow contract: tenant-scoped invoice metadata remains encrypted and discoverable after reopening the Firestore index. Concurrent registration is idempotent, a same-named organization in another tenant stays isolated, and pagination neither loses nor repeats references. Personal and Professional preserve independent protected records even with the same tenant, organization and original.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {createFirestoreInvoiceDocumentIndexRepository, invoiceClassification, resolveGatewayPersistenceProfile} from '../dist/index.js'

test('retains protected tenant invoice metadata and paginates after a new client connects', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'gudi-disclosures-emulator'
  const prefix = `antifraud_test_${randomUUID().replaceAll('-', '')}_`
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const scope = {tenantId: 'tenant:bill-source', organizationReference: 'org:bill-source'}
  const first = new Firestore({projectId})
  const second = new Firestore({projectId})
  const clients = new Set([first, second])
  t.after(() => Promise.all([...clients].map(client => client.terminate())))
  const one = createFirestoreInvoiceDocumentIndexRepository(first, prefix, keys)
  const two = createFirestoreInvoiceDocumentIndexRepository(second, prefix, keys)
  const invoices = Array.from({length: 27}, (_, n) => ({
    artifactId: buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update('synthetic bill ' + n).digest()),
    classification: invoiceClassification, origin: 'uploaded', mediaType: 'application/pdf',
    indexedAt: '2026-12-26T12:00:00.000Z',
  }))
  const other = {...invoices[0], indexedAt: '2026-12-26T12:10:00.000Z'}
  const [a, b] = await Promise.all([one.record(scope, invoices[0]), two.record(scope, other)])
  assert.deepEqual(a, b)
  await Promise.all(invoices.slice(1).map(invoice => one.record(scope, invoice)))
  await Promise.all([first.terminate(), second.terminate()])
  clients.clear()

  const third = new Firestore({projectId})
  clients.add(third)
  const resumed = createFirestoreInvoiceDocumentIndexRepository(third, prefix, keys)
  const page1 = await resumed.list(scope)
  assert.equal(page1.entries.length, 25)
  const page2 = await resumed.list(scope, page1.nextCursor)
  assert.equal(page2.entries.length, 2)
  assert.equal(page2.nextCursor, undefined)
  assert.deepEqual([...page1.entries, ...page2.entries].map(entry => entry.artifactId).toSorted(),
    invoices.map(invoice => invoice.artifactId).toSorted())
  assert.deepEqual(await resumed.get(scope, a.artifactId), a)
  const differentTenant = {...scope, tenantId: 'tenant:other'}
  assert.deepEqual(await resumed.list(differentTenant), {entries: []})
  assert.equal(await resumed.get(differentTenant, a.artifactId), undefined)
  const rows = await third.collection(prefix + 'invoice_document_index').get()
  assert.equal(rows.size, 27)
  const snapshot = rows.docs[0]
  assert.deepEqual(Object.keys(snapshot.data()).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
  for (const privateValue of [scope.tenantId, scope.organizationReference, a.artifactId, invoiceClassification, a.mediaType]) {
    assert.equal(JSON.stringify(snapshot.data()).includes(privateValue), false)
  }
})


test('the two Test Network profiles retain separate exact invoice records across clients', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'gudi-isolation-' + randomUUID().slice(0, 8)
  const writer = new Firestore({projectId})
  const reader = new Firestore({projectId})
  t.after(async () => {await Promise.all([writer.terminate(), reader.terminate()])})
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const scope = {tenantId: 'synthetic-tenant', organizationReference: 'synthetic-org'}
  const artifactId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update('same-original').digest())
  const environment = {ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'test-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true'}
  const [personalPrefix, professionalPrefix] = ['personal', 'professional'].map(profile =>
    resolveGatewayPersistenceProfile({...environment, ANTIFRAUD_DOCUMENT_INDEX_PROFILE: profile}).collectionPrefix)
  const personalEntry = {artifactId, classification: invoiceClassification, origin: 'uploaded',
    mediaType: 'application/pdf', indexedAt: '2026-12-29T12:00:00.000Z'}
  const professionalEntry = {...personalEntry, indexedAt: '2026-12-29T12:01:00.000Z'}
  const personal = createFirestoreInvoiceDocumentIndexRepository(writer, personalPrefix, keys)
  const professional = createFirestoreInvoiceDocumentIndexRepository(writer, professionalPrefix, keys)
  await personal.record(scope, personalEntry)
  assert.equal(await professional.get(scope, artifactId), undefined)
  await professional.record(scope, professionalEntry)
  const reopened = prefix => createFirestoreInvoiceDocumentIndexRepository(reader, prefix, keys)
  assert.deepEqual(await reopened(personalPrefix).get(scope, artifactId), personalEntry)
  assert.deepEqual(await reopened(professionalPrefix).get(scope, artifactId), professionalEntry)
  assert.deepEqual(await reopened(professionalPrefix).list({...scope, tenantId: 'different-tenant'}), {entries: []})
  const [personalRows, professionalRows] = await Promise.all(
    [personalPrefix, professionalPrefix].map(prefix => reader.collection(prefix + 'invoice_document_index').get()),
  )
  assert.equal(personalRows.size, 1)
  assert.equal(professionalRows.size, 1)
  assert.notEqual(personalRows.docs[0].id, professionalRows.docs[0].id)
})
