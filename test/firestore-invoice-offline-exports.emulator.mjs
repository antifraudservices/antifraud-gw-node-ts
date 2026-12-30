// Flow contract:
// 1. Publish one encrypted package for the exact holder assignment, enrollment and invoice version.
// 2. Two independent Gateway clients read the same committed bytes across offset boundaries.
// 3. Replay and concurrent preparation retain the first complete package. Failed work exposes no partial export.
// 4. Deny another holder, a changed enrollment or invoice version and expired reads. A substituted storage chunk fails authentication.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {FirestoreGatewayDocumentBackend, NamespacedGatewayDocumentStore} from '../dist/demo-persistence.js'
import {createInvoiceOfflineExports, offlineExportChunkSize} from '../dist/invoice-offline-exports.js'

const contentId = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())

test('persists only a complete encrypted version-bound export across Gateway reconstruction', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'gudi-offline-exports'
  const database = new Firestore({projectId})
  const independent = new Firestore({projectId})
  t.after(() => Promise.all([database.terminate(), independent.terminate()]))
  const prefix = 'dev_test_offline-' + randomUUID().replaceAll('-', '') + '__'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const writer = createInvoiceOfflineExports(new NamespacedGatewayDocumentStore(new FirestoreGatewayDocumentBackend(database), prefix), keys)
  const reader = createInvoiceOfflineExports(new NamespacedGatewayDocumentStore(new FirestoreGatewayDocumentBackend(independent), prefix), keys)
  const scope = {tenantId: 'tenant:holder', organizationReference: 'org:holder', employeeReference: 'actor:holder',
    assignmentReference: 'assignment:holder', clientId: 'client:personal', enrollmentVersion: 'enrollment:current'}
  const selection = {handle: randomUUID(), artifactId: contentId('invoiced PDF'), manifestVersion: contentId('signed version')}
  const now = Math.floor(Date.now() / 1000)
  const expiresAt = now + 90
  const first = Buffer.concat([Buffer.from('private-package-fragment'), randomBytes(9 * offlineExportChunkSize + 1050)])
  const build = bytes => async () => ({bytes, authorityDigest: contentId('current signed policy'), validUntil: expiresAt})
  const other = Buffer.concat([Buffer.from('other-snapshot'), randomBytes(9 * offlineExportChunkSize + 1099)])
  assert.equal(await reader.describe(scope, selection, now), undefined)

  let finishPreparation
  const holding = new Promise(resolve => {finishPreparation = resolve})
  const failing = writer.prepare(scope, selection, now, expiresAt, async () => {
    await holding
    throw new Error('The issuer status service is unavailable.')
  })
  assert.equal(await reader.describe(scope, selection, now), undefined)
  finishPreparation()
  await assert.rejects(failing, /issuer status/u)
  assert.equal(await reader.describe(scope, selection, now), undefined)

  const [winner, retry] = await Promise.all([
    writer.prepare(scope, selection, now, expiresAt, build(first)),
    reader.prepare(scope, selection, now, expiresAt, build(other)),
  ])
  assert.deepEqual(retry, winner)
  assert.deepEqual(await reader.describe(scope, selection, now), winner)
  const expected = winner.contentId === contentId(first) ? first : other
  assert.equal(winner.contentId, contentId(expected))
  const parts = []
  for (let offset = 0; offset < winner.totalBytes; offset += offlineExportChunkSize) {
    const part = await reader.readChunk(scope, selection, offset, now)
    assert.deepEqual(part.descriptor, winner)
    parts.push(Buffer.from(part.bytes))
  }
  assert.deepEqual(Buffer.concat(parts), expected)
  const reused = await reader.prepare(scope, selection, now, expiresAt, async () => {
    assert.fail('An exact admitted retry must reuse the committed package.')
  })
  assert.deepEqual(reused, winner)
  for (const change of [
    {tenantId: 'tenant:foreign'}, {assignmentReference: 'assignment:other'},
    {clientId: 'client:foreign'}, {enrollmentVersion: 'enrollment:new'},
  ]) assert.equal(await reader.readChunk({...scope, ...change}, selection, 0, now), undefined)
  assert.equal(await reader.describe(scope, {...selection, manifestVersion: contentId('other version')}, now), undefined)
  assert.equal(await reader.describe(scope, selection, expiresAt), undefined)
  await assert.rejects(reader.prepare(scope, selection, expiresAt, expiresAt + 1, build(first)))

  const manifest = await database.collection(prefix + 'invoice_offline_exports').get()
  const stored = await database.collection(prefix + 'invoice_offline_export_parts').get()
  assert.equal(manifest.size, 1)
  assert.ok(stored.size >= 2)
  for (const doc of [...manifest.docs, ...stored.docs]) {
    assert.doesNotMatch(JSON.stringify(doc.data()), /private-package-fragment|actor:holder|tenant:holder/u)
    assert.equal(doc.data().deleteAfter.toMillis(), expiresAt * 1000)
  }
  await Promise.all(stored.docs.map(doc => doc.ref.update({ciphertext: Buffer.from('substitution').toString('base64url')})))
  await assert.rejects(reader.readChunk(scope, selection, 0, now))
})
