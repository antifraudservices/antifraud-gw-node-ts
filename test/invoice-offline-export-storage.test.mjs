// Flow contract: the same offline export manager runs on the host-scoped
// document store in memory and under the Firestore adapter. Concurrency
// publishes only one exact archive. Another host or tenant cannot read it.
import assert from 'node:assert/strict'
import {createHash, randomBytes} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {InMemoryGatewayDocumentBackend, NamespacedGatewayDocumentStore} from '../dist/demo-persistence.js'
import {createInvoiceOfflineExports, offlineExportChunkSize} from '../dist/invoice-offline-exports.js'

const contentId = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())

test('publishes one complete offline archive through the host-scoped store', async () => {
  const backend = new InMemoryGatewayDocumentBackend()
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const open = host => createInvoiceOfflineExports(new NamespacedGatewayDocumentStore(backend, 'dev_test_' + host + '__'), keys)
  const writer = open('holder')
  const reader = open('holder')
  const foreignHost = open('other')
  const scope = {tenantId: 'tenant:holder', organizationReference: 'org:holder', employeeReference: 'actor:holder',
    assignmentReference: 'assignment:holder', clientId: 'client:personal', enrollmentVersion: 'enrollment:current'}
  const selection = {handle: 'export', artifactId: contentId('invoice'), manifestVersion: contentId('version')}
  const now = 1_800_000_000
  const expiresAt = now + 60
  const first = randomBytes(offlineExportChunkSize + 1)
  const second = randomBytes(offlineExportChunkSize + 3)
  const prepare = (service, bytes) => service.prepare(scope, selection, now, expiresAt,
    async () => ({bytes, authorityDigest: contentId('status'), validUntil: expiresAt}))
  const [winner, retry] = await Promise.all([prepare(writer, first), prepare(reader, second)])
  assert.deepEqual(winner, retry)
  const chunks = await Promise.all([0, offlineExportChunkSize].map(offset => reader.readChunk(scope, selection, offset, now)))
  const recovered = Buffer.concat(chunks.map(chunk => chunk.bytes))
  assert.deepEqual(recovered, winner.contentId === contentId(first) ? first : second)
  assert.equal(await foreignHost.describe(scope, selection, now), undefined)
  assert.equal(await reader.describe({...scope, tenantId: 'tenant:other'}, selection, now), undefined)
  assert.equal(await reader.readChunk(scope, selection, 0, expiresAt), undefined)
})
