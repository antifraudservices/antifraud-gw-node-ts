// Flow contract: store a tenant-scoped, multi-part original using the actual SOS Vault repository on PostgreSQL.
// Concurrent exact retries share one committed object. A new repository recovers the same bytes. A different tenant
// with the same organization reference, or a different host vault, has no access to that original.
// Reopen the separately protected invoice index in PostgreSQL, list across pages and reject lookups from a different scope.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import {isAbsolute} from 'node:path'
import {pathToFileURL} from 'node:url'
import test from 'node:test'
import {NodeManagedWallet} from 'antifraud-sdk-node-ts'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {createVaultConfidentialArtifactStore, createVaultInvoiceDocumentIndexRepository, invoiceClassification} from '../dist/index.js'

test('persists exact originals and a protected, paginated invoice index through the SOS PostgreSQL Vault', async t => {
  const fixturePath = process.env.ANTIFRAUD_TEST_SOS_POSTGRES_MODULE ?? ''
  const databaseUrl = new URL(process.env.ANTIFRAUD_TEST_POSTGRES_URL ?? '')
  assert.ok(isAbsolute(fixturePath))
  assert.equal(databaseUrl.hostname, '127.0.0.1')
  assert.equal(databaseUrl.protocol, 'postgresql:')
  const {openVault} = await import(pathToFileURL(fixturePath).href)
  const host = 'dev_test_antifraud-professional'
  const otherHost = 'dev_test_antifraud-other'
  const schema = 'antifraud_artifacts_' + randomUUID().replaceAll('-', '')
  const connections = []
  async function connect() {
    const connection = await openVault(databaseUrl.href, host, schema)
    connections.push(connection)
    return connection.repository
  }
  t.after(() => Promise.all(connections.map(connection => connection.close())))
  const wallet = new NodeManagedWallet()
  const organizationReference = 'did:web:buyer.example'
  await wallet.provision(organizationReference)
  const original = Buffer.concat([Buffer.from('%PDF-1.4\n'), randomBytes(700_000)])
  const artifactId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(original).digest())
  const input = {artifactId, organizationReference, mediaType: 'application/pdf', fileName: 'invoice.pdf',
    bytes: original, retryExact: true}
  const open = (vault, vaultScope = host) => createVaultConfidentialArtifactStore({vault, vaultScope, wallet})
  const writer = await connect()
  const peer = await connect()
  const getters = [open(writer), open(peer)].map(store => store.forTenant('buyer'))
  const [first, replay] = await Promise.all(getters.map(store => store.put(input)))
  assert.deepEqual(first, replay)
  await connections.shift().close()
  const independent = await connect()
  const reopened = open(independent).forTenant('buyer')
  assert.deepEqual(Buffer.from((await reopened.get(artifactId, organizationReference)).bytes), original)
  for (const missing of [open(peer).forTenant('other-tenant'), open(peer, otherHost).forTenant('buyer')]) {
    await assert.rejects(missing.get(artifactId, organizationReference), /artifact was not found/i)
  }
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const owner = {tenantId: 'buyer', organizationReference}
  const metadata = {artifactId, origin: 'uploaded', classification: invoiceClassification, mediaType: 'application/pdf',
    indexedAt: '2026-12-30T00:00:00.000Z', tenantScopedUpload: true}
  const index = createVaultInvoiceDocumentIndexRepository(peer, host, keys)
  const restoredIndex = createVaultInvoiceDocumentIndexRepository(independent, host, keys)
  const twice = await Promise.all([index.record(owner, metadata), restoredIndex.record(owner, metadata)])
  assert.deepEqual(twice, [metadata, metadata])
  assert.deepEqual(await restoredIndex.get(owner, artifactId), metadata)
  const storedRows = await independent.listContainersInSection(host + '__documents', 'invoice_document_index')
  assert.equal(storedRows.length, 1)
  const persisted = JSON.stringify(storedRows[0])
  for (const privateValue of [organizationReference, artifactId, invoiceClassification, metadata.mediaType]) {
    assert.equal(persisted.includes(privateValue), false)
  }
  await assert.rejects(restoredIndex.list(owner, 'invalid cursor'), /invalid/i)
  const more = Array.from({length: 26}, (_, i) => ({...metadata,
    artifactId: buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update('fake invoice ' + i).digest())}))
  for (const entry of more) await index.record(owner, entry)
  const firstPage = await index.list(owner)
  assert.equal(firstPage.entries.length, 25)
  assert.match(firstPage.nextCursor, /^[a-f0-9]{64}$/u)
  const secondPage = await restoredIndex.list(owner, firstPage.nextCursor)
  assert.equal(secondPage.entries.length, 2)
  assert.equal(secondPage.nextCursor, undefined)
  assert.deepEqual([...firstPage.entries, ...secondPage.entries].map(row => row.artifactId).sort(),
    [artifactId, ...more.map(row => row.artifactId)].sort())
  const differentScope = {...owner, tenantId: 'other-tenant'}
  assert.equal(await restoredIndex.get(differentScope, artifactId), undefined)
  assert.deepEqual(await restoredIndex.list(differentScope, firstPage.nextCursor), {entries: []})
  const foreignIndex = createVaultInvoiceDocumentIndexRepository(independent, otherHost, keys)
  assert.equal(await foreignIndex.get(owner, artifactId), undefined)
  assert.deepEqual(await foreignIndex.list(owner), {entries: []})

})
