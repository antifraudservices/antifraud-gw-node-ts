// Flow contract: store a tenant-scoped, multi-part original using the actual SOS Vault repository on PostgreSQL.
// Concurrent exact retries share one committed object. A new repository recovers the same bytes. A different tenant
// with the same organization reference, or a different host vault, has no access to that original.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import {isAbsolute} from 'node:path'
import {pathToFileURL} from 'node:url'
import test from 'node:test'
import {NodeManagedWallet} from 'antifraud-sdk-node-ts'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {createVaultConfidentialArtifactStore} from '../dist/vault-confidential-artifacts.js'

test('persists exact confidential originals through the existing SOS PostgreSQL Vault', async t => {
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
  const reopened = open(await connect()).forTenant('buyer')
  assert.deepEqual(Buffer.from((await reopened.get(artifactId, organizationReference)).bytes), original)
  for (const missing of [open(peer).forTenant('other-tenant'), open(peer, otherHost).forTenant('buyer')]) {
    await assert.rejects(missing.get(artifactId, organizationReference), /artifact was not found/i)
  }
})
