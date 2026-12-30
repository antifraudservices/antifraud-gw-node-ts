// Flow contract: environment prefixes and organization-bound confidential artifacts preserve independent readback.
// Each verified organization keeps its own record even when another submits identical content. A managed document profile consumes an explicit named Firestore resource and rejects partial or default configuration.
import assert from 'node:assert/strict'
import test from 'node:test'

import {
  ConfidentialArtifactStore,
  InMemoryGatewayDocumentBackend,
  InMemoryGatewayObjectBackend,
  NamespacedGatewayDocumentStore,
  resolveGatewayPersistenceProfile,
} from '../dist/index.js'

test('derives disjoint server-owned collection prefixes and disposable Demo retention', async () => {
  assert.deepEqual(resolveGatewayPersistenceProfile({
    ANTIFRAUD_NETWORK_KIND: 'demo', ANTIFRAUD_DEMO_RETENTION_DAYS: '7',
  }), {
    environment: 'demo', collectionPrefix: 'antifraud_demo_', enabled: true,
    disposable: true, retentionDays: 7,
  })
  assert.deepEqual(resolveGatewayPersistenceProfile({
    ANTIFRAUD_NETWORK_KIND: 'test-network', ANTIFRAUD_TEST_NETWORK_ENABLED: 'true',
  }), {
    environment: 'test-network', collectionPrefix: 'antifraud_test_network_', enabled: true,
    disposable: false, retentionDays: null,
  })
  assert.deepEqual(resolveGatewayPersistenceProfile({ANTIFRAUD_NETWORK_KIND: 'test-network'}), {
    environment: 'test-network', collectionPrefix: 'antifraud_test_network_', enabled: false,
    disposable: false, retentionDays: null,
  })
  assert.deepEqual(resolveGatewayPersistenceProfile({ANTIFRAUD_NETWORK_KIND: 'network'}), {
    environment: 'production', collectionPrefix: 'antifraud_production_', enabled: false,
    disposable: false, retentionDays: null,
  })

  const backend = new InMemoryGatewayDocumentBackend()
  const demo = new NamespacedGatewayDocumentStore(backend, 'antifraud_demo_')
  const testNetwork = new NamespacedGatewayDocumentStore(backend, 'antifraud_test_network_')
  await demo.create('receipts', 'same-id', {environment: 'demo'})
  await testNetwork.create('receipts', 'same-id', {environment: 'test-network'})
  assert.deepEqual(await demo.read('receipts', 'same-id'), {environment: 'demo'})
  assert.deepEqual(await testNetwork.read('receipts', 'same-id'), {environment: 'test-network'})
  assert.deepEqual(backend.collectionNames(), [
    'antifraud_demo_receipts', 'antifraud_test_network_receipts',
  ])

  assert.equal(await demo.purgeEnvironment(), 1)
  assert.equal(await demo.read('receipts', 'same-id'), undefined)
  assert.deepEqual(await testNetwork.read('receipts', 'same-id'), {environment: 'test-network'})
  assert.throws(
    () => resolveGatewayPersistenceProfile({
      ANTIFRAUD_NETWORK_KIND: 'demo', ANTIFRAUD_DEMO_RETENTION_DAYS: '0',
    }),
    /retention/i,
  )
})

test('isolates the two hosted document index profiles even on a shared backend', async () => {
  const hosted = {ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'test-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true', STORAGE_LAYOUT:'scoped-v2',
    DEPLOYMENT_ENV:'staging', NETWORK_MODE:'test-network'}
  const personal = resolveGatewayPersistenceProfile({...hosted, HOST_STORAGE_SCOPE:'personal-gateway', ANTIFRAUD_DOCUMENT_INDEX_PROFILE: 'personal'})
  const professional = resolveGatewayPersistenceProfile({...hosted, HOST_STORAGE_SCOPE:'professional-gateway', ANTIFRAUD_DOCUMENT_INDEX_PROFILE: 'professional'})
  assert.equal(personal.documentIndexProfile, 'personal')
  assert.equal(professional.documentIndexProfile, 'professional')
  assert.equal(personal.collectionPrefix, 'staging_test-network_personal-gateway__')
  assert.equal(professional.collectionPrefix, 'staging_test-network_professional-gateway__')
  const backend = new InMemoryGatewayDocumentBackend()
  const personalIndex = new NamespacedGatewayDocumentStore(backend, personal.collectionPrefix)
  const professionalIndex = new NamespacedGatewayDocumentStore(backend, professional.collectionPrefix)
  assert.throws(() => new NamespacedGatewayDocumentStore(backend, 'antifraud_test_network_other_'), /governed/u)
  await personalIndex.create('receipts', 'same-id', {subject: 'person'})
  await professionalIndex.create('receipts', 'same-id', {subject: 'organization'})
  assert.deepEqual(await personalIndex.read('receipts', 'same-id'), {subject: 'person'})
  assert.deepEqual(await professionalIndex.read('receipts', 'same-id'), {subject: 'organization'})
  assert.throws(() => resolveGatewayPersistenceProfile({...hosted, ANTIFRAUD_DOCUMENT_INDEX_PROFILE: 'arbitrary'}), /document index profile/u)
  assert.throws(() => resolveGatewayPersistenceProfile({...hosted, ANTIFRAUD_NETWORK_KIND: 'demo',
    ANTIFRAUD_DOCUMENT_INDEX_PROFILE: 'personal'}), /document index profile/u)
  for (const invalid of [{STORAGE_LAYOUT:'legacy-v1'}, {HOST_STORAGE_SCOPE:''}, {NETWORK_MODE:'network'}]) {
    assert.throws(()=>resolveGatewayPersistenceProfile({...hosted, HOST_STORAGE_SCOPE:'personal-gateway', ...invalid}), /storage|network/u)
  }
})

test('binds a managed named Firestore project and database to the selected document runtime', () => {
  const hosted = {STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test-network', HOST_STORAGE_SCOPE: 'personal-gateway', ANTIFRAUD_RUNTIME:'documents', ANTIFRAUD_NETWORK_KIND:'test-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED:'true', ANTIFRAUD_DOCUMENT_INDEX_PROFILE:'personal'}
  const project = {ANTIFRAUD_DOCUMENT_FIRESTORE_PROJECT_ID:'test-documents-project'}
  const database = {ANTIFRAUD_DOCUMENT_FIRESTORE_DATABASE_ID:'personal-documents-test'}
  assert.deepEqual(resolveGatewayPersistenceProfile({...hosted,...project,...database}).documentFirestore,
    {projectId:'test-documents-project',databaseId:'personal-documents-test'})
  for (const invalid of [{...hosted,...project}, {...hosted,...database}, {...hosted,...project,
    ANTIFRAUD_DOCUMENT_FIRESTORE_DATABASE_ID:'(default)'}, {...project,...database}]) {
    assert.throws(()=>resolveGatewayPersistenceProfile(invalid), /named Firestore/u)
  }
})

test('stores only wallet-sealed artifact bytes and requires exact organization authorization', async () => {
  const objects = new InMemoryGatewayObjectBackend()
  const walletCalls = []
  const store = new ConfidentialArtifactStore({
    objects,
    wallet: {
      async protectArtifact(owner, content) {
        walletCalls.push(['protect', owner, content])
        return `sealed:${Buffer.from(content).toString('base64url')}`
      },
      async unprotectArtifact(owner, sealed) {
        walletCalls.push(['unprotect', owner, sealed])
        return Buffer.from(sealed.slice('sealed:'.length), 'base64url')
      },
    },
    objectPrefix: 'antifraud_demo_attachments/',
  })
  const bytes = Buffer.from('%PDF-1.4\nminimal synthetic attachment\n%%EOF')
  const receipt = await store.put({
    artifactId: 'artifact:synthetic-pdf',
    organizationReference: 'organization:synthetic',
    mediaType: 'application/pdf',
    fileName: 'synthetic.pdf',
    bytes,
  })

  assert.equal((await objects.raw(receipt.objectName)).includes('%PDF'), false)
  await assert.rejects(
    store.get('artifact:synthetic-pdf', 'organization:other'),
    /not found/u,
  )
  assert.deepEqual(
    await store.get('artifact:synthetic-pdf', 'organization:synthetic'),
    {mediaType: 'application/pdf', fileName: 'synthetic.pdf', bytes},
  )
  assert.deepEqual(walletCalls.map(call => call[0]), ['protect', 'unprotect'])
})

test('keeps organizations independent when both attach the same document', async () => {
  const objects = new InMemoryGatewayObjectBackend()
  const wallet = {
    async protectArtifact(owner, bytes) {
      return JSON.stringify({owner, body: Buffer.from(bytes).toString('base64url')})
    },
    async unprotectArtifact(owner, sealed) {
      const document = JSON.parse(sealed)
      assert.equal(document.owner, owner)
      return Buffer.from(document.body, 'base64url')
    },
  }
  const options = {objects, wallet, objectPrefix: 'test:attachments:'}
  const store = new ConfidentialArtifactStore(options)
  const bytes = Buffer.from('One synthetic invoice shared by two organizations')
  const artifactId = 'artifact:shared-invoice'
  const mediaType = 'application/pdf'
  const seller = {organizationReference: 'organization:seller', fileName: 'issued.pdf'}
  const buyer = {organizationReference: 'organization:buyer', fileName: 'received.pdf'}

  const receipts = await Promise.all([seller, buyer].map(owner =>
    store.put({artifactId, mediaType, bytes, ...owner})))
  assert.notEqual(receipts[0].objectName, receipts[1].objectName)
  const restarted = new ConfidentialArtifactStore(options)
  for (const owner of [seller, buyer]) {
    assert.deepEqual(await restarted.get(artifactId, owner.organizationReference), {
      fileName: owner.fileName, mediaType, bytes,
    })
  }
  await assert.rejects(restarted.get(artifactId, 'organization:unrelated'), /not found/u)
})

test('reads legacy artifacts for their recorded owner without claiming them for another organization', async () => {
  const objects = new InMemoryGatewayObjectBackend()
  const artifactId = 'artifact:legacy-invoice'
  const owner = 'organization:legacy'
  const bytes = Buffer.from('Existing synthetic attachment')
  const mediaType = 'application/pdf'
  const fileName = 'original.pdf'
  const objectPrefix = 'test:attachments:'
  const legacyKey = `${objectPrefix}${Buffer.from(artifactId).toString('base64url')}.jwe.json`
  const wallet = {
    async protectArtifact(_owner, content) { return Buffer.from(content).toString('base64url') },
    async unprotectArtifact(_owner, sealed) { return Buffer.from(sealed, 'base64url') },
  }
  const originalRecord = JSON.stringify({
    artifactId, organizationReference: owner, fileName, mediaType,
    byteCount: bytes.byteLength, sealed: await wallet.protectArtifact(owner, bytes),
  })
  await objects.put(legacyKey, originalRecord)
  const store = new ConfidentialArtifactStore({objects, wallet, objectPrefix})
  await assert.rejects(store.get(artifactId, 'organization:other'), /not found/u)
  await assert.rejects(store.put({artifactId, organizationReference: owner, mediaType, fileName, bytes}), /already exists/u)
  await store.put({artifactId, organizationReference: 'organization:other', mediaType, fileName: 'copy.pdf', bytes})
  assert.deepEqual(await store.get(artifactId, owner), {mediaType, fileName, bytes})
  assert.equal(await objects.raw(legacyKey), originalRecord)
})
