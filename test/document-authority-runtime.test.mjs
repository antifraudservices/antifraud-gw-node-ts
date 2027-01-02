// Flow contract: 1. Open a configured private authority for a named document profile. 2. Refuse the wrong network or an incomplete named storage binding before opening the Vault. 3. Pass the exact named database and host scope to an explicitly selected portal session adapter. 4. Require a separate hosted withdrawal Vault and close owned storage if assembly fails before the runtime can receive traffic.
import assert from 'node:assert/strict'
import test from 'node:test'
import {createDocumentAuthorityRuntime, resolveGatewayPersistenceProfile} from '../dist/index.js'

const persistence = resolveGatewayPersistenceProfile({
  STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'staging', NETWORK_MODE: 'test-network', HOST_STORAGE_SCOPE: 'antifraud-personal',
  ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'test-network', ANTIFRAUD_TEST_NETWORK_ENABLED: 'true',
  ANTIFRAUD_DOCUMENT_INDEX_PROFILE: 'personal', ANTIFRAUD_DOCUMENT_FIRESTORE_PROJECT_ID: 'gudi-test',
  ANTIFRAUD_DOCUMENT_FIRESTORE_DATABASE_ID: 'personal-documents',
})

test('the private authority opener refuses incomplete or inconsistent profile bindings before allocating storage', async () => {
  const runtime = createDocumentAuthorityRuntime({
    async configure() {assert.fail('configuration opened for invalid profile')},
    async openInvoiceVault() {assert.fail('Vault opened for invalid profile')},
  })
  await assert.rejects(runtime.createDocumentServiceSource('network', persistence), /storage profile/u)
  await assert.rejects(runtime.createDocumentServiceSource('test-network', {...persistence, documentFirestore: undefined}), /storage profile/u)
  await assert.rejects(runtime.createDocumentServiceSource('test-network', {...persistence, collectionPrefix: 'another_'}), /storage profile/u)
})

test('the private authority rejects missing hosted withdrawal storage and closes its owned Vault', async () => {
  let closes = 0
  const runtime = createDocumentAuthorityRuntime({
    async configure(network, scope) {
      assert.equal(network, 'test-network')
      assert.equal(scope.documentFirestore.databaseId, 'personal-documents')
      return {}
    },
    async openInvoiceVault(scope) {
      assert.equal(scope, persistence.vaultScope)
      return {repository: {}, async close() {closes++}}
    },
  })
  await assert.rejects(runtime.createDocumentServiceSource('test-network', persistence), /independent disclosure revocation Vault/u)
  assert.equal(closes, 1)
})

test('the hosted session adapter receives only the configured Firestore client and host scope', async () => {
  const initializationFailure = new Error('portal session storage unavailable')
  let closes = 0
  const runtime = createDocumentAuthorityRuntime({
    async configure() {return {}},
    async openInvoiceVault() {
      return {repository: {}, async close() {closes++}}
    },
    async openPortalSessionStorage(storage, scope) {
      assert.deepEqual(storage.target, persistence.documentFirestore)
      assert.equal(storage.client.databaseId, 'personal-documents')
      assert.equal(scope, persistence.vaultScope)
      throw initializationFailure
    },
  })
  await assert.rejects(runtime.createDocumentServiceSource('test-network', persistence), error => error === initializationFailure)
  assert.equal(closes, 1)
})
