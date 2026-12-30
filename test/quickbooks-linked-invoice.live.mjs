// Flow contract: 1. Bind an existing Sandbox invoice PDF to one admitted company and invoice.
// 2. Reopen the encrypted binding through a second Firestore client. If the provider renders new bytes,
//    withhold the old linked version and recover the exact bytes from an explicitly filed copy instead.
// 3. A foreign tenant and a withdrawn provider admission cannot trigger another provider read.
import assert from 'node:assert/strict'
import {randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {NodeManagedWallet} from 'antifraud-sdk-node-ts'
import {
  ConfidentialArtifactStore,
  createAdmittedLinkedProviderResolver,
  createFirestoreInvoiceDocumentIndexRepository,
  createFirestoreLinkedDocumentRepository,
  createQuickBooksInvoicePdfProvider,
  FirestoreGatewayDocumentBackend,
  GatewayDocumentObjectBackend,
  InvoiceDocumentIndex,
  LinkedDocumentManager,
  NamespacedGatewayDocumentStore,
} from '../dist/index.js'

test('preserves the exact governed PDF from the authorized QuickBooks Sandbox', {timeout: 90000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const realmId = process.env.ANTIFRAUD_TEST_QBO_REALM_ID || ''
  const documentReference = process.env.ANTIFRAUD_TEST_QBO_INVOICE_ID || ''
  assert.ok(/^\d{1,32}$/u.test(realmId) && /^\d{1,32}$/u.test(documentReference), 'Sandbox company and invoice required.')
  const token = process.env.ANTIFRAUD_TEST_QBO_ACCESS_TOKEN
  assert.ok(token, 'Sandbox access token required.')

  const projectId = 'gudi-quickbooks-sandbox-links'
  const first = new Firestore({projectId})
  const second = new Firestore({projectId})
  t.after(() => Promise.all([first.terminate(), second.terminate()]))
  const prefix = `qbo_${randomUUID().replaceAll('-', '')}_`
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const owner = {tenantId: 'tenant:accounting', organizationReference: 'org:accounting',
    employeeReference: 'actor:billing', assignmentReference: 'assignment:billing',
    active: true, groupReferences: ['group:billing'],
    capabilities: ['linked-document:register', 'confidential-artifact:write', 'confidential-artifact:read']}
  const foreign = {...owner, tenantId: 'tenant:foreign'}
  const link = {providerReference: 'provider:quickbooks', documentReference}
  let admitted = true
  let providerReads = 0
  let lastResponse
  const quickBooks = createQuickBooksInvoicePdfProvider({environment: 'sandbox', realmId,
    async resolveBearer() {providerReads++; return token}})
  const provider = {async read(reference) {
    lastResponse = await quickBooks.read(reference)
    return lastResponse
  }}
  const resolveProvider = createAdmittedLinkedProviderResolver({
    async get(selection) {
      if (admitted && selection.tenantId === owner.tenantId && selection.organizationReference === owner.organizationReference
        && selection.providerReference === link.providerReference && selection.documentReference === documentReference && !selection.section) {
        return {readerReference: 'reader:sandbox', documentReference, revision: 'approved:sandbox'}
      }
    },
  }, async (_selection, reader) => reader === 'reader:sandbox' ? provider : undefined)
  const manager = db => new LinkedDocumentManager({repository: createFirestoreLinkedDocumentRepository(db, prefix, keys), resolveProvider})
  let captured
  const receipt = await manager(first).registerFromProvider(owner, link, original => {captured = Buffer.from(original.bytes)})
  assert.equal(receipt.mediaType, 'application/pdf')
  assert.ok(captured.subarray(0, 5).equals(Buffer.from('%PDF-')))

  const reopened = manager(second)
  assert.equal(await reopened.read(foreign, receipt.artifactId), undefined)
  assert.equal(providerReads, 1)
  let varied = false
  await reopened.read(owner, receipt.artifactId).then(recovered => {
    assert.ok(recovered && captured.equals(Buffer.from(recovered.bytes)), 'The bound PDF must retain its exact bytes.')
  }, error => {
    assert.equal(error.code, 'unavailable')
    assert.ok(lastResponse && !captured.equals(Buffer.from(lastResponse.bytes)), 'Denial must be due to changed provider bytes.')
    varied = true
  })
  assert.equal((await second.collection(prefix + 'linked_document_bindings').get()).size, 1)

  const wallet = new NodeManagedWallet()
  await wallet.provision(owner.organizationReference)
  function copyStore(db) {
    return new ConfidentialArtifactStore({objectPrefix: prefix,
      objects: new GatewayDocumentObjectBackend(new NamespacedGatewayDocumentStore(
        new FirestoreGatewayDocumentBackend(db), 'antifraud_test_network_')),
      wallet: {
        protectArtifact: (organization, bytes) => wallet.protectArtifactBytes(organization, bytes),
        unprotectArtifact: (organization, sealed) => wallet.unprotectArtifactBytes(organization, sealed),
      },
    })
  }
  const invoiceIndex = db => new InvoiceDocumentIndex({repository: createFirestoreInvoiceDocumentIndexRepository(db, prefix, keys),
    artifacts: copyStore(db), artifactsForTenant: tenant => copyStore(db).forTenant(tenant), linkedDocuments: manager(db)})
  const original = {artifactId: receipt.artifactId, organizationReference: owner.organizationReference,
    mediaType: receipt.mediaType, fileName: receipt.fileName, bytes: captured}
  invoiceIndex(first).validateUpload(owner, original)
  const saved = await copyStore(first).forTenant(owner.tenantId).put(original)
  assert.equal(saved.artifactId, receipt.artifactId)
  const indexed = await invoiceIndex(first).recordUploaded(owner, saved.artifactId, original.mediaType)
  assert.equal(indexed.origin, 'uploaded')
  admitted = false
  await assert.rejects(reopened.read(owner, receipt.artifactId), {code: 'unavailable'})
  const readback = await invoiceIndex(second).read(owner, receipt.artifactId)
  assert.ok(captured.equals(Buffer.from(readback.bytes)), 'The explicitly filed copy must retain its exact bytes.')
  await assert.rejects(invoiceIndex(second).read(foreign, receipt.artifactId), {code: 'unavailable'})
  assert.equal(providerReads, 2)
  t.diagnostic(varied ? 'QuickBooks regenerated the PDF. The link withheld different bytes and the filed copy retained the first version.'
    : 'QuickBooks returned the same linked version. The filed copy also retained the exact bytes without calling the provider.')
})
