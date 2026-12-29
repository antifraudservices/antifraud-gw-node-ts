// Flow contract: 1. Reopen the exact signed PDF in the owner index and finalized synthetic adjudication under current owner/clinic authority.
// 2. Record independently verified receipts for insurer-to-clinic and owner-to-clinic payments, using one protected row across retries and concurrent workers.
// 3. In reimbursement mode, settle the clinic invoice with the owner's payment, then record the insurer-to-owner transfer without reducing the invoice balance again.
// 4. Across independent clients, deny another tenant, changed evidence, excess amounts and withdrawn access. Preserve exact amount, participants and receipt identities.
import assert from 'node:assert/strict'
import {createHash, generateKeyPairSync, randomBytes, randomUUID, sign} from 'node:crypto'
import test from 'node:test'
import {once} from 'node:events'
import {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {verifyPinnedDetachedJws} from 'antifraud-data-utils-ts/clearing-house'
import {CryptographyService} from 'antifraud-data-utils-ts/cryptography'
import * as gw from '../dist/index.js'

const hash = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
const owner = {tenantId: 'tenant:owner', organizationReference: 'org:owner', employeeReference: 'actor:owner', assignmentReference: 'assignment:owner', active: true, groupReferences: ['group:personal'], capabilities: ['invoice:settlement:read']}
const clinic = {tenantId: 'tenant:clinic', organizationReference: 'org:clinic', employeeReference: 'employee:accounts', assignmentReference: 'assignment:billing', active: true, groupReferences: ['group:billing'], capabilities: ['invoice:settlement:read', 'invoice:settlement:record']}
const foreign = {...owner, tenantId: 'tenant:foreign', organizationReference: 'org:foreign'}
const insurer = 'org:animal-insurer'
const direct = 'invoice:direct'
const reimbursement = 'invoice:reimbursement'

test('reconciles direct payment and reimbursement independently across Gateway clients', {timeout: 45000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const db = new Firestore({projectId: 'gudi-invoice-settlement-test'})
  const other = new Firestore({projectId: 'gudi-invoice-settlement-test'})
  t.after(async () => { await db.terminate(); await other.terminate() })
  const prefix = 'vet_settlement_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {indexKey: randomBytes(32), encryptionKey: randomBytes(32)}
  let clinicAccess = true
  let ownerAccess = true
  let activeVersion = 'current'
  const receipts = new Map()
  let issuerTrusted = true
  let candidateOverride = {}
  let providerReads = 0
  const invoiceScope = {tenantId: owner.tenantId, organizationReference: owner.organizationReference}
  const invoiceIndexRepository = gw.createFirestoreInvoiceDocumentIndexRepository(db, prefix, keys)
  const proofs = gw.createFirestoreInvoiceProofRepository(db, prefix, keys)
  const originals = new Map()
  const invoices = new Map()
  const signer = generateKeyPairSync('ml-dsa-65')
  const key = {...signer.publicKey.export({format: 'jwk'}), kid: 'clinic-signing-key'}
  const cryptography = new CryptographyService({
    async getRandomBytes(length) {return randomBytes(length)},
    async digestString(value, algorithm) {return createHash(algorithm.replaceAll('-', '').toLowerCase()).update(value).digest('hex')},
    randomUUID,
  })
  const header = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid: key.kid, b64: false, crit: ['b64']})).toString('base64url')
  const signingInput = manifest => Buffer.concat([Buffer.from(header + '.'), manifest])
  for (const reference of [direct, reimbursement]) {
    const files = [
      {bytes: Buffer.from('%PDF-1.4\n' + reference + '\n%%EOF'), role: 'invoice-pdf', mediaType: 'application/pdf'},
      {bytes: Buffer.from('<Invoice>' + reference + '</Invoice>'), role: 'invoice-ubl', mediaType: 'application/xml'},
    ]
    const documents = files.map(({bytes, mediaType, role}) => {
      const contentId = hash(bytes)
      originals.set(contentId, bytes)
      return {contentId, mediaType, role}
    })
    const manifestBytes = Buffer.from(JSON.stringify({issuerReference: clinic.organizationReference, invoiceReference: reference, documents}))
    const artifactIds = documents.map(document => document.contentId)
    const proof = header + '..' + sign(null, signingInput(manifestBytes), signer.privateKey).toString('base64url')
    for (const {contentId, mediaType} of documents) {
      await invoiceIndexRepository.record(invoiceScope, {artifactId: contentId, classification: gw.invoiceClassification,
        indexedAt: '2026-12-29T00:00:00.000Z', origin: 'uploaded', mediaType})
    }
    assert.equal(await proofs.bind(invoiceScope, artifactIds, {issuerReference: clinic.organizationReference,
      manifestBytes, proof, originals: artifactIds.map(artifactId => ({artifactId, origin: 'uploaded'}))}), true)
    invoices.set(reference, {pdfArtifactId: artifactIds[0], invoiceVersion: hash(manifestBytes)})
  }
  const invoiceProofs = {
    resolveEvidence: proofs.get,
    accountingSupplierIdentity: {
      readUblSupplier() {assert.fail('The settlement must not require approval in an accountant supplier catalog.')},
      async resolveApprovedSupplier() {},
    },
    async resolveTrustedIssuer(reference) {
      if (issuerTrusted && reference === clinic.organizationReference) return {reference, key}
    },
    async readOriginal(scope, original) {
      assert.deepEqual(scope, invoiceScope)
      return originals.get(original.artifactId)
    },
    async verify({manifestBytes, proof, originals, trustedIssuer}) {
      await verifyPinnedDetachedJws(manifestBytes, proof, trustedIssuer.key, cryptography)
      const manifest = JSON.parse(Buffer.from(manifestBytes).toString())
      assert.deepEqual(originals.map(original => hash(original.bytes)), manifest.documents.map(document => document.contentId))
      return {manifest, versionId: hash(manifestBytes)}
    },
  }
  const index = new gw.InvoiceDocumentIndex({repository: invoiceIndexRepository, artifacts: {}, linkedDocuments: {}})
  const verification = new gw.InvoiceProofVerification({...invoiceProofs, index})
  const invoiceEvidence = {invoiceIndexRepository, verification}
  const binding = (invoiceReference, version = activeVersion) => ({
    owner: {tenantId: owner.tenantId, organizationReference: owner.organizationReference},
    invoiceReference, ...invoices.get(invoiceReference),
    ...(version === 'current' ? {} : {invoiceVersion: hash(invoiceReference + ':' + version)}),
    adjudicationReference: 'claim-decision:' + invoiceReference, clinicReference: clinic.organizationReference,
    insurerReference: insurer, currency: 'USD', invoiceTotalMinor: 10000,
    ownerResponsibilityMinor: 2000, insurerResponsibilityMinor: 8000,
    mode: invoiceReference === direct ? 'direct-payment' : 'owner-reimbursement',
  })
  const authority = {
    async resolveAuthorizedInvoice(actor, invoiceReference, operation) {
      if (![direct, reimbursement].includes(invoiceReference)) return
      if ((clinicAccess && actor.tenantId === clinic.tenantId) ||
          (ownerAccess && actor.tenantId === owner.tenantId && operation === 'read')) return {...binding(invoiceReference), ...candidateOverride}
    },
    async readVerifiedReceipt(invoice, reference) {
      providerReads++
      if (reference === 'withdrawn-mid-read') clinicAccess = false
      return receipts.get(reference)
    },
  }
  const register = (invoiceReference, receiptReference, payerReference, payeeReference, amountMinor, overrides = {}) =>
    receipts.set(receiptReference, {receiptReference, invoiceReference, invoiceVersion: binding(invoiceReference).invoiceVersion,
      currency: 'USD', adjudicationReference: binding(invoiceReference).adjudicationReference, status: 'settled', payerReference, payeeReference, amountMinor, ...overrides})
  const ledger = gw.createFirestoreInvoiceSettlements(db, prefix, keys, authority, invoiceEvidence)
  const reopened = gw.createFirestoreInvoiceSettlements(other, prefix, keys, authority, invoiceEvidence)

  const {publicKey, privateKey} = generateKeyPairSync('rsa', {modulusLength: 2048})
  const jwks = {keys: [{...publicKey.export({format: 'jwk'}), kid: 'settlement-fixture', alg: 'RS256'}]}
  const issuer = 'https://issuer.example.invalid'
  const audience = 'https://gateway.example.invalid/document-source'
  const epoch = 1800000000
  const authentication = {
    source: {issuer, audience, clients: ['settlement-demo'], jwks},
    recipient: {issuer, audience: 'https://gateway.example.invalid/document-recipient', clients: ['accounting-demo'], jwks},
    now: () => epoch,
    resolveSource: async ({subject}) => ({owner, clinic, foreign,
      unscoped: {...clinic, capabilities: ['confidential-artifact:read']}})[subject],
    async resolveRecipient() {return undefined},
  }
  function token(subject) {
    const scope = subject === 'clinic' ? clinic.capabilities.join(' ')
      : subject === 'unscoped' ? 'document:read-own' : 'invoice:settlement:read'
    const parts = [{typ: 'at+jwt', alg: 'RS256', kid: 'settlement-fixture'},
      {iss: issuer, aud: audience, sub: subject, iat: epoch - 5, exp: epoch + 60, client_id: 'settlement-demo',
        jti: 'settlement-demo:' + subject, scope}].map(value => Buffer.from(JSON.stringify(value)).toString('base64url'))
    const message = parts.join('.')
    return message + '.' + sign('sha256', Buffer.from(message), privateKey).toString('base64url')
  }
  const environment = {
    ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'local-network', ANTIFRAUD_TEST_NETWORK_ENABLED: 'true',
    ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/run/invoice-settlement-fixture.mjs',
  }
  const source = {
    authentication, invoiceIndexRepository, invoiceProofs,
    invoiceSettlements: {firestore: other, prefix, keys, authority},
    disclosureRepository: gw.createFirestoreDocumentDisclosureRepository(other, prefix, keys),
    async resolveDisclosureRecipient() {},
    artifacts: {async get() {assert.fail('Fixture originals are read from the proof source.')}, async put() {assert.fail('No uploads.')}},
    linkedDocuments: new gw.LinkedDocumentManager({repository: gw.createFirestoreLinkedDocumentRepository(other, prefix, keys),
      async resolveProvider() {}}),
    async close() {},
  }
  await assert.rejects(gw.createConfiguredAntifraudServer(environment, {
    async openDocuments() {return {...source, invoiceProofs: undefined}},
  }), /invoice settlements require/i)
  const runtime = await gw.createConfiguredAntifraudServer(environment, {async openDocuments() {return source}})
  const {server} = runtime
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {server.closeAllConnections(); return runtime.close()})
  const send = (invoice, subject, body) => fetch('http://127.0.0.1:' + server.address().port
    + '/v1/document-index/invoice-settlements/' + invoice, {
      headers: {authorization: 'Bearer ' + token(subject), 'content-type': 'application/json'},
      ...(body && {method: 'POST', body: JSON.stringify(body)}),
    })

  register(direct, 'direct-insurer', insurer, clinic.organizationReference, 8000)
  register(direct, 'direct-owner', owner.organizationReference, clinic.organizationReference, 2000)
  register(direct, 'direct-pending', insurer, clinic.organizationReference, 8000, {status: 'pending'})
  register(direct, 'direct-excess', insurer, clinic.organizationReference, 9000)
  register(direct, 'withdrawn-mid-read', insurer, clinic.organizationReference, 100)
  assert.equal((await send(direct, 'unknown')).status, 401)
  assert.equal((await send(direct, 'unscoped')).status, 403)
  assert.equal((await send(direct, 'foreign')).status, 404)
  assert.equal((await send(direct, 'owner', {receiptReference: 'direct-owner'})).status, 403)
  assert.equal((await send(direct, 'clinic', {receiptReference: 'direct-owner', amountMinor: 10})).status, 400)
  assert.equal(await reopened.read(foreign, direct), undefined)
  assert.equal(await ledger.record(owner, direct, 'direct-insurer'), undefined)
  assert.equal(await ledger.record(clinic, direct, 'direct-pending'), undefined)
  await assert.rejects(() => ledger.record(clinic, direct, 'direct-excess'), /exceeds/i)
  assert.equal(await ledger.record(clinic, direct, 'withdrawn-mid-read'), undefined)
  clinicAccess = true
  issuerTrusted = false
  const readsBeforeDenied = providerReads
  assert.equal((await send(direct, 'clinic', {receiptReference: 'direct-owner'})).status, 404)
  assert.equal(providerReads, readsBeforeDenied)
  issuerTrusted = true
  for (const override of [
    {pdfArtifactId: invoices.get(reimbursement).pdfArtifactId},
    {clinicReference: 'org:other-clinic'},
    {owner: {...invoiceScope, tenantId: 'tenant:unrelated'}},
  ]) {
    candidateOverride = override
    assert.equal((await send(direct, 'clinic')).status, 404)
  }
  candidateOverride = {}
  const pdfId = invoices.get(direct).pdfArtifactId
  const savedOriginal = originals.get(pdfId)
  originals.set(pdfId, Buffer.from('changed PDF'))
  assert.equal((await send(direct, 'owner')).status, 404)
  originals.set(pdfId, savedOriginal)
  assert.equal((await reopened.read(clinic, direct)).invoiceBalanceMinor, 10000)

  await Promise.all([
    ledger.record(clinic, direct, 'direct-insurer'),
    reopened.record(clinic, direct, 'direct-owner'),
    reopened.record(clinic, direct, 'direct-insurer'),
  ])
  const response = await send(direct, 'owner')
  assert.equal(response.status, 200)
  assert.equal(response.headers.get('cache-control'), 'no-store')
  const directResult = await response.json()
  assert.equal(directResult.invoiceBalanceMinor, 0)
  assert.equal(directResult.ownerReimbursementBalanceMinor, 0)
  assert.deepEqual(directResult.receipts.map(row => row.receiptReference).sort(), ['direct-insurer', 'direct-owner'])
  assert.deepEqual(await ledger.record(clinic, direct, 'direct-insurer'), directResult)
  register(direct, 'direct-insurer', insurer, clinic.organizationReference, 7999)
  await assert.rejects(() => ledger.record(clinic, direct, 'direct-insurer'), /changed/i)

  register(reimbursement, 'owner-paid', owner.organizationReference, clinic.organizationReference, 10000)
  register(reimbursement, 'insurer-reimbursed', insurer, owner.organizationReference, 8000)
  register(reimbursement, 'wrong-payee', insurer, clinic.organizationReference, 8000)
  assert.equal(await ledger.record(clinic, reimbursement, 'wrong-payee'), undefined)
  await assert.rejects(() => ledger.record(clinic, reimbursement, 'insurer-reimbursed'), /owner.*payment/i)
  const ownerPaid = await ledger.record(clinic, reimbursement, 'owner-paid')
  assert.equal(ownerPaid.invoiceBalanceMinor, 0)
  assert.equal(ownerPaid.ownerReimbursementBalanceMinor, 8000)
  const reimbursementResponse = await send(reimbursement, 'clinic', {receiptReference: 'insurer-reimbursed'})
  assert.equal(reimbursementResponse.status, 200)
  const final = await reimbursementResponse.json()
  assert.equal(final.invoiceBalanceMinor, 0)
  assert.equal(final.ownerReimbursementBalanceMinor, 0)
  assert.deepEqual(await reopened.read(owner, reimbursement), final)

  ownerAccess = false
  assert.equal((await send(direct, 'owner')).status, 404)
  assert.equal(await reopened.read(owner, direct), undefined)
  activeVersion = 'revised'
  assert.equal(await reopened.read(clinic, reimbursement), undefined)
  assert.equal((await send(reimbursement, 'clinic')).status, 404)
  activeVersion = 'current'
  assert.deepEqual(await reopened.read(clinic, reimbursement), final)
  activeVersion = 'revised'
  assert.equal(await ledger.record(clinic, reimbursement, 'owner-paid'), undefined)
  const rows = await db.collection(prefix + 'invoice_settlements').get()
  assert.equal(rows.size, 2)
  assert.doesNotMatch(JSON.stringify(rows.docs.map(row => row.data())), /org:owner|invoice:direct|insurer-reimbursed|USD/)
})
