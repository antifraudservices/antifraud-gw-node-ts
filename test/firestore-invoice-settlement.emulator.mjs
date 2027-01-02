// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// Flow contract: 1. Reopen the exact signed PDF in the owner index and finalized synthetic adjudication under current owner/clinic authority.
// 2. Record independently verified receipts for insurer-to-clinic and owner-to-clinic payments across retries and concurrent workers. Refuse a provider receipt offered against a second invoice for the same owner.
// 3. In reimbursement mode, settle the clinic invoice with the owner's payment, then record the insurer-to-owner transfer without reducing the invoice balance again.
// 4. Read the same signed PDF using independently persisted holder and professional token admissions. Both paths recover identical bytes.
// 5. Across independent clients, deny another tenant, changed evidence, excess amounts, withdrawn disclosure and revoked token. Preserve exact amount, participants and receipt identities.
// 6. Expose the payer's final allocation separately from outstanding transfers, including all-owner and all-insurer allocations. An unavailable adjudication leaves the verified original readable.
// 7. Issue the holder token through the portal source issuer and bind the holder and professional tokens to different portal sessions. Closing either session removes its access while the signed token, assignment and any disclosure remain valid.
// 8. A requested signed version must match before provider receipt access. Denial leaves the authorized settlement and original PDF unchanged.
// 9. The healthcare composition submits a synthetic Claim through the actual Professional billing executable, reads back its committed receipt and uses the versioned payer decision for the exact invoice, and exercises both portal handlers against its committed reimbursement and original.
// 10. The healthcare composition starts with an empty recipient index for this invoice and obtains the two originals and proof through the clinic billing worker. The Claim and invoice charges select the same encounter. A different patient or another encounter for the same patient leaves the recipient index empty.
// 11. With browser evidence, both workers must use the exact patient, clinic, service request and independently assigned Encounter.
// 12. Coinsurance, deductible and out-of-pocket scenarios each cross the same worker and payer boundary on their own encounter, claim and signed invoice.
// 13. Registered holder and delegated staff recover representations exclusively through encrypted POST. Direct invoice GET cannot disclose evidence.
// 14. Personal discovers the signed version in the real browser, skips an unsigned entry, and withholds the list after holder withdrawal.
// 14. With the Personal browser gate enabled, open the invoice page and download each representation, including the original during payer outage.
// 15. With the Professional browser gate enabled, use its deployed-style Next.js BFF and deny delegated invoice access after grant withdrawal.
// 16. A registered settlement reader uses encrypted POST for the exact invoice balance. Direct GET, stale replies, other tenants and document-only scopes are denied.
// The Professional worker uses separate registered clinic signing and recipient readback. Withdrawing either enrollment
// withholds confirmation on replay, and restoring both recovers the same signed invoice over encrypted POST.
// 17. The registered balance browser profile uses the same live Gateway with settlement GET disabled and separately enrolled billing custody.
// 18. Record the provider-verified reimbursement over encrypted POST. Replay the committed result without another write.
// 19. The deployed-style Professional receipt executable records the owner payment using the SDK installed in the authority fixture. Fresh process replay and withdrawn billing jobs do not add another receipt.
// 20. Use the holder's registered SDK to grant and revoke the clinic's access to the patient-indexed copy. Direct requests cannot change that grant, and the clinic retains its independent settlement permission.
// 21. Deny a payer allocation whose total or currency differs from the signed UBL before requesting any provider receipt.
// The PostgreSQL profile files the clinic invoice and persists the two allocation and receipt repositories through the SOS Vault.
import assert from 'node:assert/strict'
import {createHash, generateKeyPairSync, randomBytes, randomUUID, sign} from 'node:crypto'
import test from 'node:test'
import {once} from 'node:events'
import {createRequire} from 'node:module'
import {isAbsolute, join} from 'node:path'
import {pathToFileURL} from 'node:url'
import {NodeManagedWallet} from 'antifraud-sdk-node-ts'
import {readFile} from 'node:fs/promises'
import {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {verifyPinnedDetachedJws} from 'antifraud-data-utils-ts/clearing-house'
import {CryptographyService} from 'antifraud-data-utils-ts/cryptography'
import {createHealthInvoiceCustody} from './helpers/registered-health-invoice-custody.mjs'
import * as gw from '../dist/index.js'
import {clinicalInvoiceOriginals} from './helpers/health-clinic-invoice-delivery.mjs'

const hash = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
const owner = {tenantId: 'tenant:owner', organizationReference: 'org:owner', employeeReference: 'actor:owner', assignmentReference: 'assignment:owner', active: true, groupReferences: ['group:personal'], capabilities: ['invoice:settlement:read', 'confidential-artifact:read', 'document-disclosure:manage']}
const clinic = {tenantId: 'tenant:clinic', organizationReference: 'org:clinic', employeeReference: 'employee:accounts', assignmentReference: 'assignment:billing', active: true, groupReferences: ['group:billing'], capabilities: ['invoice:settlement:read', 'invoice:settlement:record', 'invoice:issue-proof']}
const foreign = {...owner, tenantId: 'tenant:foreign'}
const direct = 'invoice:direct'
const reimbursement = 'invoice:reimbursement'
const deductible = 'invoice:deductible'
const outOfPocketMaximum = 'invoice:out-of-pocket-maximum'
const personalBrowser = process.env.ANTIFRAUD_TEST_HEALTH_PERSONAL_BROWSER === 'true'
const professionalBrowser = process.env.ANTIFRAUD_TEST_HEALTH_PROFESSIONAL_BROWSER === 'true'
const browserAcceptance = personalBrowser || professionalBrowser
const receiptWorker = process.env.ANTIFRAUD_TEST_HEALTH_SETTLEMENT_WORKER === 'true'
const registeredSettlement = process.env.ANTIFRAUD_TEST_HEALTH_REGISTERED_SETTLEMENT === 'true'
const allocations = new Map([[direct, 2000], [reimbursement, 2000], [deductible, 10000], [outOfPocketMaximum, 0]])

function assertProtectedSettlementEnvelope(row) {
  assert.deepEqual(Object.keys(row).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
  assert.match(row.scopeIndex, /^[0-9a-f]{64}$/u)
  assert.match(row.iv, /^[A-Za-z0-9_-]{16}$/u)
  assert.match(row.tag, /^[A-Za-z0-9_-]{22}$/u)
  assert.match(row.ciphertext, /^[A-Za-z0-9_-]+$/u)
  const bytes = Buffer.from(row.ciphertext, 'base64url')
  assert.equal(bytes.toString('base64url'), row.ciphertext)
  for (const marker of ['org:owner', 'invoice:direct', 'insurer-reimbursed', '"USD"']) {
    assert.equal(bytes.includes(marker), false, 'Settlement data must be sealed.')
  }
}

test('recognizes the sealed settlement envelope without treating ciphertext text as plaintext', () => {
  // A representation containing these letters can still carry only opaque bytes.
  const sealed = {ciphertext: 'rUVSUSD7', iv: Buffer.alloc(12).toString('base64url'),
    tag: Buffer.alloc(16).toString('base64url'), scopeIndex: 'e'.repeat(64)}
  assertProtectedSettlementEnvelope(sealed)
  assert.throws(() => assertProtectedSettlementEnvelope({...sealed, currency: 'USD'}))
  assert.throws(() => assertProtectedSettlementEnvelope({...sealed,
    ciphertext: Buffer.from(JSON.stringify({invoiceReference: 'invoice:direct', currency: 'USD'})).toString('base64url')}))
})

test('reconciles direct payment and reimbursement independently across Gateway clients', {timeout: browserAcceptance ? 360_000 : 120_000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const fixtureRoot = process.env.ANTIFRAUD_TEST_HEALTH_PORTAL_PACKAGES
  const insurer = fixtureRoot ? 'org:human-insurer' : 'org:animal-insurer'
  const billingScopeFile = process.env.ANTIFRAUD_TEST_EMERGENCY_BILLING_SCOPE
  const billingScope = billingScopeFile && JSON.parse(await readFile(billingScopeFile, 'utf8'))
  if (browserAcceptance || registeredSettlement || receiptWorker) {
    assert.ok(fixtureRoot && billingScopeFile, 'The portal gate requires the real emergency Task handoff.')
  }
  if (billingScopeFile) {
    assert.ok(fixtureRoot, 'Browser scope requires both health portals and billing workers')
    assert.ok(billingScope && typeof billingScope === 'object' && !Array.isArray(billingScope))
    assert.equal(billingScope.status, 'in-progress')
    assert.match(billingScope.taskReference, /^Task\/[A-Za-z0-9.-]{1,64}$/u)
    assert.match(billingScope.encounterReference, /^Encounter\/[A-Za-z0-9.-]{1,64}$/u)
    assert.notEqual(billingScope.encounterReference.slice('Encounter/'.length), billingScope.taskReference.slice('Task/'.length))
    assert.match(billingScope.subjectReference, /^Patient\/[A-Za-z0-9.-]{1,64}$/u)
    assert.match(billingScope.serviceRequestReference, /^ServiceRequest\/[A-Za-z0-9.-]{1,64}$/u)
    assert.match(billingScope.clinicReference, /^Organization\/[A-Za-z0-9.-]{1,64}$/u)
  }
  const clinicDelivery = fixtureRoot && await import('./helpers/health-clinic-invoice-delivery.mjs')
  const db = new Firestore({projectId: 'gudi-invoice-settlement-test'})
  const other = new Firestore({projectId: 'gudi-invoice-settlement-test'})
  t.after(async () => { await db.terminate(); await other.terminate() })
  const hostScope = 'emergency-' + randomUUID().slice(0, 12)
  const vaultScope = 'dev_test_' + hostScope
  const prefix = vaultScope + '__'
  const vaultModule = process.env.ANTIFRAUD_TEST_SOS_POSTGRES_MODULE
  let writer, reader, vaultArtifacts
  if (vaultModule) {
    assert.ok(isAbsolute(vaultModule))
    const database = new URL(process.env.ANTIFRAUD_TEST_POSTGRES_URL ?? '')
    assert.equal(database.hostname, '127.0.0.1')
    assert.equal(database.protocol, 'postgresql:')
    const {openVault} = await import(pathToFileURL(vaultModule).href)
    const schema = 'emergency_settlement_' + randomUUID().replaceAll('-', '')
    const connections = []
    t.after(() => Promise.all(connections.map(connection => connection.close())))
    const open = async () => {
      const connection = await openVault(database.href, vaultScope, schema)
      connections.push(connection)
      return connection.repository
    }
    writer = await open()
    reader = await open()
    const wallet = new NodeManagedWallet()
    await wallet.provision(owner.organizationReference)
    vaultArtifacts = gw.createVaultConfidentialArtifactStore({vault: writer, vaultScope, wallet: {
      protectArtifact: (reference, value) => wallet.protectArtifactBytes(reference, value),
      unprotectArtifact: (reference, value) => wallet.unprotectArtifactBytes(reference, value),
    }})
  }
  const keys = {indexKey: randomBytes(32), encryptionKey: randomBytes(32)}
  let clinicAccess = true
  let ownerAccess = true
  let activeVersion = 'current'
  const receipts = new Map()
  let issuerTrusted = true
  let payerAvailable = true
  let candidateOverride = {}
  let providerReads = 0
  const observedVersionRequests = []
  const invoiceScope = {tenantId: owner.tenantId, organizationReference: owner.organizationReference}
  const invoiceIndexRepository = writer ? gw.createVaultInvoiceDocumentIndexRepository(writer, vaultScope, keys)
    : gw.createFirestoreInvoiceDocumentIndexRepository(db, prefix, keys)
  const proofs = writer ? gw.createVaultInvoiceProofRepository(writer, vaultScope, keys)
    : gw.createFirestoreInvoiceProofRepository(db, prefix, keys)
  const originals = new Map()
  const mediaTypes = new Map()
  let alteredOriginal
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
  let clinicInvoice
  for (const reference of allocations.keys()) {
    const throughIntake = clinicDelivery && reference === reimbursement
    const [pdf, ubl] = await clinicalInvoiceOriginals(reference)
    const files = [throughIntake ? pdf
      : {...pdf, bytes: Buffer.from('%PDF-1.4\n' + reference + '\n%%EOF')}, ubl]
    const documents = files.map(({bytes, mediaType, role}) => {
      const contentId = hash(bytes)
      originals.set(contentId, bytes)
      mediaTypes.set(contentId, mediaType)
      return {contentId, mediaType, role}
    })
    const manifestBytes = Buffer.from(JSON.stringify({issuerReference: clinic.organizationReference, invoiceReference: reference, documents}))
    const artifactIds = documents.map(document => document.contentId)
    invoices.set(reference, {pdfArtifactId: artifactIds[0], invoiceVersion: hash(manifestBytes)})
    if (throughIntake) {
      clinicInvoice = {manifestBytes, documents: documents.map((document, index) => ({...document, bytes: files[index].bytes}))}
      continue
    }
    const proof = header + '..' + sign(null, signingInput(manifestBytes), signer.privateKey).toString('base64url')
    for (const {contentId, mediaType} of documents) {
      if (vaultArtifacts) {
        await vaultArtifacts.forTenant(invoiceScope.tenantId).put({artifactId: contentId, organizationReference: invoiceScope.organizationReference,
          mediaType, fileName: mediaType === 'application/pdf' ? 'clinic.pdf' : 'clinic.xml', bytes: originals.get(contentId)})
      }
      await invoiceIndexRepository.record(invoiceScope, {artifactId: contentId, classification: gw.invoiceClassification,
        indexedAt: '2026-12-29T00:00:00.000Z', origin: 'uploaded', mediaType})
    }
    assert.equal(await proofs.bind(invoiceScope, artifactIds, {issuerReference: clinic.organizationReference,
      manifestBytes, proof, originals: artifactIds.map(artifactId => ({artifactId, origin: 'uploaded'}))}), true)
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
      if (original.artifactId === alteredOriginal) return Buffer.from('changed PDF')
      if (vaultArtifacts) return (await vaultArtifacts.forTenant(scope.tenantId).get(original.artifactId, scope.organizationReference)).bytes
      return originals.get(original.artifactId)
    },
    async verify({manifestBytes, proof, originals, trustedIssuer}) {
      await verifyPinnedDetachedJws(manifestBytes, proof, trustedIssuer.key, cryptography)
      const manifest = JSON.parse(Buffer.from(manifestBytes).toString())
      assert.deepEqual(new Map(originals.map(original => [original.contentId, hash(original.bytes)])),
        new Map(manifest.documents.map(document => [document.contentId, document.contentId])))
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
    ownerResponsibilityMinor: allocations.get(invoiceReference),
    insurerResponsibilityMinor: 10000 - allocations.get(invoiceReference),
    mode: invoiceReference === reimbursement ? 'owner-reimbursement' : 'direct-payment',
  })
  const clinical = billingScope ? {
    patient: billingScope.subjectReference, provider: billingScope.clinicReference,
    encounter: billingScope.encounterReference, serviceRequest: billingScope.serviceRequestReference,
  } : {patient: 'Patient/synthetic', provider: 'Organization/clinic', encounter: 'Encounter/synthetic-closed',
    serviceRequest: 'ServiceRequest/synthetic-emergency-request'}
  const readHealthAdjudications = new Map()
  if (fixtureRoot) {
    const {openHealthPortalPayer} = await import('./helpers/health-portal-payer.mjs')
    for (const [invoiceReference, scenario, adjudicatedOwnerMinor] of [
      [reimbursement, 'reimbursement', 2000],
      [direct, 'coinsurance', 2000],
      [deductible, 'deductible', 10000],
      [outOfPocketMaximum, 'out-of-pocket-maximum', 0],
    ]) {
      const encounterScope = invoiceReference === reimbursement ? clinical : {
        ...clinical, patient: 'Patient/' + scenario, encounter: 'Encounter/' + scenario,
        serviceRequest: 'ServiceRequest/' + scenario,
      }
      const payerJourney = await openHealthPortalPayer(t, {
        fixtureRoot, invoice: binding(invoiceReference), isAvailable: () => payerAvailable,
        clinical: encounterScope, scenario, adjudicatedOwnerMinor,
      })
      assert.equal(payerJourney.claimReceipt.claimReference, 'Claim/received-' + scenario)
      assert.equal(payerJourney.claimReceipt.versionId, '1')
      assert.equal(payerJourney.claimEncounterReference, encounterScope.encounter)
      assert.equal(payerJourney.claimSubmissionCount, 1)
      const allocated = await payerJourney.readSettlement(binding(invoiceReference))
      assert.equal(allocated?.ownerResponsibilityMinor, adjudicatedOwnerMinor)
      assert.equal(allocated?.insurerResponsibilityMinor, 10000 - adjudicatedOwnerMinor)
      readHealthAdjudications.set(invoiceReference, payerJourney.readSettlement)
    }
  }
  const authority = {
    async resolveAuthorizedInvoice(actor, invoiceReference, operation, invoiceVersion) {
      if (invoiceVersion !== undefined) observedVersionRequests.push({invoiceReference, operation, invoiceVersion})
      if (!allocations.has(invoiceReference)) return
      if ((clinicAccess && actor.tenantId === clinic.tenantId) ||
          (ownerAccess && actor.tenantId === owner.tenantId && operation === 'read')) {
        const candidate = {...binding(invoiceReference), ...candidateOverride}
        const readHealthAdjudication = readHealthAdjudications.get(invoiceReference)
        if (readHealthAdjudication) return readHealthAdjudication(candidate)
        if (payerAvailable) return candidate
      }
    },
    async readVerifiedReceipt(invoice, reference) {
      providerReads++
      if (reference === 'withdrawn-mid-read') clinicAccess = false
      if (reference === 'revised-mid-read') activeVersion = 'revised'
      return receipts.get(reference)
    },
  }
  const register = (invoiceReference, receiptReference, payerReference, payeeReference, amountMinor, overrides = {}) =>
    receipts.set(receiptReference, {receiptReference, invoiceReference, invoiceVersion: binding(invoiceReference).invoiceVersion,
      currency: 'USD', adjudicationReference: binding(invoiceReference).adjudicationReference, status: 'settled', payerReference, payeeReference, amountMinor, ...overrides})
  const settlements = (connection, vault, evidence, payment = authority, scope = vaultScope, firestorePrefix = prefix) => vault
    ? gw.createVaultInvoiceSettlements(vault, scope, keys, payment, evidence)
    : gw.createFirestoreInvoiceSettlements(connection, firestorePrefix, keys, payment, evidence)
  const ledger = settlements(db, writer, invoiceEvidence)
  const reopened = settlements(other, reader, invoiceEvidence)

  const {publicKey, privateKey} = generateKeyPairSync('rsa', {modulusLength: 2048})
  const jwks = {keys: [{...publicKey.export({format: 'jwk'}), kid: 'settlement-fixture', alg: 'RS256'}]}
  const issuer = 'https://issuer.example.invalid'
  const audience = 'https://gateway.example.invalid/document-source'
  const recipientAudience = 'https://gateway.example.invalid/document-recipient'
  const epoch = 1800000000
  const assignment = ({tenantId, organizationReference, employeeReference, assignmentReference}) =>
    ({tenantId, organizationReference, employeeReference, assignmentReference})
  const sourceActors = {owner, clinic, recorder: clinic, foreign, unscoped: {...clinic, assignmentReference: 'assignment:read-only',
    capabilities: ['confidential-artifact:read']}}
  const recipient = {...assignment(clinic), roleReference: 'role:billing', installationReference: 'installation:professional'}
  const connection = 'connection:clinic-professional'
  const holderSession = 'session:holder-fixture'
  const staffSession = 'session:professional-fixture'
  const activeSessions = new Set([holderSession, staffSession])
  let withdrawStaffSessionDuringRead = false
  function withdrawStaffSessionIfRequested() {
    if (withdrawStaffSessionDuringRead) {
      withdrawStaffSessionDuringRead = false
      activeSessions.delete(staffSession)
    }
  }
  async function resolveRecipient(reference) {
    if (reference === connection && clinicAccess) return recipient
  }
  const admissionAuthority = {
    now: () => epoch,
    async resolveSourceAssignment(identity) {
      return Object.values(sourceActors).find(actor => actor.tenantId === identity.tenantId
        && actor.employeeReference === identity.employeeReference && actor.assignmentReference === identity.assignmentReference)
    },
    resolveDisclosureRecipient: resolveRecipient,
    async resolvePortalSession(admission) {
      if (admission.kind === 'source') {
        assert.equal(admission.sessionReference, holderSession)
        const {tokenId, ...boundClient} = admission.binding
        assert.ok(tokenId)
        assert.deepEqual(boundClient, {issuer, subject: 'owner', clientId: 'settlement-demo'})
        assert.deepEqual(admission.identity, assignment(owner))
      } else {
        assert.equal(admission.kind, 'recipient')
        assert.equal(admission.sessionReference, staffSession)
        assert.deepEqual(admission.binding, professionalBinding)
        assert.deepEqual(admission.identity, recipient)
        assert.equal(admission.connectionReference, connection)
      }
      return activeSessions.has(admission.sessionReference)
    },
  }
  const admissionWriter = gw.createFirestoreDocumentAccessAdmissions(db, prefix, keys, admissionAuthority)
  const admissionReader = gw.createFirestoreDocumentAccessAdmissions(other, prefix, keys, admissionAuthority)
  let holderBinding
  const tokenBinding = (subject, clientId = 'settlement-demo') => subject === 'owner'
    ? holderBinding : {issuer, subject, clientId, tokenId: clientId + ':' + subject}
  const professionalBinding = tokenBinding('professional', 'veterinary-portal')
  for (const [subject, actor] of Object.entries(sourceActors)) {
    if (subject === 'owner') continue
    const admission = {binding: tokenBinding(subject), identity: assignment(actor), expiresAt: epoch + 60}
    assert.equal(await admissionWriter.admitSource(admission), true)
  }
  const staffAdmission = {binding: professionalBinding, identity: recipient, connectionReference: connection,
    expiresAt: epoch + 60, sessionReference: staffSession}
  assert.equal(await admissionWriter.admitPortalRecipient(staffAdmission), true)
  assert.equal(await admissionWriter.admitRecipient(staffAdmission), false)
  const authentication = {
    source: {issuer, audience, clients: ['settlement-demo'], jwks},
    recipient: {issuer, audience: recipientAudience, clients: ['veterinary-portal'], jwks},
    now: () => epoch,
    resolveSource: admissionReader.resolveSource,
    resolveRecipient: admissionReader.resolveRecipient,
  }
  function signSourceClaims(claims) {
    const parts = [{typ: 'at+jwt', alg: 'RS256', kid: 'settlement-fixture'}, claims]
      .map(value => Buffer.from(JSON.stringify(value)).toString('base64url'))
    const message = parts.join('.')
    return message + '.' + sign('sha256', Buffer.from(message), privateKey).toString('base64url')
  }
  const issueHolder = gw.createDocumentPortalSourceIssuer({
    source: authentication.source, clientId: 'settlement-demo', now: authentication.now,
    resolveSession: async cookie => cookie === 'session=holder' && activeSessions.has(holderSession)
      ? {subject: 'owner', sessionReference: holderSession, identity: assignment(owner), expiresAt: epoch + 60,
        scopes: ['invoice:settlement:read', 'document:read-own', 'document:disclose']} : undefined,
    signAccessToken: async claims => signSourceClaims(claims),
    admitPortalSource: admissionWriter.admitPortalSource,
  })
  assert.equal(await issueHolder('session=foreign'), undefined)
  const issuedHolder = await issueHolder('session=holder')
  assert.ok(issuedHolder?.gatewayAccessToken)
  const resolvedHolder = await gw.createDocumentAccessTokenResolvers(authentication).resolveSourceAuthorization(issuedHolder.gatewayAccessToken)
  holderBinding = resolvedHolder?.binding
  assert.ok(holderBinding)

  function token(subject) {
    if (subject === 'owner') return issuedHolder.gatewayAccessToken
    const professional = subject === 'professional'
    const {clientId, tokenId} = professional ? professionalBinding : tokenBinding(subject)
    const scopes = {
      foreign: 'invoice:settlement:read document:read-own',
      clinic: clinic.capabilities.join(' '),
      recorder: 'invoice:settlement:record',
      unscoped: 'document:read-own',
      professional: 'document:retrieve',
    }
    return signSourceClaims({iss: issuer, aud: professional ? recipientAudience : audience,
      sub: subject, iat: epoch - 5, exp: epoch + 60, client_id: clientId, jti: tokenId,
      scope: scopes[subject] ?? 'invoice:settlement:read'})
  }
  const clinicalIntake = clinicDelivery && await clinicDelivery.createClinicIntake({
    fixtureRoot, firestore: other, prefix, keys, vault: writer, vaultScope, vaultArtifacts, ...clinicInvoice, invoiceReference: reimbursement,
    participant: assignment(clinic), recipient: invoiceScope, beneficiary: owner,
    issuerKey: key, proofAuthority: invoiceProofs, registration: proofs, cryptography, now: epoch,
  })
  if (personalBrowser) {
    const bytes = Buffer.from('%PDF-1.4\nunsigned clinic draft\n%%EOF')
    const artifactId = hash(bytes)
    const mediaType = 'application/pdf'
    originals.set(artifactId, bytes)
    mediaTypes.set(artifactId, mediaType)
    if (vaultArtifacts) {
      await vaultArtifacts.forTenant(invoiceScope.tenantId).put({...invoiceScope, artifactId,
        mediaType, fileName: 'unsigned.pdf', bytes})
    }
    await invoiceIndexRepository.record(invoiceScope, {artifactId, classification: gw.invoiceClassification,
      indexedAt: '2026-12-29T00:00:00.000Z', origin: 'uploaded', mediaType})
  }
  const environment = {
    STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test', HOST_STORAGE_SCOPE: hostScope, ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'local-network', ANTIFRAUD_TEST_NETWORK_ENABLED: 'true',
    ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/run/invoice-settlement-fixture.mjs',
  }
  const source = {
    ...clinicalIntake?.source,
    authentication: {...authentication, ...(clinicalIntake && {invoiceSender: clinicalIntake.invoiceSender})}, invoiceIndexRepository, invoiceProofs: {...invoiceProofs, accountingSupplierIdentity: undefined},
    invoiceSettlements: {prefix, open: evidence => settlements(other, reader, evidence)},
    disclosureRepository: reader ? gw.createVaultDocumentDisclosureRepository(reader, vaultScope, keys)
      : gw.createFirestoreDocumentDisclosureRepository(other, prefix, keys),
    resolveDisclosureRecipient: resolveRecipient,
    ...(vaultArtifacts && {artifactsForTenant(tenantId) {
      const store = vaultArtifacts.forTenant(tenantId)
      return {...store, async get(id, organizationReference) {
        const original = await store.get(id, organizationReference)
        withdrawStaffSessionIfRequested()
        return id === alteredOriginal ? {...original, bytes: Buffer.from('changed PDF')} : original
      }}
    }}),
    artifacts: {
      async get(id, organizationReference) {
        assert.equal(organizationReference, owner.organizationReference)
        const mediaType = mediaTypes.get(id)
        assert.ok(mediaType)
        withdrawStaffSessionIfRequested()
        if (vaultArtifacts && id !== alteredOriginal) return vaultArtifacts.forTenant(invoiceScope.tenantId).get(id, organizationReference)
        return {bytes: id === alteredOriginal ? Buffer.from('changed PDF') : originals.get(id), mediaType,
          fileName: mediaType === 'application/pdf' ? 'clinic.pdf' : 'clinic.xml'}
      },
      async put() {assert.fail('No uploads.')}},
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
  const request = (path, subject, method = 'GET', body) => fetch('http://127.0.0.1:' + server.address().port + path, {
    method, headers: {authorization: 'Bearer ' + token(subject), 'content-type': 'application/json'},
    ...(body && {body: JSON.stringify(body)}),
  })
  const send = (invoice, subject, body, version) => request('/v1/document-index/invoice-settlements/' + invoice
    + (version === undefined ? '' : '?' + new URLSearchParams({version})),
    subject, body ? 'POST' : 'GET', body)
  async function readSettlement(invoice) {
    const response = await send(invoice, 'owner')
    const body = await response.json()
    assert.equal(response.status, 200, `${invoice}: ${JSON.stringify(body)}`)
    return body
  }
  function assertAllocation(result, [total, ownerShare, insurerShare, ownerDue, insurerDue, reimbursementDue]) {
    assert.equal(result.invoiceTotalMinor, total)
    assert.equal(result.ownerResponsibilityMinor, ownerShare)
    assert.equal(result.insurerResponsibilityMinor, insurerShare)
    assert.equal(result.ownerPayableToClinicMinor, ownerDue)
    assert.equal(result.insurerPayableToClinicMinor, insurerDue)
    assert.equal(result.ownerReimbursementBalanceMinor, reimbursementDue)
  }
  if (clinicalIntake) {
    const {pdfArtifactId, invoiceVersion: manifestVersion} = invoices.get(reimbursement)
    const path = '/v1/document-index/invoices/' + pdfArtifactId
    const assertNotFiled = async () => {
      assert.equal((await request(path + '/file', 'owner')).status, 404)
      assert.equal(await proofs.get(invoiceScope, pdfArtifactId), undefined)
    }
    await assertNotFiled()
    const enroll = await createHealthInvoiceCustody(cryptography)
    const holder = await enroll(tokenBinding('owner'))
    const issuerCustody = await enroll(tokenBinding('clinic'))
    let recipientReadback = true
    let issuerReadback = true
    const readback = await gw.createConfiguredAntifraudServer(environment, {async openDocuments() {
      return {...source, invoiceCommunications: {jobs: new gw.FirestoreInvoiceCommunicationJobs(other, prefix), prefix, invoiceIssuance: true,
        async resolveEnrollment(binding, actor) {
          if (binding.subject === 'clinic' && issuerReadback) {
            assert.deepEqual(binding, tokenBinding('clinic'))
            assert.equal(actor.assignmentReference, clinic.assignmentReference)
            return issuerCustody.enrollment
          }
          if (binding.subject !== 'owner' || !recipientReadback) return
          assert.deepEqual(binding, tokenBinding('owner'))
          assert.equal(actor.assignmentReference, owner.assignmentReference)
          return holder.enrollment
        },
      }}
    }})
    t.after(() => readback.close())
    await clinicDelivery.deliverClinicInvoice(t, {
      fixtureRoot, gatewayHandler: readback.server.listeners('request')[0],
      recipientToken: token('owner'), recipientTransport: holder.transport,
      setRecipientReadback: enabled => {recipientReadback = enabled},
      issuerTransport: issuerCustody.transport, setIssuerReadback: enabled => {issuerReadback = enabled},
      senderReference: clinicalIntake.senderReference, recipientReference: clinicalIntake.recipientReference,
      deliveryToken: clinicalIntake.deliveryToken, deliveryTransport: clinicalIntake.deliveryTransport,
      setDeliveryAccess: clinicalIntake.setDeliveryAccess, signingToken: token('clinic'), privateKey: signer.privateKey,
      invoiceReference: reimbursement, manifestVersion, documents: clinicInvoice.documents,
      issuerReference: clinic.organizationReference, assertNotFiled, clinical,
    })
    if (reader) assert.equal((await reader.listContainersInSection(prefix + 'documents', 'addressed_invoice_receipts')).length, 2)
    else assert.equal((await db.collection(prefix + 'addressed_invoice_receipts').get()).size, 2)
    assert.equal((await request(path + '/file', 'foreign')).status, 404)
    const reopenedProofs = reader ? gw.createVaultInvoiceProofRepository(reader, vaultScope, keys)
      : gw.createFirestoreInvoiceProofRepository(other, prefix, keys)
    for (const {contentId, bytes} of clinicInvoice.documents) {
      const indexed = await request('/v1/document-index/invoices/' + contentId + '/file', 'owner')
      assert.equal(indexed.status, 200)
      assert.deepEqual(Buffer.from(await indexed.arrayBuffer()), bytes)
      assert.equal(hash((await reopenedProofs.get(invoiceScope, contentId)).manifestBytes), manifestVersion)
    }
  }

  for (const [invoice, ownerShare] of allocations) {
    const {pdfArtifactId} = invoices.get(invoice)
    const proofResponse = await request('/v1/document-index/invoices/' + pdfArtifactId + '/verification?originals=1', 'owner')
    assert.equal(proofResponse.status, 200, invoice)
    const verifiedInvoice = await proofResponse.json()
    assert.equal(verifiedInvoice.status, 'verified', invoice)
    assert.equal(verifiedInvoice.invoiceReference, invoice)
    const insurerShare = 10000 - ownerShare
    const ownerUpfront = invoice === reimbursement ? 10000 : ownerShare
    const insurerDue = invoice === reimbursement ? 0 : insurerShare
    assertAllocation(await readSettlement(invoice), [
      10000, ownerShare, insurerShare, ownerUpfront, insurerDue, insurerShare - insurerDue,
    ])
  }
  payerAvailable = false
  for (const invoice of allocations.keys()) assert.equal((await send(invoice, 'owner')).status, 404, invoice)
  const availablePdf = invoices.get(outOfPocketMaximum).pdfArtifactId
  const availableOriginal = await request('/v1/document-index/invoices/' + availablePdf + '/file', 'owner')
  assert.equal(availableOriginal.status, 200)
  assert.deepEqual(Buffer.from(await availableOriginal.arrayBuffer()), originals.get(availablePdf))
  payerAvailable = true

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
  const selectedVersion = invoices.get(direct).invoiceVersion
  const earlierVersion = hash('earlier signed invoice version')
  const receiptReadsBeforeVersionDenial = providerReads
  assert.equal((await send(direct, 'owner', undefined, earlierVersion)).status, 404)
  assert.equal((await send(direct, 'clinic', {receiptReference: 'direct-owner'}, earlierVersion)).status, 404)
  assert.equal((await send(direct, 'clinic', {receiptReference: 'direct-owner'}, 'invalid')).status, 400)
  assert.equal((await request('/v1/document-index/invoice-settlements/' + direct + '?version=one&version=two', 'owner')).status, 400)
  assert.equal(providerReads, receiptReadsBeforeVersionDenial)
  const selectedSettlement = await send(direct, 'owner', undefined, selectedVersion)
  assert.equal(selectedSettlement.status, 200)
  assert.deepEqual((await selectedSettlement.json()).receipts, [])
  assert.deepEqual(observedVersionRequests.slice(0, 3), [
    {invoiceReference: direct, operation: 'read', invoiceVersion: earlierVersion},
    {invoiceReference: direct, operation: 'record', invoiceVersion: earlierVersion},
    {invoiceReference: direct, operation: 'read', invoiceVersion: selectedVersion},
  ])
  register(direct, 'revised-mid-read', owner.organizationReference, clinic.organizationReference, 100)
  assert.equal((await send(direct, 'clinic', {receiptReference: 'revised-mid-read'}, selectedVersion)).status, 404)
  activeVersion = 'current'
  assert.deepEqual((await readSettlement(direct)).receipts, [])
  assert.equal(await reopened.read(foreign, direct), undefined)
  const {pdfArtifactId, invoiceVersion} = invoices.get(direct)
  const invoicePath = '/v1/document-index/invoices/' + pdfArtifactId
  const holderProof = await request(invoicePath + '/verification?originals=1', 'owner')
  assert.equal(holderProof.status, 200)
  const verified = await holderProof.json()
  assert.equal(verified.manifestVersion, invoiceVersion)
  assert.equal(verified.invoiceOriginals.pdfArtifactId, pdfArtifactId)
  assert.equal((await request(invoicePath + '/file', 'foreign')).status, 404)
  const granted = await request(invoicePath + '/disclosures', 'owner', 'POST', {
    recipientReference: connection, expiresAt: Date.now() + (browserAcceptance ? 360_000 : 60_000),
  })
  assert.equal(granted.status, 201)
  const grant = await granted.json()
  const grantPath = '/v1/document-disclosures/' + grant.id
  const staffProof = await request(grantPath + '/verification?representation=1', 'professional')
  assert.equal(staffProof.status, 200)
  assert.deepEqual(await staffProof.json(), {status: 'verified', artifactId: pdfArtifactId, manifestVersion: invoiceVersion,
    representation: 'invoice-pdf'})
  for (const [path, subject] of [[invoicePath, 'owner'], [grantPath, 'professional']]) {
    const downloaded = await request(path + '/file', subject)
    assert.equal(downloaded.status, 200)
    assert.equal(downloaded.headers.get('cache-control'), 'no-store')
    assert.deepEqual(Buffer.from(await downloaded.arrayBuffer()), originals.get(pdfArtifactId))
  }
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
  for (const override of [
    {currency: 'CAD'},
    {invoiceTotalMinor: 11000, insurerResponsibilityMinor: 9000},
  ]) {
    candidateOverride = override
    assert.equal((await send(direct, 'clinic')).status, 404)
    assert.equal((await send(direct, 'clinic', {receiptReference: 'direct-owner'})).status, 404)
    assert.equal(providerReads, readsBeforeDenied)
    const originalId = invoices.get(direct).pdfArtifactId
    const original = await request('/v1/document-index/invoices/' + originalId + '/file', 'owner')
    assert.equal(original.status, 200)
    assert.deepEqual(Buffer.from(await original.arrayBuffer()), originals.get(originalId))
  }
  candidateOverride = {}
  const pdfId = invoices.get(direct).pdfArtifactId
  alteredOriginal = pdfId
  assert.equal((await send(direct, 'owner')).status, 404)
  alteredOriginal = undefined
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
  assertAllocation(directResult, [10000, 2000, 8000, 0, 0, 0])
  assert.equal(directResult.invoiceBalanceMinor, 0)
  assert.equal(directResult.ownerReimbursementBalanceMinor, 0)
  assert.deepEqual(directResult.receipts.map(row => row.receiptReference).sort(), ['direct-insurer', 'direct-owner'])
  const originalReceipt = receipts.get('direct-owner')
  register(deductible, 'direct-owner', owner.organizationReference, clinic.organizationReference, 2000)
  assert.equal((await send(deductible, 'clinic', {receiptReference: 'direct-owner'})).status, 409)
  if (writer) {
    const section = 'invoice_settlement_receipt_bindings'
    const name = prefix + 'documents'
    for (const row of await writer.listContainersInSection(name, section)) await writer.delete(name, row.id, section)
  } else await db.recursiveDelete(db.collection(prefix + 'invoice_settlement_receipt_bindings'))
  assert.equal((await send(deductible, 'clinic', {receiptReference: 'direct-owner'})).status, 409)
  assert.deepEqual((await readSettlement(deductible)).receipts, [])
  receipts.set('direct-owner', originalReceipt)

  const racePrefix = prefix + 'replay_race_'
  const raceAuthority = {...authority, async readVerifiedReceipt(invoice, receiptReference) {
    return {...invoice, receiptReference, payerReference: owner.organizationReference,
      payeeReference: clinic.organizationReference, amountMinor: 2000, status: 'settled'}
  }}
  const raceA = settlements(db, writer, invoiceEvidence, raceAuthority, vaultScope + '-race', racePrefix)
  const raceB = settlements(other, reader, invoiceEvidence, raceAuthority, vaultScope + '-race', racePrefix)
  const raced = await Promise.allSettled([
    raceA.record(clinic, direct, 'provider-receipt-race'),
    raceB.record(clinic, deductible, 'provider-receipt-race'),
  ])
  assert.equal(raced.filter(result => result.status === 'fulfilled').length, 1)
  const rejected = raced.find(result => result.status === 'rejected')
  assert.ok(rejected?.reason instanceof gw.InvoiceSettlementConflictError)
  const balances = await Promise.all([raceA.read(owner, direct), raceB.read(owner, deductible)])
  assert.equal(balances.flatMap(result => result.receipts).length, 1)
  if (!writer) await Promise.all(['invoice_settlements', 'invoice_settlement_receipt_bindings']
    .map(name => db.recursiveDelete(db.collection(racePrefix + name))))
  assert.deepEqual(await ledger.record(clinic, direct, 'direct-insurer'), directResult)
  register(direct, 'direct-insurer', insurer, clinic.organizationReference, 7999)
  await assert.rejects(() => ledger.record(clinic, direct, 'direct-insurer'), /changed/i)

  register(reimbursement, 'owner-paid', owner.organizationReference, clinic.organizationReference, 10000)
  register(reimbursement, 'insurer-reimbursed', insurer, owner.organizationReference, 8000)
  register(reimbursement, 'wrong-payee', insurer, clinic.organizationReference, 8000)
  assert.equal(await ledger.record(clinic, reimbursement, 'wrong-payee'), undefined)
  await assert.rejects(() => ledger.record(clinic, reimbursement, 'insurer-reimbursed'), /owner.*payment/i)
  let final
  await t.test('records and reads the exact settlement through registered encrypted Communications', async child => {
    const enroll = await createHealthInvoiceCustody(cryptography)
    const subjects = ['owner', 'clinic', 'recorder', 'foreign', 'unscoped']
    const credentials = new Map(await Promise.all(subjects.map(async subject => [subject, await enroll(tokenBinding(subject))])))
    const registered = await gw.createConfiguredAntifraudServer(environment, {async openDocuments() {
      return {...source, invoiceCommunications: {jobs: new gw.FirestoreInvoiceCommunicationJobs(other, prefix), prefix, settlements: true, receiptRecording: true,
        async resolveEnrollment(binding) {
          return credentials.get(binding.subject)?.enrollment
        },
      }}
    }})
    const {server: settlementServer} = registered
    settlementServer.listen(0, '127.0.0.1')
    child.after(() => {settlementServer.closeAllConnections(); return registered.close()})
    await once(settlementServer, 'listening')
    const origin = 'http://127.0.0.1:' + settlementServer.address().port
    const path = '/v1/didcomm/communications'
    const invoiceVersion = invoices.get(reimbursement).invoiceVersion
    const legacy = await fetch(origin + '/v1/document-index/invoice-settlements/' + reimbursement,
      {headers: {authorization: 'Bearer ' + token('owner')}})
    assert.equal(legacy.status, 404)
    const headers = subject => ({authorization: 'Bearer ' + token(subject), 'content-type': 'application/json'})
    const exchange = (url, subject, request) => fetch(origin + url, {
      method: 'POST', headers: headers(subject), body: JSON.stringify({request}),
    })
    async function prepare(subject, version = invoiceVersion, receiptReference) {
      const request = receiptReference
        ? {method: 'POST', operation: 'record-invoice-settlement-receipt'} : {method: 'GET', operation: 'read-invoice-settlement'}
      const {transport} = credentials.get(subject)
      const id = randomUUID()
      const envelope = await transport.seal({id, thid: id, body: {
        data: [{id: 'balance', type: 'Communication', relationships: {
          operationDocument: {data: {type: 'Attachment', id: 'work'}},
        }}],
      }, attachments: [{id: 'work', media_type: 'application/vnd.api+json', data: {json: {data: [{
        type: 'Invoice', id: reimbursement,
        meta: {request, manifestVersion: version, ...(receiptReference && {receiptReference})},
      }]}}}]})
      return {id, subject, transport, envelope}
    }
    const legacyRecord = await fetch(origin + '/v1/document-index/invoice-settlements/' + reimbursement, {
      method: 'POST', headers: headers('recorder'), body: JSON.stringify({receiptReference: 'insurer-reimbursed'}),
    })
    assert.equal(legacyRecord.status, 404)
    register(reimbursement, 'direct-owner', owner.organizationReference, clinic.organizationReference, 2000)
    const replayedReceipt = await prepare('recorder', invoiceVersion, 'direct-owner')
    assert.equal((await exchange(path, replayedReceipt.subject, replayedReceipt.envelope)).status, 409)
    assert.equal((await exchange(path + '/_result', replayedReceipt.subject, replayedReceipt.envelope)).status, 404)
    assert.deepEqual((await reopened.read(owner, reimbursement)).receipts, [])
    receipts.set('direct-owner', originalReceipt)
    let ownerPaid
    if (receiptWorker) {
      const {verifyHealthSettlementReceiptWorker} = await import('./helpers/health-settlement-receipt-worker.mjs')
      ownerPaid = await verifyHealthSettlementReceiptWorker(child, {
        fixtureRoot, gatewayHandler: settlementServer.listeners('request')[0],
        selection: {invoiceReference: reimbursement, invoiceVersion}, receiptReference: 'owner-paid',
        credential: token('recorder'), transport: credentials.get('recorder').transport, readSettlement,
      })
    } else {
      ownerPaid = await ledger.record(clinic, reimbursement, 'owner-paid')
    }
    assertAllocation(ownerPaid, [10000, 2000, 8000, 0, 0, 8000])
    assert.equal(ownerPaid.invoiceBalanceMinor, 0)
    assert.equal(ownerPaid.ownerReimbursementBalanceMinor, 8000)
    const forbidden = await prepare('owner', invoiceVersion, 'insurer-reimbursed')
    const wrongVersion = await prepare('recorder', hash('other version'), 'insurer-reimbursed')
    const record = await prepare('recorder', invoiceVersion, 'insurer-reimbursed')
    const readsBeforeReimbursement = providerReads
    assert.equal((await exchange(path, forbidden.subject, forbidden.envelope)).status, 404)
    assert.equal((await exchange(path, wrongVersion.subject, wrongVersion.envelope)).status, 404)
    assert.equal((await exchange(path + '/_result', record.subject, record.envelope)).status, 404)
    assert.equal(providerReads, readsBeforeReimbursement)
    assert.deepEqual(await reopened.read(owner, reimbursement), ownerPaid)
    const submissions = await Promise.all([
      exchange(path, record.subject, record.envelope), exchange(path, record.subject, record.envelope),
    ])
    assert.deepEqual(submissions.map(result => result.status), [202, 202])
    assert.equal(providerReads, readsBeforeReimbursement + 1)

    final = await reopened.read(owner, reimbursement)
    assertAllocation(final, [10000, 2000, 8000, 0, 0, 0])
    assert.equal(final.invoiceBalanceMinor, 0)
    assert.equal(final.ownerReimbursementBalanceMinor, 0)
    assert.deepEqual(final.receipts.map(receipt => receipt.receiptReference), ['owner-paid', 'insurer-reimbursed'])
    const {receipts: _receiptRows, adjudicationReference: _payerDecision, ...recordedBalance} = final
    for (let attempt = 0; attempt < 2; attempt++) {
      const result = await exchange(path + '/_result', record.subject, record.envelope)
      assert.equal(result.status, 200)
      assert.deepEqual(await record.transport.openVerifiedReply((await result.json()).response),
        {inReplyTo: record.id, threadId: record.id, results: [
          {communicationId: 'balance', settlement: recordedBalance, receiptRecorded: true},
        ]})
    }
    register(reimbursement, 'insurer-reimbursed', insurer, owner.organizationReference, 7999)
    assert.equal((await exchange(path + '/_result', record.subject, record.envelope)).status, 404)
    assert.deepEqual(await reopened.read(owner, reimbursement), final)
    register(reimbursement, 'insurer-reimbursed', insurer, owner.organizationReference, 8000)
    credentials.delete('recorder')
    assert.equal((await exchange(path + '/_result', record.subject, record.envelope)).status, 404)
    const prepareOwner = await prepare('owner')
    for (const prepared of [prepareOwner, await prepare('clinic')]) {
      const {id, subject, transport, envelope} = prepared
      assert.equal((await exchange(path, subject, envelope)).status, 202, subject)
      assert.equal((await exchange(path, subject, envelope)).status, 202, 'Exact retry must retain the same job.')
      const result = await exchange(path + '/_result', subject, envelope)
      assert.equal(result.status, 200, subject)
      const {inReplyTo, threadId, results} = await transport.openVerifiedReply((await result.json()).response)
      assert.deepEqual({inReplyTo, threadId}, {inReplyTo: id, threadId: id})
      const {receipts, adjudicationReference, ...publicBalance} = final
      assert.deepEqual(results, [{communicationId: 'balance', settlement: publicBalance}])
    }
    for (const prepared of [await prepare('foreign'), await prepare('unscoped'), await prepare('owner', hash('other version'))]) {
      assert.equal((await exchange(path, prepared.subject, prepared.envelope)).status, 404, prepared.subject)
    }
    try {
      payerAvailable = false
      assert.equal((await exchange(path + '/_result', 'owner', prepareOwner.envelope)).status, 404)
    } finally {
      payerAvailable = true
    }
    assert.equal((await exchange(path + '/_result', 'owner', prepareOwner.envelope)).status, 200)
    credentials.delete('owner')
    assert.equal((await exchange(path + '/_result', 'owner', prepareOwner.envelope)).status, 404)
  })
  assert.ok(final, 'The encrypted receipt recording must commit before portal checks.')
  if (fixtureRoot) await t.test('both health portals recover the reimbursed invoice through the real Gateway', async child => {
    const {verifyHealthPortalInvoice} = await import('./helpers/health-portal-invoice.mjs')
    const {pdfArtifactId, invoiceVersion: manifestVersion} = invoices.get(reimbursement)
    const path = '/v1/document-index/invoices/' + pdfArtifactId + '/disclosures'
    const enroll = await createHealthInvoiceCustody(cryptography)
    const [holder, staff] = await Promise.all([enroll(tokenBinding('owner')), enroll(professionalBinding)])
    const billing = registeredSettlement ? await enroll(tokenBinding('clinic')) : undefined
    const registered = await gw.createConfiguredAntifraudServer(environment, {async openDocuments() {
      return {...source, invoiceCommunications: {jobs: new gw.FirestoreInvoiceCommunicationJobs(other, prefix), prefix,
        invoiceGrants: true, indexReads: true, ...(billing && {settlements: true}),
        async resolveEnrollment(binding, actor) {
          if (binding.subject === 'clinic' && billing) {
            assert.deepEqual(binding, tokenBinding('clinic'))
            assert.equal(actor.assignmentReference, clinic.assignmentReference)
            return billing.enrollment
          }
          if (binding.subject !== 'owner') return
          assert.deepEqual(binding, tokenBinding('owner'))
          assert.equal(actor.assignmentReference, owner.assignmentReference)
          return holder.enrollment
        },
        async resolveDisclosureEnrollment(binding, assignedRecipient) {
          assert.deepEqual(binding, professionalBinding)
          assert.deepEqual(assignedRecipient, recipient)
          return staff.enrollment
        },
      }}
    }})
    const registeredServer = registered.server
    registeredServer.listen(0, '127.0.0.1')
    child.after(() => {registeredServer.closeAllConnections(); return registered.close()})
    await once(registeredServer, 'listening')
    const gatewayEndpoint = 'http://127.0.0.1:' + registeredServer.address().port
    const directVerification = await fetch(gatewayEndpoint + '/v1/document-index/invoices/' + pdfArtifactId
      + '/verification?originals=1', {headers: {authorization: 'Bearer ' + token('owner')}})
    assert.equal(directVerification.status, 404, 'The registered holder must verify by encrypted Communication.')
    const directGrantManagement = await fetch(gatewayEndpoint + path, {
      headers: {authorization: 'Bearer ' + token('owner')},
    })
    assert.equal(directGrantManagement.status, 404, 'The registered holder manages grants by encrypted Communication.')
    const requests = []
    registeredServer.on('request', ({method, url}) => {requests.push([method, url])})
    const load = createRequire(join(fixtureRoot, 'package.json'))
    const {AntifraudGatewayClient} = load('antifraud-sdk-node-ts')
    const holderClient = new AntifraudGatewayClient({baseUrl: gatewayEndpoint, allowLocalTestEndpoint: true,
      bearerCredential: async () => token('owner'), invoiceCommunication: holder.transport})
    const {id: grantId} = await holderClient.manageRegisteredInvoiceGrant({
      action: 'share', artifactId: pdfArtifactId,
      recipientReference: connection, expiresAt: Date.now() + (professionalBrowser ? 180_000 : 60_000),
    })
    const authorizeListing = () => holderClient.manageRegisteredInvoiceGrant({action: 'list', artifactId: pdfArtifactId})
    const withdraw = () => holderClient.manageRegisteredInvoiceGrant({action: 'revoke', artifactId: pdfArtifactId, disclosureId: grantId})
    try {
      assert.ok((await authorizeListing()).entries.some(({id}) => id === grantId))
      const directWithdrawal = await fetch(gatewayEndpoint + path + '/' + grantId, {
        method: 'DELETE', headers: {authorization: 'Bearer ' + token('owner')},
      })
      assert.equal(directWithdrawal.status, 404)
      assert.deepEqual(requests.pop(), ['DELETE', path + '/' + grantId])
      await verifyHealthPortalInvoice(child, {
        fixtureRoot, gatewayEndpoint, invoiceReference: reimbursement,
        transports: {indexed: holder.transport, disclosed: staff.transport},
        ...(billing && {settlementTransports: {indexed: holder.transport, disclosed: billing.transport}}),
        ...(browserAcceptance && {browserGatewayHandler: registeredServer.listeners('request')[0], personalBrowser, professionalBrowser}),
        pdfArtifactId, manifestVersion, differentVersion: hash('another signed version'), grantId,
        issuerReference: clinic.organizationReference, pdf: originals.get(pdfArtifactId), clinical,
        holderToken: token('owner'), disclosedToken: token('professional'), billingToken: token('clinic'),
        setPayerAvailable(value) {payerAvailable = value},
        async withdrawDisclosure() {
          await withdraw()
          assert.ok(!(await authorizeListing()).entries.some(({id}) => id === grantId))
        },
      })
      const representationRequests = billing ? requests
        : requests.filter(([, url]) => !url.startsWith('/v1/document-index/invoice-settlements/'))
      const paths = new Set(representationRequests.map(([method, url]) => method + ' ' + url))
      assert.deepEqual(paths, new Set(['POST /v1/didcomm/communications', 'POST /v1/didcomm/communications/_result']))
      assert.ok(representationRequests.length >= 12)
    } finally {
      if ((await authorizeListing()).entries.some(({id}) => id === grantId)) await withdraw()
    }
  })
  for (const [invoice, payer, otherPayer] of [
    [deductible, owner.organizationReference, insurer],
    [outOfPocketMaximum, insurer, owner.organizationReference],
  ]) {
    const legitimate = invoice + ':settled'
    const incorrect = invoice + ':incorrect-payer'
    register(invoice, legitimate, payer, clinic.organizationReference, 10000)
    register(invoice, incorrect, otherPayer, clinic.organizationReference, 1)
    assert.equal((await send(invoice, 'clinic', {receiptReference: incorrect})).status, 409)
    assert.equal((await send(invoice, 'clinic', {receiptReference: legitimate})).status, 200)
    const result = await readSettlement(invoice)
    const share = allocations.get(invoice)
    assertAllocation(result, [10000, share, 10000 - share, 0, 0, 0])
    assert.deepEqual(result.receipts.map(receipt => receipt.receiptReference), [legitimate])
  }

  withdrawStaffSessionDuringRead = true
  const withheld = await request(grantPath + '/file', 'professional')
  assert.equal(withheld.status, 404)
  assert.doesNotMatch(await withheld.text(), /%PDF/u)
  assert.equal((await request(grantPath + '/file', 'professional')).status, 401)
  assert.equal((await request(invoicePath + '/file', 'owner')).status, 200)
  assert.equal(await admissionWriter.admitPortalRecipient(staffAdmission), false)
  activeSessions.add(staffSession)
  assert.equal((await request(grantPath + '/file', 'professional')).status, 200)
  assert.equal((await request(invoicePath + '/disclosures/' + grant.id, 'owner', 'DELETE')).status, 204)
  assert.equal((await request(grantPath + '/file', 'professional')).status, 404)
  assert.equal((await request(invoicePath + '/file', 'owner')).status, 200)
  activeSessions.delete(holderSession)
  assert.equal(await issueHolder('session=holder'), undefined)
  assert.equal((await request(invoicePath + '/file', 'owner')).status, 401)
  assert.equal((await send(direct, 'owner')).status, 401)
  activeSessions.add(holderSession)
  assert.equal((await send(direct, 'owner')).status, 200)
  await admissionWriter.revoke('source', tokenBinding('owner'))
  assert.equal((await send(direct, 'owner')).status, 401)
  ownerAccess = false
  assert.equal(await reopened.read(owner, direct), undefined)
  activeVersion = 'revised'
  assert.equal(await reopened.read(clinic, reimbursement), undefined)
  assert.equal((await send(reimbursement, 'clinic')).status, 404)
  activeVersion = 'current'
  assert.deepEqual(await reopened.read(clinic, reimbursement), final)
  activeVersion = 'revised'
  assert.equal(await ledger.record(clinic, reimbursement, 'owner-paid'), undefined)
  async function settlementRows(section) {
    const directRows = await db.collection(prefix + section).get()
    if (!reader) return directRows.docs.map(row => row.data())
    assert.equal(directRows.empty, true)
    return (await reader.listContainersInSection(prefix + 'documents', section)).map(row => row.content)
  }
  const rows = await settlementRows('invoice_settlements')
  assert.equal(rows.length, 4)
  for (const row of rows) assertProtectedSettlementEnvelope(row)
  const receiptBindingRows = await settlementRows('invoice_settlement_receipt_bindings')
  assert.equal(receiptBindingRows.length, 7, 'Six settled transfers and one compatibility marker are protected.')
  for (const row of receiptBindingRows) assertProtectedSettlementEnvelope(row)
  const admitted = await db.collection(prefix + 'document_token_admissions').get()
  assert.doesNotMatch(JSON.stringify(admitted.docs.map(row => row.data())), /session:holder-fixture|session:professional-fixture/u)
})
