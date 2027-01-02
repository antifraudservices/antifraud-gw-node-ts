// Flow contract: tenant-scoped invoice metadata remains encrypted and discoverable after reopening the Firestore index. Concurrent registration is idempotent, a same-named organization in another tenant stays isolated, and pagination neither loses nor repeats references. Personal and Professional preserve independent protected records even with the same tenant, organization and original. The hosted source assigns the same governed profile to metadata, originals, quotas and token admissions and preserves them across independent clients. The named runtime binds a protected approval to the exact clinic assignment and recipient. The clinic reviews canonical invoice bytes and registers its detached proof through encrypted POST. Withdrawal blocks any further issuance while the issued proof stays verifiable. Readiness queries the selected Firestore profile even before any invoice exists. An enrolled accounting workload reads the exact originals through encrypted grants. Another installation is denied, and revoking one grant stops access to its original while the other remains available. Exact originals verify after reopening, fail under another profile, and are withheld when the enrolled key is withdrawn. The named settlement runtime records a provider-verified patient payment and reimbursement over registered encrypted POST, reopens the resulting balance with a new PostgreSQL Vault client, and never exposes it through a direct Gateway route.
// The signed section client lists an approved catalog, files an original and an approved link over encrypted POST, then verifies exact bytes after restart. Revocation disables the appropriate access and the other profile cannot see the catalog.
// Load the private authority through the Gateway module entry point on every restart and use the shared SOS Vault opener with a fresh pool.
// The Professional licence authority requires the protected recipient enrollment in its own named database and denies an in-flight destination withdrawal.
// The named runtime opens the selected SOS Vault repository for each profile and retains the named Firestore client for admissions. Originals, protected invoice metadata, issuance approvals and signature evidence use that Vault on every restart. Document grants and revocations are recoverable through the same Vault. The encrypted Communication queue admits concurrent work in the same Vault, fences expired leases and clears upload parts after committing a reply. The superseded direct collections stay empty.
// A named runtime writes offline export publications and encrypted parts through its Vault, recovers exact bytes from another client and physically purges expired rows in that scope.
// The contract signer reviews the exact original through the SDK. The ordered second signer must wait for the first signature. Independent signatures can arrive in either order. Reopen the configured Gateway between submissions, verify exact proof readback, and deny the same credential on the other profile and after assignment withdrawal.
// In the registered agreement profile, review and signature submission use only the two encrypted POST endpoints. The former direct signing routes are closed.
// With the packed SDK candidate, exercise the same registered review and proof through the shared production BFF handler and a current session signer.
// The enrolled filing owner publishes invitations over encrypted POST. Only addressed active signers list the invitations. A result lookup cannot publish an invitation after publisher approval is withdrawn or the saved invitation is missing.
// A completed signer retrieves the exact verified package and printable two-QR annex over encrypted POST. A withdrawn export grant denies a previously prepared chunk.
// The supplier addresses a service acceptance and the receiver signs the approved original. Reopen the Gateway between issue and signature, then verify the exact linked acceptance through the invoice authority from another scoped Vault connection. Another profile and a withdrawn receiver cannot complete the flow.
// When fulfillment is registered, supplier and receiver use their distinct encrypted custody. The direct request, review and proof endpoints are closed.
// 1. Issue a verified seed invoice. 2. Enroll the buyer to authorize future PDF and UBL access for the exact accounting connection.
// 3. Submit and replay a registered authorization. Read the same protected rule after restart and deny the other hosted profile.
// 4. Withdraw the issuer trust and confirm rule withdrawal and committed readback. All Gateway grant operations use encrypted POST.
// The signed UBL fixes the payable total and currency used by the settlement journey.
import assert from 'node:assert/strict'
import {once} from 'node:events'
import {createHash, generateKeyPairSync, randomBytes, randomUUID, sign} from 'node:crypto'
import {mkdtemp, rm, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {isAbsolute, join} from 'node:path'
import {pathToFileURL} from 'node:url'
import {clinicalInvoiceOriginals} from './helpers/health-clinic-invoice-delivery.mjs'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {AntifraudGatewayClient, NodeManagedWallet} from 'antifraud-sdk-node-ts'
import {CryptographyService} from 'antifraud-data-utils-ts/cryptography'
import {buildDidCommInlineBinaryAttachment, buildDocumentCountersignaturePayload, buildSha3_384EvidenceContentIdFromDigest,
  decodeAgreementManifest, decodeOfflineAgreementPackage, encodeAgreementManifest, encodeInvoiceDocumentManifest,
  encodeFulfillmentAcceptance, encodeOfflineAgreementPackage, encodeOfflineAgreementSignerStatus, verifyFulfillmentAcceptance,
  verifyOfflineAgreementProof} from 'antifraud-data-utils-ts'
import {checkInvoiceFulfillment} from '../dist/invoice-fulfillment-verification.js'
import * as gateway from '../dist/index.js'
import {createHealthInvoiceCustody} from './helpers/registered-health-invoice-custody.mjs'
import {verifyFulfillmentPortal} from './helpers/fulfillment-portal-browser.mjs'
import {verifyAgreementPortal} from './helpers/agreement-portal-browser.mjs'
import {withRegisteredDocumentPortal} from './helpers/registered-document-portal-browser.mjs'
const {createFirestoreInvoiceDocumentIndexRepository, invoiceClassification, resolveGatewayPersistenceProfile} = gateway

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


test('the two local Test Network-shaped profiles retain separate exact invoice records across clients', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const firestoreFixture = process.env.ANTIFRAUD_TEST_SOS_FIRESTORE_VAULT_MODULE
  const postgresFixture = process.env.ANTIFRAUD_TEST_SOS_POSTGRES_MODULE
  assert.ok(!(firestoreFixture && postgresFixture), 'Select one Vault adapter per run.')
  const fixturePath = firestoreFixture ?? postgresFixture ?? ''
  assert.ok(isAbsolute(fixturePath))
  const {openVault} = await import(pathToFileURL(fixturePath).href)
  const schema = 'invoice_runtime_' + randomUUID().replaceAll('-', '')
  const openConfiguredVault = firestoreFixture
    ? persistence => openVault(persistence.documentFirestore, persistence.vaultScope)
    : openPostgresFixture()
  function openPostgresFixture() {
    const databaseUrl = new URL(process.env.ANTIFRAUD_TEST_POSTGRES_URL ?? '')
    assert.equal(databaseUrl.protocol, 'postgresql:')
    assert.equal(databaseUrl.hostname, '127.0.0.1')
    return persistence => openVault(databaseUrl.href, persistence.vaultScope, schema)
  }
  const projectId = 'gudi-isolation-' + randomUUID().slice(0, 8)
  const databaseIds = {personal:'personal-documents-test', professional:'professional-documents-test'}
  const connect = profile => gateway.openFirestoreDocumentStorage({projectId,databaseId:databaseIds[profile]})
  const writer = connect('personal')
  const reader = connect('personal')
  const professionalClient = connect('professional')
  const professionalAuthorityClient = connect('professional')
  t.after(() => Promise.all([writer, reader, professionalClient, professionalAuthorityClient].map(storage => storage.client.terminate())))
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const scope = {tenantId: 'synthetic-tenant', organizationReference: 'synthetic-org'}
  const licenceDestination = 'did:web:synthetic.example:buyer-index'
  const actor = {...scope, employeeReference: 'employee:synthetic', assignmentReference: 'assignment:synthetic',
    active: true, groupReferences: ['group:billing'], capabilities: ['invoice:settlement:read', 'invoice:settlement:record', 'confidential-artifact:read', 'document-disclosure:manage', 'document-disclosure:authorize-future', 'confidential-artifact:write', 'document-section:read', 'document-section:write', 'linked-document:register']}
  const sectionProvider = {...scope, section: 'agreements', providerReference: 'approved:test-library', documentReference: 'agreement-17'}
  const linkedOriginal = Buffer.from('%PDF-1.4\nIndependent library agreement\n%%EOF')
  const bytes = Buffer.from('%PDF-1.4\nSame synthetic original\n%%EOF')
  const artifactId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
  const environment = {STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test-network', HOST_STORAGE_SCOPE: 'document-fixture', ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'test-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true'}
  const [personal, professional] = ['personal', 'professional'].map(profile =>
    resolveGatewayPersistenceProfile({...environment, HOST_STORAGE_SCOPE: 'document-' + profile, ANTIFRAUD_DOCUMENT_INDEX_PROFILE: profile,
      ANTIFRAUD_DOCUMENT_FIRESTORE_PROJECT_ID: projectId, ANTIFRAUD_DOCUMENT_FIRESTORE_DATABASE_ID: databaseIds[profile]}))
  const wallet = new NodeManagedWallet()
  await wallet.provision(scope.organizationReference)
  const tokenIssuer = 'https://issuer.example.invalid/'
  const {publicKey, privateKey} = generateKeyPairSync('rsa', {modulusLength: 2048})
  const jwks = {keys: [{...publicKey.export({format: 'jwk'}), alg: 'RS256', kid: 'synthetic-key'}]}
  const tokenTrust = (audience, clients = ['synthetic-client']) => ({issuer: tokenIssuer, audience, clients, jwks})
  const cryptography = new CryptographyService({
    async getRandomBytes(length) {return randomBytes(length)},
    async digestString(value, algorithm) {
      return createHash(algorithm.replaceAll('-', '').toLowerCase()).update(value).digest('hex')
    },
    randomUUID,
  })
  const signing = await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  const replacementKey = (await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65')).publicJWKey
  const issuerKeys = new Map([signing.publicJWKey, replacementKey].map(key => [key.kid, key]))
  const issuerReference = 'did:web:synthetic.example'
  const binding = {issuer: tokenIssuer, subject: 'synthetic', clientId: 'synthetic-client', tokenId: 'synthetic-session'}
  const {enrollment, transport} = await (await createHealthInvoiceCustody(cryptography))(binding)
  const workloadAudience = 'urn:synthetic:accounting'
  const workloadScopes = ['document:discover-invoices', 'document:verify-invoices', 'document:retrieve-invoices']
  const accounting = {principalType: 'workload', tenantId: 'tenant:accounting', organizationReference: 'org:accounting',
    serviceReference: 'service:erpnext', assignmentReference: 'assignment:accounting',
    installationReference: 'installation:erpnext', sourceTenantId: scope.tenantId, sourceOrganizationReference: scope.organizationReference,
    purpose: 'invoice-accounting', operations: ['discover', 'verify', 'download']}
  const connections = new Map([['erpnext', accounting],
    ['other-installation', {...accounting, installationReference: 'installation:other'}]])
  const enrollCustody = await createHealthInvoiceCustody(cryptography)
  const accountingClients = new Map(await Promise.all([...connections.keys()].map(async connection => {
    const selection = {...binding, clientId: connection + '-client', subject: connection, tokenId: connection + '-session'}
    return [connection, {binding: selection, ...await enrollCustody(selection)}]
  })))
  const invoiceReference = 'synthetic-invoice-proof'
  const issuerParticipant = {tenantId: 'tenant:clinic', organizationReference: 'did:web:synthetic.example',
    employeeReference: 'employee:issuer', assignmentReference: 'assignment:issuer'}
  const issuerActor = {...issuerParticipant, active: true, groupReferences: ['group:billing'], capabilities: ['invoice:issue-proof']}
  const issuerBinding = {...binding, subject: 'synthetic-issuer', tokenId: 'synthetic-issuer-session'}
  const issuerCustody = await (await createHealthInvoiceCustody(cryptography))(issuerBinding)
  let manifestVersion
  let payerAvailable = true
  const insurerReference = 'insurer:synthetic'
  const agreementActors = new Map()
  const fulfillmentActors = new Map()
  const fulfillmentCustodies = new Map()
  const agreementKeys = new Map()
  const agreementCustodies = new Map()
  const approvedAgreements = new Map()
  const invoiceSettlementAuthority = {
    async resolveAuthorizedInvoice(current, reference) {
      if (!payerAvailable || reference !== invoiceReference || !manifestVersion || current.tenantId !== scope.tenantId
        || current.organizationReference !== scope.organizationReference) return undefined
      return {owner: scope, invoiceReference, invoiceVersion: manifestVersion, adjudicationReference: 'payer:approved',
        clinicReference: issuerReference, insurerReference, currency: 'USD', invoiceTotalMinor: 10000,
        ownerResponsibilityMinor: 2000, insurerResponsibilityMinor: 8000, mode: 'owner-reimbursement', pdfArtifactId: artifactId}
    },
    async readVerifiedReceipt(invoice, receiptReference) {
      const reimbursement = receiptReference === 'synthetic-reimbursement'
      if (!reimbursement && receiptReference !== 'synthetic-payment') return undefined
      return {...invoice, receiptReference, status: 'settled', amountMinor: reimbursement ? 8000 : 10000,
        payerReference: reimbursement ? insurerReference : scope.organizationReference,
        payeeReference: reimbursement ? scope.organizationReference : issuerReference}
    },
  }
  const options = {
    invoiceSettlementAuthority,
    agreementProofAuthority: {
      async resolveAgreement(version) {return approvedAgreements.get(version)},
      decodeManifest: bytes => decodeAgreementManifest(bytes).manifest,
      buildCountersignaturePayload: buildDocumentCountersignaturePayload,
      async resolveSignerKey(_version, participant) {return agreementKeys.get(participant.assignmentReference)},
      async readOriginal(owner, id, version) {
        const approved = approvedAgreements.get(version)
        if (!approved || approved.original.tenantId !== owner.tenantId
          || approved.original.organizationReference !== owner.organizationReference || id !== artifactId) return
        return (await first.source.artifacts.forTenant(owner.tenantId).get(id, owner.organizationReference)).bytes
      },
      cryptography,
    },
    invoiceCommunications: {invoiceOfflinePackages: {keys}},
    invoiceProofs: {
      fulfillmentAcceptance: {
        async resolveRequirements(owner, manifest) {
          if (owner.tenantId === scope.tenantId && owner.organizationReference === scope.organizationReference
            && manifest.invoiceReference === invoiceReference) return []
        },
        async resolveProof() {assert.fail('This invoice has no required fulfillment document.')},
        async resolveTrustedReceiver() {assert.fail('This invoice has no required fulfillment document.')},
        async verify() {assert.fail('This invoice has no required fulfillment document.')},
      },
    },
    invoiceIssuanceAuthority: {
      async authorizeApproval(decision) {return decision === 'approved:issue'},
      async authorizeWithdrawal(decision) {return decision === 'approved:withdraw'},
      async resolveSignerKey(_id, participant) {
        if (participant.assignmentReference === issuerParticipant.assignmentReference) return signing.publicJWKey
      },
    },
    keys, trust: {source: tokenTrust('urn:synthetic:source'), recipient: tokenTrust('urn:synthetic:recipient'),
      invoiceSender: tokenTrust('urn:synthetic:supplier'),
      workload: tokenTrust(workloadAudience, [...accountingClients.values()].map(item => item.binding.clientId))},
    wallet: {
      protectArtifact: (owner, value) => wallet.protectArtifactBytes(owner, value),
      unprotectArtifact: (owner, value) => wallet.unprotectArtifactBytes(owner, value),
    },
    authority: {
      tokenAdmissions: {
        async resolveSourceAssignment(identity) {
          if (agreementActors.has(identity.assignmentReference)) return agreementActors.get(identity.assignmentReference)
          if (fulfillmentActors.has(identity.assignmentReference)) return fulfillmentActors.get(identity.assignmentReference)
          return identity.organizationReference === issuerReference ? issuerActor : actor
        },
        async resolveDisclosureRecipient(reference) {return connections.get(reference)},
      },
      services: {async authorizeApproval() {return false}, async authorizeWithdrawal() {return false},
        async resolveVerifiedOrganization() {}, async resolveAssignment() {}},
      destinations: {
        async authorizeChange(decision) {return decision.recipientReference === licenceDestination},
        async resolveVerifiedOrganization(reference) {if (reference === licenceDestination) return scope},
        async resolveFilingAssignment(identity) {
          if (identity.tenantId === scope.tenantId && identity.assignmentReference === actor.assignmentReference) return actor
        },
      },
    },
    async limitsFor() {return {files: 2, bytes: 1024}},
    async openLinkedReader(selection, readerReference) {
      if (readerReference !== 'reader:approved-agreements'
        || Object.entries(sectionProvider).some(([key, value]) => selection[key] !== value)) return undefined
      return {async read() {return {bytes: linkedOriginal, mediaType: 'application/pdf', fileName: 'library-agreement.pdf'}}}
    },
    documentSectionCatalogAuthority: {
      async authorizeChange(command) {return command.decisionReference === 'approved:section-catalog'},
      async isApprovalCurrent() {return true},
    },
    cryptography,
    invoiceIssuerEnrollment: {
      async authorizeChange(command) {return command.decisionReference === 'approved:' + command.operation},
      async resolveVerifiedIssuer(reference, recipient) {
        return reference === issuerReference && recipient.tenantId === scope.tenantId
          && recipient.organizationReference === scope.organizationReference
      },
      async readEnrolledKey(reference, kid) {
        if (reference === issuerReference) return issuerKeys.get(kid)
      },
    },
    communicationAuthority: {
      async authorizeChange(command) {return command.decisionReference === 'approved:communication'},
      async openCustody(selection, reference) {
        if (selection.principal.kind === 'source' && reference === 'fulfillment-custody') {
          return fulfillmentCustodies.get(selection.binding.subject)?.enrollment
        }
        if (selection.principal.kind === 'source' && reference === 'agreement-custody') {
          return agreementCustodies.get(selection.binding.subject)?.enrollment
        }
        if (selection.principal.kind === 'disclosed' && reference === 'registered-accounting-custody') {
          return accountingClients.get(selection.binding.subject)?.enrollment
        }
        if (selection.principal.kind === 'source' && selection.binding.clientId === 'synthetic-client'
          && reference === 'registered-source-custody') {
          return selection.binding.subject === issuerBinding.subject ? issuerCustody.enrollment : enrollment
        }
      },
    },
  }
  const hostedSessionFixture = process.env.ANTIFRAUD_TEST_SOS_FIRESTORE_PORTAL_VAULT_MODULE
  if (hostedSessionFixture) assert.ok(postgresFixture && isAbsolute(hostedSessionFixture))
  const openPortalVault = hostedSessionFixture && (await import(pathToFileURL(hostedSessionFixture).href)).openPortalVault
  const runtimeOptions = {
    async configure(network, persistence) {
      assert.equal(network, 'local-network')
      assert.equal(persistence.documentFirestore.databaseId, databaseIds[persistence.documentIndexProfile])
      return options
    },
    openInvoiceVault(scope) {
      const persistence = [personal, professional].find(profile => profile.vaultScope === scope)
      assert.ok(persistence)
      return openConfiguredVault(persistence)
    },
    ...(openPortalVault && {async openDisclosureRevocationVault(storage, scope) {
      return openPortalVault(storage.client, scope)
    }}),
  }
  const authority = gateway.createDocumentAuthorityRuntime(runtimeOptions)
  const authorityDirectory = await mkdtemp(join(tmpdir(), 'antifraud-document-authority-'))
  const authorityModule = join(authorityDirectory, 'index.mjs')
  const authorityReference = Symbol.for('test-document-authority:' + randomUUID())
  globalThis[authorityReference] = authority.createDocumentServiceSource
  t.after(async () => {
    delete globalThis[authorityReference]
    await rm(authorityDirectory, {recursive: true, force: true})
  })
  await writeFile(authorityModule,
    'export const createDocumentServiceSource = globalThis[Symbol.for(' + JSON.stringify(Symbol.keyFor(authorityReference)) + ')]\n',
    {mode: 0o600})

  const vaults = new Map()
  async function openProfileVault(storage, persistence) {
    const vault = await openConfiguredVault(persistence)
    vaults.set(storage, vault)
    return vault
  }
  t.after(() => Promise.all([...vaults.values()].map(vault => vault.close())))
  const vaultFor = storage => vaults.get(storage).repository
  for (const [storage, persistence] of [[writer, personal], [reader, personal],
    [professionalClient, professional], [professionalAuthorityClient, professional]]) {
    await openProfileVault(storage, persistence)
  }
  const compose = (storage, persistence, closeInvoiceVault) => gateway.createFirestoreDocumentServiceSource({
    ...options, storage, persistence, invoiceVault: vaultFor(storage), closeInvoiceVault,
  })
  assert.throws(() => gateway.createFirestoreDocumentServiceSource({
    ...options, storage: writer, persistence: personal,
  }), /invoice Vault/u)
  assert.throws(() => gateway.createFirestoreDocumentServiceSource({
    ...options, storage: writer, persistence: personal, invoiceVault: vaultFor(writer), invoiceProofs: undefined,
  }), /accounting.*fulfillment/u)
  assert.throws(() => compose(writer, resolveGatewayPersistenceProfile({})), /named.*profile/u)
  assert.throws(() => compose(writer, {...personal, collectionPrefix: professional.collectionPrefix}), /named.*profile/u)
  const first = compose(writer, personal)
  const second = compose(professionalClient, professional)
  const reopened = compose(reader, personal)
  await t.test('the configured runtime recovers offline exports only through the scoped Vault', async () => {
    const now = Math.floor(Date.now() / 1000)
    const idFor = input => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(input).digest())
    const actorScope = {...scope, employeeReference: actor.employeeReference, assignmentReference: actor.assignmentReference,
      clientId: binding.clientId, enrollmentVersion: 'enrollment:offline'}
    const selection = {handle: 'invoice-export', artifactId, manifestVersion: idFor('signed version')}
    const bytes = Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.alloc(256 * 1024, 97)])
    const prepare = (selection, at, expiration) => first.source.invoiceCommunications.invoiceOfflinePackages.prepare(
      actorScope, selection, at, expiration, async () => ({bytes, authorityDigest: idFor('current proof'), validUntil: expiration}))
    const saved = await prepare(selection, now, now + 90)
    const store = reopened.source.invoiceCommunications.invoiceOfflinePackages
    assert.equal(saved.contentId, idFor(bytes))
    const parts = await Promise.all([0, 256 * 1024].map(offset => store.readChunk(actorScope, selection, offset, now)))
    assert.deepEqual(Buffer.concat(parts.map(part => part.bytes)), bytes)
    assert.equal(await second.source.invoiceCommunications.invoiceOfflinePackages.describe(actorScope, selection, now), undefined)
    assert.equal(await store.describe({...actorScope, assignmentReference: 'assignment:other'}, selection, now), undefined)
    const vault = vaultFor(reader)
    const rows = section => vault.listContainersInSection(personal.vaultScope + '__documents', section)
    for (const [section, count] of [['invoice_offline_exports', 1], ['invoice_offline_export_parts', 2]]) {
      assert.equal((await rows(section)).length, count)
      assert.equal((await reader.client.collection(personal.collectionPrefix + section).get()).empty, true)
    }
    const expired = {...selection, handle: 'expired-export'}
    await prepare(expired, now - 90, now - 30)
    assert.equal(await store.describe(actorScope, expired, now), undefined)
    assert.equal(await reopened.source.purgeExpiredInvoiceCommunicationJobs(now), 3)
    assert.equal((await rows('invoice_offline_exports')).length, 1)
    assert.equal((await rows('invoice_offline_export_parts')).length, 2)
    assert.deepEqual(await store.describe(actorScope, selection, now), saved)
  })
  const buyerGatewayOrigin = 'https://professional.example'
  const licenceRecipient = 'urn:tenant:' + scope.tenantId
  const licenceOffer = {issuerReference, recipientReference: licenceRecipient, offerId: 'synthetic-licence-' + randomUUID()}
  const stripe = process.env.ANTIFRAUD_TEST_LICENCE_STRIPE_SANDBOX === 'true'
    ? await openRealSandboxCheckout(t, scope.tenantId, licenceOffer.offerId) : undefined
  const checkoutSessionId = stripe?.id ?? 'cs_test_synthetic_licence'
  const checkoutUrl = stripe?.url ?? 'https://checkout.stripe.com/c/pay/' + checkoutSessionId + '#synthetic'
  const readiness = {...licenceOffer, checkout: {checkoutSessionId, checkoutUrl, quantity: 2, amountTotalMinor: 250, currency: 'CAD'}}
  const licenceEnrollment = {revision: 'synthetic-licence-enrollment', participant: issuerParticipant, recipient: {...scope},
    purchaseRecipientReference: licenceRecipient, indexRecipientReference: licenceDestination,
    destination: {senderReference: issuerReference, recipientReference: licenceDestination,
      serviceReference: buyerGatewayOrigin + '/v1/didcomm/invoice-intake'},
    sellerGatewayOrigin: 'https://seller.example',
    deliveryInvoiceCommunication: issuerCustody.transport, sellerInvoiceCommunication: issuerCustody.transport,
    buyerInvoiceCommunication: transport,
    async readSellerCredential() {assert.fail('Readiness must not request delivery credentials.')},
    async readBuyerCredential() {assert.fail('Readiness must not request delivery credentials.')},
    async readDeliveryCredential() {assert.fail('Readiness must not request delivery credentials.')},
    async getOrSignInvoiceProof() {assert.fail('Readiness must not sign invoices.')},
  }
  const licenceOptions = {buyerGatewayOrigin,
    async readActiveEnrollment() {return licenceEnrollment},
    async authorizeOffer(offer) {return offer.offerId === licenceOffer.offerId},
    async readCurrentApproval() {assert.fail('Readiness must not request issuance approval.')},
    async readStripeCredential(issuer) {
      assert.equal(issuer, issuerReference)
      return stripe?.credential ?? 'rk_test_synthetic_issuer'
    },
    async fetch(url, init) {
      if (duringStripeRead) await duringStripeRead()
      stripeReads++
      if (stripe) return fetch(url, init)
      return Response.json({id: checkoutSessionId, livemode: false, mode: 'payment', status: 'open', payment_status: 'unpaid',
        client_reference_id: scope.tenantId, metadata: {offerId: licenceOffer.offerId, quantity: '2'}, amount_total: 250,
        currency: 'cad', url: checkoutUrl})
    },
  }
  let stripeReads = 0
  let duringStripeRead
  assert.throws(() => first.enrollment.openProfessionalLicenceInvoiceAuthority(licenceOptions), /professional/u)
  const licenceAuthority = compose(professionalAuthorityClient, professional)
    .enrollment.openProfessionalLicenceInvoiceAuthority(licenceOptions)
  const recipientDecision = {recipientReference: licenceDestination, owner: scope,
    filing: {employeeReference: actor.employeeReference, assignmentReference: actor.assignmentReference,
      capabilities: ['confidential-artifact:write']}, decisionReference: 'allow-licence-destination', expectedRevision: null}
  assert.ok(await first.enrollment.destinations.change(recipientDecision))
  assert.equal(await licenceAuthority.resolveLicenseInvoiceDeliveryReadiness(readiness), undefined)
  assert.equal(stripeReads, 0)
  const destinationRevision = await second.enrollment.destinations.change(recipientDecision)
  assert.ok(destinationRevision)
  const ready = await licenceAuthority.resolveLicenseInvoiceDeliveryReadiness(readiness)
  assert.equal(ready?.destination.serviceReference, licenceEnrollment.destination.serviceReference)
  assert.equal(stripeReads, 1)
  licenceEnrollment.recipient.tenantId = 'another-tenant'
  assert.equal(await licenceAuthority.resolveLicenseInvoiceDeliveryReadiness(readiness), undefined)
  licenceEnrollment.recipient.tenantId = scope.tenantId
  assert.equal(stripeReads, 1)
  licenceEnrollment.destination.serviceReference = 'https://different.example/v1/didcomm/invoice-intake'
  assert.equal(await licenceAuthority.resolveLicenseInvoiceDeliveryReadiness(readiness), undefined)
  licenceEnrollment.destination.serviceReference = buyerGatewayOrigin + '/v1/didcomm/invoice-intake'
  assert.equal(stripeReads, 1)
  duringStripeRead = async () => assert.ok(await second.enrollment.destinations.change({
    ...recipientDecision, expectedRevision: destinationRevision, filing: null, decisionReference: 'withdraw-licence-destination',
  }))
  assert.equal(await licenceAuthority.resolveLicenseInvoiceDeliveryReadiness(readiness), undefined)
  assert.equal(await ready.isCurrent(), false)
  assert.equal(stripeReads, 2)

  assert.equal(first.source.invoiceCommunications.indexReads, true)
  assert.equal(first.source.invoiceCommunications.prefix, personal.collectionPrefix)
  await t.test('the configured runtime keeps encrypted invoice jobs in the scoped Vault', async () => {
    const now = Math.floor(Date.now() / 1000)
    const jobScope = {...scope, employeeReference: actor.employeeReference,
      assignmentReference: actor.assignmentReference, clientId: binding.clientId}
    const request = {messageId: 'vault-invoice-job', enrollmentVersion: 'enrollment:one',
      ciphertext: 'a.b.c.' + 'e'.repeat(1100 * 1024) + '.f', sectionUpload: true, expiresAt: now + 90}
    const reply = {ciphertext: 'a.b.c.receipt.f', resultDigest: createHash('sha256').update('synthetic receipt').digest('hex')}
    const one = first.source.invoiceCommunications.jobs
    const two = reopened.source.invoiceCommunications.jobs
    const foreign = second.source.invoiceCommunications.jobs
    assert.deepEqual((await Promise.all([one.admit(jobScope, request, now), two.admit(jobScope, request, now)])).sort(),
      ['accepted', 'duplicate'])
    assert.equal((await writer.client.collection(personal.collectionPrefix + 'invoice_communication_jobs').get()).empty, true)
    assert.equal(await foreign.claim(jobScope, request.messageId, now + 1, 5), undefined)
    const stale = await one.claim(jobScope, request.messageId, now + 1, 5)
    const current = await two.claim(jobScope, request.messageId, now + 6, 5)
    assert.equal(current.ciphertext, request.ciphertext)
    assert.equal(await one.complete(jobScope, request.messageId, stale.token, reply, now + 7), false)
    assert.equal(await two.complete(jobScope, request.messageId, current.token, reply, now + 7), true)
    assert.deepEqual(await one.readReply(jobScope, request, now + 8), reply)
    assert.equal(await two.readReply({...jobScope, assignmentReference: 'another-assignment'}, request, now + 8), undefined)
    assert.equal(await two.readReply(jobScope, request, request.expiresAt), undefined)
    assert.equal(await two.admit(jobScope, request, now + 8), 'duplicate')
    const rows = await vaultFor(reader).listContainersInSection(personal.vaultScope + '__documents', 'invoice_communication_jobs')
    const parts = rows.filter(row => row.id.includes('-part-'))
    assert.equal(parts.length, 3)
    assert.ok(parts.every(part => part.content === null))
    const staleRequest = {...request, messageId: 'expired-invoice-job', expiresAt: now - 60}
    assert.equal(await one.admit(jobScope, staleRequest, now - 120), 'accepted')
    const activeOtherHost = {...staleRequest, expiresAt: now + 90}
    assert.equal(await foreign.admit(jobScope, activeOtherHost, now), 'accepted')
    const vault = vaultFor(reader)
    const otherSection = 'invoice_history_control'
    assert.equal(await vault.put(personal.vaultScope + '__documents', [{
      id: 'preserve-existing-history', retentionGroup: 'preserve-existing-history', retentionExpiresAtSeconds: now - 60,
    }], otherSection), true)
    const removed = await Promise.all([
      reopened.source.purgeExpiredInvoiceCommunicationJobs(now),
      first.source.purgeExpiredInvoiceCommunicationJobs(now),
    ])
    assert.deepEqual(removed.sort(), [0, 4])
    assert.equal((await vault.listContainersInSection(personal.vaultScope + '__documents', 'invoice_communication_jobs')).length, 4)
    assert.ok(await vault.get(personal.vaultScope + '__documents', 'preserve-existing-history', otherSection))
    assert.deepEqual(await one.readReply(jobScope, request, now + 8), reply)
    assert.ok(await foreign.claim(jobScope, activeOtherHost.messageId, now + 1, 5))
    const afterRestart = {...staleRequest, messageId: 'purged-on-gateway-start'}
    assert.equal(await one.admit(jobScope, afterRestart, now - 120), 'accepted')
    await withRuntime('personal', async () => {
      await waitForQueueRows(4)
    })

    async function waitForQueueRows(expected) {
      for (let attempt = 0; attempt < 30; attempt++) {
        const records = await vault.listContainersInSection(personal.vaultScope + '__documents', 'invoice_communication_jobs')
        if (records.length === expected) return
        await new Promise(resolve => setTimeout(resolve, 50))
      }
      assert.fail('The configured Gateway did not remove the expired queue group at startup.')
    }
  })
  for (const profile of ['personal', 'professional']) {
    await withRuntime(profile, async origin => {
      assert.equal((await fetch(origin + '/readyz')).status, 200)
    })
  }

  assert.equal(await first.enrollment.admissions.admitSource({
    binding, identity: actor, expiresAt: Math.floor(Date.now() / 1000) + 300,
  }), true)
  assert.deepEqual(await reopened.source.authentication.resolveSource(binding), actor)
  assert.equal(await second.source.authentication.resolveSource(binding), undefined)
  assert.ok(await first.enrollment.communications.change({
    selection: {binding, principal: {kind: 'source', actor}}, custodyReference: 'registered-source-custody',
    expectedRevision: null, decisionReference: 'approved:communication',
  }))
  assert.equal(typeof (await reopened.source.invoiceCommunications.resolveEnrollment(binding, actor)).open, 'function')
  assert.equal(await second.source.invoiceCommunications.resolveEnrollment(binding, actor), undefined)

  const reservation = {placement: 'organization', artifactId, byteCount: bytes.length}
  const original = {artifactId, organizationReference: scope.organizationReference,
    mediaType: 'application/pdf', fileName: 'original.pdf', bytes}
  const personalEntry = {artifactId, classification: invoiceClassification, origin: 'uploaded',
    mediaType: 'application/pdf', indexedAt: '2026-12-29T12:00:00.000Z'}
  const professionalEntry = {...personalEntry, indexedAt: '2026-12-29T12:01:00.000Z'}
  await first.source.reserveDocumentUpload(actor, reservation)
  await first.source.artifacts.forTenant(scope.tenantId).put(original)
  await first.source.invoiceIndexRepository.record(scope, personalEntry)
  assert.equal(await second.source.invoiceIndexRepository.get(scope, artifactId), undefined)
  await assert.rejects(second.source.artifacts.forTenant(scope.tenantId).get(artifactId, scope.organizationReference),
    gateway.ConfidentialArtifactMissingError)
  await second.source.reserveDocumentUpload(actor, reservation)
  await second.source.artifacts.forTenant(scope.tenantId).put(original)
  await second.source.invoiceIndexRepository.record(scope, professionalEntry)
  assert.deepEqual(await reopened.source.invoiceIndexRepository.get(scope, artifactId), personalEntry)
  assert.deepEqual(await second.source.invoiceIndexRepository.get(scope, artifactId), professionalEntry)
  const recovered = await reopened.source.artifacts.forTenant(scope.tenantId).get(artifactId, scope.organizationReference)
  assert.deepEqual(Buffer.from(recovered.bytes), bytes)
  assert.deepEqual(await reopened.source.invoiceIndexRepository.list({...scope, tenantId: 'different-tenant'}), {entries: []})
  await assert.rejects(reopened.source.artifacts.forTenant('different-tenant').get(artifactId, scope.organizationReference),
    gateway.ConfidentialArtifactMissingError)
  const sealedRequests = new Map()
  if (openPortalVault) {
    await t.test('a hosted portal session authorizes exact encrypted PostgreSQL originals across independent Firestore Vault clients', async child => {
      const sessionKeys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
      const login = {...binding, tokenId: 'hosted-portal-session'}
      const session = {clientId: login.clientId, subject: login.subject, sessionReference: 'exact-hosted-session', identity: actor,
        scopes: ['document:read-own'], expiresAt: Math.floor(Date.now() / 1000) + 240}
      const sessionAuthority = {
        async verifyBrowserSession(cookie, clientId) {
          if (cookie === 'browser=authorized' && clientId === session.clientId) return session
        },
        async authorizeSession(current) {return current.subject === session.subject},
        async authorizeWithdrawal() {return false},
      }
      const hosted = gateway.createDocumentAuthorityRuntime({
        ...runtimeOptions,
        async configure(network, profile) {
          const configuration = await runtimeOptions.configure(network, profile)
          return {...configuration, authority: {...configuration.authority, portalSourceSessions: sessionAuthority}}
        },
        async openPortalSessionStorage(storage, host) {
          return {vault: openPortalVault(storage.client, host), keys: sessionKeys}
        },
      })
      globalThis[authorityReference] = hosted.createDocumentServiceSource
      // Import a unique entry so the currently selected private source is read again.
      const modulePath = join(authorityDirectory, 'hosted.mjs')
      await writeFile(modulePath, 'export const createDocumentServiceSource = globalThis[Symbol.for('
        + JSON.stringify(Symbol.keyFor(authorityReference)) + ')]\n', {mode: 0o600})
      child.after(() => {globalThis[authorityReference] = authority.createDocumentServiceSource})
      const portalVault = openPortalVault(writer.client, personal.vaultScope)
      const browserSessions = gateway.createVaultDocumentPortalSourceSessions(portalVault, personal.vaultScope, sessionKeys, sessionAuthority)
      assert.equal(await browserSessions.admit(session), true)
      const reopenedAuthority = await hosted.openProfile('local-network', personal)
      try {
        assert.ok(await reopenedAuthority.enrollment.portalSourceSessions.resolveSession('browser=authorized', login.clientId))
        assert.equal(await reopenedAuthority.enrollment.admissions.admitPortalSource({
          binding: login, identity: actor, expiresAt: Math.floor(Date.now() / 1000) + 180, sessionReference: session.sessionReference,
        }), true)
        assert.ok(await reopenedAuthority.enrollment.communications.change({
          selection: {binding: login, principal: {kind: 'source', actor}}, custodyReference: 'registered-source-custody',
          expectedRevision: null, decisionReference: 'approved:communication',
        }))
      } finally {
        await reopenedAuthority.source.close()
      }
      const credential = accessToken(login, session.scopes)
      const read = origin => exchangeCommand(origin, {type: 'InvoiceIndex', id: artifactId,
        meta: {request: {operation: 'read-indexed-invoice-original', method: 'GET'}, offset: 0}}, {token: credential})
      await withRuntime('personal', async origin => {
        const reply = await read(origin)
        assert.equal(reply.status, 200)
        assert.deepEqual(Buffer.from(reply.attachments[0].data.base64, 'base64url'), bytes)
      }, modulePath)
      await withRuntime('professional', async origin => assert.deepEqual(await read(origin), {status: 404}), modulePath)
      assert.equal((await vaultFor(reader).listContainersInSection(personal.vaultScope + '__documents',
        'document_portal_source_sessions')).length, 0)
      assert.equal(await browserSessions.endSession(login.clientId, session), true)
      await withRuntime('personal', async origin => assert.deepEqual(await read(origin), {status: 404}), modulePath)
    })
  }
  const keyId = signing.publicJWKey.kid
  const admission = {
    scope, issuerReference, keyId, operation: 'activate', decisionReference: 'approved:activate', expectedRevision: null,
  }
  const revision = await first.enrollment.invoiceIssuers.change(admission)
  assert.ok(revision)
  assert.equal(await second.source.invoiceProofs.resolveTrustedIssuer(issuerReference, scope), undefined)
  const [, {bytes: ubl}] = await clinicalInvoiceOriginals(invoiceReference)
  const hash = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
  const ublId = hash(ubl)
  await first.source.artifacts.forTenant(scope.tenantId).put({
    ...original, artifactId: ublId, mediaType: 'application/xml', fileName: 'invoice.xml', bytes: ubl,
  })
  await first.source.invoiceIndexRepository.record(scope, {...personalEntry, artifactId: ublId, mediaType: 'application/xml'})
  const manifestBytes = encodeInvoiceDocumentManifest({
    issuerReference, invoiceReference, documents: [
      {role: 'invoice-pdf', documentReference: invoiceReference, contentId: artifactId, mediaType: 'application/pdf'},
      {role: 'invoice-ubl', documentReference: invoiceReference, contentId: ublId, mediaType: 'application/xml'},
    ],
  })
  const header = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid: keyId, b64: false, crit: ['b64']})).toString('base64url')
  const signed = await cryptography.signBytes(Buffer.concat([Buffer.from(header + '.'), manifestBytes]),
    signing.secretKeyBytes, 'ML-DSA-65')
  const proof = header + '..' + Buffer.from(signed).toString('base64url')
  const evidence = {issuerReference, manifestBytes, proof, originals: [artifactId, ublId].map(artifactId => ({artifactId, origin: 'uploaded'}))}
  manifestVersion = hash(manifestBytes)
  function accessToken(selected, capabilities, audience = 'urn:synthetic:source') {
    const epoch = Math.floor(Date.now() / 1000)
    const payload = [{typ: 'at+jwt', alg: 'RS256', kid: 'synthetic-key'},
      {iss: tokenIssuer, aud: audience, sub: selected.subject, client_id: selected.clientId,
        jti: selected.tokenId, iat: epoch - 1, exp: epoch + 240, scope: capabilities.join(' ')}]
      .map(value => Buffer.from(JSON.stringify(value)).toString('base64url')).join('.')
    return payload + '.' + sign('sha256', Buffer.from(payload), privateKey).toString('base64url')
  }
  const token = accessToken(binding, ['invoice:settlement:read', 'invoice:settlement:record', 'document:read-own', 'document:disclose'])
  const issuerToken = accessToken(issuerBinding, issuerActor.capabilities)
  async function withRuntime(profile, run, sourceModule = authorityModule) {
    const runtime = await gateway.createConfiguredAntifraudServer({
      ...environment, ANTIFRAUD_NETWORK_KIND: 'local-network', HOST_STORAGE_SCOPE: 'document-' + profile,
      ANTIFRAUD_DOCUMENT_INDEX_PROFILE: profile,
      ANTIFRAUD_DOCUMENT_SOURCE_MODULE: sourceModule,
      ANTIFRAUD_DOCUMENT_FIRESTORE_PROJECT_ID: projectId, ANTIFRAUD_DOCUMENT_FIRESTORE_DATABASE_ID: databaseIds[profile],
    })
    try {
      runtime.server.listen(0, '127.0.0.1')
      await once(runtime.server, 'listening')
      const origin = 'http://127.0.0.1:' + runtime.server.address().port
      await run(origin)
    } finally {
      await runtime.close()
    }
  }
  await t.test('the configured source preserves delivery acceptance and invoice readback in the same Vault', async child => {
    const reference = 'TEST-SERVICE-ORDER'
    const original = Buffer.from('%PDF-1.4\nApproved synthetic service delivery\n%%EOF')
    const contentId = hash(original)
    const service = {contentId, documentReference: 'TEST-SERVICE-RECEIPT', role: 'service-acceptance',
      supplierReference: issuerReference, receiverReference: scope.organizationReference}
    const supplier = {...issuerParticipant, assignmentReference: 'assignment:fulfillment-supplier'}
    const receiver = {...scope, employeeReference: 'employee:fulfillment-receiver', assignmentReference: 'assignment:fulfillment-receiver'}
    const key = await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
    child.after(() => key.secretKeyBytes.fill(0))
    const expiresAt = Date.now() + 300_000
    const enroll = async (identity, capability, name, target = first) => {
      const assignment = {...identity, active: true, groupReferences: ['group:service-delivery'], capabilities: [capability]}
      const login = {...binding, subject: name, tokenId: name + '-session'}
      fulfillmentActors.set(identity.assignmentReference, assignment)
      const custody = await enrollCustody(login)
      fulfillmentCustodies.set(login.subject, custody)
      assert.equal(await target.enrollment.admissions.admitSource({
        binding: login, identity, expiresAt: Math.floor(expiresAt / 1000),
      }), true)
      assert.ok(await target.enrollment.communications.change({
        selection: {binding: login, principal: {kind: 'source', actor: assignment}}, custodyReference: 'fulfillment-custody',
        expectedRevision: null, decisionReference: 'approved:communication',
      }))
      const credential = () => accessToken(login, [capability])
      return {custody, credential, client: origin => new AntifraudGatewayClient({baseUrl: origin, allowLocalTestEndpoint: true,
        bearerCredential: async () => credential()})}
    }
    const supplierClient = await enroll(supplier, 'fulfillment:request', 'fulfillment-supplier')
    const receiverClient = await enroll(receiver, 'fulfillment:accept', 'fulfillment-receiver')
    await wallet.provision(supplier.organizationReference)
    await first.source.artifacts.forTenant(supplier.tenantId).put({artifactId: contentId, bytes: original,
      organizationReference: supplier.organizationReference, mediaType: 'application/pdf', fileName: 'delivery.pdf'})
    const priorPolicy = options.invoiceProofs.fulfillmentAcceptance
    delete options.invoiceProofs.fulfillmentAcceptance
    let signerCurrent = true
    const orders = new Map([[reference, service]])
    options.fulfillmentAuthority = {
      async resolveOrder(assignee, requested) {
        const subject = orders.get(requested)
        if (assignee.assignmentReference !== supplier.assignmentReference || !subject) return
        return {supplier, participant: receiver, subject, original: {artifactId: subject.contentId, origin: 'uploaded'},
          mediaType: 'application/pdf', expiresAt}
      },
      async resolveSignerKey(_id, participant) {
        return signerCurrent && participant.assignmentReference === receiver.assignmentReference ? key.publicJWKey : undefined
      },
      encode: encodeFulfillmentAcceptance,
      verify: input => verifyFulfillmentAcceptance(input, cryptography),
      async resolveRequirements(owner, invoice) {
        const subject = orders.get(invoice.invoiceReference)
        if (!subject) return []
        return owner.tenantId === scope.tenantId && owner.organizationReference === scope.organizationReference
          ? [{contentId: subject.contentId, receiverReference: scope.organizationReference}] : undefined
      },
      async resolveTrustedReceiver(owner, selection) {
        if (signerCurrent && owner.tenantId === scope.tenantId && owner.organizationReference === scope.organizationReference
          && selection.receiverReference === scope.organizationReference) {
          return {reference: scope.organizationReference, key: key.publicJWKey}
        }
      },
    }
    child.after(() => {
      delete options.fulfillmentAuthority
      options.invoiceProofs.fulfillmentAcceptance = priorPolicy
    })
    let request
    await withRuntime('personal', async origin => {
      request = await supplierClient.client(origin).issueFulfillmentRequest(reference)
      assert.equal(request.documentReference, service.documentReference)
      assert.deepEqual(await supplierClient.client(origin).issueFulfillmentRequest(reference), request)
    })
    await withRuntime('professional', origin =>
      assert.rejects(receiverClient.client(origin).prepareFulfillmentAcceptance(request.requestId), {status: 401}))
    let proof
    const signAcceptance = async payload => {
      const header = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid: key.publicJWKey.kid, b64: false, crit: ['b64']})).toString('base64url')
      const signature = await cryptography.signBytes(Buffer.concat([Buffer.from(header + '.'), payload]),
        key.secretKeyBytes, 'ML-DSA-65')
      return header + '..' + Buffer.from(signature).toString('base64url')
    }
    await withRuntime('personal', async origin => {
      const sdk = receiverClient.client(origin)
      assert.deepEqual(await sdk.listFulfillmentRequests(), {entries: [request]})
      const reviewed = await sdk.prepareFulfillmentAcceptance(request.requestId)
      assert.deepEqual(Buffer.from(reviewed.original), original)
      proof = await signAcceptance(reviewed.payload)
      assert.equal((await sdk.submitFulfillmentProof(reviewed, proof)).status, 'registered')
      assert.equal((await sdk.submitFulfillmentProof(reviewed, proof)).contentId, contentId)
    })
    const invoice = {issuerReference, invoiceReference: reference, documents: [{...service, mediaType: 'application/pdf'}]}
    const acceptance = compose(reader, personal).source.invoiceProofs.fulfillmentAcceptance
    assert.equal(await acceptance.resolveProof(scope, service), proof)
    assert.deepEqual(await checkInvoiceFulfillment(acceptance, scope, invoice, signing.publicJWKey,
      [{contentId, bytes: original}]), {status: 'verified', count: 1})
    assert.equal(await compose(professionalClient, professional).source.invoiceProofs.fulfillmentAcceptance.resolveProof(scope, service), undefined)
    assert.equal(await acceptance.resolveProof({...scope, tenantId: 'foreign-tenant'}, service), undefined)
    assert.equal(await acceptance.resolveProof(scope, {...service, documentReference: 'different-delivery'}), undefined)
    options.invoiceCommunications.fulfillment = true
    child.after(() => {delete options.invoiceCommunications.fulfillment})
    const send = (origin, actor, id, operation, method, fields = {}, jobId) => exchangeCommand(origin, {
      type: 'Fulfillment', id, meta: {request: {method, operation}, ...fields},
    }, {token: actor.credential(), custody: actor.custody.transport, id: jobId})
    await withRuntime('personal', async origin => {
      assert.equal((await send(origin, receiverClient, reference, 'issue-fulfillment-request', 'POST')).status, 404)
      const issued = await send(origin, supplierClient, reference, 'issue-fulfillment-request', 'POST')
      assert.equal(issued.status, 200)
      assert.deepEqual(issued.entry, request)
      const inbox = await send(origin, receiverClient, 'requests', 'list-fulfillment-requests', 'GET')
      assert.deepEqual(inbox.page, {entries: [request]})
      const review = await send(origin, receiverClient, request.requestId, 'prepare-fulfillment-acceptance', 'GET')
      assert.equal(review.review.contentId, contentId)
      assert.deepEqual(Buffer.from(review.review.payload, 'base64'), Buffer.from(encodeFulfillmentAcceptance(service)))
      const document = await send(origin, receiverClient, request.requestId, 'read-fulfillment-original', 'GET', {offset: 0})
      assert.deepEqual(Buffer.from(document.attachments[0].data.base64, 'base64url'), original)
      const jobId = randomUUID()
      const accepted = await send(origin, receiverClient, request.requestId, 'submit-fulfillment-acceptance', 'POST', {proof}, jobId)
      assert.equal(accepted.receipt.contentId, contentId)
      assert.deepEqual(await send(origin, receiverClient, request.requestId,
        'submit-fulfillment-acceptance', 'POST', {proof}, jobId), accepted)
      await assert.rejects(supplierClient.client(origin).issueFulfillmentRequest(reference), {status: 404})
      await assert.rejects(receiverClient.client(origin).listFulfillmentRequests(), {status: 404})
      await assert.rejects(receiverClient.client(origin).prepareFulfillmentAcceptance(request.requestId), {status: 404})
      await assert.rejects(receiverClient.client(origin).submitFulfillmentProof({
        requestId: request.requestId, contentId, documentReference: service.documentReference,
      }, proof), {status: 404})
    })
    const candidate = process.env.ANTIFRAUD_TEST_REGISTERED_FULFILLMENT_SDK
    if (candidate) {
      assert.ok(isAbsolute(candidate))
      const {createFulfillmentApprovalRoute} = await import(pathToFileURL(candidate).href)
      await withRuntime('personal', async origin => {
        const portal = 'https://portal.example.invalid'
        const requests = []
        const route = createFulfillmentApprovalRoute({
          portalOrigin: portal, gatewayEndpoint: origin, allowLoopbackTest: true,
          async resolveSession(cookie) {
            const actor = cookie === 'session=supplier' ? supplierClient : receiverClient
            return {gatewayAccessToken: actor.credential(), fulfillmentCommunication: actor.custody.transport,
              async signReviewedFulfillment(intent) {
                assert.deepEqual(Buffer.from(intent.payload), Buffer.from(encodeFulfillmentAcceptance(service)))
                return proof
              }}
          },
          fetch(target, init) {
            requests.push([init.method, new URL(target).pathname])
            return fetch(target, init)
          },
        })
        const endpoint = portal + '/api/documents/fulfillment'
        const receiverHeaders = {cookie: 'session=receiver', 'sec-fetch-site': 'same-origin'}
        const issue = await route(new Request(endpoint, {method: 'POST',
          headers: {origin: portal, cookie: 'session=supplier', 'content-type': 'application/json'},
          body: JSON.stringify({orderReference: reference})}))
        assert.equal(issue.status, 201)
        assert.deepEqual(await issue.json(), request)
        const originalResponse = await route(new Request(endpoint + '?request=' + request.requestId + '&original=1',
          {headers: receiverHeaders}))
        assert.equal(originalResponse.status, 200)
        assert.deepEqual(Buffer.from(await originalResponse.arrayBuffer()), original)
        const review = await route(new Request(endpoint + '?request=' + request.requestId, {headers: receiverHeaders}))
        assert.equal(review.status, 200)
        const {reviewBinding} = await review.json()
        const accepted = await route(new Request(endpoint, {method: 'POST',
          headers: {...receiverHeaders, origin: portal, 'content-type': 'application/json'},
          body: JSON.stringify({requestId: request.requestId, reviewBinding})}))
        assert.equal(accepted.status, 200)
        assert.deepEqual(await accepted.json(), {status: 'registered', contentId, documentReference: service.documentReference})
        assert.ok(requests.length >= 8 && requests.every(([method, path]) => method === 'POST'
          && /^\/v1\/didcomm\/communications(?:\/_result)?$/u.test(path)))
      })
    }
    const portalFixtures = [
      ['personal', process.env.ANTIFRAUD_TEST_FULFILLMENT_PERSONAL_ROOT, first, reader, personal],
      ['professional', process.env.ANTIFRAUD_TEST_FULFILLMENT_PROFESSIONAL_ROOT, second, professionalAuthorityClient, professional],
    ]
    if (portalFixtures.some(([, root]) => root)) {
      const playwrightModule = process.env.ANTIFRAUD_TEST_PLAYWRIGHT_MODULE ?? ''
      assert.ok(isAbsolute(playwrightModule))
      for (const [profile, root, target, repositoryClient, persistence] of portalFixtures) {
        await child.test('registered fulfillment browser for ' + profile, async () => {
          assert.ok(root && isAbsolute(root))
          const actorSuffix = '-browser-' + profile
          const supplierActor = await enroll(supplier, 'fulfillment:request', 'supplier' + actorSuffix, target)
          const receiverActor = await enroll(receiver, 'fulfillment:accept', 'receiver' + actorSuffix, target)
          const orderReference = 'BROWSER-SERVICE-ORDER-' + profile
          const exact = Buffer.from('%PDF-1.4\nService delivery for ' + profile + '\n%%EOF')
          const subject = {...service, contentId: hash(exact), documentReference: 'BROWSER-SERVICE-RECEIPT-' + profile}
          orders.set(orderReference, subject)
          await target.source.artifacts.forTenant(supplier.tenantId).put({artifactId: subject.contentId, bytes: exact,
            organizationReference: supplier.organizationReference, mediaType: 'application/pdf', fileName: 'delivery.pdf'})
          let acceptedProof
          await withRuntime(profile, origin => verifyFulfillmentPortal(root, {
            playwrightModule, node: process.env.ANTIFRAUD_TEST_PORTAL_NODE, gateway: origin,
            actors: {supplier: supplierActor, receiver: receiverActor},
            ...subject, orderReference, original: exact,
            async sign(intent) {
              assert.equal(intent.contentId, subject.contentId)
              assert.equal(intent.keyId, key.publicJWKey.kid)
              const payload = Buffer.from(intent.payload, 'base64')
              assert.deepEqual(payload, Buffer.from(encodeFulfillmentAcceptance(subject)))
              acceptedProof = await signAcceptance(payload)
              return acceptedProof
            },
          }))
          assert.ok(acceptedProof)
          await withRuntime(profile, async origin => {
            assert.equal((await fetch(origin + '/readyz')).status, 200)
            const persisted = compose(repositoryClient, persistence).source.invoiceProofs.fulfillmentAcceptance
            assert.equal(await persisted.resolveProof(scope, subject), acceptedProof)
            assert.equal(await persisted.resolveProof({...scope, tenantId: 'foreign-tenant'}, subject), undefined)
            const browserInvoice = {issuerReference, invoiceReference: orderReference,
              documents: [{...subject, mediaType: 'application/pdf'}]}
            assert.deepEqual(await checkInvoiceFulfillment(persisted, scope, browserInvoice, signing.publicJWKey,
              [{contentId: subject.contentId, bytes: exact}]), {status: 'verified', count: 1})
          })
        })
      }
    }
    signerCurrent = false
    assert.deepEqual(await checkInvoiceFulfillment(acceptance, scope, invoice, signing.publicJWKey,
      [{contentId, bytes: original}]), {status: 'unavailable'})
    assert.equal((await writer.client.collection(personal.collectionPrefix + 'fulfillment_acceptances').get()).empty, true)
  })
  await t.test('the configured Gateway persists independent and ordered detached agreements across restarts', async child => {
    const enrolledSigners = await Promise.all(['first', 'second'].map(async party => {
      const identity = {tenantId: 'tenant:agreement-' + party, organizationReference: 'org:agreement-' + party,
        employeeReference: 'employee:agreement-' + party, assignmentReference: 'assignment:agreement-' + party}
      const assignment = {...identity, active: true, groupReferences: ['group:contracts'],
        capabilities: ['agreement:sign', 'agreement:export-offline']}
      const login = {...binding, subject: 'agreement-' + party, tokenId: 'agreement-session-' + party}
      const key = await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
      child.after(() => key.secretKeyBytes.fill(0))
      agreementKeys.set(identity.assignmentReference, key.publicJWKey)
      agreementActors.set(identity.assignmentReference, assignment)
      const custody = await enrollCustody(login)
      agreementCustodies.set(login.subject, custody)
      assert.equal(await first.enrollment.admissions.admitSource({
        binding: login, identity, expiresAt: Math.floor(Date.now() / 1000) + 300,
      }), true)
      assert.ok(await first.enrollment.communications.change({
        selection: {binding: login, principal: {kind: 'source', actor: assignment}}, custodyReference: 'agreement-custody',
        expectedRevision: null, decisionReference: 'approved:communication',
      }))
      return {identity, login, key, custody}
    }))
    const [firstSigner, secondSigner] = enrolledSigners
    const client = (origin, signer) => new AntifraudGatewayClient({baseUrl: origin, allowLocalTestEndpoint: true,
      bearerCredential: async () => accessToken(signer.login, ['agreement:sign'])})
    async function makeProof(signer, payload) {
      const protectedHeader = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid: signer.key.publicJWKey.kid,
        b64: false, crit: ['b64']})).toString('base64url')
      const signature = await cryptography.signBytes(Buffer.concat([Buffer.from(protectedHeader + '.'), payload]),
        signer.key.secretKeyBytes, 'ML-DSA-65')
      return protectedHeader + '..' + Buffer.from(signature).toString('base64url')
    }
    for (const policy of ['independent', 'ordered']) {
      const manifest = Buffer.from(encodeAgreementManifest({
        agreementReference: 'agreement:vault-' + policy, documentContentId: artifactId,
        signing: policy, requiredSigners: enrolledSigners.map(({identity}) => identity.organizationReference),
      }))
      const version = hash(manifest)
      approvedAgreements.set(version, {manifestBytes: manifest, original: scope,
        participants: enrolledSigners.map(({identity}) => identity)})
      const [earlier, later] = policy === 'ordered' ? enrolledSigners : [secondSigner, firstSigner]
      let signature
      await withRuntime('personal', async origin => {
        if (policy === 'ordered') {
          await assert.rejects(client(origin, later).prepareAgreementApproval(version), {status: 409})
        }
        const sdk = client(origin, earlier)
        const draft = await sdk.prepareAgreementApproval(version)
        assert.deepEqual(Buffer.from(draft.original), bytes)
        assert.deepEqual(Buffer.from(draft.payload), manifest)
        signature = await makeProof(earlier, draft.payload)
        assert.equal((await sdk.submitAgreementProof(version, signature)).signedCount, 1)
      })
      await withRuntime('professional', origin =>
        assert.rejects(client(origin, later).prepareAgreementApproval(version), {status: 401}))
      await withRuntime('personal', async origin => {
        const sdk = client(origin, later)
        const draft = await sdk.prepareAgreementApproval(version)
        const payload = policy === 'ordered' ? buildDocumentCountersignaturePayload(manifest, signature) : manifest
        assert.deepEqual(Buffer.from(draft.payload), Buffer.from(payload))
        const secondSignature = await makeProof(later, draft.payload)
        const receipt = await sdk.submitAgreementProof(version, secondSignature)
        assert.deepEqual(receipt, {manifestVersion: version, status: 'complete', signedCount: 2, requiredCount: 2})
        assert.deepEqual(await sdk.submitAgreementProof(version, secondSignature), receipt)
        const proofs = gateway.createVaultAgreementProofRepository(vaultFor(reader), personal.vaultScope, keys)
        assert.deepEqual((await proofs.read(version)).map(row => row.proof), [signature, secondSignature])
        const withdrawn = agreementActors.get(later.identity.assignmentReference)
        agreementActors.set(later.identity.assignmentReference, undefined)
        try {
          await assert.rejects(sdk.submitAgreementProof(version, secondSignature), {status: 401})
        } finally {
          agreementActors.set(later.identity.assignmentReference, withdrawn)
        }
      })
    }
    options.invoiceCommunications.agreementSigning = true
    child.after(() => {delete options.invoiceCommunications.agreementSigning})
    const manifest = Buffer.from(encodeAgreementManifest({
      agreementReference: 'agreement:registered-signing', documentContentId: artifactId, signing: 'ordered',
      requiredSigners: enrolledSigners.map(({identity}) => identity.organizationReference),
    }))
    const version = hash(manifest)
    approvedAgreements.set(version, {manifestBytes: manifest, original: scope,
      participants: enrolledSigners.map(({identity}) => identity)})
    const invitations = gateway.createFirestoreAgreementInvitationRepository(writer.client, personal.collectionPrefix, keys)
    let approvalCurrent = true
    const approvedInvitationVersions = new Set([version])
    options.agreementProofAuthority.invitations = invitations
    options.agreementProofAuthority.authorizeInvitationPublication = async (publisher, approvedVersion) =>
      approvalCurrent && publisher.assignmentReference === 'assignment:agreement-publisher' && approvedInvitationVersions.has(approvedVersion)
    const publisher = {...scope, employeeReference: 'employee:agreement-publisher', assignmentReference: 'assignment:agreement-publisher',
      active: true, groupReferences: ['group:contracts'], capabilities: ['agreement:invite']}
    const publisherLogin = {...binding, subject: 'agreement-publisher', tokenId: 'agreement-publisher-session'}
    const publisherCustody = await enrollCustody(publisherLogin)
    agreementActors.set(publisher.assignmentReference, publisher)
    agreementCustodies.set(publisherLogin.subject, publisherCustody)
    assert.equal(await first.enrollment.admissions.admitSource({
      binding: publisherLogin, identity: publisher, expiresAt: Math.floor(Date.now() / 1000) + 300,
    }), true)
    assert.ok(await first.enrollment.communications.change({
      selection: {binding: publisherLogin, principal: {kind: 'source', actor: publisher}}, custodyReference: 'agreement-custody',
      expectedRevision: null, decisionReference: 'approved:communication',
    }))
    await withRuntime('personal', async origin => {
      const roster = async () => exchangeCommand(origin, {type: 'Agreement', id: 'invitations',
        meta: {request: {method: 'GET', operation: 'list-agreement-invitations'}}}, {
        token: accessToken(firstSigner.login, ['agreement:sign']), custody: firstSigner.custody.transport,
      })
      assert.deepEqual(await roster(), {status: 200, communicationId: 'invoice-command', page: {entries: []}})
      const publication = {type: 'Agreement', id: version,
        meta: {request: {method: 'POST', operation: 'publish-agreement-invitations'}}}
      assert.equal((await exchangeCommand(origin, publication, {token: accessToken(firstSigner.login, ['agreement:sign']),
        custody: firstSigner.custody.transport})).status, 404)
      const token = accessToken(publisherLogin, ['agreement:invite'])
      const custody = publisherCustody.transport
      const id = randomUUID()
      const posted = await exchangeCommand(origin, publication, {token, custody, id})
      assert.deepEqual(posted.receipt, {manifestVersion: version, status: 'published'})
      assert.deepEqual(await invitations.list(secondSigner.identity), {versions: [version]})
      assert.deepEqual((await roster()).page.entries.map(entry => entry.manifestVersion), [version])
      const direct = origin + '/v1/document-index/agreements/invitations'
      assert.equal((await fetch(direct, {headers: {authorization: 'Bearer ' + accessToken(firstSigner.login, ['agreement:sign'])}})).status, 404)
      assert.equal((await fetch(direct, {method: 'POST', headers: {authorization: 'Bearer ' + token,
        'content-type': 'application/json'}, body: JSON.stringify({manifestVersion: version})})).status, 404)
      const readResult = () => fetch(origin + '/v1/didcomm/communications/_result', {method: 'POST',
        headers: {authorization: 'Bearer ' + token, 'content-type': 'application/json'},
        body: JSON.stringify({request: sealedRequests.get(id)})})
      approvalCurrent = false
      assert.equal((await readResult()).status, 404)
      approvalCurrent = true
      assert.equal((await readResult()).status, 200)
      const rows = await writer.client.collection(personal.collectionPrefix + 'agreement_invitations').get()
      assert.equal(rows.size, 2)
      await rows.docs[0].ref.delete()
      assert.equal((await readResult()).status, 404)
      assert.equal((await writer.client.collection(personal.collectionPrefix + 'agreement_invitations').get()).size, 1)
    })
    const agreementCommand = (origin, signer, operation, method, fields = {}, id) => exchangeCommand(origin, {
      type: 'Agreement', id: version, meta: {request: {method, operation}, ...fields},
    }, {token: accessToken(signer.login, ['agreement:sign']), custody: signer.custody.transport, id})
    let firstProof
    await withRuntime('personal', async origin => {
      assert.equal((await agreementCommand(origin, secondSigner, 'prepare-agreement-signature', 'GET')).status, 409)
      const draft = await agreementCommand(origin, firstSigner, 'prepare-agreement-signature', 'GET')
      assert.equal(draft.status, 200)
      assert.deepEqual(Buffer.from(draft.review.payload, 'base64'), manifest)
      assert.equal(draft.review.documentContentId, artifactId)
      const original = await agreementCommand(origin, firstSigner, 'read-agreement-signing-original', 'GET', {offset: 0})
      assert.equal(original.status, 200)
      const [part] = original.attachments
      assert.deepEqual(Buffer.from(part.data.base64, 'base64url'), bytes)
      assert.equal((await agreementCommand(origin, firstSigner, 'read-agreement-signing-original', 'GET',
        {offset: 32768})).status, 400)
      await assert.rejects(client(origin, firstSigner).prepareAgreementApproval(version), {status: 404})
      firstProof = await makeProof(firstSigner, Buffer.from(draft.review.payload, 'base64'))
      await assert.rejects(client(origin, firstSigner).submitAgreementProof(version, firstProof), {status: 404})
      const id = randomUUID()
      const accepted = await agreementCommand(origin, firstSigner, 'submit-agreement-signature', 'POST', {proof: firstProof}, id)
      assert.equal(accepted.receipt.signedCount, 1)
      assert.deepEqual(await agreementCommand(origin, firstSigner, 'submit-agreement-signature', 'POST', {proof: firstProof}, id), accepted)
    })
    await withRuntime('professional', async origin => {
      assert.equal((await agreementCommand(origin, secondSigner, 'prepare-agreement-signature', 'GET')).status, 404)
    })
    await withRuntime('personal', async origin => {
      const draft = await agreementCommand(origin, secondSigner, 'prepare-agreement-signature', 'GET')
      assert.equal(draft.status, 200)
      assert.deepEqual(Buffer.from(draft.review.payload, 'base64'),
        Buffer.from(buildDocumentCountersignaturePayload(manifest, firstProof)))
      const proof = await makeProof(secondSigner, Buffer.from(draft.review.payload, 'base64'))
      const id = randomUUID()
      const accepted = await agreementCommand(origin, secondSigner, 'submit-agreement-signature', 'POST', {proof}, id)
      assert.deepEqual(accepted.receipt, {manifestVersion: version, status: 'complete', signedCount: 2, requiredCount: 2})
      const assignment = agreementActors.get(secondSigner.identity.assignmentReference)
      agreementActors.set(secondSigner.identity.assignmentReference, undefined)
      try {
        assert.deepEqual(await agreementCommand(origin, secondSigner, 'submit-agreement-signature', 'POST', {proof}, id),
          {status: 404})
      } finally {
        agreementActors.set(secondSigner.identity.assignmentReference, assignment)
      }
    })
    options.invoiceCommunications.agreementOfflinePackages = {keys}
    const statusScope = 'synthetic:agreement-offline'
    const expectedSigners = enrolledSigners.map(({identity, key}) => ({
      reference: identity.organizationReference,
      trust: {scope: statusScope, key: key.publicJWKey, minimumRevision: 1, maxAgeMs: 120_000},
    }))
    const policy = (selected = manifest) => ({
      ...decodeAgreementManifest(selected).manifest, manifestVersion: hash(selected),
      now: Date.now(), requiredSigners: expectedSigners,
    })
    options.agreementProofAuthority.buildVerifiedOfflinePackage = async evidence => {
      const issuedAt = Date.now()
      const signerStatus = await Promise.all(enrolledSigners.map(async signer => {
        const snapshot = encodeOfflineAgreementSignerStatus({scope: statusScope, revision: 1, issuedAt,
          validUntil: issuedAt + 120_000, issuerReference: signer.identity.organizationReference, status: 'active',
          key: signer.key.publicJWKey})
        return {bytes: snapshot, proof: await makeProof(signer, snapshot)}
      }))
      const input = {manifestBytes: evidence.manifestBytes, original: evidence.original, qrSets: evidence.qrSets, signerStatus}
      return (await verifyOfflineAgreementProof(input, policy(evidence.manifestBytes), cryptography)).status === 'verified'
        ? encodeOfflineAgreementPackage(input) : undefined
    }
    child.after(() => {
      delete options.invoiceCommunications.agreementOfflinePackages
      delete options.agreementProofAuthority.buildVerifiedOfflinePackage
    })
    await withRuntime('personal', async origin => {
      const token = accessToken(secondSigner.login, ['agreement:sign', 'agreement:export-offline'])
      const send = (operation, method, fields, id) => exchangeCommand(origin, {
        type: 'Agreement', id: version, meta: {request: {method, operation}, ...fields},
      }, {token, custody: secondSigner.custody.transport, id})
      for (const format of ['package', 'proof-annex']) {
        const handle = randomUUID()
        const selection = {format, ...(format === 'proof-annex' ? {paper: 'a4'} : {})}
        const prepared = await send('prepare-agreement-offline', 'POST', selection, handle)
        assert.equal(prepared.status, 200)
        const {archive} = prepared
        assert.equal(archive.handle, handle)
        const chunks = []
        for (let offset = 0; offset < archive.totalBytes; offset += archive.chunkBytes) {
          const chunk = await send('read-agreement-offline', 'GET', {...selection, exportHandle: handle, offset})
          assert.deepEqual(chunk.archive, archive)
          chunks.push(Buffer.from(chunk.attachments[0].data.base64, 'base64url'))
        }
        const file = Buffer.concat(chunks)
        assert.equal(hash(file), archive.contentId)
        if (format === 'package') {
          const evidence = decodeOfflineAgreementPackage(file)
          assert.equal((await verifyOfflineAgreementProof(evidence, policy(), cryptography)).status, 'verified')
          assert.deepEqual(evidence.qrSets.map(pair => pair.length), [2, 2])
        } else assert.match(file.subarray(0, 8).toString(), /^%PDF-/u)
        const previous = agreementActors.get(secondSigner.identity.assignmentReference)
        agreementActors.set(secondSigner.identity.assignmentReference,
          {...previous, capabilities: ['agreement:sign']})
        try {
          assert.equal((await send('read-agreement-offline', 'GET', {...selection, exportHandle: handle, offset: 0})).status, 404)
        } finally {
          agreementActors.set(secondSigner.identity.assignmentReference, previous)
        }
        const otherAssignment = firstSigner.identity.assignmentReference
        const enrolledKey = agreementKeys.get(otherAssignment)
        agreementKeys.delete(otherAssignment)
        try {
          assert.equal((await send('read-agreement-offline', 'GET', {...selection, exportHandle: handle, offset: 0})).status, 404)
        } finally {
          agreementKeys.set(otherAssignment, enrolledKey)
        }
      }
      assert.equal((await fetch(origin + '/v1/document-index/agreements/' + version + '/offline-package',
        {headers: {authorization: 'Bearer ' + token}})).status, 404)
    })
    const candidate = process.env.ANTIFRAUD_TEST_REGISTERED_AGREEMENT_SDK
    if (candidate) {
      assert.ok(isAbsolute(candidate))
      const {createAgreementApprovalRoute} = await import(pathToFileURL(candidate).href)
      const bffManifest = Buffer.from(encodeAgreementManifest({
        agreementReference: 'agreement:registered-bff', documentContentId: artifactId, signing: 'ordered',
        requiredSigners: enrolledSigners.map(({identity}) => identity.organizationReference),
      }))
      const bffVersion = hash(bffManifest)
      approvedInvitationVersions.add(bffVersion)
      approvedAgreements.set(bffVersion, {manifestBytes: bffManifest, original: scope,
        participants: enrolledSigners.map(({identity}) => identity)})
      const portal = 'https://portal.example.invalid'
      await withRuntime('personal', async origin => {
        let signings = 0
        const requests = []
        const handler = createAgreementApprovalRoute({
          portalOrigin: portal, gatewayEndpoint: origin, allowLoopbackTest: true,
          async resolveSession(cookie) {
            if (cookie === 'session=download') return {
              gatewayAccessToken: accessToken(secondSigner.login, ['agreement:sign', 'agreement:export-offline']),
              agreementCommunication: secondSigner.custody.transport,
            }
            if (cookie === 'session=publisher') return {
              gatewayAccessToken: accessToken(publisherLogin, ['agreement:invite']),
              agreementCommunication: publisherCustody.transport,
            }
            if (cookie !== 'session=registered') return
            return {
              gatewayAccessToken: accessToken(firstSigner.login, ['agreement:sign']),
              agreementCommunication: firstSigner.custody.transport,
              async signReviewedAgreement(intent) {
                signings++
                assert.equal(intent.manifestVersion, bffVersion)
                assert.deepEqual(Buffer.from(intent.payload), bffManifest)
                return makeProof(firstSigner, intent.payload)
              },
            }
          },
          fetch(target, options) {
            requests.push([options.method, new URL(target).pathname])
            return fetch(target, options)
          },
        })
        const endpoint = portal + '/api/documents/agreements'
        const headers = {cookie: 'session=registered', 'sec-fetch-site': 'same-origin'}
        const offline = await handler(new Request(endpoint + '?version=' + version + '&offline=1', {
          headers: {...headers, cookie: 'session=download'},
        }))
        assert.equal(offline.status, 200)
        assert.equal(offline.headers.get('content-type'), gateway.agreementOfflineMediaType)
        const offlineBytes = new Uint8Array(await offline.arrayBuffer())
        const offlinePolicy = policy()
        assert.equal((await verifyOfflineAgreementProof(
          decodeOfflineAgreementPackage(offlineBytes), offlinePolicy, cryptography)).status, 'verified')
        const annex = await handler(new Request(endpoint + '?version=' + version + '&offline=1&format=proof-annex&paper=a4', {
          headers: {...headers, cookie: 'session=download'},
        }))
        assert.equal(annex.status, 200)
        assert.equal(annex.headers.get('content-type'), 'application/pdf')
        const annexBytes = Buffer.from(await annex.arrayBuffer())
        assert.match(annexBytes.subarray(0, 8).toString(), /^%PDF-/u)
        const printEvidence = process.env.ANTIFRAUD_TEST_AGREEMENT_PRINT_EVIDENCE
        if (printEvidence) {
          assert.ok(isAbsolute(printEvidence), 'Provide an absolute output directory for synthetic print evidence.')
          const stamp = new Date(offlinePolicy.now).toISOString().slice(2, 19).replace(/[-:]/gu, '').replace('T', '-utc-')
          const letter = await handler(new Request(endpoint + '?version=' + version + '&offline=1&format=proof-annex&paper=letter', {
            headers: {...headers, cookie: 'session=download'},
          }))
          assert.equal(letter.status, 200)
          const letterBytes = Buffer.from(await letter.arrayBuffer())
          assert.match(letterBytes.subarray(0, 8).toString(), /^%PDF-/u)
          const files = [
            ['synthetic-agreement-annex-a4', 'pdf', annexBytes],
            ['synthetic-agreement-annex-letter', 'pdf', letterBytes],
            ['synthetic-agreement-package', 'json', offlineBytes],
            ['synthetic-agreement-verifier-policy', 'json', JSON.stringify(offlinePolicy, null, 2) + '\n'],
          ]
          await Promise.all(files.map(([name, extension, data]) =>
            writeFile(join(printEvidence, name + '-' + stamp + '.' + extension), data, {mode: 0o600, flag: 'wx'})))
        }
        const publication = await handler(new Request(endpoint + '?action=publish-invitations', {
          method: 'POST', headers: {...headers, cookie: 'session=publisher', origin: portal, 'content-type': 'application/json'},
          body: JSON.stringify({manifestVersion: bffVersion}),
        }))
        assert.equal(publication.status, 200)
        assert.deepEqual(await publication.json(), {manifestVersion: bffVersion, status: 'published'})
        const inbox = await handler(new Request(endpoint + '?inbox=1', {headers}))
        assert.equal(inbox.status, 200)
        assert.ok((await inbox.json()).entries.some(entry => entry.manifestVersion === bffVersion))
        const file = await handler(new Request(endpoint + '?version=' + bffVersion + '&original=1', {headers}))
        assert.equal(file.status, 200)
        assert.deepEqual(Buffer.from(await file.arrayBuffer()), bytes)
        const review = await handler(new Request(endpoint + '?version=' + bffVersion, {headers}))
        assert.equal(review.status, 200)
        const {reviewBinding} = await review.json()
        const submit = await handler(new Request(endpoint, {
          method: 'POST', headers: {...headers, origin: portal, 'content-type': 'application/json'},
          body: JSON.stringify({manifestVersion: bffVersion, reviewBinding}),
        }))
        assert.equal(submit.status, 200)
        assert.deepEqual(await submit.json(), {
          manifestVersion: bffVersion, status: 'awaiting-signatures', signedCount: 1, requiredCount: 2,
        })
        assert.equal(signings, 1)
        assert.ok(requests.length > 5 && requests.every(([method, path]) => method === 'POST'
          && /^\/v1\/didcomm\/communications(?:\/_result)?$/u.test(path)))
      })
    }
    const browserProfiles = [
      ['personal', 'independent', process.env.ANTIFRAUD_TEST_AGREEMENT_PERSONAL_ROOT],
      ['professional', 'ordered', process.env.ANTIFRAUD_TEST_AGREEMENT_PROFESSIONAL_ROOT],
    ]
    if (browserProfiles.some(([, , root]) => root)) {
      const playwrightModule = process.env.ANTIFRAUD_TEST_PLAYWRIGHT_MODULE ?? ''
      assert.ok(isAbsolute(playwrightModule))
      for (const [profile, signing, root] of browserProfiles) {
        await child.test('registered agreement browser for ' + profile, async () => {
          assert.ok(root && isAbsolute(root))
          const reference = 'agreement:browser-' + signing
          const selected = Buffer.from(encodeAgreementManifest({
            agreementReference: reference, documentContentId: artifactId, signing,
            requiredSigners: enrolledSigners.map(({identity}) => identity.organizationReference),
          }))
          const currentVersion = hash(selected)
          approvedInvitationVersions.add(currentVersion)
          approvedAgreements.set(currentVersion, {manifestBytes: selected, original: scope,
            participants: enrolledSigners.map(({identity}) => identity)})
          const proofs = []
          const expectedOrder = signing === 'ordered' ? enrolledSigners : [secondSigner, firstSigner]
          const actors = Object.fromEntries(enrolledSigners.map((signer, index) => [index ? 'second' : 'first', {
            credential: () => accessToken(signer.login, ['agreement:sign', 'agreement:export-offline']),
            custody: signer.custody, signingOperation: 'signReviewedAgreement',
            async sign(intent) {
              assert.equal(intent.manifestVersion, currentVersion)
              assert.equal(intent.keyId, signer.key.publicJWKey.kid)
              assert.equal(signer, expectedOrder[proofs.length])
              const payload = Buffer.from(intent.payload, 'base64')
              const expected = signing === 'ordered' && proofs.length === 1
                ? buildDocumentCountersignaturePayload(selected, proofs[0]) : selected
              assert.deepEqual(payload, Buffer.from(expected))
              const proof = await makeProof(signer, payload)
              proofs.push(proof)
              return proof
            },
          }]))
          actors.publisher = {credential: () => accessToken(publisherLogin, ['agreement:invite']), custody: publisherCustody}
          await withRuntime('personal', origin => verifyAgreementPortal(root, {
            playwrightModule, node: process.env.ANTIFRAUD_TEST_PORTAL_NODE, gateway: origin, actors,
            version: currentVersion, reference, signing, original: bytes,
            async verifyOffline(file) {
              const evidence = decodeOfflineAgreementPackage(file)
              assert.deepEqual(Buffer.from(evidence.original), bytes)
              assert.equal((await verifyOfflineAgreementProof(evidence, policy(selected), cryptography)).status, 'verified')
              assert.deepEqual(evidence.qrSets.map(pair => pair.length), [2, 2])
            },
            async withdraw(check) {
              const holder = expectedOrder[1].identity.assignmentReference
              const current = agreementActors.get(holder)
              agreementActors.set(holder, {...current, capabilities: ['agreement:sign']})
              try {await check()} finally {agreementActors.set(holder, current)}
            },
          }))
          await withRuntime('personal', async origin => {
            assert.equal((await fetch(origin + '/readyz')).status, 200)
            const persisted = gateway.createVaultAgreementProofRepository(vaultFor(reader), personal.vaultScope, keys)
            assert.deepEqual((await persisted.read(currentVersion)).map(row => row.proof), proofs)
          })
        })
      }
    }
    assert.equal((await writer.client.collection(personal.collectionPrefix + 'agreement_proofs').get()).empty, true)
  })
  async function exchangeCommand(origin, command, {token: selectedToken = token, custody = transport, id = randomUUID()} = {}) {
    const envelope = sealedRequests.get(id) ?? await custody.seal({id, thid: id, body: {
      data: [{id: 'invoice-command', type: 'Communication', relationships: {
        operationDocument: {data: {type: 'Attachment', id: 'work'}},
      }}],
    }, attachments: [{id: 'work', media_type: 'application/vnd.api+json', data: {json: {data: [command]}}}]})
    sealedRequests.set(id, envelope)
    const exchange = (suffix = '') => fetch(origin + '/v1/didcomm/communications' + suffix, {
      method: 'POST', headers: {authorization: 'Bearer ' + selectedToken, 'content-type': 'application/json'},
      body: JSON.stringify({request: envelope}),
    })
    const submitted = await exchange()
    if (submitted.status !== 202) return {status: submitted.status}
    const result = await exchange('/_result')
    assert.equal(result.status, 200)
    const reply = await custody.openVerifiedReply((await result.json()).response)
    assert.equal(reply.inReplyTo, id)
    assert.equal(reply.threadId, id)
    return {status: result.status, ...reply.results[0], ...(reply.attachments && {attachments: reply.attachments})}
  }
  await t.test('configured document sections use the approved catalog and Vault through encrypted POST', async () => {
    const {section, providerReference, documentReference: providerDocumentReference} = sectionProvider
    const classification = 'https://schema.org/DigitalDocument'
    const revision = 'synthetic-section-catalog'
    const {catalog, approvals} = first.enrollment.documentSectionCatalog
    assert.deepEqual(await catalog.record(scope, {
      revision, sourceReference: 'urn:approved:section-test',
      sections: [{id: section, label: 'Agreements', classifications: [{id: classification, mediaTypes: ['application/pdf']}],
        readGroups: ['group:billing'], writeGroups: ['group:billing']}],
    }), await catalog.get(scope, revision))
    const approval = await approvals.change({scope, expectedRevision: null, catalogRevision: revision,
      decisionReference: 'approved:section-catalog'})
    assert.ok(approval)
    assert.equal(await second.enrollment.documentSectionCatalog.catalog.get(scope, revision), undefined)

    const original = Buffer.from('%PDF-1.4\nSynthetic agreement source\n%%EOF\n')
    const digest = createHash('sha3-384').update(original).digest()
    const sectionArtifactId = buildSha3_384EvidenceContentIdFromDigest(digest)
    const documentReference = 'urn:document:approved-section-test'
    const descriptor = {name: 'Synthetic agreement', additionalType: classification, version: '1'}
    const attachmentId = 'urn:attachment:approved-section-test'
    const attachment = {id: attachmentId, mediaType: 'application/pdf', contentSize: original.length,
      contentUrl: '/v1/confidential-artifacts/' + sectionArtifactId, digestAlgorithm: 'sha3-384',
      digest: digest.toString('base64'), contentId: sectionArtifactId}
    const upload = {
      document: {manifest: {...descriptor, id: 'urn:manifest:approved-section-test'},
        documents: [{...descriptor, id: documentReference, attachment}]},
      attachment: buildDidCommInlineBinaryAttachment({id: attachmentId, mediaType: attachment.mediaType, bytes: original}),
      fileName: 'agreement.pdf',
    }
    const sectionToken = accessToken(binding, ['document-section:read', 'document-section:write', 'document:register', 'document:read-own'])
    function client(origin) {
      return new AntifraudGatewayClient({baseUrl: origin, bearerCredential: async () => sectionToken,
        invoiceCommunication: transport, registeredSectionReads: true, allowLocalTestEndpoint: true,
        fetch(url, init) {
          assert.equal(init.method, 'POST')
          assert.match(new URL(url).pathname, /^\/v1\/didcomm\/communications(?:\/_result)?$/u)
          return fetch(url, init)
        }})
    }

    const linkedSelection = {documentReference: 'urn:document:approved-linked-section-test',
      classification, providerReference, providerDocumentReference}
    let filed
    let linked
    await withRuntime('personal', async origin => {
      const sdk = client(origin)
      assert.deepEqual((await sdk.listDocumentSections()).map(item => item.id), [section])
      filed = await sdk.uploadSectionDocument(section, upload)
      assert.deepEqual(await sdk.uploadSectionDocument(section, upload), filed)
      await assert.rejects(sdk.linkSectionDocument(section, linkedSelection), {status: 404})
      assert.ok(await first.enrollment.providers.change(sectionProvider, null, 'reader:approved-agreements'))
      linked = await sdk.linkSectionDocument(section, linkedSelection)
      const headers = {authorization: 'Bearer ' + sectionToken}
      assert.equal((await fetch(origin + '/v1/document-index/sections/' + section, {headers})).status, 404)
      assert.equal((await fetch(origin + '/v1/confidential-artifacts/' + sectionArtifactId, {headers})).status, 404)
    })
    assert.equal((await writer.client.collection(personal.collectionPrefix + 'section_document_index').get()).empty, true)
    await withRuntime('personal', async origin => {
      const sdk = client(origin)
      assert.deepEqual((await sdk.listSectionDocuments(section)).entries.toSorted((a, b) => a.entryId.localeCompare(b.entryId)),
        [filed, linked].toSorted((a, b) => a.entryId.localeCompare(b.entryId)))
      const retrieved = await sdk.readSectionDocument(section, filed.entryId, sectionArtifactId)
      assert.deepEqual(Buffer.from(retrieved.bytes), original)
      const linkedCopy = await sdk.readSectionDocument(section, linked.entryId, linked.artifactId)
      assert.deepEqual(Buffer.from(linkedCopy.bytes), linkedOriginal)
      const admission = await first.enrollment.providers.get(sectionProvider)
      assert.ok(await first.enrollment.providers.change(sectionProvider, admission.revision, null))
      await assert.rejects(sdk.readSectionDocument(section, linked.entryId, linked.artifactId), {status: 404})
      assert.ok(await reopened.enrollment.documentSectionCatalog.approvals.change({
        scope, expectedRevision: approval, catalogRevision: null, decisionReference: 'approved:section-catalog',
      }))
      assert.deepEqual(await sdk.listDocumentSections(), [])
      await assert.rejects(sdk.readSectionDocument(section, filed.entryId, sectionArtifactId), {status: 404})
    })
  })

  function exchangeSettlement(origin, receiptReference, invoiceVersion = manifestVersion) {
    const request = receiptReference
      ? {method: 'POST', operation: 'record-invoice-settlement-receipt'}
      : {method: 'GET', operation: 'read-invoice-settlement'}
    return exchangeCommand(origin, {type: 'Invoice', id: invoiceReference, meta: {request, manifestVersion: invoiceVersion,
      ...(receiptReference && {receiptReference})}})
  }

  assert.equal(await first.enrollment.admissions.admitSource({
    binding: issuerBinding, identity: issuerActor, expiresAt: Math.floor(Date.now() / 1000) + 120,
  }), true)
  assert.ok(await first.enrollment.communications.change({
    selection: {binding: issuerBinding, principal: {kind: 'source', actor: issuerActor}},
    custodyReference: 'registered-source-custody', expectedRevision: null, decisionReference: 'approved:communication',
  }))
  const request = {invoiceReference, participant: issuerParticipant, recipient: scope, issuerReference,
    manifestBytes, originals: evidence.originals, expiresAt: Date.now() + 120000}
  const approvals = first.enrollment.invoiceIssuanceApprovals
  assert.equal(await approvals.approve({decisionReference: 'denied', request}), false)
  assert.equal(await approvals.approve({decisionReference: 'approved:issue', request}), true)
  await withRuntime('personal', async origin => {
    const issue = (method, operation, id, fields) => exchangeCommand(origin,
      {type: 'InvoiceIndex', id, meta: {request: {method, operation}, ...fields}},
      {token: issuerToken, custody: issuerCustody.transport})
    const legacy = await fetch(origin + '/v1/document-index/invoice-issuance/requests', {
      headers: {authorization: 'Bearer ' + issuerToken},
    })
    assert.equal(legacy.status, 404)
    const {status, entry} = await issue('POST', 'stage-invoice-issuance', invoiceReference)
    assert.equal(status, 200)
    assert.equal(entry.manifestVersion, manifestVersion)
    const {attachments} = await issue('GET', 'read-invoice-issuance-manifest', entry.requestId, {manifestVersion, offset: 0})
    assert.deepEqual(Buffer.from(attachments[0].data.base64, 'base64url'), Buffer.from(manifestBytes))
    const commit = () => issue('POST', 'commit-invoice-issuance', entry.requestId, {manifestVersion, proof})
    for (let attempt = 0; attempt < 2; attempt++) {
      assert.deepEqual((await commit()).receipt, {status: 'registered', manifestVersion})
    }
    assert.equal(await approvals.withdraw({decisionReference: 'approved:withdraw', participant: issuerParticipant, invoiceReference}), true)
    assert.deepEqual(await commit(), {status: 404})
  })
  const persisted = await reopened.source.invoiceProofs.resolveEvidence(scope, artifactId)
  assert.equal(persisted.proof, proof)
  assert.equal((await reopened.source.invoiceProofs.resolveEvidence(scope, ublId)).proof, proof)
  const verifier = new gateway.InvoiceProofVerification({...reopened.source.invoiceProofs, index: {
    exactEntry: reopened.source.invoiceIndexRepository.get,
  }})
  assert.equal((await verifier.checkForGrant(scope, artifactId, 'uploaded')).status, 'verified')
  await withRuntime('personal', async origin => {
    const legacy = await fetch(origin + '/v1/document-index/invoice-settlements/' + invoiceReference,
      {headers: {authorization: 'Bearer ' + token}})
    assert.equal(legacy.status, 404)
    const directRecord = await fetch(origin + '/v1/document-index/invoice-settlements/' + invoiceReference, {
      method: 'POST', headers: {authorization: 'Bearer ' + token, 'content-type': 'application/json'},
      body: JSON.stringify({receiptReference: 'synthetic-payment'}),
    })
    assert.equal(directRecord.status, 404)
    assert.deepEqual(await exchangeSettlement(origin, undefined, hash('wrong invoice version')), {status: 404})
    const [paid, replay] = await Promise.all([
      exchangeSettlement(origin, 'synthetic-payment'), exchangeSettlement(origin, 'synthetic-payment'),
    ])
    assert.deepEqual(replay, paid)
    assert.equal(paid.receiptRecorded, true)
    assert.equal(paid.settlement.invoiceBalanceMinor, 0)
    assert.equal(paid.settlement.ownerReimbursementBalanceMinor, 8000)
    const reimbursed = await exchangeSettlement(origin, 'synthetic-reimbursement')
    assert.equal(reimbursed.receiptRecorded, true)
    assert.equal(reimbursed.settlement.ownerReimbursementBalanceMinor, 0)
  })
  assert.equal(await second.enrollment.admissions.admitSource({
    binding, identity: actor, expiresAt: Math.floor(Date.now() / 1000) + 120,
  }), true)
  assert.ok(await second.enrollment.communications.change({
    selection: {binding, principal: {kind: 'source', actor}}, custodyReference: 'registered-source-custody',
    expectedRevision: null, decisionReference: 'approved:communication',
  }))
  await withRuntime('professional', async origin => {
    assert.deepEqual(await exchangeSettlement(origin), {status: 404})
  })
  await withRuntime('personal', async origin => {
    const {status, settlement} = await exchangeSettlement(origin)
    assert.equal(status, 200)
    assert.equal(settlement.invoiceVersion, manifestVersion)
    assert.equal(settlement.ownerResponsibilityMinor, 2000)
    assert.equal(settlement.insurerResponsibilityMinor, 8000)
    assert.equal(settlement.ownerReimbursementBalanceMinor, 0)
    payerAvailable = false
    assert.deepEqual(await exchangeSettlement(origin), {status: 404})
    payerAvailable = true
  })
  for (const [connection, client] of accountingClients) {
    const recipient = connections.get(connection)
    assert.equal(await first.enrollment.admissions.admitWorkload({
      binding: client.binding, identity: recipient, connectionReference: connection,
      expiresAt: Math.floor(Date.now() / 1000) + 120,
    }), true)
    assert.ok(await first.enrollment.communications.change({
      selection: {binding: client.binding, principal: {kind: 'disclosed', recipient}},
      custodyReference: 'registered-accounting-custody', expectedRevision: null, decisionReference: 'approved:communication',
    }))
  }
  const readAccountingOriginal = (origin, entry, representation, connection = 'erpnext') => {
    const client = accountingClients.get(connection)
    return exchangeCommand(origin, {type: 'DigitalDocument', id: entry.artifactId, meta: {
      request: {operation: 'read-disclosed-invoice-chunk', method: 'GET'},
      grantId: entry.id, manifestVersion, representation, offset: 0,
    }}, {token: accessToken(client.binding, workloadScopes, workloadAudience), custody: client.transport})
  }
  let pdfGrant
  let ublGrant
  await withRuntime('personal', async origin => {
    const headers = {authorization: 'Bearer ' + token, 'content-type': 'application/json'}
    const direct = origin + '/v1/document-index/invoices/' + artifactId + '/disclosures'
    assert.equal((await fetch(direct, {headers})).status, 404)
    const expiresAt = Date.now() + 120000
    const grant = (id, operation, method, fields, messageId) => exchangeCommand(origin,
      {id, type: 'InvoiceIndex', meta: {request: {operation, method}, ...fields}}, {id: messageId})
    const fileGrant = (artifact, messageId) => grant(artifact, 'create-indexed-invoice-grant', 'POST',
      {recipientReference: 'erpnext', expiresAt}, messageId)
    const grantMessage = randomUUID()
    pdfGrant = (await fileGrant(artifactId, grantMessage)).entry
    assert.equal(pdfGrant.artifactId, artifactId)
    assert.deepEqual((await fileGrant(artifactId, grantMessage)).entry, pdfGrant)
    ublGrant = (await fileGrant(ublId)).entry
    assert.equal(ublGrant.artifactId, ublId)
    const list = await grant(artifactId, 'list-indexed-invoice-grants', 'GET', {})
    assert.deepEqual(list.page.entries, [{...pdfGrant, recipientReference: 'erpnext'}])
    const pdfDownload = await readAccountingOriginal(origin, pdfGrant, 'invoice-pdf')
    const ublDownload = await readAccountingOriginal(origin, ublGrant, 'invoice-ubl')
    assert.equal(pdfDownload.status, 200)
    assert.equal(ublDownload.status, 200)
    assert.equal(pdfDownload.receipt.manifestVersion, manifestVersion)
    assert.equal(ublDownload.receipt.manifestVersion, manifestVersion)
    assert.deepEqual(Buffer.from(pdfDownload.attachments[0].data.base64, 'base64url'), bytes)
    assert.deepEqual(Buffer.from(ublDownload.attachments[0].data.base64, 'base64url'), ubl)
    assert.deepEqual(await readAccountingOriginal(origin, pdfGrant, 'invoice-pdf', 'other-installation'), {status: 404})
    assert.equal((await fetch(direct + '/' + pdfGrant.id, {method: 'DELETE', headers})).status, 404)
    const revoke = await grant(artifactId, 'revoke-indexed-invoice-grant', 'DELETE', {grantId: pdfGrant.id})
    assert.deepEqual(revoke.revocation, {artifactId, grantId: pdfGrant.id, revoked: true})
  })
  await withRuntime('personal', async origin => {
    assert.deepEqual(await readAccountingOriginal(origin, pdfGrant, 'invoice-pdf'), {status: 404})
    assert.equal((await readAccountingOriginal(origin, ublGrant, 'invoice-ubl')).status, 200)
  })
  const grantRows = await vaultFor(reader).listContainersInSection(
    personal.collectionPrefix + 'documents', 'document_disclosures')
  assert.equal(grantRows.length, 2)
  assert.equal((await reader.client.collection(personal.collectionPrefix + 'document_disclosures').get()).empty, true)
  assert.equal((await reopened.source.disclosureRepository.get(pdfGrant.id)).revoked, true)
  assert.equal((await reopened.source.disclosureRepository.get(ublGrant.id)).revoked, false)
  const accountingAudit = await reader.client.collection(personal.collectionPrefix + 'invoice_workload_audit').get()
  assert.ok(accountingAudit.size > 0)
  const standingScopes = ['document:read-own', 'document:disclose', 'document:disclose-future']
  const standingToken = accessToken(binding, standingScopes)
  const standingPortals = [process.env.ANTIFRAUD_TEST_STANDING_PERSONAL_ROOT, process.env.ANTIFRAUD_TEST_STANDING_PROFESSIONAL_ROOT].filter(Boolean)
  for (const root of standingPortals) {
    assert.ok(isAbsolute(root))
    await withRuntime('personal', async origin => {
      const documentRecipients = [{reference: 'erpnext', label: 'ERPNext accounting'}]
      let ruleId
      await withRegisteredDocumentPortal(root, {
        actors: {buyer: {credential: () => accessToken(binding, standingScopes), custody: {transport}, documentRecipients}},
        gateway: origin, playwrightModule: process.env.ANTIFRAUD_TEST_PLAYWRIGHT_MODULE,
      }, '/api/documents/standing-invoices', async ({open}) => {
        const page = await open('buyer')
        await page.getByRole('button', {name: 'View saved invoices'}).click()
        await page.getByRole('listitem').filter({hasText: artifactId}).getByRole('button', {name: 'Manage access', exact: true}).click()
        await page.getByRole('button', {name: 'Manage future invoice access', exact: true}).click()
        await page.getByLabel('Future invoice accounting connection', {exact: true}).selectOption('erpnext')
        await page.getByLabel('Future invoice access duration', {exact: true}).selectOption('1')
        await page.getByRole('checkbox', {name: /Allow this connection to read only new verified invoices/u}).check()
        const submitted = page.waitForResponse(response => new URL(response.url()).pathname === '/api/documents/standing-invoices'
          && response.request().method() === 'POST' && response.request().postDataJSON()?.action === 'authorize', {timeout: 15_000})
        await page.getByRole('button', {name: 'Authorize future invoices', exact: true}).click()
        assert.equal((await submitted).status(), 201)
        await page.getByText('Future invoices authorized.', {exact: true}).waitFor()
        const rules = await reopened.source.disclosureRepository.listStandingInvoiceRules(scope, issuerReference)
        assert.equal(rules.length, 1)
        const [rule] = rules
        assert.equal(rule.recipientReference, 'erpnext')
        assert.equal(rule.entry.artifactId, artifactId)
        ruleId = rule.entry.id
        const withdrawal = page.waitForResponse(response => new URL(response.url()).pathname === '/api/documents/standing-invoices'
          && response.request().method() === 'POST' && response.request().postDataJSON()?.action === 'withdraw', {timeout: 15_000})
        await page.getByRole('button', {name: 'Withdraw future invoice access for ERPNext accounting', exact: true}).click()
        assert.equal((await withdrawal).status(), 204)
        await page.getByText('No active future invoice permissions.', {exact: true}).waitFor()
      })
      assert.equal((await reopened.source.disclosureRepository.get(ruleId)).revoked, true)
    })
  }
  const standing = (origin, operation, method, fields, id) => exchangeCommand(origin,
    {id: artifactId, type: 'InvoiceIndex', meta: {request: {operation, method}, ...fields}}, {token: standingToken, id})
  const expiresAt = Date.now() + 240000
  const standingCommand = {recipientReference: 'erpnext', expiresAt}
  const standingJob = randomUUID()
  let standingRule
  await withRuntime('personal', async origin => {
    const legacy = origin + '/v1/document-index/invoices/' + artifactId + '/standing-disclosures'
    for (const method of ['GET', 'POST', 'DELETE']) {
      const url = method === 'DELETE' ? legacy + '/' + randomUUID() : legacy
      assert.equal((await fetch(url, {method, headers: {authorization: 'Bearer ' + standingToken}})).status, 404)
    }
    const create = () => standing(origin, 'create-standing-invoice-grant', 'POST', standingCommand, standingJob)
    const created = await create()
    assert.equal(created.status, 200)
    standingRule = created.entry
    assert.equal(standingRule.issuerReference, issuerReference)
    assert.equal(standingRule.artifactId, artifactId)
    const directRevoke = await fetch(origin + '/v1/document-disclosures/' + standingRule.id, {
      method: 'DELETE', headers: {authorization: 'Bearer ' + standingToken},
    })
    assert.equal(directRevoke.status, 404)
    assert.deepEqual(await create(), created)
  })
  await withRuntime('professional', async origin => {
    assert.deepEqual((await standing(origin, 'list-standing-invoice-grants', 'GET', {})).page, {entries: []})
    const withdraw = await standing(origin, 'revoke-standing-invoice-grant', 'DELETE', {grantId: standingRule.id})
    assert.equal(withdraw.status, 404)
  })
  const rotated = await first.enrollment.invoiceIssuers.change({...admission, keyId: replacementKey.kid,
    expectedRevision: revision})
  assert.ok(rotated)
  assert.equal((await reopened.source.invoiceProofs.resolveTrustedIssuer(issuerReference, scope)).key.kid, replacementKey.kid)
  assert.equal((await verifier.checkForGrant(scope, artifactId, 'uploaded')).status, 'verified')
  assert.ok(await first.enrollment.invoiceIssuers.change({...admission, expectedRevision: rotated,
    operation: 'revoke', decisionReference: 'approved:revoke'}))
  assert.equal((await verifier.checkForGrant(scope, artifactId, 'uploaded')).status, 'unavailable')
  await withRuntime('personal', async origin => {
    const listed = await standing(origin, 'list-standing-invoice-grants', 'GET', {})
    assert.deepEqual(listed.page, {entries: [{...standingRule, recipientReference: 'erpnext'}]})
    const {revocation} = await standing(origin, 'revoke-standing-invoice-grant', 'DELETE', {grantId: standingRule.id})
    assert.deepEqual(revocation, {artifactId, grantId: standingRule.id, revoked: true})
    assert.deepEqual((await standing(origin, 'list-standing-invoice-grants', 'GET', {})).page, {entries: []})
  })
  assert.equal((await reopened.source.disclosureRepository.get(standingRule.id)).revoked, true)
  if (openPortalVault) {
    const shared = openPortalVault(reader.client, personal.vaultScope)
    const revocations = await shared.listContainersInSection(personal.collectionPrefix + 'documents', 'document_disclosure_revocations')
    assert.equal(revocations.length, 2 + standingPortals.length)
    assert.equal(revocations.every(record => record.revoked === true && /^[a-f0-9]{64}$/u.test(record.id)), true)
  }

  const settlementVault = personal.collectionPrefix + 'documents'
  const settled = await vaultFor(reader).listContainersInSection(settlementVault, 'invoice_settlements')
  const boundReceipts = await vaultFor(reader).listContainersInSection(settlementVault, 'invoice_settlement_receipt_bindings')
  assert.equal(settled.length, 1)
  assert.equal(boundReceipts.length, 3)
  assert.equal((await vaultFor(professionalClient).listContainersInSection(
    professional.collectionPrefix + 'documents', 'invoice_settlements')).length, 0)
  for (const row of [...settled, ...boundReceipts]) {
    for (const secret of [scope.organizationReference, invoiceReference, 'synthetic-payment', 'synthetic-reimbursement']) {
      assert.equal(JSON.stringify(row).includes(secret), false)
    }
  }
  const [personalRows, professionalRows] = await Promise.all(
    [[reader, personal], [professionalClient, professional]].map(([storage, persistence]) =>
      vaultFor(storage).listContainersInSection(persistence.collectionPrefix + 'documents', 'invoice_document_index')),
  )
  assert.equal(personalRows.length, 2)
  assert.equal(professionalRows.length, 1)
  assert.ok(personalRows.every(row => row.id !== professionalRows[0].id))
  for (const [storage, persistence] of [[reader, personal], [professionalClient, professional]]) {
    for (const section of ['invoice_document_index', 'invoice_proofs', 'invoice_issuance_approvals',
      'invoice_issuance_requests', 'invoice_settlements', 'invoice_settlement_receipt_bindings']) {
      assert.equal((await storage.client.collection(persistence.collectionPrefix + section).limit(1).get()).empty, true)
    }
  }
  const paginatedOwner = {...scope, organizationReference: 'synthetic-pagination'}
  const index = first.source.invoiceIndexRepository
  const paginated = Array.from({length: 26}, (_, number) => ({...personalEntry,
    artifactId: buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update('indexed invoice ' + number).digest())}))
  for (const entry of paginated) await index.record(paginatedOwner, entry)
  const targetIndex = reopened.source.invoiceIndexRepository
  const page = await targetIndex.list(paginatedOwner)
  assert.equal(page.entries.length, 25)
  assert.ok(page.nextCursor)
  const rest = await targetIndex.list(paginatedOwner, page.nextCursor)
  assert.equal(rest.entries.length, 1)
  assert.deepEqual([...page.entries, ...rest.entries].map(entry => entry.artifactId).sort(),
    paginated.map(entry => entry.artifactId).sort())
  const extra = {...reservation,
    artifactId: buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update('extra original').digest())}
  for (const profile of [personal, professional]) {
    const {source} = compose(profile === personal ? reader : professionalClient, profile)
    await source.reserveDocumentUpload(actor, reservation)
    if (profile === professional) await source.reserveDocumentUpload(actor, {...reservation, placement: 'section'})
    await assert.rejects(source.reserveDocumentUpload(actor, extra), {code: 'limit'})
  }
})

// Use a real, unpaid session only for the explicit issuer readiness gate.
async function openRealSandboxCheckout(t, tenantId, offerId) {
  const credential = process.env.STRIPE_SECRET_KEY
  if (!/^(rk|sk)_test_[A-Za-z0-9_]+$/u.test(credential ?? '')) throw new Error('The live test requires an authorized Stripe Sandbox key.')
  async function post(path, body) {
    const response = await fetch('https://api.stripe.com/v1/checkout/sessions' + path, {method: 'POST', body, redirect: 'error',
      signal: AbortSignal.timeout(12_000), headers: {authorization: 'Bearer ' + credential}})
    if (!response.ok) {
      await response.body?.cancel()
      throw new Error('Stripe Sandbox returned HTTP ' + response.status + '.')
    }
    return response.json()
  }
  const checkout = await post('', new URLSearchParams({
    mode: 'payment', client_reference_id: tenantId, 'metadata[offerId]': offerId, 'metadata[quantity]': '2',
    'line_items[0][price_data][currency]': 'cad', 'line_items[0][price_data][unit_amount]': '125',
    'line_items[0][price_data][product_data][name]': 'Synthetic licence destination test',
    'line_items[0][quantity]': '2', success_url: 'https://example.invalid/success', cancel_url: 'https://example.invalid/cancel',
  }))
  if (checkout.livemode !== false || !/^cs_test_[A-Za-z0-9_]+$/u.test(checkout.id ?? '')) {
    throw new Error('The provider did not return a Stripe Sandbox session.')
  }
  t.after(async () => {
    const expired = await post('/' + checkout.id + '/expire')
    assert.equal(expired.status, 'expired')
    assert.equal(expired.payment_status, 'unpaid')
  })
  return {id: checkout.id, url: checkout.url, credential}
}
