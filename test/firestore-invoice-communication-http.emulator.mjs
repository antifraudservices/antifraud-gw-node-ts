// Flow contract:
// A paid checkout keeps the exact buyer scope even if the destination index and its URL are reused.
// 1. A registered accounting client seals an invoice-verification Communication to the Gateway.
// 2. HTTPS submission acknowledges the admitted request without disclosing invoice data. Direct GET cannot disclose proof, originals or receipt references to the same buyer, including via generic artifact and disclosure routes.
// 3. The actual invoice proof manager verifies the signed manifest and exact indexed originals.
// 4. A restarted Gateway returns the protected reply for the exact request. A concurrent retry cannot commit twice.
// 5. A substituted envelope, a foreign scope and a revoked assignment cannot retrieve the committed invoice evidence.
// 6. Discover the current signed version over encrypted POST without a prior version. A changed receipt binding or foreign organization withholds it. With the packed SDK candidate, use only encrypted POST to recover the complete multi-chunk PDF, UBL and receipt. Revoke during PDF retrieval and verify no partial response.
// 7. With the configured Gateway, signed OAuth source tokens, CH Personal checkout and packed SOS SDK, exercise the normal portal PDF and FHIR routes with the registered authority.
// 8. Bind CH Professional and the accounting workload to separate persisted grants and registered custody. Reuse the actual delegated routes and the ERPNext worker, verify that both health projections preserve the invoice total and currency, deny a different installation or withdrawn grant, and keep plaintext originals off the Gateway HTTP transport. Direct legacy proof, file and receipt GETs fail for the same authorized worker.
// 9. With the exact SOS Order captured at the Professional BFF or a retained paid SOS Gateway collection, leave the provider-confirmed PDF, UBL and receipt unchanged through signing, disclosure and ERPNext import. Deny a substituted accounting readback before importing from the verified version.
// 10. Repeat with a zero-EUR sandbox Checkout fixture and preserve the no-payment-required receipt through the real ERP.
// 11. With the Professional licence worker candidate, finish a filed licence order only after the registered buyer reads the exact PDF, UBL and checkout receipt. A withdrawn buyer read withholds confirmation.
// 12. The clinic emergency worker reads the filed PDF and UBL through registered recipient custody and withholds confirmation on revocation.
// 13. With the SDK candidate, confirm a manual invoice upload on its POST and deny a subsequent direct GET.
// 14. An enrolled owner reads a bounded invoice page by encrypted POST. The same source cannot use direct GET and a withdrawn or foreign session cannot recover the reply.
// 15. Open and revoke each buyer browser session with the registered source issuer and prove its admitted bearer against the Gateway. Start both real Antifraud portals. In Chromium, read the signed PDF, UBL and receipt, file and download fresh PDF and XML originals, and confirm the exact protected bytes. With registered invoice paging enabled, the BFF uses only encrypted POST for the index, proof and original bytes. A foreign tenant and a withdrawn session cannot reuse the download.
// 16. An enrolled invoice writer submits the maximum-size PDF as a DIDComm attachment. The protected vault and index retain the exact bytes once, a foreign source or withdrawn writer cannot recover the receipt, and the direct upload route refuses the invoice.
// 17. Preview and file a provider invoice through registered Communications. Deny substitutions, cross-tenant retrieval and revoked provider access.
// 18. Issue, list and revoke one invoice grant as an enrolled owner. A replay preserves exactly one grant, and withdrawal blocks its original recipient.
// 19. Recover a version-pinned original through encrypted chunks with source read scope. A foreign or withdrawn source cannot recover the same sealed response.
// 20. Export an exact PDF signature annex through registered HTTPS in both paper sizes. Deny direct download, a wrong invoice version, missing export authority and a previously sealed result after issuer or holder withdrawal.

// 21. Prepare one trusted offline file, recover all its exact encrypted chunks and deny an old authority revision or revoked holder.
// With the actual document portals, file and reopen exact section originals through registered custody and deny a withdrawn reader. Durable section metadata and sealed originals stay scoped in Firestore.
// 22. Stage, preview, read exact originals and submit the enrolled issuer proof through registered encrypted POST jobs. After approval withdrawal, withhold sealed reviews and receipts while retaining the committed buyer proof.
// 23. Check current issuer and buyer enrollment for the exact paid Offer before filing. Refuse another buyer and withdrawn enrollment without sending any invoice. With the Professional worker and its installed candidate, stage the issuance approval from the confirmed paid Order, then sign and read back all three exact originals with separate issuer and buyer authorization before ERPNext import. Independently read the exact paid Stripe Sandbox session and match the SOS Offer, buyer and totals before forwarding that session. Deny further filing after issuer enrollment withdrawal.
// 25. Discover education booklet versions through registered encrypted POST. Scope discovery to the holder, keep entries private, and withhold previously sealed metadata after access withdrawal. With the packed SDK and BFF, download both annex page sizes over encrypted POST and deny a direct file request or a withdrawn holder.
// 26. Recover the exact JSON booklet from multiple encrypted Vault slices through the packed SDK and BFF. Deny a copied version on a foreign session, a direct download on the registered profile and a package after authorization withdrawal.
// 27. With the packed SDK in both real portal checkouts, list as the holder and download exact originals and both PDF sizes. Deny a foreign browser and a later withdrawal, and observe only encrypted Gateway POSTs.
// 24. The mounted licence worker starts with an empty buyer Vault. An employee of the verified buyer reads the exact paid collection under a separate assignment and loses access when that assignment is withdrawn. The same executable used by the CH Professional browser runner imports through its enrolled ERPNext installation, then denies a different installation and a withdrawn grant.
// The archived conflict profile uses an existing invoice with a different ERPNext proof and checks that the draft is unchanged.
// With the SOS PostgreSQL Vault, reopen the signed PDF, UBL and receipt, import through real ERPNext and read back withdrawal from an independent Vault client. The HTTPS job queue uses the same scoped Vault.
import {FirestoreGatewayDocumentBackend, NamespacedGatewayDocumentStore} from '../dist/demo-persistence.js'
import {createInvoiceOfflineExports} from '../dist/invoice-offline-exports.js'
import {createVaultOfflineExportDocuments} from '../dist/vault-invoice-offline-exports.js'
import assert from 'node:assert/strict'
import {execFileSync, spawn} from 'node:child_process'
import {createServer as createHttpServer} from 'node:http'
import {createHash, generateKeyPairSync, randomBytes, randomUUID, sign} from 'node:crypto'
import {once} from 'node:events'
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises'
import {createServer, request} from 'node:https'
import {createRequire} from 'node:module'
import {tmpdir} from 'node:os'
import {dirname, isAbsolute, join} from 'node:path'
import test from 'node:test'
import {fileURLToPath, pathToFileURL} from 'node:url'
import {NodeManagedWallet} from 'antifraud-sdk-node-ts'
import {Firestore} from '@google-cloud/firestore'
import {PDFDocument, PageSizes} from 'pdf-lib'
import {canonicalRequestDigest} from 'antifraud-data-utils-ts/clearing-house'
import {buildDidCommInlineBinaryAttachment, buildSha3_384EvidenceContentIdFromDigest, encodeInvoiceDocumentManifest} from 'antifraud-data-utils-ts'
import {verifyPinnedDetachedJws} from 'antifraud-data-utils-ts/clearing-house'
import {CryptographyService} from 'antifraud-data-utils-ts/cryptography'
import * as gateway from '../dist/index.js'
import {createRegisteredInvoiceSupplier} from './helpers/registered-health-invoice-custody.mjs'
import {readProfessionalLicenceOrderHandoff} from './helpers/professional-licence-order-handoff.mjs'
import {paidBrowserBuyerScope} from './helpers/professional-licence-browser-relay.mjs'
import {renderInvoiceProofAnnex} from '../dist/document-proof-annex.js'

test('acknowledges, verifies and recovers a sealed invoice reply through HTTPS and Firestore', {timeout: 240_000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const fixture = process.env.ANTIFRAUD_TEST_COMMUNICATION_CANDIDATE
  const chRoot = process.env.ANTIFRAUD_TEST_CH_PERSONAL_ROOT
  const professionalRoot = process.env.ANTIFRAUD_TEST_CH_PROFESSIONAL_ROOT
  const portals = [process.env.ANTIFRAUD_TEST_REGISTERED_PROFESSIONAL_ROOT, process.env.ANTIFRAUD_TEST_REGISTERED_PERSONAL_ROOT].filter(Boolean)
  if (portals.length) assert.ok(chRoot && portals.every(isAbsolute))
  const licenceWorkerPath = process.env.ANTIFRAUD_TEST_PROFESSIONAL_LICENCE_WORKER
  const clinicWorkerPath = process.env.ANTIFRAUD_TEST_PROFESSIONAL_CLINIC_WORKER
  for (const worker of [licenceWorkerPath, clinicWorkerPath]) {
    if (worker !== undefined) assert.ok(isAbsolute(worker) && process.env.ANTIFRAUD_TEST_NODE_SDK_CANDIDATE)
  }
  const verifyUploadPost = process.env.ANTIFRAUD_TEST_VERIFY_UPLOAD_POST === 'true'
  if (verifyUploadPost) assert.ok(!chRoot && process.env.ANTIFRAUD_TEST_NODE_SDK_CANDIDATE)
  const registeredInvoiceIndex = process.env.ANTIFRAUD_TEST_REGISTERED_INVOICE_INDEX === 'true'
  const registeredEducationList = process.env.ANTIFRAUD_TEST_REGISTERED_EDUCATION_LIST === 'true'
  const registeredEducationPackage = process.env.ANTIFRAUD_TEST_REGISTERED_EDUCATION_PACKAGE === 'true'
  const sectionCapabilities = ['document-section:read', 'document-section:write']
  const educationPortals = [process.env.ANTIFRAUD_TEST_EDUCATION_PERSONAL_ROOT, process.env.ANTIFRAUD_TEST_EDUCATION_PROFESSIONAL_ROOT].filter(Boolean)
  if (educationPortals.length) assert.ok(registeredEducationPackage && educationPortals.length === 2
    && educationPortals.every(isAbsolute) && isAbsolute(process.env.ANTIFRAUD_TEST_PLAYWRIGHT_MODULE ?? ''))
  const registeredInvoiceUpload = process.env.ANTIFRAUD_TEST_REGISTERED_INVOICE_UPLOAD === 'true'
  const registeredInvoiceLinks = process.env.ANTIFRAUD_TEST_REGISTERED_INVOICE_LINKS === 'true'
  const largeOfflinePackage = process.env.ANTIFRAUD_TEST_LARGE_OFFLINE_PACKAGE === 'true'
  const registeredOfflinePackage = process.env.ANTIFRAUD_TEST_REGISTERED_OFFLINE_PACKAGE === 'true'
  const registeredInvoiceAnnex = process.env.ANTIFRAUD_TEST_REGISTERED_INVOICE_ANNEX === 'true'
  const registeredInvoiceIssuance = process.env.ANTIFRAUD_TEST_REGISTERED_INVOICE_ISSUANCE === 'true'
  const deployedWorker = process.env.ANTIFRAUD_TEST_REGISTERED_LICENCE_WORKER
  const workerPackages = process.env.ANTIFRAUD_TEST_REGISTERED_LICENCE_PACKAGES
  const paidCheckoutBundlePath = process.env.ANTIFRAUD_TEST_PAID_CHECKOUT_INVOICE_BUNDLE
  const portalOrderPath = process.env.ANTIFRAUD_TEST_PAID_CHECKOUT_PORTAL_HANDOFF
  const paidPortalOutcomePath = process.env.ANTIFRAUD_TEST_PAID_CHECKOUT_PORTAL_RESULT
  if (paidPortalOutcomePath) assert.ok(portalOrderPath && isAbsolute(paidPortalOutcomePath))
  if (deployedWorker) assert.ok(registeredInvoiceIssuance && (paidCheckoutBundlePath || portalOrderPath) && chRoot && isAbsolute(deployedWorker)
    && workerPackages && isAbsolute(workerPackages), 'The worker requires the paid checkout, trusted HTTPS and its exact package installation.')
  let workerFiling = false
  let postDeliveryAccounting
  let issuerEnrolled = true

  const registeredInvoiceGrants = process.env.ANTIFRAUD_TEST_REGISTERED_INVOICE_GRANTS === 'true'
  const runAccounting = process.env.ANTIFRAUD_TEST_REAL_ERPNEXT === 'true'
  const runVaultAccounting = process.env.ANTIFRAUD_TEST_VAULT_ERPNEXT === 'true'
  const archivedDraftConflict = process.env.ANTIFRAUD_TEST_ARCHIVED_ERP_DRAFT_CONFLICT === 'true'
  if (archivedDraftConflict) assert.ok(runVaultAccounting && deployedWorker)
  if (runVaultAccounting) {
    assert.ok(runAccounting && registeredInvoiceGrants &&
      isAbsolute(process.env.ANTIFRAUD_TEST_SOS_POSTGRES_MODULE ?? ''))
  }
  const zeroCheckout = process.env.ANTIFRAUD_TEST_ZERO_SANDBOX_CHECKOUT === 'true'
  const checkoutBundlePath = process.env.ANTIFRAUD_TEST_ZERO_CHECKOUT_INVOICE_BUNDLE
  const erpEurPayableAccount = process.env.ANTIFRAUD_TEST_ERPNEXT_EUR_PAYABLE_ACCOUNT
  if (zeroCheckout) {
    assert.ok(runAccounting && portals.length === 2 && checkoutBundlePath && isAbsolute(checkoutBundlePath) && erpEurPayableAccount,
      'The zero-EUR journey requires a SOS Gateway invoice collection, an EUR payable account and both portals.')
  }
  if (paidCheckoutBundlePath !== undefined) {
    assert.ok(!zeroCheckout && runAccounting && isAbsolute(paidCheckoutBundlePath),
      'The paid sandbox journey requires its exact issued invoice collection and the real ERPNext worker.')
  }
  const gatewayBaseUrl = process.env.ANTIFRAUD_TEST_PAID_CHECKOUT_ISSUER_ORIGIN || 'https://gw.example.test'
  const paidCheckout = paidCheckoutBundlePath !== undefined || portalOrderPath !== undefined
  assert.ok(fixture && isAbsolute(fixture))
  const load = createRequire(join(fixture, 'package.json'))
  const issuerReference = paidCheckout
    ? load('antifraud-data-utils-ts/organization-identity').buildAuthorityDidWeb({authority: gatewayBaseUrl}) : 'org:supplier'
  let portalOrder
  if (portalOrderPath !== undefined) {
    assert.ok(deployedWorker && runVaultAccounting && !zeroCheckout && paidCheckoutBundlePath === undefined
      && !archivedDraftConflict && process.env.ANTIFRAUD_TEST_PAID_CHECKOUT_SESSION_ID === undefined,
    'The private portal handoff is the only source of the paid Order and Checkout ID in the persisted worker test.')
    const loadWorker = createRequire(join(workerPackages, 'package.json'))
    portalOrder = await readProfessionalLicenceOrderHandoff(portalOrderPath, {gatewayOrigin: gatewayBaseUrl, issuerReference,
      readConfirmedSandboxLicenseOrder: loadWorker('sos-sdk-node-ts').readConfirmedSandboxLicenseOrder})
  }
  const issuedPath = zeroCheckout ? checkoutBundlePath : paidCheckoutBundlePath
  const issued = portalOrder?.collection ?? (issuedPath ? JSON.parse(await readFile(issuedPath, 'utf8')) : undefined)
  const total = issued?.entry?.[0]?.resource?.totalGross
  const currency = zeroCheckout ? 'EUR' : (paidCheckout ? total?.currency : 'CAD')
  const amountTotalMinor = zeroCheckout ? 0 : (paidCheckout ? Math.round(total?.value * 100) : 250)
  if (paidCheckout) {
    assert.equal(currency, 'CAD', 'Use the enrolled CAD payable account for this paid acceptance fixture.')
    assert.ok(Number.isSafeInteger(amountTotalMinor) && amountTotalMinor > 0 && amountTotalMinor / 100 === total.value,
      'The issued collection must state a positive, exact CAD total.')
  }
  const amount = (amountTotalMinor / 100).toFixed(2)
  const paymentStatus = zeroCheckout ? 'no-payment-required' : 'paid'
  if (professionalRoot || (runAccounting && !runVaultAccounting)) assert.ok(chRoot)
  if (runAccounting) assert.ok(isAbsolute(process.env.ANTIFRAUD_TEST_NODE_SDK_CANDIDATE ?? ''))
  const {openVerifiedDidCommCommunicationBatch} = load('antifraud-data-utils-ts/didcomm-contracts')
  const directory = await mkdtemp(join(tmpdir(), 'invoice-communication-https-'))
  t.after(() => rm(directory, {recursive: true, force: true}))
  const keyFile = join(directory, 'key.pem')
  const certificateFile = join(directory, 'cert.pem')
  if (!chRoot) execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1',
    '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', keyFile, '-out', certificateFile], {stdio: 'ignore'})
  const tls = chRoot ? {
    key: await readFile(process.env.ANTIFRAUD_TEST_CH_TLS_KEY),
    cert: await readFile(process.env.NODE_EXTRA_CA_CERTS),
  } : {key: await readFile(keyFile), cert: await readFile(certificateFile)}
  const db = new Firestore({projectId: 'gudi-invoice-communications'})
  const restartedDb = new Firestore({projectId: 'gudi-invoice-communications'})
  t.after(async () => {await Promise.all([db.terminate(), restartedDb.terminate()])})
  const hostScope = 'invoice-https-' + randomUUID().slice(0, 12)
  const vaultScope = 'dev_test_' + hostScope
  const prefix = vaultScope + '__'
  const vaults = new Map()
  let connectVault
  const wallet = runVaultAccounting ? new NodeManagedWallet() : undefined
  if (runVaultAccounting) {
    const {openVault} = await import(pathToFileURL(process.env.ANTIFRAUD_TEST_SOS_POSTGRES_MODULE).href)
    const databaseUrl = new URL(process.env.ANTIFRAUD_TEST_POSTGRES_URL ?? '')
    assert.equal(databaseUrl.protocol, 'postgresql:')
    assert.equal(databaseUrl.hostname, '127.0.0.1')
    connectVault = schema => openVault(databaseUrl.href, vaultScope, schema)
    const schema = 'erpnext_vault_' + randomUUID().replaceAll('-', '')
    t.after(() => Promise.all([...vaults.values()].map(connection => connection.close())))
    for (const client of [db, restartedDb]) vaults.set(client, await connectVault(schema))
  }
  const cryptography = new CryptographyService({
    async getRandomBytes(length) {return randomBytes(length)},
    async digestString(data, algorithm) {return createHash(algorithm.replace('-', '').toLowerCase()).update(data).digest('hex')}, randomUUID,
  })
  const buyer = {...paidBrowserBuyerScope, employeeReference: 'actor:buyer',
    assignmentReference: 'assignment:buyer', groupReferences: ['group:billing'], capabilities: ['confidential-artifact:read', ...(registeredEducationList ? ['education:export-booklet'] : []), ...(educationPortals.length ? sectionCapabilities : []), 'confidential-artifact:write', 'linked-document:register', 'document-disclosure:manage', ...((registeredInvoiceAnnex || registeredOfflinePackage) ? ['document:export-offline'] : [])], active: true}
  const sectionWallet = educationPortals.length && new NodeManagedWallet()
  if (sectionWallet) await sectionWallet.provision(buyer.organizationReference)
  let current = buyer
  const foreign = {...buyer, tenantId: 'tenant:foreign'}
  const staff = {...buyer, employeeReference: 'actor:buyer-billing-staff', assignmentReference: 'assignment:buyer-billing-staff',
    capabilities: ['confidential-artifact:read']}
  let staffAssigned = true
  const client = 'client:accounting'
  const from = 'did:example:accounting'
  const to = 'did:example:gateway'
  const audience = 'https://gateway.example.invalid/v1/didcomm/communications'
  const messageType = 'https://example.invalid/communication/1.0/invoice-verification'
  const now = Math.floor(Date.now() / 1000)
  const receiver = await cryptography.generateKeyPairMlKem()
  const sender = await cryptography.generateKeyPairMlKem()
  const senderSigning = await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  const staffFrom = 'did:example:buyer-billing-staff'
  const staffSender = await cryptography.generateKeyPairMlKem()
  const staffSigning = await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  const gatewaySigning = await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  const issuer = await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  const encrypt = (value, sealer, recipient) => cryptography.encryptJweToCompact(value, {
    typ: 'application/didcomm-encrypted+json', cty: 'JWS', enc: 'A256GCM',
  }, {...sealer.publicJWKey, dBytes: sealer.secretKeyBytes}, recipient.publicJWKey)
  const hash = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
  const paidTenantId = portalOrder?.tenantId ?? issued?.meta?.claims?.['org.schema.Organization.alternateName']
  if (paidCheckout) assert.ok(typeof paidTenantId === 'string' && paidTenantId.trim() === paidTenantId && paidTenantId)
  const buyerReference = paidCheckout ? 'urn:tenant:' + paidTenantId : 'urn:tenant:checkout-fixture'
  const invoiceReference = issued ? issued.entry[0].resource.identifier[0].value : 'GUDI-SECURE-' + randomUUID().slice(0, 12)
  const exact = issued && load('fhir-data-utils-ts').readIssuedInvoiceCollection({
    invoiceIdentifier: invoiceReference, issuerReference, recipientReference: buyerReference, subjectReference: buyerReference,
    pdfIdentifier: invoiceReference + '-pdf', ublIdentifier: invoiceReference + '-json',
    appendedDocument: {identifier: invoiceReference + '-payment-receipt', mediaType: 'application/json'},
  }, issued)
  const ubl = exact ? Buffer.from(exact.ubl) : Buffer.from(`<?xml version="1.0"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
 xmlns:c="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2"
 xmlns:a="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2">
 <c:ID>${invoiceReference}</c:ID><c:IssueDate>2026-12-29</c:IssueDate><c:DueDate>2027-01-29</c:DueDate>
 <c:DocumentCurrencyCode>${currency}</c:DocumentCurrencyCode>
 <a:AccountingSupplierParty><a:Party><a:PartyIdentification><c:ID schemeID="gudi-synthetic">GUDI-SUPPLIER</c:ID></a:PartyIdentification></a:Party></a:AccountingSupplierParty>
 <a:LegalMonetaryTotal><c:PayableAmount currencyID="${currency}">${amount}</c:PayableAmount></a:LegalMonetaryTotal>
 <a:InvoiceLine><c:ID>1</c:ID><c:InvoicedQuantity unitCode="C62">1</c:InvoicedQuantity>
 <c:LineExtensionAmount currencyID="${currency}">${amount}</c:LineExtensionAmount><a:Item>
 <a:SellersItemIdentification><c:ID>GUDI-LICENCE</c:ID></a:SellersItemIdentification></a:Item>
 <a:Price><c:PriceAmount currencyID="${currency}">${amount}</c:PriceAmount></a:Price></a:InvoiceLine>
</Invoice>`)
  let pdfBytes
  if (exact) {
    pdfBytes = Buffer.from(exact.pdf)
    assert.ok(await PDFDocument.load(pdfBytes))
  } else {
    const invoicePdf = await PDFDocument.create()
    invoicePdf.addPage().drawText('Synthetic licence invoice ' + invoiceReference, {x: 60, y: 710})
    for (let page = 0; page < 3; page++) {
      const evidence = invoicePdf.addPage()
      for (let line = 0; line < 35; line++) {
        evidence.drawText(randomBytes(450).toString('hex'), {x: 56, y: 716 - line * 17, size: 7, maxWidth: 475})
      }
    }
    if (largeOfflinePackage) {
      await invoicePdf.attach(randomBytes(1664 * 1024), 'synthetic-receipt-evidence.bin')
    }
    pdfBytes = Buffer.from(await invoicePdf.save())
    assert.ok(pdfBytes.length > 32 * 1024)
  }
  const files = [{bytes: pdfBytes, role: 'invoice-pdf', mediaType: 'application/pdf', fileName: 'invoice.pdf'},
    {bytes: ubl, role: 'invoice-ubl', mediaType: 'application/xml', fileName: 'invoice.xml'}]
  const ordinaryFile = {bytes: Buffer.from('Synthetic quote sent separately from the invoice'),
    mediaType: 'text/plain', fileName: 'quote.txt'}
  const documents = files.map(({bytes, role, mediaType}) => ({contentId: hash(bytes), role, mediaType,
    ...(deployedWorker ? {documentReference: invoiceReference} : {})}))
  const manifest = {issuerReference, invoiceReference, documents}
  const checkoutReceipt = exact ? Buffer.from(exact.appendedDocument) : Buffer.from(JSON.stringify({receiptReference: manifest.invoiceReference + '-payment-receipt',
    invoiceReference: manifest.invoiceReference, environment: 'sandbox', paymentStatus, amountTotalMinor,
    currency, verifiedAt: '2026-12-29T11:00:00Z'}))
  const checkout = JSON.parse(checkoutReceipt.toString())
  assert.deepEqual({environment: checkout.environment, invoiceReference: checkout.invoiceReference,
    currency: checkout.currency, amountTotalMinor: checkout.amountTotalMinor, paymentStatus: checkout.paymentStatus},
  {environment: 'sandbox', invoiceReference, currency, amountTotalMinor, paymentStatus})
  const paidCheckoutSessionId = portalOrder?.checkoutSessionId
    ?? (deployedWorker ? process.env.ANTIFRAUD_TEST_PAID_CHECKOUT_SESSION_ID : undefined)
  if (deployedWorker) assert.match(paidCheckoutSessionId ?? '', /^cs_test_[A-Za-z0-9_]{1,200}$/u)
  const checkoutId = hash(checkoutReceipt)
  let checkoutAuthorized = true
  const manifestBytes = deployedWorker ? Buffer.from(encodeInvoiceDocumentManifest(manifest)) : Buffer.from(JSON.stringify(manifest))
  const version = hash(manifestBytes)
  const header = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid: issuer.publicJWKey.kid, b64: false, crit: ['b64']})).toString('base64url')
  const proof = header + '..' + Buffer.from(await cryptography.signBytes(Buffer.concat([Buffer.from(header + '.'), manifestBytes]),
    issuer.secretKeyBytes, 'ML-DSA-65')).toString('base64url')
  const repository = new gateway.InMemoryInvoiceDocumentIndexRepository()
  const index = new gateway.InvoiceDocumentIndex({repository, artifacts: {
    async get(artifactId) {return files.find(file => hash(file.bytes) === artifactId)},
  }, linkedDocuments: {}})
  for (const document of documents) await index.recordUploaded(buyer, document.contentId, document.mediaType)
  let issuerAvailable = true
  let snapshotRevision = 1
  const packageKeys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const invoiceProofs = {
    ...((registeredInvoiceAnnex || registeredOfflinePackage) ? {async readOfflineStatus() {
      const issuedAt = Date.now()
      const bytes = Buffer.from(JSON.stringify({scope: 'synthetic-invoice-trust', revision: snapshotRevision, issuedAt, validUntil: issuedAt + 120000}))
      const signature = await cryptography.signBytes(Buffer.concat([Buffer.from(header + '.'), bytes]),
        issuer.secretKeyBytes, 'ML-DSA-65')
      return {bytes, proof: header + '..' + Buffer.from(signature).toString('base64url')}
    }} : {}),
    fulfillmentAcceptance: {
      async resolveRequirements() {return []},
      async resolveProof() {assert.fail('This synthetic licence requires no receiving document.')},
      async resolveTrustedReceiver() {assert.fail('This synthetic licence requires no receiving document.')},
      async verify() {assert.fail('This synthetic licence requires no receiving document.')},
    },
    async resolveEvidence() {return {issuerReference: manifest.issuerReference, manifestBytes, proof,
      originals: documents.map(({contentId}) => ({artifactId: contentId, origin: 'uploaded'}))}},
    async resolveTrustedIssuer() {return issuerAvailable ? {reference: manifest.issuerReference, key: issuer.publicJWKey} : undefined},
    async readOriginal(_owner, {artifactId}) {
      if (artifactId === checkoutId) return checkoutReceipt
      return files.find(file => hash(file.bytes) === artifactId)?.bytes
    },
    async verify(input) {
      await verifyPinnedDetachedJws(input.manifestBytes, input.proof, input.trustedIssuer.key, cryptography)
      return {manifest: JSON.parse(Buffer.from(input.manifestBytes).toString()), versionId: hash(input.manifestBytes)}
    },
  }
  const findCheckoutReceipt = async () => checkoutAuthorized ? checkoutId : undefined
  const verification = new gateway.InvoiceProofVerification({...invoiceProofs, index, findCheckoutReceipt})
  const id = 'request-1'
  const payload = {id, jti: id, thid: 'invoice-thread', type: messageType, from, iss: from, to: [to], aud: audience,
    client_id: client, iat: now, exp: now + 90, body: {data: [{id: 'read', type: 'Communication', relationships: {
      operationDocument: {data: {type: 'Attachment', id: 'work'}}}}]}, attachments: [{id: 'work', media_type: 'application/vnd.api+json',
      data: {json: {data: [{type: 'DigitalDocument', id: documents[0].contentId,
        meta: {request: {method: 'GET', operation: 'verify-invoice'}, manifestVersion: version}}]}}}]}
  const signRequest = async (value, signing = senderSigning) => cryptography.jwsToCompact(await cryptography.signDataJws(value,
    {alg: 'ML-DSA-65', kid: signing.publicJWKey.kid}, signing.secretKeyBytes))
  const signed = await signRequest(payload)
  const ciphertext = await encrypt(signed, sender, receiver)
  const substituted = await encrypt(signed, sender, receiver)
  let seals = 0
  let enrollmentVersion = 'enrollment:1'
  let withdrawDuringSealing = false
  const authenticate = async bearer => {
    const isStaff = bearer === 'buyer-billing-staff'
    const actor = isStaff ? (staffAssigned ? staff : undefined)
      : bearer === 'buyer' ? current : bearer === 'foreign' ? foreign
        : bearer === 'licence-issuer' && issuerEnrolled ? seller : undefined
    if (!actor) return
    const senderIdentity = isStaff ? staffFrom : from
    const signingPublicKey = isStaff ? staffSigning.publicJWKey : senderSigning.publicJWKey
    const replyRecipient = isStaff ? staffSender : sender
    return {actor, clientId: client, enrollmentVersion,
      async open(encrypted, at, maximumEnvelopeBytes = 128 * 1024) {
        return openVerifiedDidCommCommunicationBatch(encrypted, {sender: senderIdentity, recipient: to, audience, clientId: client,
          messageType, now: at, senderSigningKey: signingPublicKey, recipientKeyId: receiver.publicJWKey.kid,
          maximumEnvelopeBytes, maximumLifetimeSeconds: 120}, {
          verifyJws: cryptography.verifyJws.bind(cryptography),
          async decryptForRecipient(envelope) {return (await cryptography.decryptJwe(envelope,
            {...receiver.publicJWKey, dBytes: receiver.secretKeyBytes})).decryptedBytes},
        })
      },
      async seal(result) {
        seals++
        const reply = await cryptography.signDataJws(result,
          {alg: 'ML-DSA-65', kid: gatewaySigning.publicJWKey.kid}, gatewaySigning.secretKeyBytes)
        if (withdrawDuringSealing) current = {...buyer, active: false}
        return encrypt(cryptography.jwsToCompact(reply), receiver, replyRecipient)
      },
    }
  }
  const gatewayRequests = []
  const tokenIssuer = 'https://issuer.example.invalid/'
  const tokenAudience = 'https://gateway.example.invalid/document-source'
  const tokenKeys = (registeredEducationList || registeredInvoiceIssuance || chRoot || registeredInvoiceUpload || registeredInvoiceLinks || registeredInvoiceGrants || registeredInvoiceAnnex || registeredOfflinePackage) && generateKeyPairSync('rsa', {modulusLength: 2048})
  const supplier = deployedWorker && await createRegisteredInvoiceSupplier(cryptography, {
    senderReference: issuerReference, recipientReference: buyerReference, now,
    isCurrent: () => workerFiling && issuerEnrolled,
  })
  const professionalRecipient = {tenantId: 'tenant:professional', organizationReference: 'org:clinic',
    employeeReference: 'employee:clinic', roleReference: 'role:clinician',
    assignmentReference: 'assignment:clinic', installationReference: 'installation:clinical'};
  const erpRecipient = {tenantId: 'tenant:accounting', organizationReference: 'org:accounting',
    principalType: 'workload', serviceReference: 'service:erpnext', assignmentReference: 'assignment:accounting',
    installationReference: 'installation:erpnext', sourceTenantId: buyer.tenantId, sourceOrganizationReference: buyer.organizationReference,
    purpose: 'invoice-accounting', operations: ['discover', 'verify', 'download']};
  const recipients = new Map([['professional', professionalRecipient], ['erp', erpRecipient],
    ['different-installation', {...erpRecipient, installationReference: 'installation:different'}]]);
  const recipientAudience = 'urn:example:professional-disclosure'
  const workloadAudience = 'urn:example:accounting-disclosure'
  const disclosureKeys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const openInvoiceVault = (client, vault = vaults.get(client)?.repository) => {
    if (!vault) return undefined
    const artifacts = gateway.createVaultConfidentialArtifactStore({vault, vaultScope, wallet: {
      protectArtifact: (owner, value) => wallet.protectArtifactBytes(owner, value),
      unprotectArtifact: (owner, value) => wallet.unprotectArtifactBytes(owner, value),
    }})
    return {
      vault, artifacts,
      delivery: gateway.createVaultAddressedInvoiceReceiptRepository(vault, vaultScope, disclosureKeys),
      repository: gateway.createVaultInvoiceDocumentIndexRepository(vault, vaultScope, disclosureKeys),
      proofs: gateway.createVaultInvoiceProofRepository(vault, vaultScope, disclosureKeys),
      disclosures: gateway.createVaultDocumentDisclosureRepository(vault, vaultScope, disclosureKeys),
    }
  }
  if (runVaultAccounting) {
    await wallet.provision(buyer.organizationReference)
    const seeded = openInvoiceVault(db)
    const originals = [...files, ordinaryFile, {bytes: checkoutReceipt, mediaType: 'application/json', fileName: 'payment.json'}]
    for (const file of originals) {
      await seeded.artifacts.forTenant(buyer.tenantId).put({...file, artifactId: hash(file.bytes),
        organizationReference: buyer.organizationReference})
    }
    for (const entry of (await repository.list(buyer)).entries) await seeded.repository.record(buyer, entry)
    assert.equal(await seeded.proofs.bind(buyer, documents.map(document => document.contentId),
      await invoiceProofs.resolveEvidence()), true)
  }
  const seller = {...buyer, tenantId: 'tenant:seller', organizationReference: issuerReference,
    employeeReference: 'actor:seller', assignmentReference: 'assignment:seller', capabilities: ['invoice:issue-proof']}
  const approvalAuthority = {decodeManifest: bytes => JSON.parse(Buffer.from(bytes).toString()),
    async authorizeApproval(decision) {return decision === 'decision:approved'},
    async authorizeWithdrawal(decision) {return decision === 'decision:withdrawn'}}
  let issuanceApproval = registeredInvoiceIssuance &&
    gateway.createFirestoreInvoiceIssuanceApprovals(db, prefix, disclosureKeys, approvalAuthority)
  let workerReadback
  const holder = {tenantId: buyer.tenantId, organizationReference: buyer.organizationReference,
    subjectReference: 'urn:subject:booklet-holder'}
  const educationManifest = Buffer.from('synthetic qualification version')
  const educationOriginal = Buffer.alloc(225 * 1024, 65)
  const educationItem = {credentialVersion: hash(educationManifest),
    qualificationReference: 'urn:qualification:course', type: 'training', label: 'Synthetic course'}
  let educationGranted = true
  let educationPackages
  if (registeredEducationPackage) {
    const modulePath = process.env.ANTIFRAUD_TEST_SOS_FIRESTORE_VAULT_MODULE ?? ''
    assert.ok(registeredEducationList && isAbsolute(modulePath))
    const {openVault} = await import(pathToFileURL(modulePath).href)
    const exportVault = await openVault({projectId: 'gudi-invoice-communications'}, 'dev_test_document-fixture')
    t.after(() => exportVault.close())
    educationPackages = createInvoiceOfflineExports(createVaultOfflineExportDocuments(exportVault.repository, 'dev_test_document-fixture'),
      disclosureKeys, 'education_booklet')
  }

  function issueToken(subject, aud = tokenAudience, scope = 'document:read-own document:disclose') {
    if (!tokenKeys) return subject
    return signSourceToken({iss: tokenIssuer, aud, sub: subject, client_id: client,
      jti: 'session:' + subject, iat: now, exp: now + 120, scope})
  }
  function signSourceToken(claims) {
    const encoded = [{typ: 'at+jwt', alg: 'RS256', kid: 'oauth-source'}, claims]
      .map(value => Buffer.from(JSON.stringify(value)).toString('base64url')).join('.')
    return encoded + '.' + sign('sha256', Buffer.from(encoded), tokenKeys.privateKey).toString('base64url')
  }
  const buyerCredential = issueToken('buyer')
  const foreignCredential = issueToken('foreign')
  const staffCredential = issueToken('buyer-billing-staff', tokenAudience, 'document:read-own')
  const educationCredential = issueToken('buyer', tokenAudience, ['education:export-booklet',
    ...(educationPortals.length ? sectionCapabilities : [])].join(' '))
  const foreignEducationCredential = issueToken('foreign', tokenAudience, 'education:export-booklet')
  const uploadCredential = issueToken('buyer', tokenAudience, 'document:register')
  const foreignUploadCredential = issueToken('foreign', tokenAudience, 'document:register')
  const professionalCredential = issueToken('professional', recipientAudience, 'document:retrieve')
  const workloadScope = 'document:discover-invoices document:verify-invoices document:retrieve-invoices'
  const erpCredential = issueToken('erp', workloadAudience, workloadScope)
  const otherInstallationCredential = issueToken('different-installation', workloadAudience, workloadScope)
  const uploadedFiles = new Map()
  const providerReference = 'invoice-provider'
  const documentReference = 'provider-invoice-42'
  const linkRepository = new gateway.InMemoryLinkedDocumentRepository()
  let providerBytes = Buffer.from('%PDF-1.4\nOriginal external invoice\n%%EOF')
  let allowProvider = true
  let providerReads = 0
  let putCount = 0
  const activeSessions = new Set()
  const sessionAuthority = {
    now: () => now,
    async resolvePortalSession(admission) {
      return activeSessions.has(admission.sessionReference) && admission.binding.subject === 'buyer'
        && admission.binding.clientId === client && admission.identity.assignmentReference === buyer.assignmentReference
    },
    async resolveSourceAssignment() {return current},
    async resolveDisclosureRecipient() {},
  }
  async function listen(database, workerVault, port = 0) {
    const communicationVault = workerVault ?? vaults.get(database)?.repository
    const jobs = communicationVault
      ? gateway.createVaultInvoiceCommunicationJobs(communicationVault, vaultScope)
      : new gateway.FirestoreInvoiceCommunicationJobs(database, prefix)
    const portalAdmissions = gateway.createFirestoreDocumentAccessAdmissions(database, prefix, disclosureKeys, sessionAuthority)
    let runtime
    let handler
    if (tokenKeys) {
      const jwks = {keys: [{...tokenKeys.publicKey.export({format: 'jwk'}), kid: 'oauth-source', alg: 'RS256'}]}
      const storage = openInvoiceVault(database, workerVault)
      const artifactsForTenant = tenantId => storage?.artifacts.forTenant(tenantId) ?? ({
        async put(file) {
          assert.ok(registeredInvoiceUpload || workerFiling)
          putCount++
          uploadedFiles.set(tenantId + '/' + file.artifactId, file)
          return {artifactId: file.artifactId, objectName: 'synthetic-object', byteCount: file.bytes.byteLength}
        },
        async get(artifactId) {
          const uploaded = uploadedFiles.get(tenantId + '/' + artifactId)
          if (uploaded) return uploaded
          if (artifactId === checkoutId) return {bytes: checkoutReceipt, mediaType: 'application/json', fileName: 'payment.json'}
          const file = [...files, ordinaryFile].find(item => hash(item.bytes) === artifactId)
          if (!file) throw new gateway.ConfidentialArtifactMissingError()
          return file
        },
      })
      const artifacts = artifactsForTenant(buyer.tenantId)
      const durableIntake = deployedWorker
        ? (storage?.delivery ?? gateway.createFirestoreAddressedInvoiceReceiptRepository(database, prefix, disclosureKeys)) : undefined
      const durableProofs = storage?.proofs ?? gateway.createFirestoreInvoiceProofRepository(database, prefix, disclosureKeys)
      const bookletList = registeredEducationList && gateway.createFirestoreEducationBookletIndex(database, prefix, disclosureKeys)
      if (bookletList) await bookletList.record(holder, educationItem)
      const sectionOriginals = sectionWallet && new gateway.ConfidentialArtifactStore({
        objects: new gateway.GatewayDocumentObjectBackend(new NamespacedGatewayDocumentStore(
          new FirestoreGatewayDocumentBackend(database), prefix)),
        wallet: {
          protectArtifact: (owner, bytes) => sectionWallet.protectArtifactBytes(owner, bytes),
          unprotectArtifact: (owner, sealed) => sectionWallet.unprotectArtifactBytes(owner, sealed),
        },
        objectPrefix: prefix,
      })
      runtime = await gateway.createConfiguredAntifraudServer({
        STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test', HOST_STORAGE_SCOPE: runVaultAccounting ? hostScope : 'document-fixture', ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'local-network',
        ANTIFRAUD_TEST_NETWORK_ENABLED: 'true', ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/invoice-communications.mjs',
      }, {async openDocuments() {
        return {
          authentication: {
            source: {issuer: tokenIssuer, audience: tokenAudience, clients: [client], jwks},
            recipient: {issuer: tokenIssuer, audience: recipientAudience, clients: [client], jwks},
            workload: {issuer: tokenIssuer, audience: workloadAudience, clients: [client], jwks},
            now: () => now,
            ...(supplier && {invoiceSender: supplier.invoiceSender}),
            async resolveSource(binding) {
              // Fixed tokens belong to the independent non-portal fixtures.
              if (binding.tokenId === 'session:' + binding.subject) return (await authenticate(binding.subject))?.actor
              return portalAdmissions.resolveSource(binding)
            },
            async resolveRecipient(binding) {return recipients.get(binding.subject)},
            async resolveWorkload(binding) {return recipients.get(binding.subject)},
          },
          invoiceIndexRepository: storage?.repository ?? repository, invoiceProofs: {...invoiceProofs,
            async resolveEvidence(scope, artifact) {
              if (storage) return storage.proofs.get(scope, artifact)
              return workerFiling ? durableProofs.get(scope, artifact) : invoiceProofs.resolveEvidence()
            },
            ...(storage && {async readOriginal(scope, {artifactId}) {
              return (await artifactsForTenant(scope.tenantId).get(artifactId, scope.organizationReference)).bytes
            }})},
          ...(bookletList ? {educationBooklets: {
            async resolveHolder(actor) {
              if (actor.tenantId === holder.tenantId && actor.assignmentReference === buyer.assignmentReference) return holder
            },
            list: bookletList.list,
            async authorize(scope, version) {
              return educationGranted && scope.subjectReference === holder.subjectReference && version === educationItem.credentialVersion
            },
            async readCredential(scope, version) {
              assert.equal(scope.subjectReference, holder.subjectReference)
              assert.equal(version, educationItem.credentialVersion)
              const bytes = registeredEducationPackage ? educationOriginal : Buffer.from('synthetic qualification original')
              return {manifest: educationManifest, originals: [{contentId: hash(bytes), bytes}],
                qrParts: ['pqc:/1/2/1234567', 'pqc:/2/2/2345678'],
                snapshot: {bytes: Buffer.from(JSON.stringify({validUntil: (now + 120) * 1000})), proof: 'fixture proof'}}
            },
            encodeIndex: selection => Buffer.from(JSON.stringify(selection)),
            async verify({bookletVersion}) {
              return {status: 'verified', bookletVersion, entries: [{credentialVersion: educationItem.credentialVersion, status: 'verified'}]}
            },
          }} : {}),
          ...(issuanceApproval ? {invoiceIssuing: {...invoiceProofs, requests: issuanceApproval.requests,
            repository: durableProofs,
            decodeManifest: bytes => JSON.parse(Buffer.from(bytes).toString()),
            async resolveSignerKey() {return issuer.publicJWKey}}} : {}),

          ...(sectionOriginals && {sectionDocuments: {
            repository: gateway.createFirestoreSectionDocumentIndexRepository(database, prefix, disclosureKeys),
            artifactsForTenant: sectionOriginals.forSectionDocuments.bind(sectionOriginals),
            async resolvePolicy(actor) {
              return actor.tenantId === buyer.tenantId ? [{id: 'agreements', label: 'Agreements',
                classifications: [{id: 'https://schema.org/DigitalDocument', mediaTypes: ['application/pdf']}],
                read: true, write: true}] : []
            },
          }}),
          invoiceCommunications: {jobs, prefix, ...(registeredInvoiceIndex ? {indexReads: true} : {}),
            ...(sectionOriginals ? {sectionReads: true, sectionUploads: true} : {}),
            ...(registeredEducationList ? {educationBookletList: true, educationBookletAnnex: true} : {}),
            ...(educationPackages ? {educationBookletPackages: educationPackages} : {}),
            ...(registeredInvoiceUpload ? {invoiceUploads: true} : {}),
            ...(registeredInvoiceLinks ? {invoiceLinks: true} : {}),
            ...(registeredInvoiceGrants ? {invoiceGrants: true} : {}),
            ...(registeredInvoiceIssuance ? {invoiceIssuance: true} : {}),
            ...(registeredInvoiceAnnex ? {invoiceAnnex: true} : {}),
            ...(registeredOfflinePackage ? {invoiceOfflinePackages: createInvoiceOfflineExports(new NamespacedGatewayDocumentStore(new FirestoreGatewayDocumentBackend(database), prefix), packageKeys)} : {}),
            async resolveEnrollment(binding, actor) {
              const enrollment = await authenticate(binding.subject)
              assert.equal(actor.tenantId, enrollment.actor.tenantId)
              assert.equal(binding.clientId, enrollment.clientId)
              return enrollment
            },
            async resolveDisclosureEnrollment(binding, recipient) {
              assert.deepEqual(recipient, recipients.get(binding.subject))
              return authenticate('buyer')
            }},
          ...(supplier && {resolveInvoiceIntakeCustody: supplier.resolveInvoiceIntakeCustody}),
          addressableInvoiceIntake: {
            ...(supplier ? {directory: {async resolveVerifiedRecipient(reference) {
              if (workerFiling && current.active && reference === buyerReference) return {recipientReference: reference, actor: buyer}
            }}} : {async authenticate() {return undefined}}),
            repository: {
            ...durableIntake,
            findCheckoutReceipt: (scope, pair) => workerFiling ? durableIntake.findCheckoutReceipt(scope, pair) : findCheckoutReceipt(),
            async reserve(...args) {
              assert.ok(workerFiling, 'Invoice verification cannot reserve delivery.')
              return durableIntake.reserve(...args)
            },
            async finish(...args) {
              assert.ok(workerFiling, 'Invoice verification cannot finish delivery.')
              return durableIntake.finish(...args)
            },
          }},
          artifacts, artifactsForTenant,
          disclosureRepository: storage?.disclosures ?? gateway.createFirestoreDocumentDisclosureRepository(database, prefix, disclosureKeys),
          async recordWorkloadAccess(event) {assert.ok(event.actor.installationReference.startsWith('installation:'))},
          linkedDocuments: new gateway.LinkedDocumentManager({repository: linkRepository,
            async resolveProvider(source, provider, section, reference) {
              if (!registeredInvoiceLinks || !allowProvider || source.tenantId !== buyer.tenantId
                || source.organizationReference !== buyer.organizationReference || provider !== providerReference
                || section !== undefined || reference !== documentReference) return
              return {authorizationRevision: 'provider:active', async read() {
                providerReads++
                return {fileName: 'external.pdf', mediaType: 'application/pdf', bytes: providerBytes}
              }}
            },
          }),
          async resolveDisclosureRecipient(reference) {return recipients.get(reference)}, async close() {},
        }
      }})
      handler = runtime.server.listeners('request')[0]
    } else {
      const artifacts = {
        async put(file) {
          assert.ok(verifyUploadPost)
          uploadedFiles.set(file.artifactId, file)
          return {artifactId: file.artifactId, objectName: 'synthetic-object', byteCount: file.bytes.byteLength}
        },
        async get(artifactId) {
          if (uploadedFiles.has(artifactId)) return uploadedFiles.get(artifactId)
          if (artifactId === checkoutId) return {bytes: checkoutReceipt, mediaType: 'application/json', fileName: 'payment.json'}
          const file = [...files, ordinaryFile].find(item => hash(item.bytes) === artifactId)
          if (!file) throw new gateway.ConfidentialArtifactMissingError()
          return file
        },
      }
      handler = gateway.createAntifraudGatewayHttpHandler({invoiceIndex: index, invoiceProofVerification: verification,
        artifacts, artifactsForTenant: () => artifacts,
        resolveActor: async bearer => (await authenticate(bearer))?.actor,
        invoiceCommunications: new gateway.EncryptedInvoiceCommunicationExchange({
          jobs, verification, authenticate, now: () => now, ...(registeredInvoiceIndex ? {invoiceIndex: index} : {}),
        })})
    }
    assert.equal(typeof handler, 'function')
    const server = createServer(tls, handler)
    if (chRoot || educationPortals.length) server.on('request', req => gatewayRequests.push([req.method, req.url]))
    const close = async () => {
      if (server.listening) await new Promise(resolve => server.close(resolve))
      await runtime?.close()
    }
    try {
      server.listen(port, '127.0.0.1')
      await once(server, 'listening')
    } catch (error) {
      await close()
      throw error
    }
    t.after(close)
    const baseUrl = 'https://127.0.0.1:' + server.address().port
    const wire = (path, {method, headers, body}) => new Promise((resolve, reject) => {
      const req = request({hostname: '127.0.0.1', port: server.address().port, path, method, ca: tls.cert, headers}, res => {
        const chunks = []
        res.on('data', chunk => chunks.push(chunk))
        res.on('end', () => resolve({status: res.statusCode, headers: res.headers, bytes: Buffer.concat(chunks)}))
      })
      req.on('error', reject)
      req.setTimeout(12_000, () => req.destroy(new Error('Local invoice HTTPS request timed out.')))
      req.end(body)
    })
    const post = async (path, encrypted = ciphertext, bearer = buyerCredential) => {
      const {status, headers, bytes} = await wire(path, {method: 'POST', body: JSON.stringify({request: encrypted}),
        headers: {authorization: 'Bearer ' + bearer, 'content-type': 'application/json'}})
      return {status, headers, body: bytes.toString()}
    }
    const fetch = async (url, options) => {
      const target = new URL(url)
      assert.equal(target.origin, baseUrl)
      const {status, headers, bytes} = await wire(target.pathname + target.search, options)
      return new Response(bytes, {status, headers})
    }
    return {post, close, baseUrl, fetch, wire}
  }
  const submit = '/v1/didcomm/communications'
  const retrieve = submit + '/_result'
  const first = await listen(db)
  assert.equal((await first.post(submit, JSON.stringify(payload))).status, 400)
  const accepted = chRoot === undefined ? await Promise.all([first.post(submit), first.post(submit)])
    : [await first.post(submit), await first.post(submit)]
  for (const response of accepted) assert.deepEqual([response.status, response.body], [202, ''])
  assert.equal(seals, 1)
  assert.equal((await first.post(submit, substituted)).status, 409)
  await first.close()
  let restarted = await listen(restartedDb)
  assert.equal((await restarted.post(submit)).status, 202)
  const legacyPath = '/v1/document-index/invoices/'
  for (const suffix of ['/verification', '/verification?originals=1', '/file']) {
    const headers = {authorization: 'Bearer ' + buyerCredential}
    const legacy = await restarted.wire(legacyPath + documents[0].contentId + suffix, {method: 'GET', headers})
    assert.equal(legacy.status, 404)
    assert.equal(legacy.headers['cache-control'], 'no-store')
    const unknown = await restarted.wire(legacyPath + checkoutId + suffix, {method: 'GET', headers})
    assert.deepEqual([unknown.status, unknown.bytes], [legacy.status, legacy.bytes])
  }
  const genericFile = artifactId => restarted.wire('/v1/confidential-artifacts/' + artifactId, {method: 'GET',
    headers: {authorization: 'Bearer ' + buyerCredential}})
  for (const artifactId of [...documents.map(doc => doc.contentId), checkoutId, hash(Buffer.from('missing artifact'))]) {
    const direct = await genericFile(artifactId)
    assert.equal(direct.status, 404)
    assert.equal(direct.headers['cache-control'], 'no-store')
  }
  const ordinaryOriginal = await genericFile(hash(ordinaryFile.bytes))
  assert.deepEqual([ordinaryOriginal.status, ordinaryOriginal.bytes], [200, ordinaryFile.bytes])
  const retrieved = await restarted.post(retrieve)
  assert.equal(retrieved.status, 200)
  assert.equal(retrieved.headers['cache-control'], 'no-store')
  assert.ok(!retrieved.body.includes(manifest.invoiceReference))
  const {response} = JSON.parse(retrieved.body)
  assert.equal((await restarted.post(retrieve)).body, retrieved.body)
  const decrypted = await cryptography.decryptJwe(response, {...sender.publicJWKey, dBytes: sender.secretKeyBytes})
  const reply = Buffer.from(decrypted.decryptedBytes).toString()
  assert.equal(await cryptography.verifyJws(reply, gatewaySigning.publicJWKey), true)
  assert.equal(await cryptography.verifyJws(reply, issuer.publicJWKey), false)
  const {payload: result} = cryptography.parseCompactJws(reply)
  assert.equal(result.inReplyTo, id)
  assert.equal(result.threadId, payload.thid)
  assert.deepEqual(result.results[0].receipt.invoiceOriginals,
    {pdfArtifactId: documents[0].contentId, ublArtifactId: documents[1].contentId})
  assert.equal(result.results[0].receipt.checkoutReceiptArtifactId, checkoutId)
  checkoutAuthorized = false
  assert.equal((await restarted.post(retrieve)).status, 404)
  checkoutAuthorized = true
  assert.equal((await restarted.post(retrieve, substituted)).status, 404)
  assert.equal((await restarted.post(retrieve, ciphertext, foreignCredential)).status, 404)
  enrollmentVersion = 'enrollment:2'
  assert.equal((await restarted.post(retrieve)).status, 404)
  enrollmentVersion = 'enrollment:1'
  current = {...buyer, active: false}
  const withdrawn = await restarted.post(retrieve)
  assert.equal(withdrawn.status, 404)
  assert.ok(!withdrawn.body.includes(response))
  assert.equal(seals, 1)
  current = buyer
  withdrawDuringSealing = true
  const interrupted = await encrypt(await signRequest({...payload, id: 'request-2', jti: 'request-2'}), sender, receiver)
  assert.equal((await restarted.post(submit, interrupted)).status, 404)
  current = buyer
  assert.equal((await restarted.post(retrieve, interrupted)).status, 404)
  assert.equal(seals, 2)
  withdrawDuringSealing = false

  const discovery = structuredClone({...payload, id: 'request-discovery', jti: 'request-discovery'})
  delete discovery.attachments[0].data.json.data[0].meta.manifestVersion
  const unknownVersion = await encrypt(await signRequest(discovery), sender, receiver)
  assert.equal((await restarted.post(submit, unknownVersion)).status, 202)
  const discovered = await restarted.post(retrieve, unknownVersion)
  assert.equal(discovered.status, 200)
  const discoveryReply = await cryptography.decryptJwe(JSON.parse(discovered.body).response,
    {...sender.publicJWKey, dBytes: sender.secretKeyBytes})
  const signedDiscovery = Buffer.from(discoveryReply.decryptedBytes).toString()
  assert.equal(await cryptography.verifyJws(signedDiscovery, gatewaySigning.publicJWKey), true)
  const {payload: discoveryResult} = cryptography.parseCompactJws(signedDiscovery)
  assert.equal(discoveryResult.inReplyTo, discovery.id)
  assert.deepEqual(discoveryResult.results[0].receipt, result.results[0].receipt)
  assert.equal(discoveryResult.attachments, undefined)
  assert.equal((await restarted.post(retrieve, unknownVersion, foreignCredential)).status, 404)
  checkoutAuthorized = false
  assert.equal((await restarted.post(retrieve, unknownVersion)).status, 404)
  checkoutAuthorized = true

  const sdkFixture = process.env.ANTIFRAUD_TEST_NODE_SDK_CANDIDATE
  if (sdkFixture !== undefined) await t.test('packed SDK and reusable BFF recover the exact PDF through the HTTPS Gateway', async sdkTest => {
    assert.ok(isAbsolute(sdkFixture))
    const loadSdk = createRequire(join(sdkFixture, 'package.json'))
    const {AntifraudGatewayClient, createEducationBookletRoute, createVerifiedInvoicePdfRoute, serveRegisteredIndexedInvoiceRead} = loadSdk('antifraud-sdk-node-ts')
    withdrawDuringSealing = false
    function invoiceTransport({identity = from, encryption = sender, signing = senderSigning} = {}) {
      return {
        async seal(message) {
          const application = {...message, jti: message.id, type: messageType, from: identity, iss: identity, to: [to], aud: audience,
            client_id: client, iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 90}
          return encrypt(await signRequest(application, signing), encryption, receiver)
        },
        async openVerifiedReply(encrypted) {
          const decrypted = await cryptography.decryptJwe(encrypted, {...encryption.publicJWKey, dBytes: encryption.secretKeyBytes})
          const signedReply = Buffer.from(decrypted.decryptedBytes).toString()
          assert.equal(await cryptography.verifyJws(signedReply, gatewaySigning.publicJWKey), true)
          return cryptography.parseCompactJws(signedReply).payload
        },
      }
    }
    const invoiceCommunication = invoiceTransport()
    const requests = []
    let revokeAfterFirstChunk = false
    const fetch = async (url, options) => {
      const pathname = new URL(url).pathname
      requests.push([options.method, pathname])
      const response = await restarted.fetch(url, options)
      if (revokeAfterFirstChunk && pathname === retrieve && response.ok) {
        revokeAfterFirstChunk = false
        current = {...buyer, active: false}
      }
      return response
    }
    const sdk = new AntifraudGatewayClient({baseUrl: restarted.baseUrl, fetch, bearerCredential: async () => buyerCredential, invoiceCommunication})
    const prepared = await sdk.prepareIndexedInvoiceVerification(documents[0].contentId, version)
    if (chRoot === undefined) await Promise.all([prepared.submit(), prepared.submit()])
    else {
      await prepared.submit()
      await prepared.submit()
    }
    assert.equal((await prepared.readReply()).checkoutReceiptArtifactId, checkoutId)
    assert.equal(seals, 4)
    if (registeredEducationList) await sdkTest.test('lists education booklets through the packed BFF and HTTPS Gateway', async () => {
      const portalOrigin = 'https://portal.example.invalid'
      let credential = educationCredential
      let registeredCustody = true
      const bff = createEducationBookletRoute({portalOrigin, gatewayEndpoint: restarted.baseUrl, fetch,
        resolveSession: async cookie => cookie === 'session=holder' ? {gatewayAccessToken: credential} : undefined,
        resolveBookletCommunication: async () => registeredCustody ? invoiceCommunication : undefined,
      })
      const list = () => bff(new Request(portalOrigin + '/api/documents/education-booklets', {
        headers: {cookie: 'session=holder', 'sec-fetch-site': 'same-origin'},
      }))
      requests.length = 0
      const reply = await list()
      assert.equal(reply.status, 200)
      assert.equal(reply.headers.get('cache-control'), 'no-store')
      assert.deepEqual(await reply.json(), {entries: [educationItem]})
      assert.deepEqual(requests, [['POST', submit], ['POST', retrieve]])
      credential = foreignEducationCredential
      const denied = await list()
      assert.equal(denied.status, 404)
      assert.equal((await denied.text()).includes(educationItem.credentialVersion), false)
      assert.ok(requests.every(([method, path]) => method === 'POST' && [submit, retrieve].includes(path)))
      const count = requests.length
      registeredCustody = false
      assert.equal((await list()).status, 503)
      assert.equal(requests.length, count)
    })
    if (registeredEducationList) await sdkTest.test('downloads current education annexes through the packed BFF and HTTPS Gateway', async () => {
      current = buyer
      const portalOrigin = 'https://portal.example.invalid'
      const credentialVersions = [educationItem.credentialVersion]
      const endpoint = '/v1/document-index/education-booklets'
      const bff = createEducationBookletRoute({portalOrigin, gatewayEndpoint: restarted.baseUrl, fetch, registeredAnnex: true,
        resolveSession: async () => ({gatewayAccessToken: educationCredential}),
        resolveBookletCommunication: async () => invoiceCommunication})
      const query = paper => '?format=proof-annex&paper=' + paper
      const body = JSON.stringify({credentialVersions})
      const download = paper => bff(new Request(portalOrigin + '/api/documents/education-booklets' + query(paper), {
        method: 'POST', headers: {cookie: 'session=holder', origin: portalOrigin, 'content-type': 'application/json'}, body,
      }))
      requests.length = 0
      try {
        for (const [paper, size] of [['a4', PageSizes.A4], ['letter', PageSizes.Letter]]) {
          const direct = await restarted.wire(endpoint + query(paper), {method: 'POST',
            headers: {authorization: 'Bearer ' + educationCredential, 'content-type': 'application/json'}, body})
          assert.equal(direct.status, 404)
          const reply = await download(paper)
          assert.equal(reply.status, 200)
          assert.equal(reply.headers.get('content-type'), 'application/pdf')
          const [page] = (await PDFDocument.load(await reply.arrayBuffer())).getPages()
          assert.deepEqual([page.getWidth(), page.getHeight()], size)
        }
        educationGranted = false
        assert.equal((await download('a4')).status, 404)
        assert.ok(requests.every(([method, path]) => method === 'POST' && [submit, retrieve].includes(path)))
      } finally {educationGranted = true}
    })
    if (registeredEducationPackage) await sdkTest.test('downloads the exact education booklet package through Vault and encrypted HTTPS', async () => {
      current = buyer
      const portalOrigin = 'https://portal.example.invalid'
      const endpoint = '/v1/document-index/education-booklets'
      const credentialVersions = [educationItem.credentialVersion]
      const body = JSON.stringify({credentialVersions})
      let credential = educationCredential
      const bff = createEducationBookletRoute({portalOrigin, gatewayEndpoint: restarted.baseUrl, fetch, registeredPackage: true,
        resolveSession: async () => ({gatewayAccessToken: credential}),
        resolveBookletCommunication: async () => invoiceCommunication})
      const download = () => bff(new Request(portalOrigin + '/api/documents/education-booklets', {
        method: 'POST', headers: {cookie: 'session=holder', origin: portalOrigin, 'content-type': 'application/json'}, body,
      }))
      requests.length = 0
      try {
        const direct = await restarted.wire(endpoint, {method: 'POST',
          headers: {authorization: 'Bearer ' + educationCredential, 'content-type': 'application/json'}, body})
        assert.equal(direct.status, 404)
        const reply = await download()
        assert.equal(reply.status, 200)
        assert.equal(reply.headers.get('content-type'), 'application/vnd.antifraud.education-booklet+json')
        const booklet = await reply.json()
        assert.equal(booklet.bookletVersion, hash(Buffer.from(booklet.index, 'base64')))
        assert.deepEqual(JSON.parse(Buffer.from(booklet.index, 'base64')), {subjectReference: holder.subjectReference, credentialVersions})
        assert.deepEqual(Buffer.from(booklet.credentials[0].originals[0].bytes, 'base64'), educationOriginal)
        assert.deepEqual(requests, Array.from({length: 3}, () => [['POST', submit], ['POST', retrieve]]).flat())
        credential = foreignEducationCredential
        assert.equal((await download()).status, 404)
        credential = educationCredential
        educationGranted = false
        assert.equal((await download()).status, 404)
      } finally {educationGranted = true}
    })
    if (educationPortals.length) await sdkTest.test('both real portal browsers recover registered education booklets', async () => {
      const {verifyEducationBookletPortal} = await import('./helpers/education-booklet-portal-browser.mjs')
      for (const root of educationPortals) {
        current = buyer
        gatewayRequests.length = 0
        try {
          await verifyEducationBookletPortal(root, {
            playwrightModule: process.env.ANTIFRAUD_TEST_PLAYWRIGHT_MODULE,
            certificate: chRoot ? process.env.NODE_EXTRA_CA_CERTS : certificateFile, gateway: restarted.baseUrl,
            holder: educationCredential, foreign: foreignEducationCredential, transport: invoiceCommunication,
            original: educationOriginal, label: educationItem.label, credentialVersion: educationItem.credentialVersion,
            withdraw() {educationGranted = false},
            withdrawSections() {current = {...buyer, capabilities: buyer.capabilities.filter(capability => !sectionCapabilities.includes(capability))}},
          })
          assert.ok(gatewayRequests.some(([, path]) => path === retrieve))
          assert.ok(gatewayRequests.every(([method, path]) => method === 'POST' && [submit, retrieve].includes(path)))
        } finally {
          educationGranted = true
          current = buyer
        }
      }
    })
    if (registeredInvoiceIndex) await sdkTest.test('lists invoice candidates with registered custody over the real HTTPS Gateway', async () => {
      const expected = await (openInvoiceVault(restartedDb)?.repository ?? repository).list(buyer)
      assert.ok(expected.entries.some(entry => entry.mediaType === 'application/pdf'))
      assert.ok(expected.entries.some(entry => entry.mediaType === 'application/xml'))
      requests.length = 0
      const session = {gatewayAccessToken: buyerCredential}
      const page = await serveRegisteredIndexedInvoiceRead(new URLSearchParams(), {
        gatewayEndpoint: restarted.baseUrl, session, refreshSession: async () => session,
        resolveInvoiceCommunication: async () => invoiceCommunication, fetch,
      })
      assert.equal(page.status, 200)
      assert.deepEqual(await page.json(), expected)
      assert.deepEqual(requests, [['POST', submit], ['POST', retrieve]])
    })
    requests.length = 0
    const discovered = await sdk.readVerifiedIndexedInvoiceRepresentations(documents[0].contentId)
    assert.equal(discovered.manifestVersion, version)
    assert.equal(discovered.checkoutReceiptArtifactId, checkoutId)
    assert.deepEqual(requests, [['POST', submit], ['POST', retrieve]])
    const selection = {kind: 'indexed', artifactId: documents[0].contentId, manifestVersion: version,
      invoiceReference: manifest.invoiceReference, issuerReference: manifest.issuerReference, gatewayAccessToken: buyerCredential}
    const bff = createVerifiedInvoicePdfRoute({portalOrigin: 'https://portal.example.invalid', gatewayEndpoint: restarted.baseUrl,
      resolveSelection: async () => selection, resolveInvoiceCommunication: async () => invoiceCommunication, fetch})
    const download = () => bff(new Request('https://portal.example.invalid/api/invoices/pdf?' + new URLSearchParams({invoice: manifest.invoiceReference}),
      {headers: {cookie: 'session=trusted', 'sec-fetch-site': 'same-origin'}}))
    requests.length = 0
    const original = await download()
    assert.equal(original.status, 200)
    assert.deepEqual(Buffer.from(await original.arrayBuffer()), files[0].bytes)
    const secureRead = Array.from({length: Math.ceil(pdfBytes.length / (32 * 1024))},
      () => [['POST', submit], ['POST', retrieve]]).flat()
    assert.deepEqual(requests, secureRead)
    requests.length = 0
    const ubl = await sdk.readVerifiedIndexedInvoiceOriginal({...selection, artifactId: documents[1].contentId, representation: 'invoice-ubl'})
    const receipt = await sdk.readVerifiedIndexedInvoiceCheckoutReceipt(selection)
    assert.deepEqual(Buffer.from(ubl.bytes), files[1].bytes)
    assert.deepEqual(Buffer.from(receipt.bytes), checkoutReceipt)
    assert.deepEqual(requests, [['POST', submit], ['POST', retrieve], ['POST', submit], ['POST', retrieve]])
    requests.length = 0
    if (secureRead.length > 2) {
      revokeAfterFirstChunk = true
      const interrupted = await download()
      assert.equal(interrupted.status, 404)
      assert.notEqual(interrupted.headers.get('content-type'), 'application/pdf')
      assert.deepEqual(requests, secureRead.slice(0, 3))
    } else {
      current = {...buyer, active: false}
    }
    await assert.rejects(prepared.readReply(), {status: 404})
    assert.equal((await download()).status, 404)

    if (verifyUploadPost) await sdkTest.test('the SDK confirms an exact invoice upload on its POST without a raw GET', async () => {
      const {uploadInvoiceOriginal} = loadSdk('antifraud-sdk-node-ts')
      const doc = await PDFDocument.create()
      doc.addPage().drawText('Synthetic invoice for the manual upload route')
      const original = Buffer.from(await doc.save())
      const artifactId = hash(original)
      requests.length = 0
      current = buyer
      const filed = await uploadInvoiceOriginal({bytes: original, mediaType:'application/pdf', extension:'pdf'}, {
        baseUrl: restarted.baseUrl, fetch, bearerCredential: async () => buyerCredential,
      })
      assert.deepEqual(filed, {status:201, body:{artifactId, fileSize:original.byteLength}})
      assert.deepEqual(requests, [['POST', '/v1/confidential-artifacts']])
      assert.deepEqual(Buffer.from(uploadedFiles.get(artifactId).bytes), original)
      assert.equal((await genericFile(artifactId)).status, 404)
    })

    if (licenceWorkerPath !== undefined) await sdkTest.test('the Professional licence worker verifies registered buyer readback', async () => {
      const {createProfessionalLicenseInvoiceWorker} = load(licenceWorkerPath)
      const worker = createProfessionalLicenseInvoiceWorker({
        buildAuthorityDidWeb: () => issuerReference,
        readIssuedInvoiceCollection() {assert.fail('This case begins with an already filed invoice.')},
        async dispatchConfirmedSandboxLicenseInvoice(_order, expected, {resolveDelivery}) {
          const authority = await resolveDelivery({issuerReference: expected.issuerReference,
            recipientReference: buyerReference, invoiceIdentifier: invoiceReference})
          const binding = {invoiceReference, pdfContentId: documents[0].contentId,
            ublContentId: documents[1].contentId, checkoutReceiptContentId: checkoutId}
          return {delivery: await authority.send({binding, async readOriginals() {
            return {pdf: pdfBytes, ubl, checkoutReceipt}
          }})}
        },
        async resolveLicenseInvoiceDelivery(identity) {
          return {...identity, recipientIndexReference: buyerReference, recipientScopeDigest: canonicalRequestDigest([buyer.tenantId, buyer.organizationReference]),
            destination: {recipientReference: buyerReference, serviceReference: restarted.baseUrl + '/v1/didcomm/invoice-intake'},
            sellerGatewayOrigin: restarted.baseUrl, sellerInvoiceCommunication: invoiceCommunication,
            async isCurrent() {return current.active},
            async readSellerCredential() {assert.fail('This test starts after issuer signing.')},
            async readDeliveryCredential() {assert.fail('This test starts after invoice delivery.')},
            deliveryInvoiceCommunication: invoiceCommunication,
            async prepareInvoiceIssuance() {return true},
            async getOrSignInvoiceProof() {assert.fail('This test starts after proof registration.')},
            readBuyerCredential: async () => buyerCredential,
            buyerInvoiceCommunication: invoiceCommunication,
          }
        },
        AntifraudGatewayClient: class extends AntifraudGatewayClient {
          constructor(options) {super({...options, fetch})}
        },
        async deliverSignedInvoicePair() {return {proof: {status:'registered', manifestVersion:version}}},
      })
      current = buyer
      const purchase = {gatewayBaseUrl: restarted.baseUrl, tenantId: 'verified-buyer',
        checkoutSessionId: 'cs_test_synthetic_readback', order: {offerId: 'confirmed-order'},
        invoiceDeliveryTarget: {recipientIndexReference: buyerReference,
          recipientScopeDigest: canonicalRequestDigest([buyer.tenantId, buyer.organizationReference]),
          serviceReference: restarted.baseUrl + '/v1/didcomm/invoice-intake'}}
      requests.length = 0
      assert.deepEqual(await worker(purchase), {status: 'registered', invoiceReference, manifestVersion: version})
      assert.deepEqual(requests, [...secureRead, ...Array.from({length: 2}, () => [['POST', submit], ['POST', retrieve]]).flat()])
      revokeAfterFirstChunk = true
      await assert.rejects(worker(purchase), /authorization|unavailable/u)
    })

    if (clinicWorkerPath !== undefined) await sdkTest.test('the clinic emergency worker requires registered recipient readback', async () => {
      const {createProfessionalClinicInvoiceWorker} = load(clinicWorkerPath)
      const workReference = 'synthetic-emergency-billing-job'
      const selection = {invoiceIdentifier: invoiceReference, recipientIndexReference: buyerReference}
      const encounter = {reference: 'Encounter/synthetic', fhirVersion: '4.0'}
      const work = {workReference, kind:'emergency', encounter, selection,
        collection: {resourceType:'Bundle',type:'collection'},
        destination: {recipientReference: buyerReference, serviceReference: restarted.baseUrl + '/v1/didcomm/invoice-intake'},
        enrolledIssuerReference: issuerReference, signingGatewayOrigin: restarted.baseUrl,
        async isCurrent() {return current.active},
        async readSigningCredential() {assert.fail('This test starts after issuer signing.')},
        signingInvoiceCommunication: invoiceCommunication,
        async readDeliveryCredential() {assert.fail('This test starts after invoice delivery.')},
        deliveryInvoiceCommunication: invoiceCommunication,
        readRecipientCredential: async () => buyerCredential, recipientInvoiceCommunication: invoiceCommunication,
      }
      const worker = createProfessionalClinicInvoiceWorker({
        async loadAuthorizedClinicInvoice(job) {
          assert.equal(job, workReference)
          return work
        },
        readIssuedInvoiceCollection(binding, collection) {
          assert.deepEqual(binding.encounter, encounter)
          assert.deepEqual(collection, work.collection)
          return {pdf: pdfBytes, ubl}
        },
        async dispatchIssuedClinicInvoice(selection, collection, {resolveDelivery, readIssuedInvoiceCollection}) {
          readIssuedInvoiceCollection(selection, collection)
          const authority = await resolveDelivery(selection)
          return authority.send({binding: {invoiceReference, pdfContentId: documents[0].contentId, ublContentId: documents[1].contentId}})
        },
        AntifraudGatewayClient: class extends AntifraudGatewayClient {
          constructor(options) {super({...options, fetch})}
        },
        async deliverSignedInvoicePair() {return {proof: {status:'registered', manifestVersion:version}}},
      })
      current = buyer
      requests.length = 0
      assert.deepEqual(await worker(workReference), {status:'registered', invoiceReference, manifestVersion:version})
      assert.deepEqual(requests, [...secureRead, ['POST', submit], ['POST', retrieve]])
      revokeAfterFirstChunk = true
      await assert.rejects(worker(workReference), /unavailable/u)
    })

    if (portals.length) await sdkTest.test('both real Antifraud portals use registered uploads, indexed originals and issuer proof', async () => {
      current = buyer
      const sourceTrust = {issuer: tokenIssuer, audience: tokenAudience, clients: [client],
        jwks: {keys: [{...tokenKeys.publicKey.export({format: 'jwk'}), kid: 'oauth-source', alg: 'RS256'}]}}
      const sessions = gateway.createFirestoreDocumentAccessAdmissions(db, prefix, disclosureKeys, sessionAuthority)
      const scope = ['document:read-own', 'document:disclose']
      if (registeredInvoiceUpload || registeredInvoiceLinks) scope.push('document:register')
      if (registeredInvoiceAnnex || registeredOfflinePackage) scope.push('document:export-offline')
      const issuePortalBearer = gateway.createDocumentPortalSourceIssuer({
        source: sourceTrust, clientId: client, now: () => now,
        async resolveSession(sessionReference) {
          if (activeSessions.has(sessionReference)) return {
            subject: 'buyer', sessionReference, identity: buyer, scopes: scope, expiresAt: now + 120,
          }
        },
        async signAccessToken(claims) {return signSourceToken(claims)},
        admitPortalSource: sessions.admitPortalSource,
      })
      const sessionReference = 'browser:' + randomUUID()
      const assertRevoked = async session => {
        if (!registeredInvoiceIndex) return
        const wallet = new AntifraudGatewayClient({baseUrl: restarted.baseUrl, fetch,
          bearerCredential: async () => session.gatewayAccessToken, invoiceCommunication})
        // A withdrawn source is indistinguishable from a missing index on the registered transport.
        await assert.rejects(wallet.listIndexedInvoices(), {status: 404})
      }
      activeSessions.add(sessionReference)
      const probe = await issuePortalBearer(sessionReference)
      assert.ok(probe)
      activeSessions.delete(sessionReference)
      assert.equal(await issuePortalBearer(sessionReference), undefined)
      await assertRevoked(probe)
      const bridgeKey = randomUUID()
      const downloadableAnnexes = registeredInvoiceAnnex ? {
        a4: Buffer.from(await renderInvoiceProofAnnex({manifest: manifestBytes.toString('base64'), proof}, 'a4')).toString('base64'),
        letter: Buffer.from(await renderInvoiceProofAnnex({manifest: manifestBytes.toString('base64'), proof}, 'letter')).toString('base64'),
        version, wrongVersion: hash(Buffer.from('unrelated invoice version')),
      } : undefined
      const custody = createHttpServer(async (request, response) => {
        if (request.method !== 'POST' || request.headers.authorization !== 'Bearer ' + bridgeKey) {
          response.writeHead(404).end()
          return
        }
        try {
          const chunks = []
          for await (const chunk of request) chunks.push(chunk)
          const value = JSON.parse(Buffer.concat(chunks).toString())
          if (registeredInvoiceGrants && request.url === '/check-grant') {
            const recipient = new AntifraudGatewayClient({baseUrl: restarted.baseUrl, fetch,
              bearerCredential: async () => erpCredential, invoiceCommunication})
            const read = () => recipient.readVerifiedDisclosedInvoiceOriginal({
              grant: {id: value.id, artifactId: documents[0].contentId}, manifestVersion: version, representation: 'invoice-pdf',
            })
            if (value.withdrawn) await assert.rejects(read, {status: 404})
            else assert.deepEqual(Buffer.from((await read()).bytes), pdfBytes)
            response.writeHead(204).end()
            return
          }
          const result = request.url === '/seal' ? await invoiceCommunication.seal(value) : await invoiceCommunication.openVerifiedReply(value)
          response.writeHead(200, {'content-type': 'application/json'}).end(JSON.stringify(result))
        } catch {
          response.writeHead(400).end()
        }
      })
      custody.listen(0, '127.0.0.1')
      await once(custody, 'listening')
      try {
        for (const portal of portals) {
          gatewayRequests.length = 0
          const label = randomUUID()
          const manualUploads = registeredInvoiceUpload ? [
            {name: 'manual.pdf', mediaType: 'application/pdf', file: Buffer.concat([pdfBytes, Buffer.from('\n% ' + label)])},
            {name: 'manual.xml', mediaType: 'application/xml', file: Buffer.from(
              '<?xml version="1.0" encoding="UTF-8"?><Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"><ID>' +
              label + '</ID></Invoice>')},
          ].map(({name, mediaType, file}) => ({name, mediaType, artifactId: hash(file), original: file.toString('base64')})) : []
          const script = join(portals[0], 'tests/professional-checkout-receipt.browser.mjs')
          const browser = spawn(process.execPath, [script], {cwd: portal, stdio: ['pipe', 'inherit', 'inherit'], timeout: 75_000})
          if (registeredInvoiceLinks) providerBytes = Buffer.from('%PDF-1.4\nGoverned invoice ' + label + '\n%%EOF')
          const providerInvoice = registeredInvoiceLinks ? {providerReference, documentReference,
            artifactId: hash(providerBytes), original: providerBytes.toString('base64')} : undefined
          const downloadablePackage = registeredOfflinePackage ? {version, manifest: manifestBytes.toString('base64'),
            proof, originals: files.map(({bytes}, i) => ({contentId: documents[i].contentId, bytes: bytes.toString('base64')}))} : undefined
          const browserSession = 'browser:' + label
          activeSessions.add(browserSession)
          const bearer = await issuePortalBearer(browserSession)
          assert.ok(bearer)
          browser.stdin.end(JSON.stringify({gatewayOrigin: restarted.baseUrl,
            artifactId: documents[0].contentId, ublArtifactId: documents[1].contentId,
            pdfBytes: pdfBytes.toString('base64'), ublBytes: files[1].bytes.toString('base64'), expectedBytes: checkoutReceipt.toString('base64'),
            manualUploads, providerInvoice, downloadableAnnexes, downloadablePackage, accountingRecipient: registeredInvoiceGrants ? 'erp' : undefined,
            buyerToken: bearer.gatewayAccessToken,
            foreignToken: foreignCredential,
            custodyOrigin: 'http://127.0.0.1:' + custody.address().port, custodyKey: bridgeKey}))
          const [code, signal] = await once(browser, 'exit')
          assert.equal(signal, null)
          assert.equal(code, 0)
          activeSessions.delete(browserSession)
          assert.equal(await issuePortalBearer(browserSession), undefined)
          await assertRevoked(bearer)
          if (providerInvoice) {
            assert.equal((await index.exactEntry(buyer, providerInvoice.artifactId)).origin, 'linked')
            assert.equal(uploadedFiles.has(buyer.tenantId + '/' + providerInvoice.artifactId), false)
          }
          for (const upload of manualUploads) {
            const filed = uploadedFiles.get(buyer.tenantId + '/' + upload.artifactId)
            assert.equal(filed.mediaType, upload.mediaType)
            assert.deepEqual(Buffer.from(filed.bytes), Buffer.from(upload.original, 'base64'))
          }
          assert.ok(gatewayRequests.filter(([method, path]) => method === 'POST' && path === submit).length >= 7)
          const encrypted = gatewayRequests.filter(([method, path]) => method === 'POST' && [submit, retrieve].includes(path))
          if (registeredInvoiceIndex) assert.deepEqual(gatewayRequests, encrypted)
          else assert.ok(gatewayRequests.every(([method, path]) => (method === 'GET' && path === '/v1/document-index/invoices')
            || (method === 'POST' && [submit, retrieve].includes(path))))
        }
      } finally {
        custody.closeAllConnections()
        await new Promise(resolve => custody.close(resolve))
      }
    })

    const grantPath = '/v1/document-index/invoices/'
    async function addGrant(artifactId, recipientReference, grantClient = sdk) {
      if (registeredInvoiceGrants) return grantClient.manageRegisteredInvoiceGrant({action: 'share', artifactId,
        recipientReference, expiresAt: Date.now() + 3_600_000})
      const {status, bytes} = await restarted.wire(grantPath + artifactId + '/disclosures', {method: 'POST',
        headers: {authorization: 'Bearer ' + buyerCredential, 'content-type': 'application/json'},
        body: JSON.stringify({recipientReference, expiresAt: Date.now() + 3_600_000})})
      assert.equal(status, 201)
      return JSON.parse(bytes.toString())
    }
    async function revokeGrant(grant, grantClient = sdk) {
      if (registeredInvoiceGrants) {
        await grantClient.manageRegisteredInvoiceGrant({action: 'revoke', artifactId: grant.artifactId, disclosureId: grant.id})
        return
      }
      const {status} = await restarted.wire(grantPath + grant.artifactId + '/disclosures/' + grant.id,
        {method: 'DELETE', headers: {authorization: 'Bearer ' + buyerCredential}})
      assert.equal(status, 204)
    }

    if (professionalRoot !== undefined) await sdkTest.test('loads the real CH Professional delegated PDF and unsigned FHIR views', async () => {
      current = buyer
      const grant = await addGrant(documents[0].contentId, 'professional')
      const generalGrant = async artifactId => {
        const {status, bytes} = await restarted.wire('/v1/document-disclosures', {method: 'POST',
          headers: {authorization: 'Bearer ' + buyerCredential, 'content-type': 'application/json'},
          body: JSON.stringify({artifactId, recipientReference: 'professional', expiresAt: Date.now() + 3_600_000})})
        assert.equal(status, 201)
        return JSON.parse(bytes.toString()).id
      }
      const directFile = id => restarted.wire('/v1/document-disclosures/' + id + '/file', {method: 'GET',
        headers: {authorization: 'Bearer ' + professionalCredential}})
      const ordinary = await directFile(await generalGrant(hash(ordinaryFile.bytes)))
      assert.deepEqual([ordinary.status, ordinary.bytes], [200, ordinaryFile.bytes])
      const downgrade = await directFile(await generalGrant(documents[0].contentId))
      assert.equal(downgrade.status, 404)
      assert.equal(downgrade.headers['cache-control'], 'no-store')
      const {InvoiceClaim} = loadSdk('fhir-data-utils-ts/claims')
      const clinic = 'Organization/clinic'
      const authorityDirectory = await mkdtemp(join(sdkFixture, 'professional-invoice-'))
      const authorityPath = join(authorityDirectory, 'authority.cjs')
      const authoritySymbol = 'invoice-authority-' + randomUUID()
      const portalOrigin = 'https://ch-professional.example.invalid'
      const selected = {kind: 'disclosed', grant: {id: grant.id, artifactId: grant.artifactId},
        manifestVersion: version, invoiceReference, gatewayAccessToken: professionalCredential}
      globalThis[Symbol.for(authoritySymbol)] = {
        accessKind: 'disclosed', portalOrigin, gatewayEndpoint: restarted.baseUrl, exporterReference: 'Organization/exporter',
        async resolveDocument(cookie, reference, manifestVersion) {
          if (cookie !== 'session=professional' || reference !== invoiceReference || manifestVersion !== version) return
          return {issuerReference: manifest.issuerReference, pdf: selected, projection: {
            fhirIssuerReference: clinic, documentId: 'source-invoice-pdf', provenanceId: 'derived-invoice',
            recorded: '2026-12-29T12:00:00Z',
            invoice: {id: 'clinical-invoice', claims: {[InvoiceClaim.Status]: 'issued', [InvoiceClaim.Issuer]: clinic,
              [InvoiceClaim.Recipient]: 'Patient/synthetic', [InvoiceClaim.TotalGrossValue]: amount,
              [InvoiceClaim.TotalGrossCurrency]: currency}},
          }}
        },
        async resolveInvoiceCommunication(cookie, pdf) {
          assert.equal(cookie, 'session=professional')
          assert.deepEqual(pdf, selected)
          return invoiceCommunication
        },
      }
      const previous = process.env.PROFESSIONAL_INVOICE_DOCUMENT_AUTHORITY_MODULE
      try {
        await writeFile(authorityPath, 'module.exports = globalThis[Symbol.for(' + JSON.stringify(authoritySymbol) + ')]', {mode: 0o600})
        process.env.PROFESSIONAL_INVOICE_DOCUMENT_AUTHORITY_MODULE = authorityPath
        const {GET} = await import(pathToFileURL(join(professionalRoot, 'src/app/api/invoices/[representation]/route.ts')).href)
        const read = (representation, extra = {}) => GET(new Request(portalOrigin + '/api/invoices/' + representation + '?' +
          new URLSearchParams({invoice: invoiceReference, version, ...extra}), {headers: {cookie: 'session=professional',
            'sec-fetch-site': 'same-origin'}}), {params: Promise.resolve({representation})})
        gatewayRequests.length = 0
        const pdf = await read('pdf')
        assert.equal(pdf.status, 200)
        assert.deepEqual(Buffer.from(await pdf.arrayBuffer()), files[0].bytes)
        for (const fhirVersion of ['4.0', '5.0']) {
          const fhir = await read('fhir', {fhirVersion})
          assert.equal(fhir.status, 200)
          const bundle = await fhir.json()
          assert.equal(bundle.signature, undefined)
          const [invoice, document, provenance] = bundle.entry.map(item => item.resource)
          assert.equal(invoice.issuer.reference, clinic)
          assert.deepEqual(invoice.totalGross, {value: Number(amount), currency})
          assert.equal(document.content[0].attachment.url, portalOrigin + '/api/invoices/pdf?' +
            new URLSearchParams({invoice: invoiceReference, version}))
          assert.equal(provenance.signature, undefined)
        }
        assert.deepEqual(gatewayRequests, [...secureRead, ...secureRead, ...secureRead])
        await revokeGrant(grant)
        assert.equal((await read('pdf')).status, 404)
        assert.equal((await read('fhir', {fhirVersion: '5.0'})).status, 404)
      } finally {
        if (previous === undefined) delete process.env.PROFESSIONAL_INVOICE_DOCUMENT_AUTHORITY_MODULE
        else process.env.PROFESSIONAL_INVOICE_DOCUMENT_AUTHORITY_MODULE = previous
        delete globalThis[Symbol.for(authoritySymbol)]
        await rm(authorityDirectory, {recursive: true, force: true})
      }
    })

    if (runAccounting) await sdkTest.test(deployedWorker ? 'authorizes an accounting installation for post-delivery readback'
      : 'an enrolled accounting worker imports the verified originals into real ERPNext', async () => {
      async function importFromDeliveredGateway() {
        current = buyer
        const {createDisclosedInvoiceSource, importDisclosedInvoices} = await import('../examples/erpnext/gudi_erpnext_worker.mjs')
        const published = loadSdk('antifraud-sdk-node-ts')
        const workerClient = (bearerCredential, custody = invoiceCommunication) => new AntifraudGatewayClient({baseUrl: restarted.baseUrl, fetch,
          bearerCredential: async () => bearerCredential, invoiceCommunication: custody})
        const erpClient = workerClient(erpCredential)
        const pdfGrant = await addGrant(documents[0].contentId, 'erp', workerClient(buyerCredential))
        const ublGrant = await addGrant(documents[1].contentId, 'erp', workerClient(buyerCredential))
        const direct = '/v1/document-disclosures/' + pdfGrant.id
        for (const path of [direct + '/verification?representation=1', direct + '/file',
          direct + '/checkout-receipt?ubl=' + ublGrant.id]) {
          const reply = await restarted.wire(path, {method: 'GET', headers: {authorization: 'Bearer ' + erpCredential}})
          assert.equal(reply.status, 404)
          assert.equal(reply.headers['cache-control'], 'no-store')
          assert.equal(reply.headers['x-antifraud-content-id'], undefined)
          assert.equal(reply.bytes.includes(Buffer.from(manifest.invoiceReference)), false)
        }
        assert.deepEqual((await workerClient(otherInstallationCredential).listDocumentDisclosurePage()).items, [])
        await assert.rejects(workerClient(otherInstallationCredential).readVerifiedDisclosedInvoiceOriginal({
          grant: pdfGrant, manifestVersion: version, representation: 'invoice-pdf'}), {status: 404})
        const creds = JSON.parse(execFileSync('docker', ['exec', 'gudi-erpnext-sandbox-backend-1', 'cat',
          '/home/frappe/frappe-bench/sites/.gudi-probe-credentials'], {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe']}))
        const profile = {source_organization_reference: buyer.organizationReference, company: creds.company,
          payable_accounts: {[currency]: zeroCheckout ? erpEurPayableAccount : creds.payable}, require_checkout_receipt: true,
          suppliers: [{scheme: exact ? null : 'gudi-synthetic',
            id: exact ? issuerReference : 'GUDI-SUPPLIER', supplier: creds.supplier,
            items: [{id: exact ? 'professional' : 'GUDI-LICENCE', unit: 'C62', item_code: creds.item}]}]}
        const authorized = createDisclosedInvoiceSource(published, erpClient, true)
        const destination = {manifestVersion: version, profile, credential: creds.allowed,
          erpnextOrigin: 'http://127.0.0.1:18084', allowLoopbackTest: true}
        const run = () => importDisclosedInvoices({...authorized, ...destination})
        await assert.rejects(importDisclosedInvoices({...authorized, ...destination,
          async readInvoice(pair) {
            const original = await authorized.readInvoice(pair)
            return {...original, manifestVersion: hash(Buffer.from('unrelated invoice proof'))}
          },
        }), /does not match the selected source and version/u)
        requests.length = 0
        if (deployedWorker && runVaultAccounting && !archivedDraftConflict) {
          const staffClient = workerClient(staffCredential, invoiceTransport({identity: staffFrom,
            encryption: staffSender, signing: staffSigning}))
          const staffSelection = {artifactId: documents[0].contentId, invoiceReference, issuerReference,
            manifestVersion: version}
          for (const [position, representation] of ['invoice-pdf', 'invoice-ubl'].entries()) {
            const original = await staffClient.readVerifiedIndexedInvoiceOriginal({...staffSelection,
              artifactId: documents[position].contentId, representation})
            assert.deepEqual(Buffer.from(original.bytes), files[position].bytes)
          }
          const staffReceipt = await staffClient.readVerifiedIndexedInvoiceCheckoutReceipt(staffSelection)
          assert.deepEqual(Buffer.from(staffReceipt.bytes), checkoutReceipt)
          staffAssigned = false
          await assert.rejects(staffClient.readVerifiedIndexedInvoiceCheckoutReceipt(staffSelection), {status: 404})
          await assert.rejects(workerClient(foreignCredential).readVerifiedIndexedInvoiceOriginal({
            ...staffSelection, representation: 'invoice-pdf'}), {status: 404})
          const {startProfessionalLicenceAccountingBridge} = await import('./helpers/professional-licence-portal-bridge.mjs')
          const {readLocalStripeAccounting, verifyLocalStripeAccounting} = await import(
            pathToFileURL(join(dirname(deployedWorker), 'local-stripe-accounting.mjs')).href)
          const bridge = await startProfessionalLicenceAccountingBridge(invoiceCommunication)
          try {
            const configPath = join(bridge.directory, 'erpnext.json')
            await writeFile(configPath, JSON.stringify({profile, gatewayOrigin: restarted.baseUrl,
              erpnextOrigin: destination.erpnextOrigin, allowLoopbackTest: true}), {mode: 0o600})
            async function openWorker(bearer, name) {
              const settingsPath = join(bridge.directory, name)
              await writeFile(settingsPath, Object.entries({
                ANTIFRAUD_ACCOUNTING_BEARER: bearer,
                ANTIFRAUD_ACCOUNTING_COMMUNICATION_MODULE: bridge.modulePath,
                ERPNEXT_ACCOUNTING_CREDENTIAL: creds.allowed,
              }).map(([key, value]) => key + '=' + JSON.stringify(value)).join('\n'), {mode: 0o600})
              return readLocalStripeAccounting({
                CH_LOCAL_STRIPE_ERP_WORKER: fileURLToPath(new URL('../examples/erpnext/gudi_erpnext_worker.mjs', import.meta.url)),
                CH_LOCAL_STRIPE_ERP_CONFIG: configPath, CH_LOCAL_STRIPE_ERP_SETTINGS_FILE: settingsPath,
                NODE_EXTRA_CA_CERTS: process.env.NODE_EXTRA_CA_CERTS,
              })
            }
            const accounting = await openWorker(erpCredential, 'erpnext.env')
            const otherInstallation = await openWorker(otherInstallationCredential, 'other-installation.env')
            gatewayRequests.length = 0
            await assert.rejects(verifyLocalStripeAccounting(otherInstallation, version), /ERPNext did not read back/u)
            assert.deepEqual(await verifyLocalStripeAccounting(accounting, version),
              {erpnextInvoiceVerified: true, erpnextReplayMatched: true})
            await revokeGrant(ublGrant, workerClient(buyerCredential))
            await assert.rejects(verifyLocalStripeAccounting(accounting, version), /ERPNext did not read back/u)
            assert.ok(gatewayRequests.length > 0)
            assert.ok(gatewayRequests.every(([method, path]) => method === 'POST' && [submit, retrieve].includes(path)))
            assert.equal((await workerReadback.disclosures.get(ublGrant.id)).revoked, true)
            assert.equal((await workerReadback.disclosures.get(pdfGrant.id)).revoked, false)
            assert.equal((await restartedDb.collection(prefix + 'document_disclosures').get()).empty, true)
            t.diagnostic('The browser accounting runner independently imported the same exact paid licence twice through encrypted HTTPS and lost access on withdrawal.')
            return
          } finally {
            await bridge.close()
          }
        }
        if (archivedDraftConflict) {
          const query = new URLSearchParams({
            filters: JSON.stringify({bill_no: invoiceReference, company: creds.company, supplier: creds.supplier}),
            fields: JSON.stringify(['name', 'custom_gudi_manifest', 'docstatus', 'is_paid']),
          })
          const readExistingDraft = async () => {
            const response = await globalThis.fetch(destination.erpnextOrigin + '/api/resource/Purchase%20Invoice?' + query, {
              redirect: 'error', signal: AbortSignal.timeout(10_000), headers: {authorization: 'token ' + creds.allowed},
            })
            assert.equal(response.status, 200)
            return (await response.json()).data
          }
          const before = await readExistingDraft()
          assert.equal(before.length, 1)
          assert.equal(before[0].docstatus, 0)
          assert.equal(before[0].is_paid, 0)
          assert.ok(before[0].custom_gudi_manifest)
          assert.notEqual(before[0].custom_gudi_manifest, version)
          const pair = (await authorized.discover()).find(item => item.manifestVersion === version)
          assert.ok(pair)
          const original = await authorized.readInvoice(pair)
          assert.deepEqual([hash(original.pdf.bytes), hash(original.ubl.bytes), hash(original.checkoutReceipt.bytes)],
            [documents[0].contentId, documents[1].contentId, checkoutId])
          await assert.rejects(run(), /ERPNext could not confirm the draft/u)
          assert.deepEqual(await readExistingDraft(), before)
        } else {
          const imported = await run()
          assert.ok(imported.draftReference)
          assert.deepEqual(await run(), imported)
        }
        assert.ok(requests.length > 0)
        assert.ok(requests.every(([method, path]) => method === 'POST' && [submit, retrieve].includes(path)))
        await revokeGrant(ublGrant, workerClient(buyerCredential))
        await assert.rejects(erpClient.readDisclosedCheckoutReceipt(pdfGrant.id, ublGrant.id,
          {pdfArtifactId: pdfGrant.artifactId, manifestVersion: version}), {status: 404})
        await assert.rejects(run(), /No verified invoice matches/)
        if (runVaultAccounting) {
          const independent = (workerReadback ?? openInvoiceVault(db)).disclosures
          assert.equal((await independent.get(ublGrant.id)).revoked, true)
          assert.equal((await independent.get(pdfGrant.id)).revoked, false)
          assert.equal((await restartedDb.collection(prefix + 'document_disclosures').get()).empty, true)
        }
        if (archivedDraftConflict) {
          t.diagnostic('ERPNext retained its archived draft while the Gateway verified all three originals for the other signed version.')
        } else {
          t.diagnostic('ERPNext read back a ' + amount + ' ' + currency + ' draft with private originals and its ' + paymentStatus
            + (issued ? ' receipt.' : ' fixture receipt.') + ' A retry returned the same draft.')
        }
      }
      if (deployedWorker) postDeliveryAccounting = importFromDeliveredGateway
      else await importFromDeliveredGateway()
    })

    if (chRoot !== undefined) await sdkTest.test('configured CH Personal handler reopens the verified PDF and unsigned FHIR views', async () => {
      assert.ok(isAbsolute(chRoot))
      current = buyer
      const clinic = 'Organization/clinic'
      const {InvoiceClaim} = loadSdk('fhir-data-utils-ts/claims')
      const authorityDirectory = await mkdtemp(join(sdkFixture, 'portal-invoice-'))
      const authorityPath = join(authorityDirectory, 'authority.cjs')
      const authoritySymbol = 'invoice-authority-' + randomUUID()
      const portalOrigin = 'https://ch-personal.example.invalid'
      globalThis[Symbol.for(authoritySymbol)] = {
        accessKind: 'indexed', portalOrigin, gatewayEndpoint: restarted.baseUrl, exporterReference: 'Organization/exporter',
        async resolveDocument(cookie, invoiceReference, manifestVersion) {
          if (cookie !== 'session=buyer' || invoiceReference !== selection.invoiceReference || manifestVersion !== version) return
          return {issuerReference: manifest.issuerReference, pdf: selection, projection: {
            fhirIssuerReference: clinic, documentId: 'source-invoice-pdf', provenanceId: 'derived-invoice',
            recorded: '2026-12-29T12:00:00Z',
            invoice: {id: 'clinical-invoice', claims: {[InvoiceClaim.Status]: 'issued', [InvoiceClaim.Issuer]: clinic,
              [InvoiceClaim.Recipient]: 'Patient/synthetic', [InvoiceClaim.TotalGrossValue]: amount,
              [InvoiceClaim.TotalGrossCurrency]: currency}},
          }}
        },
        async resolveInvoiceCommunication(cookie, pdf) {
          assert.equal(cookie, 'session=buyer')
          assert.deepEqual(pdf, selection)
          return invoiceCommunication
        },
      }
      const previousAuthority = process.env.PERSONAL_INVOICE_DOCUMENT_AUTHORITY_MODULE
      try {
        await writeFile(authorityPath, 'module.exports = globalThis[Symbol.for(' + JSON.stringify(authoritySymbol) + ')]', {mode: 0o600})
        process.env.PERSONAL_INVOICE_DOCUMENT_AUTHORITY_MODULE = authorityPath
        const {GET} = await import(pathToFileURL(join(chRoot, 'src/app/api/invoices/[representation]/route.ts')).href)
        const read = (representation, extra = {}) => {
          const query = new URLSearchParams({invoice: selection.invoiceReference, version, ...extra})
          return GET(new Request(portalOrigin + '/api/invoices/' + representation + '?' + query,
            {headers: {cookie: 'session=buyer', 'sec-fetch-site': 'same-origin'}}), {params: Promise.resolve({representation})})
        }
        gatewayRequests.length = 0
        const retrievedPdf = await read('pdf')
        assert.equal(retrievedPdf.status, 200)
        assert.deepEqual(Buffer.from(await retrievedPdf.arrayBuffer()), files[0].bytes)
        for (const fhirVersion of ['4.0', '5.0']) {
          const result = await read('fhir', {fhirVersion})
          assert.equal(result.status, 200)
          const bundle = await result.json()
          assert.equal(bundle.signature, undefined)
          const [invoice, document, provenance] = bundle.entry.map(item => item.resource)
          assert.equal(invoice.issuer.reference, clinic)
          assert.deepEqual(invoice.totalGross, {value: Number(amount), currency})
          assert.equal(provenance.signature, undefined)
          assert.equal(document.content[0].attachment.url, portalOrigin + '/api/invoices/pdf?' +
            new URLSearchParams({invoice: selection.invoiceReference, version}))
        }
        assert.deepEqual(gatewayRequests, [...secureRead, ...secureRead, ...secureRead])
        gatewayRequests.length = 0
        current = {...buyer, active: false}
        assert.equal((await read('pdf')).status, 404)
        assert.equal((await read('fhir', {fhirVersion: '5.0'})).status, 404)
        assert.deepEqual(gatewayRequests, [['POST', submit], ['POST', submit]])
      } finally {
        if (previousAuthority === undefined) delete process.env.PERSONAL_INVOICE_DOCUMENT_AUTHORITY_MODULE
        else process.env.PERSONAL_INVOICE_DOCUMENT_AUTHORITY_MODULE = previousAuthority
        delete globalThis[Symbol.for(authoritySymbol)]
        await rm(authorityDirectory, {recursive: true, force: true})
      }
    })
  })
  function freshMessage() {
    const issuedAt = Math.floor(Date.now() / 1000)
    return {...structuredClone(payload), iat: issuedAt, exp: issuedAt + 90}
  }

  if (registeredEducationList) await t.test('discovers only the current holder education booklet through encrypted HTTPS', async () => {
    current = buyer
    async function list(extra = {}) {
      const message = freshMessage()
      message.id = message.jti = randomUUID()
      message.attachments[0].data.json.data = [{type: 'EducationBooklet', id: 'booklets',
        meta: {request: {operation: 'list-education-booklets', method: 'GET'}, ...extra}}]
      return encrypt(await signRequest(message), sender, receiver)
    }
    const encrypted = await list()
    const accepted = await restarted.post(submit, encrypted, educationCredential)
    assert.deepEqual([accepted.status, accepted.body], [202, ''])
    const direct = await restarted.wire('/v1/document-index/education-booklets',
      {method: 'GET', headers: {authorization: 'Bearer ' + educationCredential}})
    assert.equal(direct.status, 404)
    const result = await restarted.post(retrieve, encrypted, educationCredential)
    assert.equal(result.status, 200)
    assert.equal(result.headers['cache-control'], 'no-store')
    assert.equal(result.body.includes(educationItem.credentialVersion), false)
    const sealed = JSON.parse(result.body).response
    const opened = await cryptography.decryptJwe(sealed, {...sender.publicJWKey, dBytes: sender.secretKeyBytes})
    const reply = Buffer.from(opened.decryptedBytes).toString()
    assert.equal(await cryptography.verifyJws(reply, gatewaySigning.publicJWKey), true)
    assert.deepEqual(cryptography.parseCompactJws(reply).payload.results[0].page, {entries: [educationItem]})
    assert.equal((await restarted.post(submit, await list({subjectReference: 'urn:subject:other'}), educationCredential)).status, 400)
    assert.equal((await restarted.post(retrieve, encrypted, foreignEducationCredential)).status, 404)
    educationGranted = false
    assert.equal((await restarted.post(retrieve, encrypted, educationCredential)).status, 404)
    current = {...buyer, active: false}
    assert.equal((await restarted.post(retrieve, encrypted, educationCredential)).status, 404)
    current = buyer
  })

  if (registeredInvoiceIndex) await t.test('reads the private invoice list through registered encrypted Communications', async () => {
    current = buyer
    const directory = '/v1/document-index/invoices'
    const compatibility = await restarted.wire(directory, {method:'GET',headers:{authorization:'Bearer '+buyerCredential}})
    assert.equal(compatibility.status,404)
    const message = freshMessage()
    message.id = message.jti = 'invoice-page-1'
    message.attachments[0].data.json.data = [{type:'InvoiceIndex',id:'invoices',
      meta:{request:{operation:'list-indexed-invoices',method:'GET'}}}]
    const encrypted = await encrypt(await signRequest(message),sender,receiver)
    assert.equal((await restarted.post(submit,encrypted)).status,202)
    const received = await restarted.post(retrieve,encrypted)
    assert.equal(received.status,200)
    const opened = await cryptography.decryptJwe(JSON.parse(received.body).response,
      {...sender.publicJWKey,dBytes:sender.secretKeyBytes})
    const reply = Buffer.from(opened.decryptedBytes).toString()
    assert.equal(await cryptography.verifyJws(reply,gatewaySigning.publicJWKey),true)
    const {payload: result} = cryptography.parseCompactJws(reply)
    assert.equal(result.inReplyTo,message.id)
    assert.deepEqual(result.results[0].page, await (openInvoiceVault(restartedDb)?.repository ?? repository).list(buyer))
    assert.equal((await restarted.post(retrieve,encrypted,foreignCredential)).status,404)
    current = {...buyer,active:false}
    assert.equal((await restarted.post(retrieve,encrypted)).status,404)
  })

  if (registeredInvoiceUpload) await t.test('files and verifies a maximum-size original through registered HTTPS POST', async () => {
    current = buyer
    const priorWrites = putCount
    const original = Buffer.concat([pdfBytes, Buffer.alloc(2 * 1024 * 1024 - pdfBytes.length, 32)])
    const digest = createHash('sha3-384').update(original).digest()
    const artifactId = buildSha3_384EvidenceContentIdFromDigest(digest)
    const classification = 'https://schema.org/Invoice'
    const attachmentId = 'invoice-upload-original'
    const attachment = buildDidCommInlineBinaryAttachment({id: attachmentId, mediaType: 'application/pdf', bytes: original})
    const fileName = 'invoice.pdf'
    const document = {
      manifest: {id: 'urn:manifest:registered-invoice-upload', name: 'Invoice', additionalType: classification, version: '1'},
      documents: [{id: 'urn:document:registered-invoice-upload', name: 'Invoice', additionalType: classification, version: '1',
        attachment: {id: attachmentId, mediaType:'application/pdf', contentSize:original.length,
          contentUrl:'/v1/confidential-artifacts/' + artifactId, digestAlgorithm:'sha3-384',
          digest:digest.toString('base64'), contentId:artifactId}}],
    }
    const message = freshMessage()
    message.id = message.jti = 'registered-invoice-upload'
    message.body.data[0].relationships.attachments = {data: [{type: 'Attachment', id: attachmentId}]}
    message.attachments[0].data.json.data = [{type: 'InvoiceIndex', id: 'invoices', meta: {
      request: {operation: 'upload-indexed-invoice', method: 'POST'}, document, fileName,
    }}]
    message.attachments.push(attachment)
    const encrypted = await encrypt(await signRequest(message), sender, receiver)
    assert.ok(encrypted.length > 2 * 1024 * 1024)
    assert.equal((await restarted.post(submit, encrypted, buyerCredential)).status, 400)
    const accepted = await restarted.post(submit, encrypted, uploadCredential)
    assert.equal(accepted.status, 202)
    assert.equal((await restarted.post(submit, encrypted, uploadCredential)).status, 202)
    const result = await restarted.post(retrieve, encrypted, uploadCredential)
    assert.equal(result.status, 200)
    const opened = await cryptography.decryptJwe(JSON.parse(result.body).response,
      {...sender.publicJWKey,dBytes:sender.secretKeyBytes})
    const reply = Buffer.from(opened.decryptedBytes).toString()
    assert.equal(await cryptography.verifyJws(reply, gatewaySigning.publicJWKey),true)
    const {payload: receipt} = cryptography.parseCompactJws(reply)
    assert.equal(receipt.inReplyTo, message.id)
    assert.deepEqual(receipt.results[0].upload.originalReadback, {artifactId, byteCount: original.length})
    assert.deepEqual(receipt.results[0].upload.indexEntry, await index.exactEntry(buyer, artifactId))
    assert.deepEqual(Buffer.from(uploadedFiles.get(buyer.tenantId + '/' + artifactId).bytes), original)
    assert.equal((await restarted.post(retrieve, encrypted, foreignUploadCredential)).status, 404)
    const direct = await restarted.wire('/v1/confidential-artifacts', {method:'POST', headers:{
      authorization:'Bearer ' + uploadCredential, 'content-type':'application/json',
    }, body:JSON.stringify({document, fileName, attachment})})
    assert.equal(direct.status, 404)
    const download = freshMessage()
    download.id = download.jti = 'read-manual-invoice-original'
    download.attachments[0].data.json.data = [{type: 'InvoiceIndex', id: artifactId, meta: {
      request: {operation: 'read-indexed-invoice-original', method: 'GET'}, offset: 0,
    }}]
    const sealedDownload = await encrypt(await signRequest(download), sender, receiver)
    assert.equal((await restarted.post(submit, sealedDownload, uploadCredential)).status, 404)
    assert.equal((await restarted.post(submit, sealedDownload, buyerCredential)).status, 202)
    const savedDownload = await restarted.post(retrieve, sealedDownload, buyerCredential)
    assert.equal(savedDownload.status, 200)
    const partReply = await cryptography.decryptJwe(JSON.parse(savedDownload.body).response,
      {...sender.publicJWKey, dBytes:sender.secretKeyBytes})
    const part = Buffer.from(partReply.decryptedBytes).toString()
    assert.equal(await cryptography.verifyJws(part, gatewaySigning.publicJWKey), true)
    const {payload: savedPart} = cryptography.parseCompactJws(part)
    assert.equal(savedPart.inReplyTo, download.id)
    assert.deepEqual(savedPart.results[0].original, {artifactId, mediaType: 'application/pdf'})
    assert.equal(savedPart.body.data[0].meta.totalBytes, original.length)
    assert.deepEqual(Buffer.from(savedPart.attachments[0].data.base64, 'base64url'), original.subarray(0, 32768))
    assert.equal((await restarted.post(retrieve, sealedDownload, foreignCredential)).status, 404)
    current = {...buyer, active:false}
    assert.equal((await restarted.post(retrieve, sealedDownload, buyerCredential)).status, 404)
    assert.equal((await restarted.post(retrieve, encrypted, uploadCredential)).status, 404)
    assert.equal(putCount, priorWrites + 1)
  })

  if (registeredInvoiceLinks) await t.test('pins the governed provider invoice and protects the filed reply', async () => {
    current = buyer
    providerBytes = Buffer.from('%PDF-1.4\nExternal invoice for the provider replacement check\n%%EOF')
    const prepare = async (id, artifactId) => {
      const message = freshMessage()
      message.id = message.jti = id
      message.attachments[0].data.json.data = [{type: 'InvoiceIndex', id: 'invoices',
        meta: {providerReference, documentReference, ...(artifactId ? {artifactId} : {}),
          request: artifactId ? {method:'POST', operation:'register-indexed-invoice-link'}
            : {method:'GET', operation:'preview-indexed-invoice-link'}}}]
      return encrypt(await signRequest(message), sender, receiver)
    }
    const data = async envelope => {
      const response = await restarted.post(retrieve, envelope, uploadCredential)
      assert.equal(response.status, 200)
      const decrypted = await cryptography.decryptJwe(JSON.parse(response.body).response,
        {...sender.publicJWKey, dBytes:sender.secretKeyBytes})
      const reply = Buffer.from(decrypted.decryptedBytes).toString()
      assert.equal(await cryptography.verifyJws(reply, gatewaySigning.publicJWKey), true)
      return cryptography.parseCompactJws(reply).payload.results[0]
    }
    const firstBytes = providerBytes
    const preview = await prepare('external-invoice-preview')
    assert.equal((await restarted.post(submit, preview, uploadCredential)).status, 202)
    const {preview: inspected} = await data(preview)
    assert.equal(inspected.artifactId, hash(firstBytes))
    assert.equal(inspected.mediaType, 'application/pdf')
    const stale = await prepare('external-stale-version', inspected.artifactId)
    providerBytes = Buffer.from('%PDF-1.4\nReplacement external invoice\n%%EOF')
    assert.equal((await restarted.post(submit, stale, uploadCredential)).status, 404)
    const scope = {tenantId:buyer.tenantId, organizationReference:buyer.organizationReference}
    assert.equal(await linkRepository.get(scope, inspected.artifactId), undefined)
    providerBytes = firstBytes
    const registered = await prepare('external-invoice-register', inspected.artifactId)
    assert.equal((await restarted.post(submit, registered, uploadCredential)).status, 202)
    assert.equal((await restarted.post(submit, registered, uploadCredential)).status, 202)
    const {entry} = await data(registered)
    assert.equal(entry.artifactId, inspected.artifactId)
    assert.equal(entry.origin, 'linked')
    const direct = await restarted.wire('/v1/document-index/invoices', {method:'POST', headers:{
      authorization:'Bearer ' + uploadCredential, 'content-type':'application/json',
    }, body:JSON.stringify({providerReference, documentReference})})
    assert.equal(direct.status, 404)
    const count = providerReads
    assert.equal((await restarted.post(retrieve, registered, foreignUploadCredential)).status, 404)
    allowProvider = false
    assert.equal((await restarted.post(retrieve, registered, uploadCredential)).status, 404)
    assert.equal(providerReads, count)
  })

  if (registeredInvoiceGrants) await t.test('manages one exact invoice grant through registered HTTPS and withdraws the recipient', async () => {
    current = buyer
    const artifactId = documents[0].contentId
    const foreignOwner = issueToken('foreign', tokenAudience, 'document:read-own document:disclose')
    const command = async (id, operation, method, fields = {}, type = 'InvoiceIndex') => {
      const message = freshMessage()
      message.id = message.jti = id
      message.attachments[0].data.json.data = [{type, id:artifactId, meta:{...fields, request:{operation, method}}}]
      return encrypt(await signRequest(message), sender, receiver)
    }
    const open = async (request, credential = buyerCredential) => {
      const result = await restarted.post(retrieve, request, credential)
      assert.equal(result.status, 200)
      const decrypted = await cryptography.decryptJwe(JSON.parse(result.body).response,
        {...sender.publicJWKey, dBytes:sender.secretKeyBytes})
      const signedReceipt = Buffer.from(decrypted.decryptedBytes).toString()
      assert.equal(await cryptography.verifyJws(signedReceipt, gatewaySigning.publicJWKey), true)
      return cryptography.parseCompactJws(signedReceipt).payload.results[0]
    }
    const issued = await command('grant-issue-1', 'create-indexed-invoice-grant', 'POST',
      {recipientReference: 'professional', expiresAt: Date.now() + 600_000})
    assert.equal((await restarted.post(submit, issued, foreignOwner)).status, 404)
    assert.equal((await restarted.post(submit, issued, buyerCredential)).status, 202)
    const {entry} = await open(issued)
    assert.match(entry.id, /^[a-f0-9-]{36}$/u)
    assert.equal(entry.artifactId, artifactId)
    assert.equal((await restarted.post(submit, issued, buyerCredential)).status, 202)
    assert.deepEqual((await open(issued)).entry, entry)
    const list = await command('grant-list-1', 'list-indexed-invoice-grants', 'GET')
    assert.equal((await restarted.post(submit, list, buyerCredential)).status, 202)
    assert.deepEqual((await open(list)).page.entries.filter(item => item.id === entry.id), [{...entry, recipientReference: 'professional'}])
    const uri = '/v1/document-index/invoices/' + artifactId + '/disclosures'
    const headers = {authorization: 'Bearer ' + buyerCredential, 'content-type':'application/json'}
    assert.equal((await restarted.wire(uri, {method:'GET', headers})).status, 404)
    assert.equal((await restarted.wire(uri + '/' + entry.id, {method:'DELETE', headers})).status, 404)
    const recipientRead = await command('grant-recipient-read-1', 'verify-disclosed-invoice', 'GET',
      {grantId: entry.id, manifestVersion: version}, 'DigitalDocument')
    assert.equal((await restarted.post(submit, recipientRead, professionalCredential)).status, 202)
    assert.equal((await open(recipientRead, professionalCredential)).receipt.manifestVersion, version)
    const revoke = await command('grant-revoke-1', 'revoke-indexed-invoice-grant', 'DELETE', {grantId: entry.id})
    assert.equal((await restarted.post(submit, revoke, foreignOwner)).status, 404)
    assert.equal((await restarted.post(submit, revoke, buyerCredential)).status, 202)
    assert.deepEqual((await open(revoke)).revocation, {grantId:entry.id, artifactId, revoked:true})
    assert.equal((await restarted.post(retrieve, recipientRead, professionalCredential)).status, 404)
    assert.equal((await restarted.post(retrieve, issued, buyerCredential)).status, 404)
    assert.equal((await restarted.post(retrieve, list, buyerCredential)).status, 404)
    assert.equal((await restarted.post(submit, revoke, buyerCredential)).status, 202)
  })

  if (issuanceApproval) await t.test('registers an exact invoice proof only through registered encrypted issuance jobs', async () => {
    current = buyer
    try {
      const participant = {tenantId: seller.tenantId, organizationReference: seller.organizationReference,
        employeeReference: seller.employeeReference, assignmentReference: seller.assignmentReference}
      const scope = {tenantId: buyer.tenantId, organizationReference: buyer.organizationReference}
      const approval = {decisionReference: 'decision:approved', request: {
        participant, recipient: scope, invoiceReference, issuerReference, manifestBytes,
        originals: documents.map(document => ({artifactId: document.contentId, origin: 'uploaded'})),
        expiresAt: Date.now() + 90_000,
      }}
      if (!deployedWorker) assert.equal(await issuanceApproval.approve(approval), true)
      const credential = issueToken('licence-issuer', tokenAudience, 'invoice:issue-proof')
      if (deployedWorker) {
        if (runVaultAccounting) {
          const schema = 'paid_order_vault_' + randomUUID().replaceAll('-', '')
          const writer = await connectVault(schema)
          const reader = await connectVault(schema)
          vaults.set('paid-writer', writer)
          vaults.set('paid-reader', reader)
          workerReadback = openInvoiceVault(undefined, reader.repository)
          assert.deepEqual(await workerReadback.repository.list(scope), {entries: []})
          assert.equal(await workerReadback.proofs.get(scope, documents[0].contentId), undefined)
          issuanceApproval = gateway.createVaultInvoiceIssuanceApprovals(writer.repository, vaultScope, disclosureKeys, approvalAuthority)
          const portalIntakePort = portalOrder ? Number(new URL(portalOrder.invoiceDeliveryTarget.serviceReference).port) : 0
          restarted = await listen(restartedDb, writer.repository, portalIntakePort)
        }
        const {startProfessionalLicenceAuthorityChild} = await import('./helpers/professional-licence-authority-process.mjs')
        const {startProfessionalLicencePortalBridge} = await import('./helpers/professional-licence-portal-bridge.mjs')
        const load = createRequire(join(workerPackages, 'package.json'))
        const {GatewayResponseEntryTypes} = load('sos-data-utils-ts/gateway-response-contract')
        const offerId = portalOrder?.order.offerId ?? issued.meta.claims['org.schema.Order.acceptedOffer.identifier']
        let allowIssuanceApproval = false
        const invoiceDeliveryTarget = {recipientIndexReference: buyerReference,
          recipientScopeDigest: canonicalRequestDigest([scope.tenantId, scope.organizationReference]),
          serviceReference: restarted.baseUrl + '/v1/didcomm/invoice-intake'}
        if (portalOrder) assert.deepEqual(portalOrder.invoiceDeliveryTarget, invoiceDeliveryTarget)
        let deliveryService = invoiceDeliveryTarget.serviceReference
        let deliveryRecipient = scope
        const order = portalOrder?.order ?? {offerId, receipt: {claims: issued.meta.claims}, result: {poll: {body: {data: [{
          type: GatewayResponseEntryTypes.OrganizationOrder, resource: issued, response: {status: '201'},
        }]}}}}
        const registeredCustody = {
          async seal(message) {
            const application = {...message, jti: message.id, type: messageType, from, iss: from, to: [to], aud: audience,
              client_id: client, iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 90}
            return encrypt(await signRequest(application), sender, receiver)
          },
          async openVerifiedReply(encrypted) {
            const decrypted = await cryptography.decryptJwe(encrypted, {...sender.publicJWKey, dBytes: sender.secretKeyBytes})
            const signedReply = Buffer.from(decrypted.decryptedBytes).toString()
            assert.equal(await cryptography.verifyJws(signedReply, gatewaySigning.publicJWKey), true)
            return cryptography.parseCompactJws(signedReply).payload
          },
        }
        const buyerAndIssuerAreCurrent = async () => {
          const [enrolledIssuer, enrolledBuyer] = await Promise.all([authenticate('licence-issuer'), authenticate('buyer')])
          return enrolledIssuer?.actor?.active === true && enrolledBuyer?.actor?.active === true
            && enrolledIssuer.actor.tenantId === seller.tenantId && enrolledBuyer.actor.tenantId === buyer.tenantId
            && enrolledBuyer.actor.assignmentReference === buyer.assignmentReference
        }
        let stripeReads = 0
        let signerRequests = 0
        const resolvePaymentDecision = gateway.createStripeSandboxLicencePaymentResolver({
          async readCurrentApproval(input) {
            assert.ok(input.offerId === offerId && input.checkoutSessionId === paidCheckoutSessionId,
              'The current approval must name the exact Sandbox session and Offer.')
            assert.ok(input.issuerReference === issuerReference && input.recipientReference === buyerReference
              && input.invoiceIdentifier === invoiceReference, 'The approval must name the exact issuer, buyer and invoice.')
            assert.deepEqual(input.binding, {invoiceReference, pdfContentId: documents[0].contentId,
              ublContentId: documents[1].contentId, checkoutReceiptContentId: checkoutId})
            assert.deepEqual(input.payment, checkout)
            if (allowIssuanceApproval && await buyerAndIssuerAreCurrent()) {
              return {decisionReference: approval.decisionReference, expiresAt: approval.request.expiresAt}
            }
          },
          async readStripeCredential() {return process.env.ANTIFRAUD_TEST_STRIPE_SANDBOX_KEY},
          async fetch(...args) {
            stripeReads++
            return fetch(...args)
          },
        })
        const authority = gateway.createProfessionalLicenceInvoiceAuthority({
          resolvePaymentDecision, approve: issuanceApproval.approve,
          readApprovedInvoice: issuanceApproval.requests.resolveInvoice,
          async authorizeOffer(identity) {
            return identity.issuerReference === issuerReference && identity.recipientReference === buyerReference
              && identity.offerId === offerId
          },
          async readActiveEnrollment(identity) {
            if (identity.issuerReference !== issuerReference || identity.recipientReference !== buyerReference
              || !await buyerAndIssuerAreCurrent()) return undefined
            return {revision: 'registered-licence-enrollment-v1', participant, recipient: deliveryRecipient,
              purchaseRecipientReference: buyerReference, indexRecipientReference: buyerReference,
              destination: {senderReference: issuerReference, recipientReference: buyerReference,
                serviceReference: deliveryService},
              sellerGatewayOrigin: restarted.baseUrl,
              sellerInvoiceCommunication: registeredCustody, buyerInvoiceCommunication: registeredCustody,
              deliveryInvoiceCommunication: supplier.transport,
              async readSellerCredential() {return credential},
              async readDeliveryCredential() {return supplier.deliveryToken},
              async readBuyerCredential() {return buyerCredential},
              async getOrSignInvoiceProof(intent) {
                signerRequests++
                assert.equal(intent.keyId, issuer.publicJWKey.kid)
                assert.deepEqual(Buffer.from(intent.payload), manifestBytes)
                return proof
              },
            }
          },
        })
        const worker = await startProfessionalLicenceAuthorityChild({
          directory: workerPackages, worker: deployedWorker, authority, certificate: process.env.NODE_EXTRA_CA_CERTS,
        })
        let portalBridge
        workerFiling = true
        try {
          portalBridge = await startProfessionalLicencePortalBridge({directory: workerPackages, call: worker.call})
          const portal = load(portalBridge.modulePath)
          const check = portal.checkInvoiceDeliveryReadiness
          const deliver = portal.deliverConfirmedLicenseInvoice
          await portal.validateInvoiceDeliveryConfiguration()
          gatewayRequests.length = 0
          const checkoutScope = {gatewayBaseUrl, tenantId: paidTenantId, offerId}
          const checkedTarget = await check(checkoutScope)
          assert.deepEqual(checkedTarget, invoiceDeliveryTarget)
          const input = {...checkoutScope, checkoutSessionId: paidCheckoutSessionId, order, invoiceDeliveryTarget: checkedTarget}
          assert.equal(await check({...checkoutScope, tenantId: 'different-organization'}), false)
          assert.equal(await check({...checkoutScope, offerId: 'another-offer'}), false)
          current = {...buyer, active: false}
          assert.equal(await check(checkoutScope), false)
          current = buyer
          assert.equal(gatewayRequests.length, 0, 'Enrollment readiness must not file any invoice.')
          assert.equal(await issuanceApproval.requests.resolveInvoice(participant, invoiceReference), undefined)
          await assert.rejects(deliver(input), /withheld the operation/u)
          assert.equal(gatewayRequests.length, 0, 'A payment without issuance approval must not start filing.')
          allowIssuanceApproval = true
          deliveryService = 'https://127.0.0.1:1/v1/didcomm/invoice-intake'
          await assert.rejects(deliver(input), /withheld the operation/u)
          assert.equal(gatewayRequests.length, 0, 'A retargeted invoice must not prepare a proof or file originals.')
          assert.equal(signerRequests, 0, 'Denied delivery must not reach the issuer signer.')
          assert.equal(stripeReads, 0, 'Neither an unauthorized nor a retargeted approval may contact Stripe.')
          assert.equal(await issuanceApproval.requests.resolveInvoice(participant, invoiceReference), undefined)
          deliveryService = invoiceDeliveryTarget.serviceReference
          deliveryRecipient = {...scope, organizationReference: 'org:replacement-buyer'}
          await assert.rejects(deliver(input), /withheld the operation/u)
          assert.equal(gatewayRequests.length, 0, 'A different buyer at the same address must not receive the invoice.')
          assert.equal(stripeReads, 0)
          deliveryRecipient = scope
          const result = {status: 'registered', invoiceReference, manifestVersion: version}
          assert.deepEqual(await deliver(input), result)
          assert.deepEqual(await deliver(input), result)
          assert.equal(stripeReads, 2, 'Each allowed delivery must verify the exact paid Checkout through the runtime adapter.')
          assert.equal(signerRequests, 2, 'Both delivery and replay must obtain the same approved proof from custody.')
          const paidRows = async section => workerReadback
            ? workerReadback.vault.listContainersInSection(prefix + 'documents', section)
            : (await db.collection(prefix + section).get()).docs
          assert.equal((await paidRows('invoice_issuance_approvals')).length, 1)
          assert.ok(gatewayRequests.some(([, path]) => path === '/v1/didcomm/invoice-intake/_result'))
          assert.ok(gatewayRequests.every(([method, path]) => method === 'POST' && [submit, retrieve, '/v1/didcomm/invoice-intake', '/v1/didcomm/invoice-intake/_result'].includes(path)))
          assert.equal((await paidRows('addressed_invoice_receipts')).length, 3)
          if (workerReadback) {
            assert.equal(await workerReadback.delivery.findCheckoutReceipt(scope,
              {pdfArtifactId: documents[0].contentId, ublArtifactId: documents[1].contentId}), checkoutId)
          }
          for (const [artifact, bytes] of [[documents[0].contentId, pdfBytes], [documents[1].contentId, ubl], [checkoutId, checkoutReceipt]]) {
            const file = workerReadback
              ? await workerReadback.artifacts.forTenant(scope.tenantId).get(artifact, scope.organizationReference)
              : uploadedFiles.get(buyer.tenantId + '/' + artifact)
            assert.deepEqual(Buffer.from(file.bytes), bytes)
          }
          assert.equal(typeof postDeliveryAccounting, 'function')
          await postDeliveryAccounting()
          issuerEnrolled = false
          assert.equal(await check(checkoutScope), false)
          await assert.rejects(deliver(input), /withheld the operation/u)
          issuerEnrolled = true
          if (paidPortalOutcomePath) {
            await writeFile(paidPortalOutcomePath, JSON.stringify({...result,
              erpnextInvoiceVerified: true, erpnextReplayMatched: true}), {mode: 0o600, flag: 'wx'})
          }
          t.diagnostic('The live Stripe Sandbox session matched the SOS Order. The Professional worker filed and read the paid collection using both registered custody bindings.')
        } finally {
          workerFiling = false
          await Promise.all([portalBridge?.close(), worker.close()])
        }
      }

      const command = async (id, operation, method, fields = {}) => {
        const message = freshMessage()
        message.id = message.jti = randomUUID()
        message.attachments[0].data.json.data = [{type: 'InvoiceIndex', id, meta: {...fields, request: {operation, method}}}]
        return encrypt(await signRequest(message), sender, receiver)
      }
      const open = async request => {
        const response = await restarted.post(retrieve, request, credential)
        assert.equal(response.status, 200)
        const decrypted = await cryptography.decryptJwe(JSON.parse(response.body).response,
          {...sender.publicJWKey, dBytes: sender.secretKeyBytes})
        const signedReply = Buffer.from(decrypted.decryptedBytes).toString()
        assert.equal(await cryptography.verifyJws(signedReply, gatewaySigning.publicJWKey), true)
        return cryptography.parseCompactJws(signedReply).payload
      }
      const submitJob = async request => assert.equal((await restarted.post(submit, request, credential)).status, 202)
      const direct = '/v1/document-index/invoice-issuance/requests'
      const headers = {authorization: 'Bearer ' + credential, 'content-type': 'application/json'}
      const staged = await command(invoiceReference, 'stage-invoice-issuance', 'POST')
      await submitJob(staged)
      const {entry} = (await open(staged)).results[0]
      assert.equal(entry.manifestVersion, version)
      const list = await command('issuance-requests', 'list-invoice-issuance', 'GET')
      await submitJob(list)
      assert.deepEqual((await open(list)).results[0].page.entries, [entry])
      assert.equal((await restarted.wire(direct, {method: 'GET', headers})).status, 404)
      assert.equal((await restarted.wire(direct, {method: 'POST', headers, body: JSON.stringify({invoiceReference})})).status, 404)
      assert.equal((await restarted.wire(direct.slice(0, -'/requests'.length) + '/' + entry.requestId + '/proofs',
        {method: 'POST', headers, body: JSON.stringify({manifestVersion: version, proof})})).status, 404)
      assert.equal((await restarted.wire(direct.slice(0, -'/requests'.length) + '/' + entry.requestId + '/signing-request', {method: 'GET', headers})).status, 404)
      const review = await command(entry.requestId, 'prepare-invoice-issuance', 'GET')
      await submitJob(review)
      assert.equal((await open(review)).results[0].entry.manifestBytes, manifestBytes.length)
      const reviewManifest = await command(entry.requestId, 'read-invoice-issuance-manifest', 'GET',
        {manifestVersion: version, offset: 0})
      await submitJob(reviewManifest)
      assert.deepEqual(Buffer.from((await open(reviewManifest)).attachments[0].data.base64, 'base64'), manifestBytes)
      const original = await command(entry.requestId, 'read-invoice-issuance-original', 'GET',
        {artifactId: documents[0].contentId, manifestVersion: version, offset: 0})
      await submitJob(original)
      assert.deepEqual(Buffer.from((await open(original)).attachments[0].data.base64, 'base64'), pdfBytes.subarray(0, 32768))
      const badOffset = await command(entry.requestId, 'read-invoice-issuance-original', 'GET',
        {artifactId: documents[0].contentId, manifestVersion: version, offset: 1})
      assert.equal((await restarted.post(submit, badOffset, credential)).status, 400)
      const wrongVersion = await command(entry.requestId, 'read-invoice-issuance-original', 'GET',
        {artifactId: documents[0].contentId, manifestVersion: hash(Buffer.from('other version')), offset: 0})
      assert.equal((await restarted.post(submit, wrongVersion, credential)).status, 404)
      const commit = await command(entry.requestId, 'commit-invoice-issuance', 'POST', {manifestVersion: version, proof})
      await submitJob(commit)
      assert.deepEqual((await open(commit)).results[0].receipt, {status: 'registered', manifestVersion: version})
      await submitJob(commit)
      const issuanceSdkRoot = process.env.ANTIFRAUD_TEST_ISSUANCE_SDK_ROOT
      let sdk
      if (issuanceSdkRoot) {
        assert.ok(isAbsolute(issuanceSdkRoot))
        const {AntifraudGatewayClient} = await import(pathToFileURL(join(issuanceSdkRoot, 'dist/index.js')).href)
        const requests = []
        sdk = new AntifraudGatewayClient({baseUrl: restarted.baseUrl, bearerCredential: async () => credential,
          async fetch(url, options) {
            requests.push([options.method, new URL(url).pathname])
            return restarted.fetch(url, options)
          },
          invoiceCommunication: {
            async seal(message) {
              const application = {...message, jti: message.id, type: messageType, from, iss: from, to: [to], aud: audience,
                client_id: client, iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 90}
              return encrypt(await signRequest(application), sender, receiver)
            },
            async openVerifiedReply(encrypted) {
              const decrypted = await cryptography.decryptJwe(encrypted, {...sender.publicJWKey, dBytes: sender.secretKeyBytes})
              const signedReply = Buffer.from(decrypted.decryptedBytes).toString()
              assert.equal(await cryptography.verifyJws(signedReply, gatewaySigning.publicJWKey), true)
              return cryptography.parseCompactJws(signedReply).payload
            },
          },
        })
        assert.deepEqual(await sdk.requestInvoiceIssuance(invoiceReference), entry)
        assert.deepEqual((await sdk.listInvoiceIssuanceRequests()).entries, [entry])
        const reviewed = await sdk.prepareInvoiceIssuance(entry.requestId, bytes => JSON.parse(Buffer.from(bytes).toString()))
        assert.deepEqual(reviewed.payload, manifestBytes)
        assert.deepEqual(reviewed.originals.map(document => document.original), [pdfBytes, ubl])
        assert.deepEqual(await sdk.submitInvoiceIssuanceProof(reviewed, proof), {status: 'registered', manifestVersion: version})
        const chunks = [manifestBytes, pdfBytes, ubl].reduce((total, bytes) => total + Math.ceil(bytes.length / 32768), 0)
        assert.equal(requests.length, (4 + chunks) * 2)
        assert.ok(requests.every(([method, path], index) => method === 'POST' && path === (index % 2 ? retrieve : submit)))
        t.diagnostic('The SDK reassembled the review and exact multi-chunk originals using only encrypted POST.')
      }
      assert.equal(await issuanceApproval.withdraw({participant, invoiceReference, decisionReference: 'decision:withdrawn'}), true)
      if (sdk) await assert.rejects(sdk.prepareInvoiceIssuance(entry.requestId, JSON.parse), {status: 404})

      assert.equal((await restarted.post(retrieve, review, credential)).status, 404)
      assert.equal((await restarted.post(retrieve, original, credential)).status, 404)
      assert.equal((await restarted.post(retrieve, commit, credential)).status, 404)
      const repository = workerReadback?.proofs ?? openInvoiceVault(db)?.proofs
        ?? gateway.createFirestoreInvoiceProofRepository(db, prefix, disclosureKeys)
      assert.equal((await repository.get(scope, documents[0].contentId)).proof, proof)
      assert.equal(await repository.get({...scope, tenantId: 'tenant:foreign'}, documents[0].contentId), undefined)
    } finally {
      current = buyer
    }
  })

  if (registeredInvoiceAnnex) await t.test('pins the printable annex through the registered two-POST exchange', async () => {
    current = buyer
    const artifactId = documents[0].contentId
    const scope = 'document:read-own document:export-offline'
    const exporter = issueToken('buyer', tokenAudience, scope)
    const foreignExporter = issueToken('foreign', tokenAudience, scope)
    const target = '/v1/document-index/invoices/' + artifactId + '/offline-package'
    const direct = await restarted.wire(target + '?format=proof-annex', {method: 'GET',
      headers: {authorization: 'Bearer ' + exporter}})
    assert.equal(direct.status, 404)
    const companion = await restarted.wire(target, {method: 'GET', headers: {authorization: 'Bearer ' + exporter}})
    assert.equal(companion.status, registeredOfflinePackage ? 404 : 200)

    const message = async (paper, offset, manifestVersion = version) => {
      const data = freshMessage()
      data.id = data.jti = randomUUID()
      data.attachments[0].data.json.data = [{type: 'InvoiceIndex', id: artifactId, meta: {
        request: {operation: 'read-indexed-invoice-annex', method: 'GET'}, paper, offset, manifestVersion,
      }}]
      return encrypt(await signRequest(data), sender, receiver)
    }
    const initial = await message('letter', 0)
    assert.equal((await restarted.post(submit, initial, buyerCredential)).status, 404)
    assert.equal((await restarted.post(submit, await message('letter', 0, hash(Buffer.from('wrong-version'))), exporter)).status, 404)
    assert.equal((await restarted.post(submit, await message('a4', 1), exporter)).status, 400)
    for (const paper of ['letter', 'a4']) {
      const chunks = []
      let totalBytes
      let annexContentId
      for (let offset = 0; totalBytes === undefined || offset < totalBytes; offset += 32768) {
        const envelope = await message(paper, offset)
        assert.equal((await restarted.post(submit, envelope, exporter)).status, 202)
        assert.equal((await restarted.post(retrieve, envelope, foreignExporter)).status, 404)
        const result = await restarted.post(retrieve, envelope, exporter)
        assert.equal(result.status, 200)
        const decrypted = await cryptography.decryptJwe(JSON.parse(result.body).response,
          {...sender.publicJWKey, dBytes: sender.secretKeyBytes})
        const signed = Buffer.from(decrypted.decryptedBytes).toString()
        assert.equal(await cryptography.verifyJws(signed, gatewaySigning.publicJWKey), true)
        const {payload: reply} = cryptography.parseCompactJws(signed)
        const {annex} = reply.results[0]
        annexContentId ??= annex.annexContentId
        assert.deepEqual(annex, {artifactId, manifestVersion: version, annexContentId, mediaType: 'application/pdf', paper})
        totalBytes ??= reply.body.data[0].meta.totalBytes
        assert.ok(totalBytes > 0 && totalBytes < 8 * 1024 * 1024)
        assert.deepEqual(reply.body.data[0].meta, {artifactId: annexContentId, representation: 'invoice-proof-annex', offset, totalBytes})
        chunks.push(Buffer.from(reply.attachments[0].data.base64, 'base64url'))
        if (offset === 0) {
          issuerAvailable = false
          assert.equal((await restarted.post(retrieve, envelope, exporter)).status, 404)
          issuerAvailable = true
          current = {...buyer, capabilities: buyer.capabilities.filter(value => value !== 'document:export-offline')}
          assert.equal((await restarted.post(retrieve, envelope, exporter)).status, 404)
          current = buyer
        }
      }
      const bytes = Buffer.concat(chunks)
      assert.equal(bytes.length, totalBytes)
      assert.equal(hash(bytes), annexContentId)
      const [page] = (await PDFDocument.load(bytes)).getPages()
      assert.deepEqual([page.getWidth(), page.getHeight()], paper === 'letter' ? PageSizes.Letter : PageSizes.A4)
    }
  })

  if (registeredOfflinePackage) await t.test('prepares one offline archive and rejects chunks under a stale authority', async () => {
    current = buyer
    const artifactId = documents[0].contentId
    const credential = issueToken('buyer', tokenAudience, 'document:read-own document:export-offline')
    const legacy = await restarted.wire('/v1/document-index/invoices/' + artifactId + '/offline-package', {
      method: 'GET', headers: {authorization: 'Bearer ' + credential},
    })
    assert.equal(legacy.status, 404)
    const prepare = freshMessage()
    prepare.id = prepare.jti = randomUUID()
    prepare.attachments[0].data.json.data = [{type: 'InvoiceIndex', id: artifactId, meta: {
      request: {operation: 'prepare-indexed-invoice-offline-package', method: 'POST'}, manifestVersion: version,
    }}]
    const file = await encrypt(await signRequest(prepare), sender, receiver)
    const open = async envelope => {
      const result = await restarted.post(retrieve, envelope, credential)
      assert.equal(result.status, 200)
      const decrypted = await cryptography.decryptJwe(JSON.parse(result.body).response,
        {...sender.publicJWKey, dBytes: sender.secretKeyBytes})
      const signed = Buffer.from(decrypted.decryptedBytes).toString()
      assert.equal(await cryptography.verifyJws(signed, gatewaySigning.publicJWKey), true)
      return cryptography.parseCompactJws(signed).payload
    }
    assert.equal((await restarted.post(submit, file, credential)).status, 202)
    const {archive} = (await open(file)).results[0]
    assert.equal(archive.artifactId, artifactId)
    assert.equal(archive.manifestVersion, version)
    assert.equal(archive.handle, prepare.id)
    assert.equal((await restarted.post(submit, file, credential)).status, 202)
    assert.deepEqual((await open(file)).results[0].archive, archive)
    const chunks = []
    const chunkBytes = archive.chunkBytes ?? 32768
    const began = Date.now()
    for (let offset = 0; offset < archive.totalBytes; offset += chunkBytes) {
      const chunk = freshMessage()
      chunk.id = chunk.jti = randomUUID()
      chunk.attachments[0].data.json.data = [{type: 'InvoiceIndex', id: artifactId, meta: {
        request: {operation: 'read-indexed-invoice-offline-package', method: 'GET'},
        manifestVersion: version, offset, exportHandle: archive.handle,
      }}]
      const envelope = await encrypt(await signRequest(chunk), sender, receiver)
      assert.equal((await restarted.post(submit, envelope, credential)).status, 202)
      const reply = await open(envelope)
      assert.deepEqual(reply.results[0].archive, archive)
      chunks.push(Buffer.from(reply.attachments[0].data.base64, 'base64url'))
      if (offset === 0) {
        snapshotRevision++
        assert.equal((await restarted.post(retrieve, envelope, credential)).status, 404)
        snapshotRevision--
        current = {...buyer, active: false}
        assert.equal((await restarted.post(retrieve, envelope, credential)).status, 404)
        current = buyer
      }
    }
    const bytes = Buffer.concat(chunks)
    assert.equal(hash(bytes), archive.contentId)
    assert.equal(bytes.length, archive.totalBytes)
    if (largeOfflinePackage) {
      t.diagnostic('Recovered ' + bytes.length + ' offline package bytes in ' + chunks.length +
        ' encrypted slices over ' + (Date.now() - began) + ' ms.')
      assert.ok(bytes.length > 2 * 1024 * 1024)
      assert.ok(chunks.length <= 12, 'The large export should use bounded 256 KiB replies.')
    }
    const bundle = JSON.parse(bytes.toString())
    assert.equal(bundle.proof, proof)
    assert.equal(bundle.manifest, manifestBytes.toString('base64'))
    assert.deepEqual(bundle.originals.map(({bytes}) => Buffer.from(bytes, 'base64')), files.map(({bytes}) => bytes))
    const {AntifraudGatewayClient} = load('antifraud-sdk-node-ts')
    const application = new AntifraudGatewayClient({baseUrl: restarted.baseUrl, fetch: restarted.fetch,
      bearerCredential: async () => credential, invoiceCommunication: {
        async seal(message) {
          const {iat, exp} = freshMessage()
          const claims = {...message, type: messageType, jti: message.id, from, iss: from, to: [to], aud: audience, client_id: client, iat, exp}
          return encrypt(await signRequest(claims), sender, receiver)
        },
        async openVerifiedReply(encrypted) {
          const decrypted = await cryptography.decryptJwe(encrypted, {...sender.publicJWKey, dBytes: sender.secretKeyBytes})
          const signed = Buffer.from(decrypted.decryptedBytes).toString()
          assert.equal(await cryptography.verifyJws(signed, gatewaySigning.publicJWKey), true)
          return cryptography.parseCompactJws(signed).payload
        },
      }})
    const downloaded = await application.readRegisteredOfflineInvoicePackage({artifactId, manifestVersion: version})
    assert.equal(downloaded.fileName, 'invoice-offline.json')
    const received = JSON.parse(Buffer.from(downloaded.bytes))
    assert.equal(received.manifest, bundle.manifest)
    assert.equal(received.proof, bundle.proof)
    assert.deepEqual(received.originals, bundle.originals)
  })

})
