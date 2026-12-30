// Flow contract: 1. A previously enrolled supplier sends the canonical invoice graph and an inline attachment through the released Node SDK transport.
// 2. Reject a caller with the wrong destination, a changed version and a withdrawn assignment.
// 3. Commit the exact recipient invoice and return one receipt, including on redelivery after restart.
// 4. Reopen the destination index and recover the exact bytes. A separate organization cannot read the receipt or original.
// 5. A protected link is bound only to the exact enrolled provider, stores no binary copy, and stops yielding bytes after withdrawal.
// 6. Losing the exact inline or link capability during delivery stops filing even if the sender retains the other capability. Withdrawal of the locator mapping during the first provider read stops the binding.
// 7. A supplier enrolled with a pinned access token files the same addressed message reference separately for two verified recipients. The directory denies an unknown recipient, a spoofed sender and a replaced recipient assignment during admission.
// 8. The sender delivers a 2 MiB PDF, but larger PDFs and oversized XML create no receipt or artifact. Reopen the Gateway and retrieve the exact PDF and receipt.
// 9. Bootstrap the deployment intake profile with controller-approved supplier and destination records. Only the enrolled token delivers to the exact readable recipient. A withdrawn destination remains closed after reboot and a separately approved revision can recover the exact receipt. The managed portal token uses the profile pin and a protected source session shared with an independent authority client. Reject a foreign subject and a withdrawn session without letting the original token outlive that withdrawal.
// 10. Read protected evidence for the completed receipt from an independent Firestore client. It binds the actual supplier service and recipient filing assignment without exposing the token, file or approval to the sender. A retry preserves the original evidence.
// 11. File the exact sandbox checkout receipt only after both bound invoice representations reach the same recipient, and recover it under recipient authorization. A separate protected lookup resolves only the exact invoice pair in that organization. The buyer verifies its signed invoice and resolves the matching receipt, including after replay, while a foreign or revoked buyer cannot.
// 12. With the Professional portal candidate, download the committed checkout receipt from a verified invoice in Chromium. A different organization and a withdrawn browser session cannot reuse the URL.
// 13. When supplied, bind the exact SOS Gateway collection from a paid Stripe session to the enrolled test supplier and repeat the same delivery, proof and revocation checks.
// 14. Deliver an addressed invoice through a registered encrypted Communication, recover the sealed receipt after restart, and deny plaintext, a changed document and withdrawn custody. When the packed Node candidate is supplied, deliver and replay its exact PDF, UBL and checkout receipt.
// 15. Open portal-side invoice custody only for a token admitted by the same current browser session. Reject a different session of the same user and a withdrawal while the custody provider opens.
// Persistence: confidential originals and encrypted delivery continuity are durable and distinct from issuer signature verification.
// The Vault checkout fixture preserves both scoped invoice originals and the receipt binding across independent SOS PostgreSQL clients.
import assert from 'node:assert/strict'
import {execFileSync, spawn} from 'node:child_process'
import {isAbsolute, join} from 'node:path'
import {createHash, generateKeyPairSync, randomBytes, randomUUID, sign} from 'node:crypto'
import {once} from 'node:events'
import {mkdtemp, readFile, rm, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {createRequire} from 'node:module'
import {pathToFileURL} from 'node:url'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest, SyntheticConfidentialDocumentFixture} from 'antifraud-data-utils-ts'
import {verifyPinnedDetachedJws} from 'antifraud-data-utils-ts/clearing-house'
import {CryptographyService} from 'antifraud-data-utils-ts/cryptography'
import {createTrustedDocumentDeliveryController, NodeManagedWallet} from 'antifraud-sdk-node-ts'
import * as gateway from '../dist/index.js'
import {createHealthInvoiceCustody} from './helpers/registered-health-invoice-custody.mjs'

const paidCheckoutBundlePath = process.env.ANTIFRAUD_TEST_PAID_CHECKOUT_INVOICE_BUNDLE
const authority = {senderReference: paidCheckoutBundlePath ? 'did:web:gw.example.test' : 'did:example:supplier',
  recipientReference: 'did:example:buyer',
  actor: {tenantId: 'tenant:buyer', organizationReference: 'org:buyer', employeeReference: 'service:authorized-intake',
    assignmentReference: 'assignment:incoming-documents', active: true, groupReferences: ['group:incoming-documents'],
    capabilities: ['confidential-artifact:write', 'confidential-artifact:read']}}

const bytes = Buffer.from('%PDF-1.4\nDeployed-format synthetic supplier invoice\n%%EOF\n')
const digest = value => createHash('sha3-384').update(value).digest()
const providerBytes = Buffer.from('%PDF-1.4\nSynthetic invoice held in the provider\n%%EOF\n')
const locator = 'https://supplier.example.invalid/protected/invoice'
const invoiceType = 'https://schema.org/Invoice'
const contentId = value => buildSha3_384EvidenceContentIdFromDigest(digest(value))

function submission(value, operationId = randomUUID()) {
  const fixture = SyntheticConfidentialDocumentFixture
  return {operationId, messageId: 'invoice-message-1',
    manifest: fixture.manifest, document: {...fixture.document, additionalType: invoiceType},
    attachment: {kind: 'inline', bytes: value, mediaObject: {...fixture.attachment, contentSize: value.length,
      contentId: contentId(value), digest: digest(value).toString('base64')}}}
}

function protectedLink(url = locator) {
  const input = submission(providerBytes)
  return {...input, messageId: 'invoice-provider-link-1', attachment: {
    kind: 'linked', mediaObject: {...input.attachment.mediaObject, contentUrl: url},
  }}
}

const professionalPortalRoot = process.env.ANTIFRAUD_TEST_CHECKOUT_PORTAL_ROOT

test('receives one exact supplier invoice through the SDK transport and recovers it after restarting', {timeout: professionalPortalRoot ? 150_000 : 30_000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const wallet = new NodeManagedWallet()
  await wallet.provision(authority.actor.organizationReference)
  const prefix = 'antifraud_delivery_' + randomUUID().replaceAll('-', '') + '_'
  const db = new Firestore({projectId: 'gudi-disclosures-emulator'})
  t.after(() => db.terminate())
  let admitted = true
  let inlineAllowed = true
  let linkedAllowed = true
  let downgradeDuringAdmission = false
  let downgradeDuringProviderRead = false
  const providerSelection = {tenantId: authority.actor.tenantId, organizationReference: authority.actor.organizationReference,
    providerReference: 'provider:approved', documentReference: 'invoice:opaque-17'}
  const providerAdmissions = gateway.createFirestoreLinkedProviderAdmissions(db, prefix, keys)
  let providerAdmission = await providerAdmissions.change(providerSelection, null, 'reader:connection')
  async function setProviderAccess(active) {
    providerAdmission = await providerAdmissions.change(providerSelection, providerAdmission.revision, active ? 'reader:connection' : null)
    assert.ok(providerAdmission)
  }
  let providerReads = 0
  let hostedBytes = providerBytes
  let changeAfterRead = false
  let withdrawMappingOnRead = 0
  let mapped = true
  let submissionsAdmitted = 0
  let failBeforeIndex = true
  let withdrawDuringAdmission = false
  let afterAdmission
  async function start(directory, invoiceSender, composedSource, checkoutVault) {
    const runtime = await gateway.createConfiguredAntifraudServer({
      STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test', HOST_STORAGE_SCOPE: checkoutVault?.host ?? 'document-fixture', ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'local-network',
      ANTIFRAUD_TEST_NETWORK_ENABLED: 'true', ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/run/addressed-invoice-fixture.mjs',
    }, {
      async openDocuments() {
        const client = new Firestore({projectId: 'gudi-disclosures-emulator'})
        const repository = checkoutVault
          ? gateway.createVaultInvoiceDocumentIndexRepository(checkoutVault.repo, checkoutVault.scope, keys)
          : gateway.createFirestoreInvoiceDocumentIndexRepository(client, prefix, keys)
        const protection = {protectArtifact: (owner, value) => wallet.protectArtifactBytes(owner, value),
          unprotectArtifact: (owner, value) => wallet.unprotectArtifactBytes(owner, value)}
        const artifacts = checkoutVault
          ? gateway.createVaultConfidentialArtifactStore({vault: checkoutVault.repo, vaultScope: checkoutVault.scope, wallet: protection})
          : new gateway.ConfidentialArtifactStore({
          objects: new gateway.GatewayDocumentObjectBackend(new gateway.NamespacedGatewayDocumentStore(
            new gateway.FirestoreGatewayDocumentBackend(client), 'antifraud_demo_')),
          objectPrefix: prefix,
          wallet: protection,
        })
        return {
          artifacts, invoiceIndexRepository: {...repository, async record(...args) {
            if (failBeforeIndex) {failBeforeIndex = false; throw new Error('Synthetic interrupted indexing')}
            return repository.record(...args)
          }},
          linkedProviderAuthority: {
            repository: gateway.createFirestoreLinkedDocumentRepository(client, prefix, keys),
            admissions: gateway.createFirestoreLinkedProviderAdmissions(client, prefix, keys),
            async openReader(selection, readerReference) {
              assert.deepEqual(selection, providerSelection)
              assert.equal(readerReference, 'reader:connection')
              return {async read() {
                providerReads++
                if (downgradeDuringProviderRead) linkedAllowed = false
                if (changeAfterRead) await setProviderAccess(false)
                if (providerReads === withdrawMappingOnRead) mapped = false
                return {bytes: hostedBytes, mediaType: 'application/pdf', fileName: 'provider-invoice.pdf'}
              }}
            },
          },
          disclosureRepository: gateway.createFirestoreDocumentDisclosureRepository(client, prefix, keys),
          resolveDisclosureRecipient: async () => undefined,
          addressableInvoiceIntake: {
            ...(directory ? {directory} : {authenticate: async token => token === 'supplier-fixture' && admitted
              ? {...authority, actor: {...authority.actor, capabilities: [
                ...(inlineAllowed ? authority.actor.capabilities : ['confidential-artifact:read']),
                ...(linkedAllowed ? ['linked-document:register'] : []),
              ]}} : undefined}),
            async resolveProviderLink(current, link) {
              if (!mapped || current.senderReference !== authority.senderReference || link.locator !== locator
                || link.artifactId !== contentId(providerBytes) || link.documentReference !== SyntheticConfidentialDocumentFixture.document.id) return
              return {providerReference: 'provider:approved', documentReference: 'invoice:opaque-17'}
            },
            repository: checkoutVault
              ? gateway.createVaultAddressedInvoiceReceiptRepository(checkoutVault.repo, checkoutVault.scope, keys)
              : gateway.createFirestoreAddressedInvoiceReceiptRepository(client, prefix, keys),
          },
          async reserveDocumentUpload() {
            submissionsAdmitted++
            if (withdrawDuringAdmission) admitted = false
            if (downgradeDuringAdmission) inlineAllowed = false
            afterAdmission?.()
          },
          authentication: {...login(), ...(invoiceSender ? {invoiceSender} : {})},
          ...composedSource,
          close: () => client.terminate(),
        }
      },
    })
    runtime.server.listen(0, '127.0.0.1')
    await once(runtime.server, 'listening')
    t.after(() => runtime.close())
    const origin = 'http://127.0.0.1:' + runtime.server.address().port
    return {close: runtime.close, origin}
  }
  const fresh = await start()
  let baseUrl = fresh.origin
  const endpoint = 'https://partner.example.invalid/v1/didcomm/invoice-intake'
  let lastWire
  function sender(recipientReference = authority.recipientReference, credential = 'supplier-fixture', senderReference = authority.senderReference) {
    const receipts = new Map()
    return createTrustedDocumentDeliveryController({
      bearerCredential: async () => credential, maxInlineBytes: 2 * 1024 * 1024 + 1, allowedMediaTypes: ['application/pdf', 'application/xml', 'application/json'],
      resolveTrustedContext: async () => ({senderReference, recipientReference, serviceReference: endpoint}),
      receipts: {get: async id => receipts.get(id), put: async (id, value) => {receipts.set(id, value)}},
      fetch: async (target, options) => {
        assert.equal(String(target), endpoint)
        lastWire = JSON.parse(options.body)
        return fetch(baseUrl + new URL(target).pathname, options)
      },
    })
  }
  await assert.rejects(sender('did:example:other').deliver(submission(bytes)), /HTTP 404/)
  await assert.rejects(sender(undefined, 'not-enrolled').deliver(submission(bytes)), /HTTP 401/)
  assert.equal(submissionsAdmitted, 0)
  await assert.rejects(sender().deliver(submission(bytes)), /HTTP 503/)
  assert.equal(submissionsAdmitted, 1)
  const failedIndex = await fetch(baseUrl + '/v1/document-index/invoices', {headers: {authorization: 'Bearer ' + login().token()}})
  assert.deepEqual((await failedIndex.json()).entries, [])
  await fresh.close()
  const reopened = await start()
  baseUrl = reopened.origin
  const [one, two] = await Promise.all([sender().deliver(submission(bytes)), sender().deliver(submission(bytes))])
  assert.equal(one.deliveryReference, two.deliveryReference)
  assert.equal(one.deliveredAt, two.deliveredAt)
  assert.equal(/^urn:antifraud:delivery:/.test(one.deliveryReference), true)
  const repeat = await sender().deliver(submission(bytes))
  assert.equal(repeat.deliveryReference, one.deliveryReference)
  const read = await fetch(baseUrl + '/v1/document-index/invoices/' + contentId(bytes) + '/file',
    {headers: {authorization: 'Bearer ' + login().token()}})
  assert.equal(read.status, 200)
  assert.deepEqual(Buffer.from(await read.arrayBuffer()), bytes)
  const unrelated = await fetch(baseUrl + '/v1/document-index/invoices/' + contentId(bytes) + '/file',
    {headers: {authorization: 'Bearer ' + login().token('other')}})
  assert.equal(unrelated.status, 404)
  const alternate = Buffer.from('%PDF-1.4\nDifferent supplier invoice\n%%EOF\n')
  await assert.rejects(sender().deliver(submission(alternate)), /HTTP 409/)
  lastWire.attachments[0].data.base64 = bytes.toString('base64url')
  const tampered = await fetch(baseUrl + '/v1/didcomm/invoice-intake', {method: 'POST', body: JSON.stringify(lastWire),
    headers: {authorization: 'Bearer supplier-fixture', 'content-type': 'application/json'}})
  assert.equal(tampered.status, 400)
  admitted = false
  await assert.rejects(sender().deliver(submission(bytes)), /HTTP 401/)
  const rows = await db.collection(prefix + 'addressed_invoice_receipts').get()
  assert.equal(rows.size, 1)
  assert.deepEqual(Object.keys(rows.docs[0].data()).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
  admitted = true
  withdrawDuringAdmission = true
  await assert.rejects(sender().deliver({...submission(alternate), messageId: 'invoice-message-2'}), /HTTP 401/)
  const blocked = await fetch(baseUrl + '/v1/document-index/invoices/' + contentId(alternate) + '/file',
    {headers: {authorization: 'Bearer ' + login().token()}})
  assert.equal(blocked.status, 404)
  admitted = true
  withdrawDuringAdmission = false

  await t.test('loss of inline authority during upload admission keeps the invoice unfiled', async () => {
    downgradeDuringAdmission = true
    try {
      await assert.rejects(sender().deliver({...submission(alternate), messageId: 'invoice-message-2'}), /HTTP 404/)
      assert.equal(inlineAllowed, false)
      const later = await fetch(baseUrl + '/v1/document-index/invoices/' + contentId(alternate) + '/file',
        {headers: {authorization: 'Bearer ' + login().token()}})
      assert.equal(later.status, 404)
      const privateOriginal = await fetch(baseUrl + '/v1/confidential-artifacts/' + contentId(alternate),
        {headers: {authorization: 'Bearer ' + login().token()}})
      assert.equal(privateOriginal.status, 404)
    } finally {
      inlineAllowed = true
      downgradeDuringAdmission = false
    }
  })
  const retriedInline = await sender().deliver({...submission(alternate), messageId: 'invoice-message-2'})
  assert.ok(retriedInline.deliveryReference)
  const recoveredInline = await fetch(baseUrl + '/v1/document-index/invoices/' + contentId(alternate) + '/file',
    {headers: {authorization: 'Bearer ' + login().token()}})
  assert.equal(recoveredInline.status, 200)
  assert.deepEqual(Buffer.from(await recoveredInline.arrayBuffer()), alternate)
  const readsBefore = providerReads
  await assert.rejects(sender().deliver(protectedLink('https://unapproved.example.invalid/file')), /HTTP 404/)
  assert.equal(providerReads, readsBefore)
  hostedBytes = alternate
  await assert.rejects(sender().deliver(protectedLink()), /HTTP 404/)
  hostedBytes = providerBytes
  changeAfterRead = true
  await assert.rejects(sender().deliver(protectedLink()), /HTTP 404/)
  await setProviderAccess(true)
  changeAfterRead = false

  const bindings = gateway.createFirestoreLinkedDocumentRepository(db, prefix, keys)
  await t.test('withdrawn locator mapping during the first fetch creates no binding', async () => {
    withdrawMappingOnRead = providerReads + 1
    try {
      await assert.rejects(sender().deliver(protectedLink()), /HTTP 404/)
      assert.equal(mapped, false)
      assert.equal(await bindings.get(authority.actor, contentId(providerBytes)), undefined)
    } finally {
      mapped = true
      withdrawMappingOnRead = 0
    }
  })
  await t.test('loss of link authority during the first fetch creates no binding or invoice', async () => {
    downgradeDuringProviderRead = true
    try {
      await assert.rejects(sender().deliver(protectedLink()), /HTTP 404/)
      assert.equal(linkedAllowed, false)
      assert.equal(await bindings.get(authority.actor, contentId(providerBytes)), undefined)
      const later = await fetch(baseUrl + '/v1/document-index/invoices/' + contentId(providerBytes) + '/file',
        {headers: {authorization: 'Bearer ' + login().token()}})
      assert.equal(later.status, 404)
    } finally {
      linkedAllowed = true
      downgradeDuringProviderRead = false
    }
  })

  withdrawMappingOnRead = providerReads + 2
  await assert.rejects(sender().deliver(protectedLink()), /HTTP 404/)
  mapped = true
  withdrawMappingOnRead = 0
  const afterWithdrawal = await fetch(baseUrl + '/v1/document-index/invoices/' + contentId(providerBytes) + '/file',
    {headers: {authorization: 'Bearer ' + login().token()}})
  assert.equal(afterWithdrawal.status, 404)

  const localCount = submissionsAdmitted
  const acceptedLink = await sender().deliver(protectedLink())
  assert.equal((await sender().deliver(protectedLink())).deliveryReference, acceptedLink.deliveryReference)
  const linkReads = providerReads
  const oversizedLink = await fetch(baseUrl + '/v1/didcomm/invoice-intake', {
    method: 'POST', body: ' '.repeat(1024 * 1024) + JSON.stringify(lastWire),
    headers: {authorization: 'Bearer supplier-fixture', 'content-type': 'application/json'},
  })
  assert.equal(oversizedLink.status, 400)
  assert.equal(providerReads, linkReads)
  assert.equal(submissionsAdmitted, localCount)
  const download = suffix => fetch(baseUrl + suffix, {headers: {authorization: 'Bearer ' + login().token()}})
  const linkedId = contentId(providerBytes)
  const original = '/v1/document-index/invoices/' + linkedId + '/file'
  assert.equal((await download('/v1/confidential-artifacts/' + linkedId)).status, 404)
  const index = await (await download('/v1/document-index/invoices')).json()
  assert.equal(index.entries.find(entry => entry.artifactId === linkedId).origin, 'linked')
  assert.deepEqual(Buffer.from(await (await download(original)).arrayBuffer()), providerBytes)
  await setProviderAccess(false)
  assert.equal((await download(original)).status, 404)
  await assert.rejects(sender().deliver(protectedLink()), /HTTP 404/)
  await setProviderAccess(true)
  mapped = false
  await assert.rejects(sender().deliver(protectedLink()), /HTTP 404/)

  await t.test('one verified sending service files to two verified recipients without buyer approval', async () => {
    await reopened.close()
    const secondAddress = 'did:example:buyer-two'
    const secondActor = {...authority.actor, tenantId: 'tenant:other', organizationReference: 'org:other'}
    await wallet.provision(secondActor.organizationReference)
    const recipients = new Map([
      [authority.recipientReference, authority.actor], [secondAddress, secondActor],
    ])
    let issuerActive = true
    let serviceReference = 'service:directory-invoice-delivery'
    const senderAudience = 'urn:example:invoice-delivery'
    const clientId = 'invoice-delivery'
    const tokenId = 'supplier-admission'
    const supplierToken = login().token('supplier', {aud: senderAudience, client_id: clientId, jti: tokenId, scope: 'invoice:deliver-inline'})
    const linkToken = login().token('supplier', {aud: senderAudience, client_id: clientId, jti: tokenId, scope: 'invoice:deliver-link'})
    const invoiceSender = {...login().source, audience: senderAudience, clients: [clientId], async resolveAdmission(binding) {
      if (issuerActive && binding.issuer === login().source.issuer && binding.subject === 'supplier'
        && binding.clientId === clientId && binding.tokenId === tokenId) {
        return {senderReference: authority.senderReference, serviceReference, capabilities: ['confidential-artifact:write', 'linked-document:register']}
      }
    }}
    const directory = {
      async resolveVerifiedRecipient(recipientReference) {
        const actor = recipients.get(recipientReference)
        if (actor) return {recipientReference, actor}
      },
    }
    const routed = await start(directory, invoiceSender)
    baseUrl = routed.origin
    const directoryFile = Buffer.from('%PDF-1.4\nVerified directory invoice\n%%EOF')
    const message = () => ({...submission(directoryFile), messageId: 'directory-message-1'})
    await assert.rejects(sender(secondAddress, login().token()).deliver(message()), /HTTP 401/)
    await assert.rejects(sender(secondAddress, linkToken).deliver(message()), /HTTP 401/)
    const unknown = 'did:example:unverified'
    await assert.rejects(sender(unknown, supplierToken).deliver(message()), /HTTP 404/)
    await assert.rejects(sender(secondAddress, supplierToken, 'did:example:spoofed').deliver(message()), /HTTP 404/)
    issuerActive = false
    await assert.rejects(sender(secondAddress, supplierToken).deliver(message()), /HTTP 401/)
    issuerActive = true
    afterAdmission = () => { issuerActive = false }
    try {
      await assert.rejects(sender(secondAddress, supplierToken).deliver(message()), /HTTP 401/)
      const duringRevocation = await fetch(baseUrl + '/v1/document-index/invoices/' + contentId(directoryFile) + '/file',
        {headers: {authorization: 'Bearer ' + login().token('other')}})
      assert.equal(duringRevocation.status, 404)
    } finally {
      afterAdmission = undefined
      issuerActive = true
    }
    afterAdmission = () => { serviceReference = 'service:reassigned' }
    try {
      await assert.rejects(sender(secondAddress, supplierToken).deliver(message()), /HTTP 404/)
      const remapped = await fetch(baseUrl + '/v1/document-index/invoices/' + contentId(directoryFile) + '/file',
        {headers: {authorization: 'Bearer ' + login().token('other')}})
      assert.equal(remapped.status, 404)
    } finally {
      afterAdmission = undefined
      serviceReference = 'service:directory-invoice-delivery'
    }
    afterAdmission = () => {
      recipients.set(secondAddress, {...secondActor, assignmentReference: 'assignment:replacement'})
    }
    try {
      await assert.rejects(sender(secondAddress, supplierToken).deliver(message()), /HTTP 404/)
      const original = await fetch(baseUrl + '/v1/document-index/invoices/' + contentId(directoryFile) + '/file',
        {headers: {authorization: 'Bearer ' + login().token('other')}})
      assert.equal(original.status, 404)
    } finally {
      afterAdmission = undefined
      recipients.set(secondAddress, secondActor)
    }
    const firstDelivery = await sender(authority.recipientReference, supplierToken).deliver(message())
    const fileUrl = baseUrl + '/v1/document-index/invoices/' + contentId(directoryFile) + '/file'
    const downloadAs = credential => fetch(fileUrl, {headers: {authorization: 'Bearer ' + credential}})
    assert.equal((await downloadAs(supplierToken)).status, 401)
    assert.equal((await downloadAs(login().token('other'))).status, 404)
    const secondDelivery = await sender(secondAddress, supplierToken).deliver(message())
    assert.notEqual(firstDelivery.deliveryReference, secondDelivery.deliveryReference)
    for (const subject of ['buyer', 'other']) {
      const original = await downloadAs(login().token(subject))
      assert.equal(original.status, 200)
      assert.deepEqual(Buffer.from(await original.arrayBuffer()), directoryFile)
    }

    const maximum = 2 * 1024 * 1024
    const large = Buffer.concat([directoryFile, Buffer.alloc(maximum - directoryFile.length, 32)])
    const largeSubmission = () => ({...submission(large), messageId: 'directory-large-pdf'})
    const largeReceipt = await sender(secondAddress, supplierToken).deliver(largeSubmission())
    const previousAdmissions = submissionsAdmitted
    const previousReceiptCount = (await db.collection(prefix + 'addressed_invoice_receipts').get()).size

    const oversized = Buffer.concat([large, Buffer.from(' ')])
    await assert.rejects(sender(secondAddress, supplierToken).deliver({
      ...submission(oversized), messageId: 'directory-oversized-pdf',
    }), /HTTP 400/)
    const xml = Buffer.from('<Invoice>' + ' '.repeat(1024 * 1024) + '</Invoice>')
    const xmlInput = submission(xml)
    await assert.rejects(sender(secondAddress, supplierToken).deliver({
      ...xmlInput, messageId: 'directory-oversized-xml',
      attachment: {...xmlInput.attachment, mediaObject: {...xmlInput.attachment.mediaObject, mediaType: 'application/xml'}},
    }), /HTTP 400/)
    assert.equal(submissionsAdmitted, previousAdmissions)
    assert.equal((await db.collection(prefix + 'addressed_invoice_receipts').get()).size, previousReceiptCount)
    for (const value of [oversized, xml]) {
      const rejected = await fetch(baseUrl + '/v1/confidential-artifacts/' + contentId(value),
        {headers: {authorization: 'Bearer ' + login().token('other')}})
      assert.equal(rejected.status, 404)
    }

    await routed.close()
    baseUrl = (await start(directory, invoiceSender)).origin
    const retry = await sender(secondAddress, supplierToken).deliver(largeSubmission())
    assert.equal(retry.deliveryReference, largeReceipt.deliveryReference)
    assert.equal(retry.deliveredAt, largeReceipt.deliveredAt)
    const largeUrl = baseUrl + '/v1/document-index/invoices/' + contentId(large) + '/file'
    const protectedDownload = subject => fetch(largeUrl, {headers: {authorization: 'Bearer ' + login().token(subject)}})
    assert.equal((await protectedDownload('buyer')).status, 404)
    const recoveredLarge = await protectedDownload('other')
    assert.equal(recoveredLarge.status, 200)
    assert.deepEqual(Buffer.from(await recoveredLarge.arrayBuffer()), large)
  })
  await t.test('boots the composed invoice intake profile using the protected enrollment writers', async profileTest => {
    const loginProfile = login()
    const supplierAudience = 'urn:example:profile:invoice-delivery'
    const supplierBinding = {issuer: loginProfile.source.issuer, subject: 'service:profile-supplier',
      clientId: 'profile-supplier', tokenId: 'profile-supplier-token'}
    const supplierOrganization = {tenantId: 'tenant:profile-supplier', organizationReference: 'org:profile-supplier'}
    const senderService = {...supplierOrganization, senderReference: authority.senderReference,
      serviceReference: 'service:profile-supplier', capabilities: ['confidential-artifact:write']}
    const recipient = authority.recipientReference
    const recipientOwner = {tenantId: authority.actor.tenantId, organizationReference: authority.actor.organizationReference}
    const filing = {employeeReference: authority.actor.employeeReference, assignmentReference: authority.actor.assignmentReference,
      capabilities: ['confidential-artifact:write']}

    const sourceSession = {
      sessionReference: 'session:buyer', subject: 'buyer', clientId: 'invoice-reader',
      identity: {...recipientOwner, employeeReference: authority.actor.employeeReference,
        assignmentReference: authority.actor.assignmentReference},
      scopes: ['document:read-own'], expiresAt: Math.floor(Date.now() / 1000) + 300,
    }
    let duringSessionCheck
    const portalAuthority = {
      async verifyBrowserSession(cookie) {
        if (cookie === 'session=buyer') return {sessionReference: sourceSession.sessionReference, subject: sourceSession.subject}
        if (cookie === 'session=buyer-other-device') return {sessionReference: 'session:buyer-other-device', subject: sourceSession.subject}
        if (cookie === 'session=foreign') return {sessionReference: sourceSession.sessionReference, subject: 'foreign'}
      },
      async authorizeSession(session) {
        await duringSessionCheck?.()
        return session.subject === sourceSession.subject
      },
      async authorizeWithdrawal(reference) {return reference === 'decision:withdraw-session'},
    }
    const profile = gateway.createFirestoreInvoiceIntakeProfile({
      firestore: db, prefix: prefix + 'profile_', keys,
      trust: {source: loginProfile.source, recipient: loginProfile.recipient,
        invoiceSender: {...loginProfile.source, audience: supplierAudience, clients: [supplierBinding.clientId]}},
      authority: {
        tokenAdmissions: {
          async resolveSourceAssignment() {return authority.actor},
          async resolveDisclosureRecipient() {},
        },
        portalSourceSessions: portalAuthority,
        services: {
          async authorizeApproval(reference) {return reference === 'controller:supplier-approval'},
          async authorizeWithdrawal() {return false},
          async resolveVerifiedOrganization() {return {...supplierOrganization, senderReference: senderService.senderReference}},
          async resolveAssignment() {return senderService},
        },
        destinations: {
          async authorizeChange() {return true},
          async resolveVerifiedOrganization(reference) {if (reference === recipient) return recipientOwner},
          async resolveFilingAssignment() {return authority.actor},
        },
      },
    })
    const expiresAt = Math.floor(Date.now() / 1000) + 300
    const directory = await mkdtemp(join(tmpdir(), 'invoice-issuer-fixture-'))
    profileTest.after(() => rm(directory, {recursive: true, force: true}))
    const signerPath = join(directory, 'signer.pem')
    await writeFile(signerPath, tokenKeys.privateKey.export({type: 'pkcs8', format: 'pem'}), {mode: 0o600})
    const keyVersion = 'projects/example-project/locations/global/keyRings/test/cryptoKeys/invoice-token/cryptoKeyVersions/1'
    let signatureRequests = 0
    const kms = {
      async getAccessToken() {return 'synthetic-workload-token'},
      async fetch(url, request) {
        const keyUrl = 'https://cloudkms.googleapis.com/v1/' + keyVersion
        if (request.method === 'GET') {
          assert.equal(url, keyUrl + '/publicKey')
          return Response.json({name: keyVersion, algorithm: 'RSA_SIGN_PKCS1_2048_SHA256',
            pem: tokenKeys.publicKey.export({type: 'spki', format: 'pem'})})
        }
        assert.equal(url, keyUrl + ':asymmetricSign')
        signatureRequests++
        const payload = JSON.parse(request.body)
        assert.deepEqual(Object.keys(payload), ['digest'])
        const digest = Buffer.from(payload.digest.sha256, 'base64')
        assert.equal(digest.byteLength, 32)
        const signature = execFileSync('openssl', ['pkeyutl', '-sign', '-inkey', signerPath, '-pkeyopt', 'digest:sha256'], {input: digest})
        return Response.json({name: keyVersion, signature: signature.toString('base64')})
      },
    }
    const issuerOptions = {keyVersion, kid: 'invoice-reader', clientId: 'invoice-reader'}
    const sessionClient = new Firestore({projectId: 'gudi-disclosures-emulator'})
    profileTest.after(() => sessionClient.terminate())
    const sessionStore = gateway.createFirestoreDocumentPortalSourceSessions(sessionClient, prefix + 'profile_', keys, portalAuthority)
    assert.equal(await sessionStore.admit({...sourceSession, subject: 'foreign'}), false)
    assert.equal(await profile.enrollment.portalSourceSessions.admit(sourceSession), true)
    assert.equal(await sessionStore.admit({...sourceSession, expiresAt: sourceSession.expiresAt + 1}), false)
    await assert.rejects(profile.enrollment.openPortalSourceIssuer({...issuerOptions, clientId: 'foreign'}, kms), /admitted client/iu)
    await assert.rejects(profile.enrollment.openPortalSourceIssuer({
      ...issuerOptions, async resolveSession() {return sourceSession},
    }, kms), /live session authority/iu)
    const issue = await profile.enrollment.openPortalSourceIssuer(issuerOptions, kms)
    assert.equal(await issue('session=foreign'), undefined)
    assert.equal(signatureRequests, 0)
    const issued = await issue('session=buyer')
    assert.ok(issued?.gatewayAccessToken)
    assert.ok(issued.expiresAt <= sourceSession.expiresAt)
    assert.equal(signatureRequests, 1)
    const ownerToken = issued.gatewayAccessToken
    assert.equal(await sessionStore.admit({...sourceSession, sessionReference: 'session:buyer-other-device'}), true)
    let custodyOpens = 0
    let duringCustodyOpen
    const cryptography = new CryptographyService({
      async getRandomBytes(length) {return randomBytes(length)},
      async digestString(value, algorithm) {
        return createHash(algorithm.replaceAll('-', '').toLowerCase()).update(value).digest('hex')
      },
      randomUUID,
    })
    const custodyFixture = await createHealthInvoiceCustody(cryptography)
    const {transport: custody, enrollment: gatewayCustody} = await custodyFixture(sourceSession)
    const resolvePortalCustody = profile.enrollment.openPortalInvoiceCustodyResolver({
      clientId: sourceSession.clientId,
      async openCustody(binding, actor) {
        assert.equal(binding.subject, sourceSession.subject)
        assert.equal(binding.clientId, sourceSession.clientId)
        assert.equal(actor.assignmentReference, sourceSession.identity.assignmentReference)
        custodyOpens++
        await duringCustodyOpen?.()
        return custody
      },
    })
    assert.equal(await resolvePortalCustody('session=foreign', ownerToken), undefined)
    assert.equal(await resolvePortalCustody('session=buyer-other-device', ownerToken), undefined)
    assert.equal(await resolvePortalCustody('session=buyer', loginProfile.token(sourceSession.subject)), undefined)
    assert.equal(custodyOpens, 0)
    const openedCustody = await resolvePortalCustody('session=buyer', ownerToken)
    assert.equal(openedCustody, custody)
    const gatewayReply = {inReplyTo: 'portal-custody-probe', threadId: 'portal-custody-probe'}
    assert.deepEqual(await openedCustody.openVerifiedReply(await gatewayCustody.seal(gatewayReply)), gatewayReply)
    assert.equal(custodyOpens, 1)
    const otherToken = (await issue('session=buyer-other-device')).gatewayAccessToken
    duringCustodyOpen = async () => {
      assert.equal(await sessionStore.revoke(sourceSession.clientId, 'session:buyer-other-device', 'decision:withdraw-session'), true)
    }
    assert.equal(await resolvePortalCustody('session=buyer-other-device', otherToken), undefined)
    assert.equal(await resolvePortalCustody('session=buyer-other-device', otherToken), undefined)
    assert.equal(custodyOpens, 2)
    const supplierToken = loginProfile.token(supplierBinding.subject, {aud: supplierAudience, client_id: supplierBinding.clientId,
      jti: supplierBinding.tokenId, scope: 'invoice:deliver-inline'})
    assert.equal(await profile.enrollment.services.approve({decisionReference: 'controller:supplier-approval', service: senderService}), true)
    assert.equal(await profile.enrollment.admissions.admitInvoiceSender({binding: supplierBinding, identity: senderService, expiresAt}), true)
    const command = {recipientReference: recipient, owner: recipientOwner, filing, decisionReference: 'controller:enable-profile', expectedRevision: null}
    const initial = await profile.enrollment.destinations.change(command)
    assert.ok(initial)
    const configured = await start(undefined, undefined, profile.source)
    baseUrl = configured.origin
    const original = Buffer.from('%PDF-1.4\nConfigured profile invoice\n%%EOF')
    const input = {...submission(original), messageId: 'configured-profile-invoice'}
    const receipt = await sender(recipient, supplierToken).deliver(input)
    assert.equal(receipt.deliveryStatus, 'delivered')
    const deliveryScope = {...recipientOwner, recipientReference: recipient, senderReference: senderService.senderReference}
    const evidenceClient = new Firestore({projectId: 'gudi-disclosures-emulator'})
    t.after(() => evidenceClient.terminate())
    const evidence = gateway.createFirestoreAddressedInvoiceReceiptRepository(evidenceClient, prefix + 'profile_', keys)
    const firstEvidence = await evidence.readCompleted(deliveryScope, input.messageId)
    assert.deepEqual(firstEvidence, {
      artifactId: contentId(original), documentReference: input.document.id,
      receipt: {deliveryReference: receipt.deliveryReference, deliveredAt: receipt.deliveredAt},
      completion: {kind: 'inline', senderServiceReference: senderService.serviceReference,
        filingAccountReference: filing.employeeReference, filingAssignmentReference: filing.assignmentReference},
    })
    assert.equal(await evidence.readCompleted({...deliveryScope, tenantId: 'tenant:other'}, input.messageId), undefined)
    assert.equal(receipt.completion, undefined)
    assert.equal(receipt.senderServiceReference, undefined)
    await profileTest.test('uses encrypted submission and receipt readback for a registered supplier', async () => {
      const raw = lastWire
      const {enrollment, transport} = await custodyFixture(supplierBinding)
      let custodyActive = true
      let sealReceipt = enrollment.seal
      const registeredSource = {...profile.source, async resolveInvoiceIntakeCustody(binding, sender) {
        if (!custodyActive || binding.subject !== supplierBinding.subject || binding.clientId !== supplierBinding.clientId
          || sender.serviceReference !== senderService.serviceReference) return undefined
        return {...enrollment, seal: sealReceipt, recipientReference: recipient}
      }}
      await assert.rejects(start(undefined, undefined, {...registeredSource, addressableInvoiceIntake: {
        ...registeredSource.addressableInvoiceIntake, repository: {
          ...registeredSource.addressableInvoiceIntake.repository, readReceipt: undefined,
        },
      }}), /registered invoice intake requires durable receipt readback/iu)
      const runtime = await start(undefined, undefined, registeredSource)
      const id = 'encrypted-profile-invoice'
      const attachment = raw.attachments[0]
      const payload = {id, thid: id, body: {data: [{id: 'delivery', type: 'Communication', relationships: {
        attachments: {data: [{type: 'Attachment', id: attachment.id}]},
        operationDocument: {data: {type: 'Attachment', id: 'operation'}},
      }}]}, attachments: [attachment, {id: 'operation', media_type: 'application/vnd.api+json', data: {json: {data: [{
        id: raw.body.document.data[1].id, type: 'InvoiceDelivery', attributes: {document: raw.body.document},
        meta: {request: {method: 'POST', operation: 'deliver-addressed-invoice'}},
      }]}}}]}
      const request = await transport.seal(payload)
      const submit = (target, body, suffix = '') => fetch(target.origin + '/v1/didcomm/invoice-intake' + suffix,
        {method: 'POST', headers: {authorization: 'Bearer ' + supplierToken, 'content-type': 'application/json'},
          body: JSON.stringify(body)})
      assert.equal((await submit(runtime, raw)).status, 400)
      assert.equal((await submit(runtime, {request}, '/_result')).status, 404)
      assert.equal((await submit(runtime, {request})).status, 202)
      assert.equal((await submit(runtime, {request})).status, 202)
      await runtime.close()
      const restarted = await start(undefined, undefined, registeredSource)
      const readback = await submit(restarted, {request}, '/_result')
      assert.equal(readback.status, 200)
      const reply = await transport.openVerifiedReply((await readback.json()).response)
      assert.equal(reply.inReplyTo, id)
      assert.equal(reply.threadId, id)
      assert.match(reply.receipt.deliveryReference, /^urn:antifraud:delivery:/u)
      assert.notEqual(reply.receipt.deliveryReference, receipt.deliveryReference)
      const changed = structuredClone(payload)
      changed.attachments[1].data.json.data[0].attributes.document.data[1].attributes.name = 'Substituted invoice'
      assert.equal((await submit(restarted, {request: await transport.seal(changed)}, '/_result')).status, 404)
      const sdkEntry = process.env.ANTIFRAUD_TEST_REGISTERED_INTAKE_NODE_ENTRY
      if (sdkEntry !== undefined) {
        assert.ok(isAbsolute(sdkEntry))
        const {deliverIssuedInvoicePair} = await import(pathToFileURL(sdkEntry).href)
        const invoiceReference = 'encrypted-licence-invoice'
        const pdf = Buffer.from('%PDF-1.4\nEncrypted synthetic licence invoice\n%%EOF')
        const ubl = Buffer.from('<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"/>')
        const checkoutReceipt = Buffer.from(JSON.stringify({receiptReference: invoiceReference + '-payment-receipt',
          invoiceReference, verifiedAt: '2026-12-29T11:00:00Z', environment: 'sandbox',
          paymentStatus: 'paid', amountTotalMinor: 250, currency: 'CAD'}))
        const binding = {invoiceReference, pdfContentId: contentId(pdf), ublContentId: contentId(ubl),
          checkoutReceiptContentId: contentId(checkoutReceipt)}
        const wire = []
        const deliver = () => deliverIssuedInvoicePair({binding,
          destination: {senderReference: senderService.senderReference, recipientReference: recipient, serviceReference: endpoint},
          readOriginals: async () => ({pdf, ubl, checkoutReceipt}), bearerCredential: async () => supplierToken,
          deliveryCommunication: transport,
          fetch(target, options) {
            assert.equal(new URL(target).origin, 'https://partner.example.invalid')
            assert.deepEqual(Object.keys(JSON.parse(options.body)), ['request'])
            wire.push([options.method, new URL(target).pathname])
            return fetch(restarted.origin + new URL(target).pathname, options)
          },
        })
        const committed = await deliver()
        assert.ok(committed.checkoutReceipt.deliveryReference)
        assert.deepEqual(await deliver(), committed)
        assert.equal(wire.length, 12)
        assert.ok(wire.every(([method]) => method === 'POST'))
        assert.equal(await evidence.findCheckoutReceipt(recipientOwner,
          {pdfArtifactId: binding.pdfContentId, ublArtifactId: binding.ublContentId}), binding.checkoutReceiptContentId)
        for (const original of [pdf, ubl, checkoutReceipt]) {
          const file = await fetch(restarted.origin + '/v1/confidential-artifacts/' + contentId(original), {
            headers: {authorization: 'Bearer ' + ownerToken},
          })
          assert.equal(file.status, 200)
          assert.deepEqual(Buffer.from(await file.arrayBuffer()), original)
        }
      }
      sealReceipt = async () => 'unsealed-fixture-receipt'
      const refusedReceipt = await submit(restarted, {request}, '/_result')
      assert.equal(refusedReceipt.status, 404)
      assert.doesNotMatch(await refusedReceipt.text(), /unsealed-fixture-receipt/u)
      custodyActive = false
      assert.equal((await submit(restarted, {request}, '/_result')).status, 404)
      assert.equal((await evidence.readCompleted(deliveryScope, id)).receipt.deliveryReference, reply.receipt.deliveryReference)
      await restarted.close()
    })
    const revoked = await profile.enrollment.destinations.change({...command, filing: null,
      decisionReference: 'controller:disable-profile', expectedRevision: initial})
    assert.ok(revoked)
    await configured.close()
    baseUrl = (await start(undefined, undefined, profile.source)).origin
    await assert.rejects(sender(recipient, supplierToken).deliver(input), /HTTP 404/)
    assert.ok(await profile.enrollment.destinations.change({...command, expectedRevision: revoked,
      decisionReference: 'controller:enable-replacement-profile'}))
    const repeated = await sender(recipient, supplierToken).deliver(input)
    assert.equal(repeated.deliveryReference, receipt.deliveryReference)
    assert.deepEqual(await evidence.readCompleted(deliveryScope, input.messageId), firstEvidence)
    const response = await fetch(baseUrl + '/v1/document-index/invoices/' + contentId(original) + '/file',
      {headers: {authorization: 'Bearer ' + ownerToken}})
    assert.equal(response.status, 200)
    assert.deepEqual(Buffer.from(await response.arrayBuffer()), original)
    assert.equal(await sessionStore.revoke(sourceSession.clientId, sourceSession.sessionReference, 'wrong-decision'), false)
    duringSessionCheck = async () => {
      duringSessionCheck = undefined
      assert.equal(await sessionStore.revoke(sourceSession.clientId, sourceSession.sessionReference, 'decision:withdraw-session'), true)
    }
    assert.equal((await fetch(baseUrl + '/v1/document-index/invoices/' + contentId(original) + '/file',
      {headers: {authorization: 'Bearer ' + ownerToken}})).status, 401)
    assert.equal(duringSessionCheck, undefined)
    assert.equal(await sessionStore.admit(sourceSession), false)
    assert.equal(await issue('session=buyer'), undefined)
    assert.equal((await fetch(baseUrl + '/v1/document-index/invoices/' + contentId(original) + '/file',
      {headers: {authorization: 'Bearer ' + ownerToken}})).status, 401)
  })
  await t.test('preserves a sandbox checkout receipt only with the invoice originals delivered by the same sender', async checkoutTest => {
    const fixturePath = process.env.ANTIFRAUD_TEST_SOS_POSTGRES_MODULE
    let checkoutVault
    if (fixturePath !== undefined) {
      assert.ok(isAbsolute(fixturePath))
      const connectionString = new URL(process.env.ANTIFRAUD_TEST_POSTGRES_URL ?? '')
      assert.equal(connectionString.protocol, 'postgresql:')
      assert.equal(connectionString.hostname, '127.0.0.1')
      const {openVault} = await import(pathToFileURL(fixturePath).href)
      const host = 'receipt-' + randomUUID().slice(0, 8)
      const scope = 'dev_test_' + host
      const schema = 'checkout_' + randomUUID().replaceAll('-', '')
      const writer = await openVault(connectionString.href, scope, schema)
      const reader = await openVault(connectionString.href, scope, schema)
      checkoutTest.after(() => Promise.all([reader.close(), writer.close()]))
      checkoutVault = {host, scope, repo: writer.repository, reader: reader.repository}
    }
    admitted = true
    inlineAllowed = true
    const actorScope = {tenantId: authority.actor.tenantId, organizationReference: authority.actor.organizationReference}
    const issuer = authority.senderReference
    const proofRepository = checkoutVault
      ? gateway.createVaultInvoiceProofRepository(checkoutVault.reader, checkoutVault.scope, keys)
      : gateway.createFirestoreInvoiceProofRepository(db, prefix, keys)
    const signer = generateKeyPairSync('ml-dsa-65')
    const issuerKey = {...signer.publicKey.export({format: 'jwk'}), kid: 'synthetic-licence-seller'}
    const cryptography = new CryptographyService({
      async getRandomBytes(length) {return randomBytes(length)},
      async digestString(value, algorithm) {return createHash(algorithm.replaceAll('-', '').toLowerCase()).update(value).digest('hex')},
      randomUUID,
    })
    let buyerActive = true
    const identity = login()
    const source = {
      authentication: {...identity, async resolveSource(binding) {
        if (binding.subject !== 'buyer' || buyerActive) return identity.resolveSource(binding)
      }},
      invoiceProofs: {
        resolveEvidence: proofRepository.get,
        async resolveTrustedIssuer(reference) {if (reference === issuer) return {reference, key: issuerKey}},
        async readOriginal() {assert.fail('Configured uploaded evidence must be read from the protected store.')},
        async verify({manifestBytes, proof, trustedIssuer, originals}) {
          await verifyPinnedDetachedJws(manifestBytes, proof, trustedIssuer.key, cryptography)
          const manifest = JSON.parse(Buffer.from(manifestBytes).toString())
          assert.deepEqual(new Map(originals.map(original => [original.contentId, contentId(original.bytes)])),
            new Map(manifest.documents.map(document => [document.contentId, document.contentId])))
          return {manifest, versionId: contentId(manifestBytes)}
        },
      },
    }
    const invoiceRuntime = await start(undefined, undefined, source, checkoutVault)
    baseUrl = invoiceRuntime.origin
    let invoiceReference = 'professional-licence-test'
    let pdf = Buffer.from('%PDF-1.4\nLicence purchase\n%%EOF')
    let ubl = Buffer.from('<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"/>')
    let record = {receiptReference: invoiceReference + '-payment-receipt', invoiceReference,
      verifiedAt: '2026-12-29T11:00:00Z', environment: 'sandbox', paymentStatus: 'paid', amountTotalMinor: 387, currency: 'CAD'}
    let original = Buffer.from(JSON.stringify(record) + '\n')
    if (paidCheckoutBundlePath) {
      const candidate = process.env.ANTIFRAUD_TEST_COMMUNICATION_CANDIDATE
      assert.ok(isAbsolute(paidCheckoutBundlePath) && candidate && isAbsolute(candidate))
      const load = createRequire(join(candidate, 'package.json'))
      const {readIssuedInvoiceCollection} = load('fhir-data-utils-ts')
      const issued = JSON.parse(await readFile(paidCheckoutBundlePath, 'utf8'))
      invoiceReference = issued.entry[0].resource.identifier[0].value
      const buyer = 'urn:tenant:sandbox-sos-professional-local'
      const invoice = readIssuedInvoiceCollection({
        invoiceIdentifier: invoiceReference, issuerReference: issuer, recipientReference: buyer, subjectReference: buyer,
        pdfIdentifier: invoiceReference + '-pdf', ublIdentifier: invoiceReference + '-json',
        appendedDocument: {identifier: invoiceReference + '-payment-receipt', mediaType: 'application/json'},
      }, issued)
      pdf = Buffer.from(invoice.pdf)
      ubl = Buffer.from(invoice.ubl)
      original = Buffer.from(invoice.appendedDocument)
      record = JSON.parse(original.toString())
      assert.deepEqual([record.invoiceReference, record.environment, record.paymentStatus, record.amountTotalMinor, record.currency],
        [invoiceReference, 'sandbox', 'paid', 250, 'CAD'])
      const checkoutSessionId = process.env.ANTIFRAUD_TEST_PAID_CHECKOUT_SESSION_ID
      if (checkoutSessionId !== undefined) {
        await gateway.verifyPaidStripeCheckout({
          checkoutSessionId, offerId: issued.meta.claims['org.schema.Order.acceptedOffer.identifier'],
          tenantId: buyer.slice('urn:tenant:'.length), amountTotalMinor: record.amountTotalMinor, currency: record.currency,
        }, process.env.ANTIFRAUD_TEST_STRIPE_SANDBOX_KEY)
        checkoutTest.diagnostic('Stripe Sandbox confirmed the exact issued SOS Order, Offer, buyer, currency and amount.')
      }
    }
    const deliveryKey = createHash('sha256').update(JSON.stringify([
      authority.senderReference, authority.recipientReference, invoiceReference, contentId(pdf), contentId(ubl),
    ])).digest('hex')
    const part = (kind, contents, mediaType) => {
      const ref = deliveryKey + ':' + kind
      const input = submission(contents, 'urn:operation:' + ref)
      return {...input, messageId: 'urn:message:' + ref,
        manifest: {id: 'urn:invoice:set:' + deliveryKey, name: 'Issued invoice originals',
          version: '1', additionalType: 'https://schema.org/DigitalDocument'},
        document: {...input.document, id: 'urn:issued-invoice:' + ref,
          additionalType: kind === 'payment-receipt' ? 'https://schema.org/DigitalDocument' : invoiceType},
        attachment: {...input.attachment, mediaObject: {...input.attachment.mediaObject,
          id: 'urn:attachment:' + ref, mediaType, contentUrl: 'urn:invoice:' + contentId(contents)}}}
    }
    const paymentReceipt = part('payment-receipt', original, 'application/json')
    await assert.rejects(sender().deliver(paymentReceipt), /HTTP 404/)
    await sender().deliver(part('pdf', pdf, 'application/pdf'))
    await assert.rejects(sender().deliver(paymentReceipt), /HTTP 404/)
    await sender().deliver(part('ubl', ubl, 'application/xml'))
    const delivered = await sender().deliver(paymentReceipt)
    assert.equal((await sender().deliver(paymentReceipt)).deliveryReference, delivered.deliveryReference)
    await assert.rejects(sender().deliver(part('payment-receipt',
      Buffer.from(JSON.stringify({...record, amountTotalMinor: 500})), 'application/json')), /HTTP 409/)
    await invoiceRuntime.close()
    baseUrl = (await start(undefined, undefined, source, checkoutVault)).origin
    assert.equal((await sender().deliver(paymentReceipt)).deliveryReference, delivered.deliveryReference)
    const read = (subject, value = original) => fetch(baseUrl + '/v1/confidential-artifacts/' + contentId(value),
      {headers: {authorization: 'Bearer ' + login().token(subject)}})
    for (const value of [pdf, ubl]) {
      const response = await read('buyer', value)
      assert.equal(response.status, 200)
      assert.deepEqual(Buffer.from(await response.arrayBuffer()), value)
    }
    const ownerRead = await read('buyer')
    assert.equal(ownerRead.status, 200)
    assert.deepEqual(Buffer.from(await ownerRead.arrayBuffer()), original)
    assert.equal((await read('other')).status, 404)
    const store = checkoutVault
      ? gateway.createVaultAddressedInvoiceReceiptRepository(checkoutVault.reader, checkoutVault.scope, keys)
      : gateway.createFirestoreAddressedInvoiceReceiptRepository(db, prefix, keys)
    const scope = {...authority.actor, senderReference: authority.senderReference, recipientReference: authority.recipientReference}
    assert.deepEqual((await store.readCompleted(scope, paymentReceipt.messageId)).invoiceOriginals, {
      pdfArtifactId: contentId(pdf), ublArtifactId: contentId(ubl),
    })
    const pair = {pdfArtifactId: contentId(pdf), ublArtifactId: contentId(ubl)}
    assert.equal(await store.findCheckoutReceipt(scope, pair), contentId(original))
    assert.equal(await store.findCheckoutReceipt({...scope, tenantId: 'tenant:other'}, pair), undefined)
    assert.equal(await store.findCheckoutReceipt(scope, {...pair, ublArtifactId: contentId(bytes)}), undefined)
    if (checkoutVault) {
      const vaultName = checkoutVault.scope + '__documents'
      const rows = await checkoutVault.reader.listContainersInSection(vaultName, 'addressed_checkout_receipts')
      assert.equal(rows.length, 1)
      assert.equal(JSON.stringify(rows[0]).includes(invoiceReference), false)
      assert.equal((await db.collection(prefix + 'addressed_checkout_receipts').get()).empty, true)
      await checkoutVault.reader.delete(vaultName, rows[0].id, 'addressed_checkout_receipts')
    } else {
      const lookup = await db.collection(prefix + 'addressed_checkout_receipts').get()
      assert.equal(lookup.size, 1)
      assert.deepEqual(Object.keys(lookup.docs[0].data()).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
      await lookup.docs[0].ref.delete()
    }
    assert.equal(await store.findCheckoutReceipt(scope, pair), undefined)
    assert.equal((await sender().deliver(paymentReceipt)).deliveryReference, delivered.deliveryReference)
    assert.equal(await store.findCheckoutReceipt(scope, pair), contentId(original))
    const manifest = {invoiceReference, issuerReference: issuer, documents: [
      {role: 'invoice-pdf', mediaType: 'application/pdf', contentId: pair.pdfArtifactId},
      {role: 'invoice-ubl', mediaType: 'application/xml', contentId: pair.ublArtifactId},
    ]}
    const manifestBytes = Buffer.from(JSON.stringify(manifest))
    const header = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid: issuerKey.kid, b64: false, crit: ['b64']})).toString('base64url')
    const proof = header + '..' + sign(null, Buffer.concat([Buffer.from(header + '.'), manifestBytes]), signer.privateKey).toString('base64url')
    assert.equal(await proofRepository.bind(actorScope, [pair.pdfArtifactId, pair.ublArtifactId], {
      issuerReference: issuer, proof, manifestBytes,
      originals: manifest.documents.map(document => ({artifactId: document.contentId, origin: 'uploaded'})),
    }), true)
    const indexPath = '/v1/document-index/invoices/' + pair.pdfArtifactId + '/verification?originals=1'
    const readProof = subject => fetch(baseUrl + indexPath, {headers: {authorization: 'Bearer ' + identity.token(subject)}})
    const verified = await readProof('buyer')
    assert.equal(verified.status, 200)
    assert.equal(verified.headers.get('cache-control'), 'no-store')
    const receiptEvidence = await verified.json()
    assert.equal(receiptEvidence.status, 'verified')
    assert.equal(receiptEvidence.checkoutReceiptArtifactId, contentId(original))
    assert.equal((await readProof('other')).status, 404)
    const sdkModule = process.env.ANTIFRAUD_TEST_CHECKOUT_SDK_MODULE
    if (sdkModule) {
      const {AntifraudGatewayClient} = await import(pathToFileURL(sdkModule).href)
      const buyer = new AntifraudGatewayClient({baseUrl: 'https://buyer.example.invalid',
        bearerCredential: async () => identity.token('buyer'),
        fetch: (url, options) => fetch(baseUrl + new URL(url).pathname + new URL(url).search, options),
      })
      const selected = {artifactId: pair.pdfArtifactId, invoiceReference, issuerReference: issuer, manifestVersion: contentId(manifestBytes)}
      assert.deepEqual(Buffer.from((await buyer.readVerifiedIndexedInvoiceCheckoutReceipt(selected)).bytes), original)
      await assert.rejects(buyer.readVerifiedIndexedInvoiceCheckoutReceipt({...selected, manifestVersion: contentId(bytes)}))
      buyerActive = false
      await assert.rejects(buyer.readVerifiedIndexedInvoiceCheckoutReceipt(selected))
      buyerActive = true
    }
    if (professionalPortalRoot) {
      assert.ok(isAbsolute(professionalPortalRoot))
      const script = join(professionalPortalRoot, 'tests/professional-checkout-receipt.browser.mjs')
      const browser = spawn(process.execPath, [script], {cwd: professionalPortalRoot,
        stdio: ['pipe', 'inherit', 'inherit'], timeout: 120_000})
      browser.stdin.end(JSON.stringify({gatewayOrigin: baseUrl, artifactId: pair.pdfArtifactId, ublArtifactId: pair.ublArtifactId,
        pdfBytes: pdf.toString('base64'), ublBytes: ubl.toString('base64'), expectedBytes: original.toString('base64'),
        buyerToken: identity.token('buyer'), foreignToken: identity.token('other')}))
      const [code, signal] = await once(browser, 'exit')
      assert.equal(signal, null)
      assert.equal(code, 0)
    }
    buyerActive = false
    assert.equal((await readProof('buyer')).status, 401)
    buyerActive = true
    admitted = false
    await assert.rejects(sender().deliver(paymentReceipt), /HTTP 401/)
    admitted = true
  })

})

const tokenKeys = generateKeyPairSync('rsa', {modulusLength: 2048})
function login() {
  const issuer = 'https://issuer.example.invalid'
  const audience = 'urn:example:invoice-reader'
  const jwks = {keys: [{...tokenKeys.publicKey.export({format: 'jwk'}), kid: 'invoice-reader', alg: 'RS256'}]}
  return {
    source: {issuer, audience, clients: ['invoice-reader'], jwks},
    recipient: {issuer, audience: 'urn:example:erp-reader', clients: ['erp-reader'], jwks},
    async resolveSource(binding) {
      return binding.subject === 'buyer' ? authority.actor : {...authority.actor, tenantId: 'tenant:other', organizationReference: 'org:other'}
    },
    async resolveRecipient() {return undefined},
    token(subject = 'buyer', overrides = {}) {
      const now = Math.floor(Date.now() / 1000)
      const message = [{typ: 'at+jwt', alg: 'RS256', kid: 'invoice-reader'},
        {iss: issuer, aud: audience, sub: subject, client_id: 'invoice-reader', jti: randomUUID(),
          iat: now, exp: now + 300, scope: 'document:read-own', ...overrides}]
        .map(part => Buffer.from(JSON.stringify(part)).toString('base64url')).join('.')
      return message + '.' + sign('sha256', Buffer.from(message), tokenKeys.privateKey).toString('base64url')
    },
  }
}
