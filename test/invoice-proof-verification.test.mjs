// Flow contract: the owner requests verification for the exact indexed original. An issuer key comes only from the current authority directory, and the proof must cover the selected invoice and all declared originals. Trusted registration writes both representations only after verification. Untrusted, revoked, missing or unrelated proofs never produce a verified receipt or registration. Live verification suppresses the receipt after an in-flight withdrawal and uses current rights for the export hint. Offline export has a separate current privilege, includes only verified source material and stops on withdrawal. The printable PDF is an alternative export of those same detached proofs and respects that authorization. Already registered proofs remain verifiable after rotation only while their exact historical issuer key is trusted. Historical trust does not register new invoices. A verified invoice can identify both original representations only when they are present in the same current index. A checkout receipt is disclosed only for the exact signed pair in the current owner index.
// An admitted Communication batch runs in its registered buyer assignment, in order. Confirm the
// current manifest for an unpinned proof discovery, enforce exact pins for downloads, and recheck the buyer after processing. An unauthorized operation or a
// changed assignment withholds the entire reply. A chunk read carries exact bytes in a top-level
// attachment and denies unrecognized offsets, representations and withdrawn read authority.
import assert from 'node:assert/strict'
import {createHash, generateKeyPairSync, randomBytes, randomUUID, sign} from 'node:crypto'
import {once} from 'node:events'
import {createServer} from 'node:http'
import {createRequire} from 'node:module'
import {isAbsolute, join} from 'node:path'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {verifyPinnedDetachedJws} from 'antifraud-data-utils-ts/clearing-house'
import {CryptographyService} from 'antifraud-data-utils-ts/cryptography'
import {
  createAntifraudGatewayHttpHandler, InMemoryInvoiceDocumentIndexRepository, InvoiceDocumentIndex, InvoiceProofVerification, registerInvoiceProof,
} from '../dist/index.js'

const actor = {
  tenantId: 'tenant:invoice-proof', organizationReference: 'org:invoice-reader', employeeReference: 'employee:reader',
  active: true, groupReferences: ['group:billing'], capabilities: ['confidential-artifact:read', 'confidential-artifact:write'],
}
const issuer = 'org:supplier'
const key = {...generateKeyPairSync('ed25519').publicKey.export({format: 'jwk'}), kid: 'supplier-key'}
const bytes = part => Buffer.from('exact synthetic invoice ' + part)
const cid = part => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes(part)).digest())
const selected = cid('pdf')
const other = cid('other')
const docs = [
  {contentId: selected, role: 'invoice-pdf', mediaType: 'application/pdf'},
  {contentId: cid('xml'), role: 'invoice-ubl', mediaType: 'application/xml'},
  {contentId: cid('receipt'), role: 'receipt', mediaType: 'application/pdf'},
]
const stored = new Map([['pdf', selected], ['xml', docs[1].contentId], ['receipt', docs[2].contentId], ['other', other]]
  .map(([part, contentId]) => [contentId, bytes(part)]))

const cryptography = new CryptographyService({
  async getRandomBytes(length) {return randomBytes(length)},
  async digestString(value, algorithm) {return createHash(algorithm.replace('-', '').toLowerCase()).update(value).digest('hex')},
  randomUUID,
})

async function invoiceBatchInput() {
  const directory = process.env.ANTIFRAUD_TEST_COMMUNICATION_CANDIDATE
  if (directory === undefined) return async batch => batch
  assert.ok(isAbsolute(directory))
  const load = createRequire(join(directory, 'package.json'))
  const {openVerifiedDidCommCommunicationBatch} = load('antifraud-data-utils-ts/didcomm-contracts')
  const senderSigning = await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  const receiver = await cryptography.generateKeyPairMlKem()
  const senderEncryption = await cryptography.generateKeyPairMlKem()
  const sender = 'did:example:registered-buyer'
  const recipient = 'did:example:invoice-gateway'
  const audience = 'https://gateway.example.invalid/communications'
  const messageType = 'https://example.invalid/communication/1.0/invoice-proof'
  const clientId = 'buyer-accounting-client'
  const now = 1800000000
  return async batch => {
    const attachments = batch.entries.map(({communication, operations}) => ({id: `${communication.id}-work`,
      media_type: 'application/vnd.api+json', data: {json: {data: operations}}}))
    const body = {data: batch.entries.map(({communication}, i) => ({...communication,
      relationships: {operationDocument: {data: {type: 'Attachment', id: attachments[i].id}}}}))}
    const message = {id: batch.messageId, jti: batch.messageId, thid: batch.threadId, type: messageType,
      from: sender, iss: sender, to: [recipient], aud: audience, client_id: clientId, iat: now - 1, exp: now + 30,
      body, attachments}
    const signed = await cryptography.signDataJws(message, {alg: 'ML-DSA-65', kid: senderSigning.publicJWKey.kid},
      senderSigning.secretKeyBytes)
    const encrypted = await cryptography.encryptJweToCompact(cryptography.jwsToCompact(signed), {
      typ: 'application/didcomm-encrypted+json', cty: 'JWS', enc: 'A256GCM',
    }, {...senderEncryption.publicJWKey, dBytes: senderEncryption.secretKeyBytes}, receiver.publicJWKey)
    return openVerifiedDidCommCommunicationBatch(encrypted, {sender, recipient, audience, messageType, clientId, now,
      senderSigningKey: senderSigning.publicJWKey, recipientKeyId: receiver.publicJWKey.kid,
      maximumEnvelopeBytes: 65_536, maximumLifetimeSeconds: 60}, {
      verifyJws: cryptography.verifyJws.bind(cryptography),
      async decryptForRecipient(envelope, kid) {
        assert.equal(kid, receiver.publicJWKey.kid)
        return (await cryptography.decryptJwe(envelope, {...receiver.publicJWKey, dBytes: receiver.secretKeyBytes})).decryptedBytes
      },
    })
  }
}

test('executes ordered invoice reads from a verified Communication batch under current buyer authority', async () => {
  const buyer = {...actor, assignmentReference: 'assignment:buyer'}
  const scope = {tenantId: buyer.tenantId, organizationReference: buyer.organizationReference}
  const index = new InvoiceDocumentIndex({repository: new InMemoryInvoiceDocumentIndexRepository(),
    artifacts: {async get(id) {return {bytes: stored.get(id), mediaType: 'application/pdf'}}}, linkedDocuments: {async read() {}}})
  await index.recordUploaded(buyer, selected, 'application/pdf')
  await index.recordUploaded(buyer, docs[1].contentId, 'application/xml')
  const manifestBytes = Buffer.from(JSON.stringify({issuerReference: issuer, invoiceReference: 'inv:checkout', documents: docs}))
  const version = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(manifestBytes).digest())
  const signing = generateKeyPairSync('ml-dsa-65')
  const signingKey = {...signing.publicKey.export({format: 'jwk'}), kid: 'registered-invoice-issuer'}
  const header = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid: signingKey.kid, b64: false, crit: ['b64']})).toString('base64url')
  const proof = header + '..' + sign(null, Buffer.concat([Buffer.from(header + '.'), manifestBytes]), signing.privateKey).toString('base64url')
  let current = buyer
  let reads = 0
  let withdrawAfterRead = false
  const verification = new InvoiceProofVerification({index,
    async resolveEvidence() {
      reads++
      return {issuerReference: issuer, manifestBytes, proof,
        originals: docs.map(document => ({artifactId: document.contentId, origin: 'uploaded'}))}
    },
    async resolveTrustedIssuer() {return {reference: issuer, key: signingKey}},
    async verify(evidence) {
      await verifyPinnedDetachedJws(evidence.manifestBytes, evidence.proof, evidence.trustedIssuer.key, cryptography)
      return {versionId: version, manifest: JSON.parse(Buffer.from(evidence.manifestBytes).toString())}
    },
    async readOriginal(owner, {artifactId}) {
      assert.deepEqual(owner, scope)
      if (withdrawAfterRead) current = {...buyer, assignmentReference: 'assignment:replacement'}
      return stored.get(artifactId)
    },
  })
  const operation = (id, manifestVersion = version, method = 'GET') => ({type: 'DigitalDocument', id,
    meta: {manifestVersion, request: {method, operation: 'verify-invoice'}}})
  const entry = (id, ...operations) => ({communication: {type: 'Communication', id}, attachments: [], operations})
  const batch = {messageId: 'request:1', threadId: 'thread:1', entries: [entry('first', operation(selected)),
    entry('second', operation(docs[1].contentId))]}
  const openBatch = await invoiceBatchInput()
  const chunk = (representation, offset = 0) => ({...operation(selected), meta: {manifestVersion: version,
    request: {method: 'GET', operation: 'read-invoice-chunk'}, representation, offset}})
  const readChunk = (value = chunk('invoice-pdf')) => run({...batch, entries: [entry('download', value)]})
  const run = async (input = batch, principal = buyer) => verification.executeCommunicationBatch(principal, await openBatch(input), async () => current)
  const result = await run()
  assert.equal(result.inReplyTo, batch.messageId)
  assert.equal(result.threadId, batch.threadId)
  assert.deepEqual(result.results.map(({communicationId, receipt}) => [communicationId, receipt.artifactId, receipt.invoiceOriginals]), [
    ['first', selected, {pdfArtifactId: selected, ublArtifactId: docs[1].contentId}],
    ['second', docs[1].contentId, {pdfArtifactId: selected, ublArtifactId: docs[1].contentId}],
  ])
  assert.equal(reads, 2)
  await assert.rejects(() => run({...batch, entries: [batch.entries[0], entry('invalid', operation(selected, version, 'DELETE'))]}),
    {code: 'invalid'})
  assert.equal(reads, 2)
  await assert.rejects(() => run({...batch, entries: [entry('stale', operation(selected, cid('old-version')))]}), {code: 'unavailable'})
  const {request} = operation(selected).meta
  const discover = {...batch, entries: [entry('version-discovery', {type: 'DigitalDocument', id: selected, meta: {request}})]}
  const discovered = await run(discover)
  assert.equal(discovered.results[0].receipt.manifestVersion, version)
  assert.equal(discovered.attachments, undefined)
  await assert.rejects(() => readChunk({...chunk('invoice-pdf'), meta: {...chunk('invoice-pdf').meta, manifestVersion: undefined}}),
    {code: 'invalid'})
  await assert.rejects(() => run({...batch, entries: [entry('invalid-version', operation(selected, null))]}), {code: 'invalid'})
  const foreign = {...buyer, tenantId: 'tenant:other'}
  current = foreign
  await assert.rejects(() => run(discover, foreign), {code: 'unavailable'})
  await assert.rejects(() => run(batch, foreign), {code: 'unavailable'})
  current = buyer
  const download = await readChunk()
  assert.equal(download.inReplyTo, batch.messageId)
  const [attachment] = download.attachments
  assert.equal(attachment.media_type, 'application/pdf')
  assert.equal(attachment.byte_count, bytes('pdf').length)
  assert.deepEqual(Buffer.from(attachment.data.base64, 'base64url'), bytes('pdf'))
  assert.deepEqual(download.body.data[0].relationships.attachments.data, [{type: 'Attachment', id: attachment.id}])
  assert.equal(download.results[0].receipt.manifestVersion, version)
  await assert.rejects(() => readChunk(chunk('invoice-pdf', 1)), {code: 'invalid'})
  await assert.rejects(() => readChunk(chunk('invoice-pdf', 32 * 1024)), {code: 'unavailable'})
  await assert.rejects(() => readChunk(chunk('invoice-ubl')), {code: 'unavailable'})
  await assert.rejects(() => readChunk(chunk('checkout-receipt')), {code: 'unavailable'})
  withdrawAfterRead = true
  await assert.rejects(readChunk, {code: 'unavailable'})
  await assert.rejects(run, {code: 'unavailable'})
})

test('returns the checkout receipt identifier only for the verified pair and current buyer', async t => {
  const invoiceReference = 'inv:checkout'
  const receiptBytes = Buffer.from(JSON.stringify({
    receiptReference: invoiceReference + '-payment-receipt', invoiceReference, environment: 'sandbox',
    paymentStatus: 'paid', amountTotalMinor: 387, currency: 'CAD', verifiedAt: '2026-12-29T11:00:00Z',
  }))
  const checkoutId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(receiptBytes).digest())
  const pair = {pdfArtifactId: selected, ublArtifactId: docs[1].contentId}
  const scope = {tenantId: actor.tenantId, organizationReference: actor.organizationReference}
  const artifacts = {async get(id) {return {bytes: stored.get(id), mediaType: 'application/pdf'}}}
  const index = new InvoiceDocumentIndex({
    repository: new InMemoryInvoiceDocumentIndexRepository(), artifacts, linkedDocuments: {async read() {}},
  })
  await index.recordUploaded(actor, selected, 'application/pdf')
  await index.recordUploaded(actor, docs[1].contentId, 'application/xml')
  let available = true
  let allowed = true
  let withdrawDuringRead = false
  let trusted = true
  let invoice = invoiceReference
  const readActor = async () => allowed ? actor : {...actor, active: false}
  const verification = new InvoiceProofVerification({
    index,
    async resolveEvidence() {
      return {issuerReference: issuer, manifestBytes: bytes('manifest'), proof: 'synthetic-proof',
        originals: docs.map(document => ({artifactId: document.contentId, origin: 'uploaded'}))}
    },
    async resolveTrustedIssuer() {return trusted ? {reference: issuer, key} : undefined},
    async verify() {
      return {versionId: cid('manifest'), manifest: {issuerReference: issuer, invoiceReference: invoice, documents: docs}}
    },
    async readOriginal(owner, {artifactId}) {
      assert.deepEqual(owner, scope)
      if (artifactId === checkoutId) {
        if (withdrawDuringRead) allowed = false
        return receiptBytes
      }
      return stored.get(artifactId)
    },
    async findCheckoutReceipt(owner, originals) {
      assert.deepEqual(owner, scope)
      assert.deepEqual(originals, pair)
      return available ? checkoutId : undefined
    },
  })
  assert.equal((await verification.check(actor, selected, readActor)).checkoutReceiptArtifactId, undefined)
  const readSelected = () => verification.check(actor, selected, readActor, true)
  assert.equal((await readSelected()).checkoutReceiptArtifactId, checkoutId)
  const server = createServer(createAntifraudGatewayHttpHandler({
    invoiceIndex: index, invoiceProofVerification: verification,
    resolveActor: async token => token === 'buyer' ? readActor() : {...actor, tenantId: 'tenant:other'},
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const request = token => fetch(
    `http://127.0.0.1:${server.address().port}/v1/document-index/invoices/${selected}/verification?originals=1`,
    {headers: {authorization: 'Bearer ' + token}},
  )
  const authorized = await request('buyer')
  assert.equal(authorized.status, 200)
  assert.equal(authorized.headers.get('cache-control'), 'no-store')
  assert.equal((await authorized.json()).checkoutReceiptArtifactId, checkoutId)
  const foreign = await request('other')
  assert.equal(foreign.status, 404)
  assert.ok(!(await foreign.text()).includes(checkoutId))
  available = false
  assert.equal((await readSelected()).checkoutReceiptArtifactId, undefined)
  available = true
  invoice = 'inv:other'
  assert.equal((await readSelected()).checkoutReceiptArtifactId, undefined)
  invoice = invoiceReference
  trusted = false
  assert.equal((await readSelected()).checkoutReceiptArtifactId, undefined)
  trusted = true
  withdrawDuringRead = true
  await assert.rejects(readSelected(), {code: 'forbidden'})
})

test('reports proof status for the scoped invoice without leaking signer keys or proof bytes', async t => {
  const artifacts = {async get(contentId) {return {bytes: stored.get(contentId), mediaType: 'application/pdf', fileName: 'invoice.pdf'}}}
  const invoiceIndex = new InvoiceDocumentIndex({
    repository: new InMemoryInvoiceDocumentIndexRepository(), artifacts, linkedDocuments: {async read() {}},
  })
  await invoiceIndex.recordUploaded(actor, selected, 'application/pdf')
  await invoiceIndex.recordUploaded(actor, other, 'application/pdf')
  const calls = []
  let proofState = 'good'
  let trusted = true
  let exportAllowed = true
  let exportState = 'active'
  let proof = 'private-proof'
  let verifier = actor
  let afterVerification
  const exporter = {...actor, capabilities: [...actor.capabilities, 'document:export-offline']}
  const verification = new InvoiceProofVerification({
    index: invoiceIndex,
    async resolveEvidence(source, artifactId) {
      if (proofState === 'none') return undefined
      assert.equal(source.tenantId, actor.tenantId)
      assert.equal(source.organizationReference, actor.organizationReference)
      calls.push(artifactId)
      return {
        issuerReference: issuer, manifestBytes: bytes('manifest'), proof,
        originals: docs.map(document => ({artifactId: document.contentId, origin: 'uploaded'})),
      }
    },
    async readOfflineStatus(scope, trustedIssuer) {
      assert.equal(scope.tenantId, actor.tenantId)
      assert.equal(trustedIssuer.key.kid, key.kid)
      if (exportState === 'missing') return undefined
      if (exportState === 'withdrawn-session') exportAllowed = false
      if (exportState === 'withdrawn-issuer') trusted = false
      return {bytes: bytes('snapshot'), proof: 'signed-snapshot'}
    },
    async resolveTrustedIssuer(reference) {
      return trusted && reference === issuer ? {reference, key} : undefined
    },
    async readOriginal(source, original) {
      assert.equal(source.tenantId, actor.tenantId)
      if (proofState === 'missing' && original.artifactId === docs[2].contentId) return undefined
      return stored.get(original.artifactId)
    },
    async verify(input) {
      assert.equal(input.trustedIssuer.reference, issuer)
      assert.equal(input.trustedIssuer.key.kid, key.kid)
      assert.deepEqual(input.originals.map(original => original.contentId), docs.map(document => document.contentId))
      if (proofState === 'bad-signature') throw new Error('signature details')
      if (proofState === 'withdrawn') trusted = false
      afterVerification?.()
      return {versionId: cid('manifest'), manifest: {issuerReference: issuer, invoiceReference: 'inv:014', documents: docs}}
    },
  })
  const server = createServer(createAntifraudGatewayHttpHandler({
    invoiceIndex, invoiceProofVerification: verification,
    resolveActor: async token => token === 'owner' ? verifier : token === 'exporter' ? exportAllowed ? exporter : actor
      : token === 'other' ? {...exporter, tenantId: 'tenant:unrelated'} : undefined,
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const get = (artifactId = selected, token = 'owner', suffix = '') => fetch(
    `http://127.0.0.1:${server.address().port}/v1/document-index/invoices/${artifactId}/verification${suffix}`,
    {headers: {authorization: `Bearer ${token}`}},
  )
  assert.equal((await get(selected, 'other')).status, 404)
  assert.deepEqual(calls, [])
  const valid = await get()
  assert.equal(valid.headers.get('cache-control'), 'no-store')
  assert.deepEqual(await valid.json(), {
    status: 'verified', artifactId: selected, issuerReference: issuer, invoiceReference: 'inv:014',
    manifestVersion: cid('manifest'), verifiedOriginals: 3, fulfillmentOriginals: 1,
  })
  afterVerification = () => { verifier = undefined }
  const withdrawn = await get()
  assert.equal(withdrawn.status, 404)
  assert.ok(!(await withdrawn.text()).includes(issuer))
  verifier = {...exporter, assignmentReference: 'assignment:billing'}
  afterVerification = () => { verifier = {...actor, assignmentReference: 'assignment:billing'} }
  const downgraded = await get()
  assert.equal(downgraded.status, 200)
  const downgradedReceipt = await downgraded.json()
  assert.equal(downgradedReceipt.status, 'verified')
  assert.equal(Object.hasOwn(downgradedReceipt, 'offlineExportAvailable'), false)
  afterVerification = undefined
  verifier = actor
  assert.equal((await (await get(other)).json()).status, 'verification-failed')
  const download = (token = 'exporter', suffix = '') => fetch(
    `http://127.0.0.1:${server.address().port}/v1/document-index/invoices/${selected}/offline-package${suffix}`,
    {headers: {authorization: `Bearer ${token}`}},
  )
  const beforeDownload = calls.length
  assert.equal((await download('owner')).status, 403)
  assert.equal((await download('other')).status, 404)
  assert.equal((await download('exporter', '?issuer=another')).status, 400)
  assert.equal(calls.length, beforeDownload)
  const offline = await download()
  assert.equal(offline.status, 200)
  assert.equal(offline.headers.get('cache-control'), 'no-store')
  assert.match(offline.headers.get('content-disposition'), /^attachment;/u)
  assert.deepEqual(await offline.json(), {
    profile: 'offline-invoice-package-v1',
    manifest: bytes('manifest').toString('base64'),
    proof: 'private-proof',
    snapshot: {bytes: bytes('snapshot').toString('base64'), proof: 'signed-snapshot'},
    originals: docs.map(doc => ({contentId: doc.contentId, bytes: stored.get(doc.contentId).toString('base64')})),
  })
  const header = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid: key.kid, b64: false, crit: ['b64']})).toString('base64url')
  proof = header + '..' + Buffer.alloc(3309).toString('base64url')
  const annexFormat = '?format=proof-annex'
  assert.equal((await download('owner', annexFormat)).status, 403)
  assert.equal((await download('other', annexFormat)).status, 404)
  assert.equal((await download('exporter', annexFormat + '&format=proof-annex')).status, 400)
  assert.equal((await download('exporter', '?paper=letter')).status, 400)
  assert.equal((await download('exporter', annexFormat + '&paper=tabloid')).status, 400)
  assert.equal((await download('exporter', annexFormat + '&paper=letter&paper=a4')).status, 400)
  const letter = await download('exporter', annexFormat + '&paper=letter')
  assert.equal(letter.status, 200)
  const {PDFDocument, PageSizes} = await import('pdf-lib')
  const [letterPage] = (await PDFDocument.load(await letter.arrayBuffer())).getPages()
  assert.deepEqual([letterPage.getWidth(), letterPage.getHeight()], PageSizes.Letter)
  const annex = await download('exporter', annexFormat)
  assert.equal(annex.status, 200)
  assert.equal(annex.headers.get('content-type'), 'application/pdf')
  assert.equal(annex.headers.get('content-disposition'), 'attachment; filename="invoice-signature-annex.pdf"')
  assert.equal(annex.headers.get('cache-control'), 'no-store')
  const firstAnnex = Buffer.from(await annex.arrayBuffer())
  assert.match(firstAnnex.toString('latin1'), /^%PDF-/u)
  // Independent requests must produce identical bytes for encrypted chunk assembly.
  await new Promise(resolve => setTimeout(resolve, 1100))
  assert.deepEqual(Buffer.from(await (await download('exporter', annexFormat)).arrayBuffer()), firstAnnex)
  exportState = 'withdrawn-session'
  assert.equal((await download('exporter', annexFormat)).status, 404)
  exportState = 'active'
  exportAllowed = true

  for (const reason of ['missing', 'withdrawn-session', 'withdrawn-issuer']) {
    exportState = reason
    assert.equal((await download()).status, 404)
    trusted = true
    exportAllowed = true
  }

  const includeOriginals = '?originals=1'
  assert.equal((await get(selected, 'owner', includeOriginals)).status, 404)
  await invoiceIndex.recordUploaded(actor, docs[1].contentId, 'application/xml')
  const pair = await get(selected, 'owner', includeOriginals)
  assert.equal(pair.status, 200)
  assert.deepEqual((await pair.json()).invoiceOriginals, {
    pdfArtifactId: selected, ublArtifactId: docs[1].contentId,
  })
  assert.equal((await get(selected, 'other', includeOriginals)).status, 404)
  assert.equal((await get(selected, 'owner', '?originals=1&originals=1')).status, 400)
  afterVerification = () => { verifier = undefined }
  assert.equal((await get(selected, 'owner', includeOriginals)).status, 404)
  afterVerification = undefined
  verifier = actor

  for (const [state, expected] of [['none', 'no-proof'], ['missing', 'unavailable'], ['bad-signature', 'verification-failed'],
    ['withdrawn', 'unavailable']]) {
    proofState = state
    assert.deepEqual(await (await get()).json(), {status: expected, artifactId: selected})
  }
})

test('registers both invoice representations only after proving the issuer and exact originals', async () => {
  const scope = {tenantId: actor.tenantId, organizationReference: actor.organizationReference}
  const evidence = {
    issuerReference: issuer, manifestBytes: bytes('manifest'), proof: 'private-proof',
    originals: docs.map(document => ({artifactId: document.contentId, origin: 'uploaded'})),
  }
  let mode = 'valid'
  let stillTrusted = true
  const binds = []
  const registration = {
    async resolveTrustedIssuer(reference) { return stillTrusted && reference === issuer ? {reference, key} : undefined },
    async readOriginal(_scope, original) {
      if (mode === 'missing' && original.artifactId === selected) return undefined
      return stored.get(original.artifactId)
    },
    async verify() {
      if (mode === 'invalid') throw new Error('Invalid proof')
      if (mode === 'withdrawn') stillTrusted = false
      const documents = mode === 'unrelated' ? docs.map((doc, index) => index === 0 ? {...doc, contentId: other} : doc) : docs
      return {versionId: cid('manifest'), manifest: {issuerReference: issuer, invoiceReference: 'inv:014', documents}}
    },
    repository: {async bind(source, representations, validated) {
      binds.push({source, representations, validated})
      return mode !== 'conflict'
    }},
  }
  assert.deepEqual(await registerInvoiceProof(registration, scope, evidence), {status: 'registered', manifestVersion: cid('manifest')})
  assert.equal(binds.length, 1)
  assert.deepEqual(binds[0].source, scope)
  assert.deepEqual(binds[0].representations, [selected, docs[1].contentId])
  for (const [condition, expected] of [
    ['missing', 'unavailable'], ['invalid', 'verification-failed'], ['unrelated', 'verification-failed'],
    ['withdrawn', 'unavailable'],
  ]) {
    mode = condition
    assert.deepEqual(await registerInvoiceProof(registration, scope, evidence), {status: expected})
  }
  assert.equal(binds.length, 1)
  stillTrusted = true
  mode = 'conflict'
  assert.deepEqual(await registerInvoiceProof(registration, scope, evidence), {status: 'conflict'})
})

test('uses the exact historical key for existing proofs and the active key for registration', async () => {
  const scope = {tenantId: actor.tenantId, organizationReference: actor.organizationReference}
  const retired = generateKeyPairSync('ed25519')
  const formerKey = {...retired.publicKey.export({format: 'jwk'}), kid: 'former-invoice-key'}
  const makeProof = kid => {
    const header = Buffer.from(JSON.stringify({alg: 'EdDSA', kid, b64: false, crit: ['b64']})).toString('base64url')
    const signature = sign(null, Buffer.concat([Buffer.from(header + '.'), bytes('manifest')]), retired.privateKey)
    return header + '..' + signature.toString('base64url')
  }
  const evidence = {
    issuerReference: issuer, manifestBytes: bytes('manifest'), proof: makeProof(formerKey.kid),
    originals: docs.map(document => ({artifactId: document.contentId, origin: 'uploaded'})),
  }
  let verificationKey = formerKey
  let activeKey = key
  let evidenceProof = evidence.proof
  let bindCount = 0
  let withdrawOnSnapshot = false
  let historyLookups = 0
  const dependencies = {
    async resolveTrustedIssuer(reference, source) {
      return reference === issuer && source.tenantId === scope.tenantId ? {reference, key: activeKey} : undefined
    },
    async resolveTrustedIssuerKey(reference, source, kid) {
      historyLookups++
      return (verificationKey && kid === formerKey.kid && reference === issuer
        && source.tenantId === scope.tenantId && source.organizationReference === scope.organizationReference)
        ? {reference, key: verificationKey} : undefined
    },
    async resolveEvidence() {return {...evidence, proof: evidenceProof}},
    async readOriginal(_source, original) {return stored.get(original.artifactId)},
    async verify({manifestBytes, proof, trustedIssuer}) {
      await verifyPinnedDetachedJws(manifestBytes, proof, trustedIssuer.key)
      return {versionId: cid('manifest'), manifest: {issuerReference: issuer, invoiceReference: 'inv:014', documents: docs}}
    },
    async readOfflineStatus(_source, trustedIssuer) {
      assert.equal(trustedIssuer.key.kid, formerKey.kid)
      if (withdrawOnSnapshot) verificationKey = undefined
      return {bytes: bytes('snapshot'), proof: 'signed-snapshot'}
    },
    repository: {async bind() {bindCount++; return true}},
    index: {async exactEntry() {return {origin: 'uploaded', mediaType: 'application/pdf'}}},
  }
  const verifier = new InvoiceProofVerification(dependencies)
  assert.equal((await verifier.check(actor, selected)).status, 'verified')
  assert.equal((await verifier.checkForGrant(scope, selected, 'uploaded')).status, 'verified')

  const exporter = {...actor, capabilities: [...actor.capabilities, 'document:export-offline']}
  assert.equal((await verifier.exportOffline(exporter, selected)).proof, evidence.proof)
  withdrawOnSnapshot = true
  await assert.rejects(verifier.exportOffline(exporter, selected), /unavailable/u)
  assert.equal((await verifier.check(actor, selected)).status, 'unavailable')

  verificationKey = {...key, kid: 'another-key'}
  assert.equal((await verifier.check(actor, selected)).status, 'unavailable')
  verificationKey = formerKey
  evidenceProof = makeProof(key.kid)
  assert.equal((await verifier.check(actor, selected)).status, 'unavailable')
  const priorLookups = historyLookups
  evidenceProof = 'not-a-detached-proof'
  assert.equal((await verifier.check(actor, selected)).status, 'verification-failed')
  assert.equal(historyLookups, priorLookups)

  assert.equal((await registerInvoiceProof(dependencies, scope, evidence)).status, 'verification-failed')
  assert.equal(historyLookups, priorLookups)
  assert.equal(bindCount, 0)
  activeKey = formerKey
  const rechecked = await registerInvoiceProof(dependencies, scope, evidence, async () => {activeKey = key})
  assert.equal(rechecked.status, 'unavailable')
  assert.equal(bindCount, 0)
})
