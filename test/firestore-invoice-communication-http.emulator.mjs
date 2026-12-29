// Flow contract:
// 1. A registered accounting client seals an invoice-verification Communication to the Gateway.
// 2. HTTPS submission acknowledges the admitted request without disclosing invoice data.
// 3. The actual invoice proof manager verifies the signed manifest and exact indexed originals.
// 4. A restarted Gateway returns the protected reply for the exact request. A concurrent retry cannot commit twice.
// 5. A substituted envelope, a foreign scope and a revoked assignment cannot retrieve the committed invoice evidence.
// 6. With the packed SDK candidate, drive the same HTTPS route from the SDK and reusable virtual BFF, and verify exact PDF bytes and withdrawal.
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import {once} from 'node:events'
import {mkdtemp, readFile, rm} from 'node:fs/promises'
import {createServer, request} from 'node:https'
import {createRequire} from 'node:module'
import {tmpdir} from 'node:os'
import {isAbsolute, join} from 'node:path'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {verifyPinnedDetachedJws} from 'antifraud-data-utils-ts/clearing-house'
import {CryptographyService} from 'antifraud-data-utils-ts/cryptography'
import * as gateway from '../dist/index.js'

test('acknowledges, verifies and recovers a sealed invoice reply through HTTPS and Firestore', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const fixture = process.env.ANTIFRAUD_TEST_COMMUNICATION_CANDIDATE
  assert.ok(fixture && isAbsolute(fixture))
  const load = createRequire(join(fixture, 'package.json'))
  const {openVerifiedDidCommCommunicationBatch} = load('antifraud-data-utils-ts/didcomm-contracts')
  const directory = await mkdtemp(join(tmpdir(), 'invoice-communication-https-'))
  t.after(() => rm(directory, {recursive: true, force: true}))
  const keyFile = join(directory, 'key.pem')
  const certificateFile = join(directory, 'cert.pem')
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=127.0.0.1',
    '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', keyFile, '-out', certificateFile], {stdio: 'ignore'})
  const tls = {key: await readFile(keyFile), cert: await readFile(certificateFile)}
  const db = new Firestore({projectId: 'gudi-invoice-communications'})
  const restartedDb = new Firestore({projectId: 'gudi-invoice-communications'})
  t.after(async () => {await Promise.all([db.terminate(), restartedDb.terminate()])})
  const prefix = 'invoice_https_' + randomUUID().replaceAll('-', '') + '_'
  const cryptography = new CryptographyService({
    async getRandomBytes(length) {return randomBytes(length)},
    async digestString(data, algorithm) {return createHash(algorithm.replace('-', '').toLowerCase()).update(data).digest('hex')}, randomUUID,
  })
  const buyer = {tenantId: 'tenant:buyer', organizationReference: 'org:buyer', employeeReference: 'actor:buyer',
    assignmentReference: 'assignment:buyer', groupReferences: ['group:billing'], capabilities: ['confidential-artifact:read', 'confidential-artifact:write'], active: true}
  let current = buyer
  const foreign = {...buyer, tenantId: 'tenant:foreign'}
  const client = 'client:accounting'
  const from = 'did:example:accounting'
  const to = 'did:example:gateway'
  const audience = 'https://gateway.example.invalid/v1/didcomm/communications'
  const messageType = 'https://example.invalid/communication/1.0/invoice-verification'
  const now = Math.floor(Date.now() / 1000)
  const receiver = await cryptography.generateKeyPairMlKem()
  const sender = await cryptography.generateKeyPairMlKem()
  const senderSigning = await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  const gatewaySigning = await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  const issuer = await cryptography.generateKeyPairMlDsa(undefined, 'ML-DSA-65')
  const encrypt = (value, sealer, recipient) => cryptography.encryptJweToCompact(value, {
    typ: 'application/didcomm-encrypted+json', cty: 'JWS', enc: 'A256GCM',
  }, {...sealer.publicJWKey, dBytes: sealer.secretKeyBytes}, recipient.publicJWKey)
  const hash = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
  const files = [{bytes: Buffer.from('%PDF-1.4\nfixture\n%%EOF'), role: 'invoice-pdf', mediaType: 'application/pdf', fileName: 'invoice.pdf'},
    {bytes: Buffer.from('<Invoice/>'), role: 'invoice-ubl', mediaType: 'application/xml', fileName: 'invoice.xml'}]
  const documents = files.map(({bytes, role, mediaType}) => ({contentId: hash(bytes), role, mediaType}))
  const manifest = {issuerReference: 'org:supplier', invoiceReference: 'invoice:receipt', documents}
  const checkoutReceipt = Buffer.from(JSON.stringify({receiptReference: manifest.invoiceReference + '-payment-receipt',
    invoiceReference: manifest.invoiceReference, environment: 'sandbox', paymentStatus: 'paid', amountTotalMinor: 250,
    currency: 'CAD', verifiedAt: '2026-12-29T11:00:00Z'}))
  const checkoutId = hash(checkoutReceipt)
  let checkoutAuthorized = true
  const manifestBytes = Buffer.from(JSON.stringify(manifest))
  const version = hash(manifestBytes)
  const header = Buffer.from(JSON.stringify({alg: 'ML-DSA-65', kid: issuer.publicJWKey.kid, b64: false, crit: ['b64']})).toString('base64url')
  const proof = header + '..' + Buffer.from(await cryptography.signBytes(Buffer.concat([Buffer.from(header + '.'), manifestBytes]),
    issuer.secretKeyBytes, 'ML-DSA-65')).toString('base64url')
  const repository = new gateway.InMemoryInvoiceDocumentIndexRepository()
  const index = new gateway.InvoiceDocumentIndex({repository, artifacts: {
    async get(artifactId) {return files.find(file => hash(file.bytes) === artifactId)},
  }, linkedDocuments: {}})
  for (const document of documents) await index.recordUploaded(buyer, document.contentId, document.mediaType)
  const verification = new gateway.InvoiceProofVerification({index,
    async resolveEvidence() {return {issuerReference: manifest.issuerReference, manifestBytes, proof,
      originals: documents.map(({contentId}) => ({artifactId: contentId, origin: 'uploaded'}))}},
    async resolveTrustedIssuer() {return {reference: manifest.issuerReference, key: issuer.publicJWKey}},
    async readOriginal(_owner, {artifactId}) {
      if (artifactId === checkoutId) return checkoutReceipt
      return files.find(file => hash(file.bytes) === artifactId)?.bytes
    },
    async findCheckoutReceipt() {return checkoutAuthorized ? checkoutId : undefined},
    async verify(input) {
      await verifyPinnedDetachedJws(input.manifestBytes, input.proof, input.trustedIssuer.key, cryptography)
      return {manifest: JSON.parse(Buffer.from(input.manifestBytes).toString()), versionId: hash(input.manifestBytes)}
    },
  })
  const id = 'request-1'
  const payload = {id, jti: id, thid: 'invoice-thread', type: messageType, from, iss: from, to: [to], aud: audience,
    client_id: client, iat: now, exp: now + 90, body: {data: [{id: 'read', type: 'Communication', relationships: {
      operationDocument: {data: {type: 'Attachment', id: 'work'}}}}]}, attachments: [{id: 'work', media_type: 'application/vnd.api+json',
      data: {json: {data: [{type: 'DigitalDocument', id: documents[0].contentId,
        meta: {request: {method: 'GET', operation: 'verify-invoice'}, manifestVersion: version}}]}}}]}
  const signRequest = async value => cryptography.jwsToCompact(await cryptography.signDataJws(value,
    {alg: 'ML-DSA-65', kid: senderSigning.publicJWKey.kid}, senderSigning.secretKeyBytes))
  const signed = await signRequest(payload)
  const ciphertext = await encrypt(signed, sender, receiver)
  const substituted = await encrypt(signed, sender, receiver)
  let seals = 0
  let enrollmentVersion = 'enrollment:1'
  let withdrawDuringSealing = false
  const authenticate = async bearer => {
    const actor = bearer === 'buyer' ? current : bearer === 'foreign' ? foreign : undefined
    if (!actor) return
    return {actor, clientId: client, enrollmentVersion,
      async open(encrypted, at) {
        return openVerifiedDidCommCommunicationBatch(encrypted, {sender: from, recipient: to, audience, clientId: client,
          messageType, now: at, senderSigningKey: senderSigning.publicJWKey, recipientKeyId: receiver.publicJWKey.kid,
          maximumEnvelopeBytes: 128 * 1024, maximumLifetimeSeconds: 120}, {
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
        return encrypt(cryptography.jwsToCompact(reply), receiver, sender)
      },
    }
  }
  async function listen(database) {
    const server = createServer(tls, gateway.createAntifraudGatewayHttpHandler({invoiceIndex: index, invoiceProofVerification: verification,
      resolveActor: async bearer => (await authenticate(bearer))?.actor, invoiceCommunications: new gateway.EncryptedInvoiceCommunicationExchange({
        jobs: new gateway.FirestoreInvoiceCommunicationJobs(database, prefix), verification, authenticate, now: () => now,
      })}))
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const close = () => new Promise(resolve => server.close(resolve))
    t.after(close)
    const baseUrl = 'https://127.0.0.1:' + server.address().port
    const wire = (path, {method, headers, body}) => new Promise((resolve, reject) => {
      const req = request({hostname: '127.0.0.1', port: server.address().port, path, method, ca: tls.cert, headers}, res => {
        const chunks = []
        res.on('data', chunk => chunks.push(chunk))
        res.on('end', () => resolve({status: res.statusCode, headers: res.headers, bytes: Buffer.concat(chunks)}))
      })
      req.on('error', reject)
      req.end(body)
    })
    const post = async (path, encrypted = ciphertext, bearer = 'buyer') => {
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
    return {post, close, baseUrl, fetch}
  }
  const submit = '/v1/didcomm/communications'
  const retrieve = submit + '/_result'
  const first = await listen(db)
  assert.equal((await first.post(submit, JSON.stringify(payload))).status, 400)
  const accepted = await Promise.all([first.post(submit), first.post(submit)])
  for (const response of accepted) assert.deepEqual([response.status, response.body], [202, ''])
  assert.equal(seals, 1)
  assert.equal((await first.post(submit, substituted)).status, 409)
  await first.close()
  const restarted = await listen(restartedDb)
  assert.equal((await restarted.post(submit)).status, 202)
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
  assert.equal((await restarted.post(retrieve, ciphertext, 'foreign')).status, 404)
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

  const sdkFixture = process.env.ANTIFRAUD_TEST_NODE_SDK_CANDIDATE
  if (sdkFixture !== undefined) await t.test('packed SDK and reusable BFF recover the exact PDF through the HTTPS Gateway', async () => {
    assert.ok(isAbsolute(sdkFixture))
    const loadSdk = createRequire(join(sdkFixture, 'package.json'))
    const {AntifraudGatewayClient, createVerifiedInvoicePdfRoute} = loadSdk('antifraud-sdk-node-ts')
    withdrawDuringSealing = false
    const invoiceCommunication = {
      async seal(message) {
        const application = {...message, jti: message.id, type: messageType, from, iss: from, to: [to], aud: audience,
          client_id: client, iat: now, exp: now + 90}
        return encrypt(await signRequest(application), sender, receiver)
      },
      async openVerifiedReply(encrypted) {
        const decrypted = await cryptography.decryptJwe(encrypted, {...sender.publicJWKey, dBytes: sender.secretKeyBytes})
        const signedReply = Buffer.from(decrypted.decryptedBytes).toString()
        assert.equal(await cryptography.verifyJws(signedReply, gatewaySigning.publicJWKey), true)
        return cryptography.parseCompactJws(signedReply).payload
      },
    }
    const requests = []
    const fetch = (url, options) => {
      requests.push([options.method, new URL(url).pathname])
      return restarted.fetch(url, options)
    }
    const sdk = new AntifraudGatewayClient({baseUrl: restarted.baseUrl, fetch, bearerCredential: async () => 'buyer', invoiceCommunication})
    const prepared = await sdk.prepareIndexedInvoiceVerification(documents[0].contentId, version)
    await Promise.all([prepared.submit(), prepared.submit()])
    assert.equal((await prepared.readReply()).checkoutReceiptArtifactId, checkoutId)
    assert.equal(seals, 3)
    const selection = {kind: 'indexed', artifactId: documents[0].contentId, manifestVersion: version,
      invoiceReference: manifest.invoiceReference, issuerReference: manifest.issuerReference, gatewayAccessToken: 'buyer'}
    const bff = createVerifiedInvoicePdfRoute({portalOrigin: 'https://portal.example.invalid', gatewayEndpoint: restarted.baseUrl,
      resolveSelection: async () => selection, resolveInvoiceCommunication: async () => invoiceCommunication, fetch})
    const download = () => bff(new Request('https://portal.example.invalid/api/invoices/pdf?' + new URLSearchParams({invoice: manifest.invoiceReference}),
      {headers: {cookie: 'session=trusted', 'sec-fetch-site': 'same-origin'}}))
    requests.length = 0
    const original = await download()
    assert.equal(original.status, 200)
    assert.deepEqual(Buffer.from(await original.arrayBuffer()), files[0].bytes)
    assert.deepEqual(requests, [['POST', submit], ['POST', retrieve], ['GET', '/v1/document-index/invoices/' + selection.artifactId + '/file'],
      ['POST', submit], ['POST', retrieve]])
    current = {...buyer, active: false}
    await assert.rejects(prepared.readReply(), {status: 404})
    assert.equal((await download()).status, 404)
  })
})
