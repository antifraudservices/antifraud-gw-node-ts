// Flow contract:
// 1. Start a real ClamAV daemon with a disposable signature database and private Unix socket.
// 2. Serve the clean original under an authorized holder assignment, and deny a matched synthetic fixture.
// 3. Stop the daemon and verify readiness and both downloads fail closed while Gateway liveness stays healthy.
// 4. Restart the daemon and verify readiness and the exact authorized bytes recover.
// 5. A verified supplier delivers a 2 MiB PDF through the Node SDK into the named recipient's invoice index.
// 6. Deny a synthetic match near the end of a 2 MiB file and a clean submission during scanner outage before quota, file or completed receipt.
// 7. Retry the same clean delivery after scanner recovery and retrieve its exact bytes as the recipient.
import assert from 'node:assert/strict'
import {spawn} from 'node:child_process'
import {createHash, generateKeyPairSync, sign} from 'node:crypto'
import {once} from 'node:events'
import {mkdir, mkdtemp, rm, writeFile} from 'node:fs/promises'
import {join, isAbsolute} from 'node:path'
import {setTimeout as delay} from 'node:timers/promises'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest, SyntheticConfidentialDocumentFixture} from 'antifraud-data-utils-ts'
import {createTrustedDocumentDeliveryController, NodeManagedWallet} from 'antifraud-sdk-node-ts'
import * as gateway from '../dist/index.js'

test('proves document scan, readiness and restart against real ClamAV', {timeout: 40000}, async t => {
  const executable = process.env.ANTIFRAUD_TEST_CLAMD
  assert.ok(executable && isAbsolute(executable), 'Set ANTIFRAUD_TEST_CLAMD to an absolute ClamAV daemon path.')
  const work = await mkdtemp('/tmp/antifraud-clamd-')
  const signatures = join(work, 'db')
  const socketPath = join(work, 'clam.sock')
  const configPath = join(work, 'clamd.conf')
  const marker = 'ANTIFRAUD-SYNTHETIC-SCAN-QA-X4T59Z'
  const clean = Buffer.from('%PDF-1.4\nSynthetic clean PDF\n%%EOF\n')
  const blocked = Buffer.from('%PDF-1.4\n%' + marker + '\n%%EOF\n')
  await mkdir(signatures, {mode: 0o700})
  await writeFile(join(signatures, 'local.ndb'), 'Antifraud.Local.QA:0:*:' + Buffer.from(marker).toString('hex') + '\n')
  await writeFile(configPath, [
    'Foreground yes', 'DatabaseDirectory ' + signatures, 'LocalSocket ' + socketPath,
    'LocalSocketMode 600', 'MaxThreads 2', 'StreamMaxLength 8M',
  ].join('\n') + '\n')

  let daemon
  let terminated
  let runtime
  async function stopDaemon() {
    if (!daemon) return
    daemon.kill('SIGTERM')
    await terminated
    daemon = undefined
  }
  t.after(async () => {
    try { await runtime?.close() } finally {
      await stopDaemon()
      await rm(work, {recursive: true, force: true})
    }
  })
  async function startDaemon() {
    daemon = spawn(executable, ['--config-file=' + configPath], {stdio: 'ignore'})
    terminated = once(daemon, 'exit').catch(() => undefined)
    const scan = gateway.createClamdDocumentScanner({socketPath, timeoutMs: 250})
    for (let attempt = 0; attempt < 50 && daemon.exitCode === null; attempt++) {
      if (await scan(clean).catch(() => undefined) === 'clean') {
        assert.equal(await scan(blocked), 'infected')
        return
      }
      await delay(100)
    }
    throw new Error('The local ClamAV fixture did not return a clean and blocked verdict.')
  }

  const now = Math.floor(Date.now() / 1000)
  const actor = {tenantId: 'tenant:document-lab', organizationReference: 'org:document-lab',
    employeeReference: 'employee:document-lab', assignmentReference: 'assignment:document-lab',
    groupReferences: ['group:document-lab'], capabilities: ['education:export-booklet', 'confidential-artifact:read',
      'confidential-artifact:write'], active: true}
  const supplier = 'did:example:verified-supplier'
  const recipient = actor.organizationReference
  const receipts = new Map()
  const admitted = []
  const wallet = new NodeManagedWallet()
  await wallet.provision(recipient)
  const artifacts = new gateway.ConfidentialArtifactStore({
    objectPrefix: 'scanner-lab-', objects: new gateway.InMemoryGatewayObjectBackend(),
    wallet: {protectArtifact: (owner, bytes) => wallet.protectArtifactBytes(owner, bytes),
      unprotectArtifact: (owner, sealed) => wallet.unprotectArtifactBytes(owner, sealed)},
  })
  const issuer = 'https://identity.example.invalid/'
  const audience = 'urn:antifraud:scanner-lab'
  const {privateKey, publicKey} = generateKeyPairSync('rsa', {modulusLength: 2048})
  const jwks = {keys: [{...publicKey.export({format: 'jwk'}), kid: 'scanner-lab', alg: 'RS256'}]}
  const segments = [{typ: 'at+jwt', alg: 'RS256', kid: 'scanner-lab'}, {iss: issuer, aud: audience, sub: actor.employeeReference,
    client_id: 'scanner-lab', jti: 'token:scanner-lab', iat: now, exp: now + 120, scope: 'education:export-booklet document:read-own'}]
    .map(part => Buffer.from(JSON.stringify(part)).toString('base64url')).join('.')
  const bearer = segments + '.' + sign('sha256', Buffer.from(segments), privateKey).toString('base64url')
  const versionOf = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
  const manifest = Buffer.from('synthetic education credential')
  const selection = versionOf(manifest)
  const index = Buffer.from('synthetic holder selection')
  let original = clean

  await startDaemon()
  runtime = await gateway.createConfiguredAntifraudServer({
    STORAGE_LAYOUT: 'scoped-v2', DEPLOYMENT_ENV: 'dev', NETWORK_MODE: 'test', HOST_STORAGE_SCOPE: 'document-fixture', ANTIFRAUD_RUNTIME: 'documents', ANTIFRAUD_NETWORK_KIND: 'local-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED: 'true', ANTIFRAUD_DOCUMENT_SOURCE_MODULE: '/trusted/scanner-lab.mjs',
    ANTIFRAUD_DOCUMENT_SCAN_SOCKET: socketPath,
  }, {
    async openDocuments() {
      return {
        artifacts,
        invoiceIndexRepository: new gateway.InMemoryInvoiceDocumentIndexRepository(),
        async reserveDocumentUpload(_actor, request) { admitted.push(request.artifactId) },
        addressableInvoiceIntake: {
          directory: {
            async authenticateVerifiedSender(credential) {
              if (credential === 'scanner-lab-supplier') {
                return {senderReference: supplier, capabilities: ['confidential-artifact:write']}
              }
            },
            async resolveVerifiedRecipient(reference) {
              if (reference === recipient) return {recipientReference: recipient, actor}
            },
          },
          repository: {
            async reserve(_scope, binding) {
              if (!receipts.has(binding.messageId)) receipts.set(binding.messageId, binding)
              return receipts.get(binding.messageId)
            },
            async finish(_scope, binding) {
              const receipt = {deliveryReference: 'urn:example:' + binding.messageId, deliveredAt: new Date().toISOString()}
              receipts.set(binding.messageId, {...binding, receipt})
              return receipt
            },
          },
        },
        authentication: {
          source: {issuer, audience, clients: ['scanner-lab'], jwks}, async resolveSource() {return actor},
          recipient: {issuer, audience: audience + ':recipient', clients: ['unused-lab'], jwks}, async resolveRecipient() {},
        },
        disclosureRepository: new gateway.InMemoryDocumentDisclosureRepository(),
        async resolveDisclosureRecipient() {},
        linkedDocuments: new gateway.LinkedDocumentManager({repository: new gateway.InMemoryLinkedDocumentRepository(),
          async resolveProvider() {}}),
        educationBooklets: {
          async resolveHolder() {return {...actor, subjectReference: 'subject:scanner-lab'}},
          async list() {return {entries: []}},
          async authorize(_holder, version) {return version === selection},
          async readCredential() {
            return {manifest, originals: [{contentId: versionOf(original), bytes: original}],
              qrParts: ['pqc:/1/2/1234', 'pqc:/2/2/5678'], snapshot: {bytes: index, proof: 'synthetic status'}}
          },
          encodeIndex: () => index,
          async verify() {
            return {status: 'verified', bookletVersion: versionOf(index), entries: [{status: 'verified', credentialVersion: selection}]}
          },
        },
        async close() {},
      }
    },
  })
  runtime.server.listen(0, '127.0.0.1')
  await once(runtime.server, 'listening')
  const origin = 'http://127.0.0.1:' + runtime.server.address().port
  const download = (format = '') => fetch(origin + '/v1/document-index/education-booklets' + format, {
    method: 'POST', headers: {authorization: 'Bearer ' + bearer, 'content-type': 'application/json'},
    body: JSON.stringify({credentialVersions: [selection]}),
  })
  async function confirmClean() {
    const readiness = await fetch(origin + '/readyz')
    assert.equal(readiness.status, 200)
    assert.deepEqual(await readiness.json(), {status: 'ok'})
    const booklet = await download()
    assert.equal(booklet.status, 200)
    assert.equal((await booklet.json()).credentials[0].originals[0].bytes, clean.toString('base64'))
    const annex = await download('?format=proof-annex')
    assert.equal(annex.status, 200)
    assert.equal(Buffer.from(await annex.arrayBuffer()).subarray(0, 5).toString(), '%PDF-')
  }
  const fixture = SyntheticConfidentialDocumentFixture
  const maximum = 2 * 1024 * 1024
  const syntheticInvoice = lastComment => {
    const head = Buffer.from('%PDF-1.4\n% Synthetic addressed invoice\n')
    const tail = Buffer.from('\n%' + lastComment + '\n%%EOF\n')
    return Buffer.concat([head, Buffer.alloc(maximum - head.length - tail.length, 32), tail])
  }
  function submission(messageId, bytes) {
    return {operationId: messageId, messageId, manifest: fixture.manifest,
      document: {...fixture.document, additionalType: 'https://schema.org/Invoice'},
      attachment: {kind: 'inline', bytes, mediaObject: {...fixture.attachment, contentSize: bytes.length,
        contentId: versionOf(bytes), digest: createHash('sha3-384').update(bytes).digest('base64')}}}
  }
  function supplierClient() {
    const localReceipts = new Map()
    return createTrustedDocumentDeliveryController({
      maxInlineBytes: maximum, allowedMediaTypes: ['application/pdf'],
      bearerCredential: async () => 'scanner-lab-supplier',
      resolveTrustedContext: async () => ({senderReference: supplier, recipientReference: recipient,
        serviceReference: 'https://supplier.example.invalid/v1/didcomm/invoice-intake'}),
      receipts: {get: async id => localReceipts.get(id), put: async (id, value) => localReceipts.set(id, value)},
      fetch: (target, options) => fetch(origin + new URL(target).pathname, options),
    })
  }
  const file = bytes => fetch(origin + '/v1/document-index/invoices/' + versionOf(bytes) + '/file',
    {headers: {authorization: 'Bearer ' + bearer}})
  async function confirmUnfiled(messageId, bytes) {
    assert.equal(receipts.get(messageId)?.receipt, undefined)
    assert.equal(admitted.includes(versionOf(bytes)), false)
    assert.equal((await file(bytes)).status, 404)
    await assert.rejects(artifacts.forTenant(actor.tenantId).get(versionOf(bytes), recipient), /Artifact was not found/)
  }
  async function confirmFiled(bytes) {
    const response = await file(bytes)
    assert.equal(response.status, 200)
    assert.deepEqual(Buffer.from(await response.arrayBuffer()), bytes)
  }
  await confirmClean()
  const firstInvoice = syntheticInvoice('Clean invoice')
  const firstReceipt = await supplierClient().deliver(submission('invoice-clean', firstInvoice))
  assert.equal(firstReceipt.deliveryStatus, 'delivered')
  await confirmFiled(firstInvoice)
  const blockedInvoice = syntheticInvoice(marker)
  await assert.rejects(supplierClient().deliver(submission('invoice-blocked', blockedInvoice)), /HTTP 422/)
  await confirmUnfiled('invoice-blocked', blockedInvoice)
  original = blocked
  assert.equal((await download()).status, 404)
  assert.equal((await download('?format=proof-annex')).status, 404)
  original = clean
  await stopDaemon()
  const readiness = await fetch(origin + '/readyz')
  assert.equal(readiness.status, 503)
  assert.equal(readiness.headers.get('cache-control'), 'no-store')
  assert.deepEqual(await readiness.json(), {status: 'unavailable'})
  assert.equal((await fetch(origin + '/healthz')).status, 200)
  assert.equal((await download()).status, 404)
  assert.equal((await download('?format=proof-annex')).status, 404)
  const retryInvoice = syntheticInvoice('Retry this exact invoice')
  const retryDelivery = submission('invoice-after-outage', retryInvoice)
  await assert.rejects(supplierClient().deliver(retryDelivery), /HTTP 503/)
  await confirmUnfiled('invoice-after-outage', retryInvoice)
  await startDaemon()
  await confirmClean()
  const recovered = await supplierClient().deliver(retryDelivery)
  assert.equal(recovered.deliveryStatus, 'delivered')
  await confirmFiled(retryInvoice)
  const repeated = await supplierClient().deliver(retryDelivery)
  assert.equal(repeated.deliveryReference, recovered.deliveryReference)
  assert.deepEqual(admitted, [versionOf(firstInvoice), versionOf(retryInvoice)])
})
