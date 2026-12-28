// Flow contract: 1. File two invoice PDF and XML pairs in a new local Firestore emulator.
// 2. Deliver the retained 2 MiB PDF through the supplier SDK. Share both pairs with one enrolled installation and export a snapshot. Withdraw one pair and revoke one accountant token and one supplier token before exporting a second snapshot.
// 3. Shut down the source and restore into an independent emulator.
// 4. A replacement Gateway and the same accounting installation can discover only the surviving pair.
// 5. Recover its exact bytes and deny withdrawn grants, a revoked token and an unrelated installation.
// 6. Restore the older snapshot with the Gateway closed. Verify that the captured authority predates withdrawal.
// 7. Replay the known exact live withdrawals from outside the snapshot and repeat the replay without creating new grants.
// 8. Reopen the Gateway and prove the same accounting and owner readback and denials. The revoked supplier token cannot file a new invoice. A separately admitted supplier token recovers the exact receipt without replacing the original.
// 9. Both restored gateways reuse an exact upload reservation, enforce both restored quota limits, and allow only the remaining capacity.
// Isolation: only synthetic data, temporary keys, and dedicated loopback emulator processes.
import assert from 'node:assert/strict'
import {execFile, spawn} from 'node:child_process'
import {createHash, generateKeyPairSync, randomBytes, randomUUID, sign} from 'node:crypto'
import {once} from 'node:events'
import {mkdtemp, readdir, readFile, rm, writeFile} from 'node:fs/promises'
import {createServer as createHttpServer} from 'node:http'
import {createServer} from 'node:net'
import {resolve} from 'node:path'
import {tmpdir} from 'node:os'
import test from 'node:test'
import {setTimeout as delay} from 'node:timers/promises'
import {promisify} from 'node:util'
import {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest, SyntheticConfidentialDocumentFixture} from 'antifraud-data-utils-ts'
import {createTrustedDocumentDeliveryController, NodeManagedWallet, prepareConfidentialArtifactUpload} from 'antifraud-sdk-node-ts'
import {
  AddressedInvoiceIntake, ConfidentialArtifactStore, DocumentDisclosureManager, FirestoreGatewayDocumentBackend,
  GatewayDocumentObjectBackend, InvoiceDocumentIndex, NamespacedGatewayDocumentStore,
  createAntifraudGatewayHttpHandler, createDocumentAccessTokenResolvers, createFirestoreDocumentAccessAdmissions,
  createFirestoreAddressedInvoiceReceiptRepository, createFirestoreDocumentDisclosureRepository, createFirestoreInvoiceDocumentIndexRepository,
  createFirestoreDocumentUploadQuota,
} from '../dist/index.js'

const loopback = '127.0.0.1'
const execute = promisify(execFile)
const id = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())

async function usePorts(count) {
  const servers = Array.from({length: count}, () => createServer())
  try {
    await Promise.all(servers.map(async server => {
      server.listen(0, loopback)
      await once(server, 'listening')
    }))
    return servers.map(server => server.address().port)
  } finally {
    await Promise.all(servers.map(server => new Promise(done => server.close(done))))
  }
}

async function emulator(projectId, directory, snapshot) {
  const [port, hubPort, loggingPort] = await usePorts(3)
  const host = loopback + ':' + port
  const config = resolve(directory, 'firebase.json')
  await writeFile(config, JSON.stringify({emulators: {
    firestore: {host: loopback, port}, hub: {host: loopback, port: hubPort},
    logging: {host: loopback, port: loggingPort}, ui: {enabled: false}, singleProjectMode: true,
  }}))
  const env = {...process.env, CI: 'true'}
  delete env.FIRESTORE_EMULATOR_HOST
  const cli = process.env.ANTIFRAUD_FIREBASE_CLI ?? 'firebase'
  const args = ['--project', projectId, '--config', config, '--non-interactive']
  const child = spawn(cli, ['emulators:start', '--only', 'firestore', ...args, ...(snapshot ? ['--import', snapshot] : [])],
    {cwd: directory, env, stdio: ['ignore', 'pipe', 'pipe']})
  const exit = new Promise((done, fail) => {
    child.once('exit', done)
    child.once('error', fail)
  })
  let output = ''
  for (const stream of [child.stdout, child.stderr]) stream.on('data', chunk => {output = (output + chunk).slice(-5000)})
  const stop = async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGINT')
    await exit
  }
  try {
    await Promise.race([exit.then(() => {throw new Error(output)}), (async () => {
      for (let i = 0; i < 200; i++) {
        if (output.includes('All emulators ready')) return
        await delay(200, undefined, {ref: false})
      }
      throw new Error('The isolated Firestore emulator did not become ready. ' + output)
    })()])
    return {
      host, stop,
      exportTo: path => execute(cli, ['emulators:export', path, ...args], {cwd: directory, env, timeout: 30_000}),
    }
  } catch (error) {
    await stop()
    throw error
  }
}

const owner = {tenantId: 'tenant:buyer', organizationReference: 'org:buyer', employeeReference: 'employee:owner',
  assignmentReference: 'assignment:owner', active: true, groupReferences: ['group:accounts'],
  capabilities: ['confidential-artifact:read', 'confidential-artifact:write', 'document-disclosure:manage']}
const recipient = {tenantId: 'tenant:accounting', organizationReference: 'org:accounting',
  employeeReference: 'employee:bookkeeper', assignmentReference: 'assignment:bookkeeper',
  roleReference: 'role:bookkeeper', installationReference: 'installation:erpnext'}
const recipientReference = 'connection:erpnext'

function fixtureInvoice(reference, padPdf = false) {
  const pdf = Buffer.from('%PDF-1.4\n' + reference + '\n%%EOF\n')
  const original = padPdf ? Buffer.concat([pdf, Buffer.alloc(2 * 1024 * 1024 - pdf.length, 32)]) : pdf
  return [
    {mediaType: 'application/pdf', fileName: reference + '.pdf', bytes: original},
    {mediaType: 'application/xml', fileName: reference + '.xml', bytes: Buffer.from('<Invoice><ID>' + reference + '</ID></Invoice>')},
  ].map(file => ({...file, artifactId: id(file.bytes)}))
}

test('restores authorized invoice originals and reconciles withdrawals from before and after the snapshot', {timeout: 180_000}, async t => {
  const projectId = 'demo-antifraud-restore-' + randomBytes(3).toString('hex')
  const work = await mkdtemp(resolve(tmpdir(), 'antifraud-document-recovery-'))
  const prefix = 'antifraud_recovery_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const walletSeed = randomBytes(32).toString('hex')
  const issuer = 'https://synthetic-restore.example.invalid'
  const {publicKey, privateKey} = generateKeyPairSync('rsa', {modulusLength: 2048})
  const jwks = {keys: [{...publicKey.export({format: 'jwk'}), kid: 'synthetic-issuer', alg: 'RS256'}]}
  const other = {...recipient, installationReference: 'installation:other'}
  const otherConnection = 'connection:other'
  const resolveRecipient = async reference => reference === recipientReference ? recipient
    : reference === otherConnection ? other : undefined
  const now = Math.floor(Date.now() / 1000)
  const expiresAt = now + 600
  const setupSession = (role, scope, audience = 'urn:antifraud:restore:accounting') => {
    const binding = {issuer, subject: role, clientId: 'client:' + role, tokenId: randomUUID()}
    const parts = [{typ: 'at+jwt', alg: 'RS256', kid: 'synthetic-issuer'}, {
      iss: issuer, aud: audience, sub: binding.subject, client_id: binding.clientId, jti: binding.tokenId,
      iat: now, exp: expiresAt, scope,
    }].map(value => Buffer.from(JSON.stringify(value)).toString('base64url')).join('.')
    return {binding, audience, token: parts + '.' + sign('sha256', Buffer.from(parts), privateKey).toString('base64url')}
  }
  const sourceSession = setupSession('owner', 'document:disclose document:read-own document:register', 'urn:antifraud:restore:source')
  const accounting = setupSession('accounting', 'document:retrieve')
  const withdrawnSession = setupSession('revoked-accounting', 'document:retrieve')
  const unrelated = setupSession('unrelated-accounting', 'document:retrieve')
  const supplierAudience = 'urn:antifraud:restore:delivery'
  const supplier = setupSession('supplier', 'invoice:deliver-inline', supplierAudience)
  const retainedSupplier = setupSession('supplier', 'invoice:deliver-inline', supplierAudience)
  const senderIdentity = {senderReference: 'did:example:supplier', serviceReference: 'service:invoice-delivery',
    capabilities: ['confidential-artifact:write']}
  const authority = {
    resolveSourceAssignment: async () => owner, resolveDisclosureRecipient: resolveRecipient,
    async resolveInvoiceSender(expected) {
      if (expected.senderReference === senderIdentity.senderReference && expected.serviceReference === senderIdentity.serviceReference) {
        return senderIdentity
      }
    },
  }
  const admissionKey = {indexKey: randomBytes(32), encryptionKey: randomBytes(32)}
  const snapshot = resolve(work, 'snapshot')
  const olderSnapshot = resolve(work, 'older-snapshot')
  const withdrawalFile = resolve(work, 'known-withdrawals.json')
  const active = fixtureInvoice('synthetic-invoice-retained', true)
  const retainedPdf = active[0]
  const withdrawn = fixtureInvoice('synthetic-invoice-withdrawn')
  const originals = [...active, ...withdrawn]
  const remainingInvoice = fixtureInvoice('remaining-slot')[0]
  const overByteCapacity = fixtureInvoice('too-large-for-the-remaining-byte-quota-on-this-protected-account')[0]
  const overFileCapacity = fixtureInvoice('extra-slot')[0]
  const limits = {files: originals.length + 1, bytes: originals.reduce((total, file) => total + file.bytes.length, 0)
    + remainingInvoice.bytes.length + overFileCapacity.bytes.length}
  assert.ok(overByteCapacity.bytes.length > remainingInvoice.bytes.length + overFileCapacity.bytes.length)
  const stops = []
  t.after(async () => {
    const failures = []
    for (const stop of stops.reverse()) {
      try { await stop() } catch (error) { failures.push(error) }
    }
    await rm(work, {recursive: true, force: true})
    if (failures.length) throw new AggregateError(failures, 'Could not stop the recovery environment.')
  })

  async function startGateway(host, protection = keys) {
    const db = new Firestore({projectId, host, ssl: false})
    const admissions = createFirestoreDocumentAccessAdmissions(db, prefix, admissionKey, authority)
    const auth = createDocumentAccessTokenResolvers({
      source: {issuer, audience: sourceSession.audience, clients: [sourceSession.binding.clientId], jwks},
      recipient: {issuer, audience: accounting.audience,
        clients: [accounting.binding.clientId, withdrawnSession.binding.clientId, unrelated.binding.clientId], jwks},
      resolveSource: admissions.resolveSource, resolveRecipient: admissions.resolveRecipient,
      invoiceSender: {issuer, audience: supplierAudience, clients: [supplier.binding.clientId], jwks,
        resolveAdmission: admissions.resolveInvoiceSender},
    })
    const wallet = new NodeManagedWallet()
    await wallet.provision(owner.organizationReference, {seedMaterial: walletSeed})
    const artifacts = new ConfidentialArtifactStore({
      objects: new GatewayDocumentObjectBackend(new NamespacedGatewayDocumentStore(new FirestoreGatewayDocumentBackend(db), 'antifraud_demo_')),
      objectPrefix: prefix,
      wallet: {
        protectArtifact: (scope, input) => wallet.protectArtifactBytes(scope, input),
        unprotectArtifact: (scope, input) => wallet.unprotectArtifactBytes(scope, input),
      },
    })
    const invoiceIndex = new InvoiceDocumentIndex({
      repository: createFirestoreInvoiceDocumentIndexRepository(db, prefix, protection), artifacts,
      artifactsForTenant: tenant => artifacts.forTenant(tenant),
      linkedDocuments: {async read() {return undefined}},
    })
    const manager = new DocumentDisclosureManager({
      artifacts, artifactsForTenant: tenant => artifacts.forTenant(tenant),
      repository: createFirestoreDocumentDisclosureRepository(db, prefix, protection),
      resolveRecipient,
    })
    const reserveUpload = createFirestoreDocumentUploadQuota(db, prefix, protection, async scope => {
      assert.deepEqual(scope, {tenantId: owner.tenantId, organizationReference: owner.organizationReference,
        employeeReference: owner.employeeReference})
      return limits
    })
    const admitUpload = (actor, placement, file) => reserveUpload(actor, {placement,
      artifactId: file.artifactId, byteCount: file.bytes.byteLength})
    const addressedInvoiceIntake = new AddressedInvoiceIntake({
      directory: {
        authenticateVerifiedSender: auth.authenticateInvoiceSender,
        async resolveVerifiedRecipient(recipientReference) {
          if (recipientReference === owner.organizationReference) return {recipientReference, actor: owner}
        },
      },
      repository: createFirestoreAddressedInvoiceReceiptRepository(db, prefix, protection), index: invoiceIndex,
      artifactsForTenant: tenant => artifacts.forTenant(tenant),
      linkedDocuments: {async register() {assert.fail('The recovery trial delivers an inline PDF.')}}, admitUpload,
    })
    const endpoint = createHttpServer(createAntifraudGatewayHttpHandler({
      artifacts, invoiceIndex, addressedInvoiceIntake, admitDocumentUpload: admitUpload,
      artifactsForTenant: tenant => artifacts.forTenant(tenant),
      resolveActor: auth.resolveActor,
      disclosures: {manager, authenticateRecipient: auth.authenticateRecipient},
    }))
    endpoint.listen(0, loopback)
    await once(endpoint, 'listening')
    const baseUrl = 'http://' + loopback + ':' + endpoint.address().port
    const request = (credential, path = '/v1/document-disclosures', method = 'GET', body) =>
      fetch(baseUrl + path, {method,
        headers: {authorization: 'Bearer ' + credential, ...(body ? {'content-type': 'application/json'} : {})},
        body: body && JSON.stringify(body),
      })
    const list = async (credential = accounting.token) => {
      const response = await request(credential)
      assert.equal(response.status, 200)
      return (await response.json()).items
    }
    let stopped = false
    const stop = async () => {
      if (stopped) return
      stopped = true
      await new Promise(done => endpoint.close(done))
      await db.terminate()
    }
    stops.push(stop)
    function deliver(session, submission) {
      const receipts = new Map()
      const controller = createTrustedDocumentDeliveryController({
        maxInlineBytes: 2 * 1024 * 1024, allowedMediaTypes: ['application/pdf'],
        bearerCredential: async () => session.token,
        resolveTrustedContext: async () => ({senderReference: senderIdentity.senderReference,
          recipientReference: owner.organizationReference, serviceReference: 'https://fixture.example.invalid/v1/didcomm/invoice-intake'}),
        receipts: {get: async operation => receipts.get(operation), put: async (operation, value) => receipts.set(operation, value)},
        fetch: (target, options) => fetch(baseUrl + new URL(target).pathname, options),
      })
      return controller.deliver(submission)
    }
    const upload = file => {
      const document = {id: 'urn:synthetic:' + file.artifactId, name: file.fileName,
        additionalType: 'https://schema.org/Invoice', version: '1'}
      return request(sourceSession.token, '/v1/confidential-artifacts', 'POST', prepareConfidentialArtifactUpload({
        ...file, attachmentId: 'urn:attachment:' + file.artifactId,
        manifest: {...document, id: document.id + ':manifest'}, document,
      }))
    }
    return {admissions, request, list, deliver, upload, stop}
  }

  const source = await emulator(projectId, work)
  stops.push(source.stop)
  const first = await startGateway(source.host)
  assert.equal(await first.admissions.admitSource({binding: sourceSession.binding, identity: owner, expiresAt}), true)
  for (const session of [accounting, withdrawnSession, unrelated]) {
    const alternate = session === unrelated
    assert.equal(await first.admissions.admitRecipient({binding: session.binding, identity: alternate ? other : recipient,
      connectionReference: alternate ? otherConnection : recipientReference, expiresAt}), true)
  }
  const fixture = SyntheticConfidentialDocumentFixture
  function delivery(file, messageId) {
    return {operationId: messageId, messageId, manifest: fixture.manifest,
      document: {...fixture.document, additionalType: 'https://schema.org/Invoice'},
      attachment: {kind: 'inline', bytes: file.bytes, mediaObject: {...fixture.attachment, contentSize: file.bytes.length,
        contentId: file.artifactId, digest: createHash('sha3-384').update(file.bytes).digest('base64')}}}
  }
  const retainedDelivery = delivery(retainedPdf, 'retained-supplier-invoice')
  const deniedFile = fixtureInvoice('synthetic-invoice-blocked-after-recovery')[0]
  const deniedDelivery = delivery(deniedFile, 'blocked-after-supplier-revocation')
  for (const session of [supplier, retainedSupplier]) {
    assert.equal(await first.admissions.admitInvoiceSender({binding: session.binding, identity: senderIdentity, expiresAt}), true)
  }
  const originalReceipt = await first.deliver(supplier, retainedDelivery)
  assert.equal(originalReceipt.deliveryStatus, 'delivered')
  const grants = new Map()
  for (const file of [...active, ...withdrawn]) {
    if (file !== retainedPdf) {
      const filed = await first.upload(file)
      assert.equal(filed.status, 201, await filed.clone().text())
      assert.equal((await filed.json()).indexEntry.artifactId, file.artifactId)
    }
    const response = await first.request(sourceSession.token, '/v1/document-disclosures', 'POST', {
      artifactId: file.artifactId, recipientReference, expiresAt: Date.now() + 600_000,
    })
    assert.equal(response.status, 201)
    grants.set(file.artifactId, await response.json())
  }
  assert.equal((await first.list()).length, 4)
  await source.exportTo(olderSnapshot)
  const withdrawals = []
  for (const file of withdrawn) {
    const {id: disclosureId} = grants.get(file.artifactId)
    const path = '/v1/document-disclosures/' + disclosureId
    const response = await first.request(sourceSession.token, path, 'DELETE')
    assert.equal(response.status, 204)
    assert.equal((await first.request(accounting.token, path + '/file')).status, 404)
    withdrawals.push({disclosureId, artifactId: file.artifactId,
      source: {tenantId: owner.tenantId, organizationReference: owner.organizationReference}})
  }
  assert.equal((await first.list(withdrawnSession.token)).length, 2)
  await first.admissions.revoke('recipient', withdrawnSession.binding)
  assert.equal((await first.request(withdrawnSession.token)).status, 401)
  await first.admissions.revoke('invoice-sender', supplier.binding)
  await assert.rejects(first.deliver(supplier, deniedDelivery), /HTTP 401/)
  // This synthetic copy represents exact decisions confirmed against the live authority.
  // It is saved outside both snapshot directories and contains no bearer credentials.
  await writeFile(withdrawalFile, JSON.stringify({disclosures: withdrawals, recipientToken: withdrawnSession.binding,
    supplierToken: {binding: supplier.binding, senderReference: senderIdentity.senderReference}}), {mode: 0o600})
  await first.stop()
  await source.exportTo(snapshot)
  for (const backup of [olderSnapshot, snapshot]) {
    const partitionFiles = (await readdir(backup, {recursive: true, withFileTypes: true})).filter(file => file.isFile())
    assert.ok(partitionFiles.some(file => file.name.startsWith('output-')))
    for (const file of partitionFiles) {
      const contents = await readFile(resolve(file.parentPath, file.name))
      for (const original of [...active, ...withdrawn]) {
        assert.equal(contents.includes(original.bytes), false)
        assert.equal(contents.includes(original.bytes.toString('base64')), false)
      }
      for (const session of [sourceSession, accounting, withdrawnSession, unrelated, supplier, retainedSupplier]) {
        assert.equal(contents.includes(session.token), false)
      }
      assert.equal(contents.includes(walletSeed), false)
    }
  }
  await source.stop()

  const restored = await emulator(projectId, work, snapshot)
  stops.push(restored.stop)
  assert.notEqual(restored.host, source.host)
  async function verifyRecoveredAccess(host) {
    const replacement = await startGateway(host)
    const read = file => replacement.request(accounting.token, '/v1/document-disclosures/' + grants.get(file.artifactId).id + '/file')
    const expected = active.map(file => file.artifactId).sort()
    assert.deepEqual((await replacement.list()).map(grant => grant.artifactId).sort(), expected)
    for (const file of active) {
      const original = await read(file)
      assert.equal(original.status, 200)
      assert.equal(original.headers.get('content-type'), file.mediaType)
      assert.deepEqual(Buffer.from(await original.arrayBuffer()), file.bytes)
    }
    for (const file of withdrawn) {
      assert.equal((await read(file)).status, 404)
    }
    assert.deepEqual(await replacement.list(unrelated.token), [])
    const retainedGrant = grants.get(active[0].artifactId)
    assert.equal((await replacement.request(unrelated.token, '/v1/document-disclosures/' + retainedGrant.id + '/file')).status, 404)
    assert.equal((await replacement.request(withdrawnSession.token)).status, 401)
    await assert.rejects(replacement.deliver(supplier, deniedDelivery), /HTTP 401/)
    assert.equal((await replacement.request(sourceSession.token, '/v1/document-index/invoices/' + deniedFile.artifactId + '/file')).status, 404)
    const recoveredReceipt = await replacement.deliver(retainedSupplier, retainedDelivery)
    assert.deepEqual(recoveredReceipt, originalReceipt)
    const ownerIndex = await replacement.request(sourceSession.token, '/v1/document-index/invoices')
    assert.equal(ownerIndex.status, 200)
    assert.deepEqual((await ownerIndex.json()).entries.map(file => file.artifactId).sort(),
      [...active, ...withdrawn].map(file => file.artifactId).sort())
    for (const file of [...active, ...withdrawn]) {
      const original = await replacement.request(sourceSession.token, '/v1/document-index/invoices/' + file.artifactId + '/file')
      assert.equal(original.status, 200)
      assert.deepEqual(Buffer.from(await original.arrayBuffer()), file.bytes)
    }
    const repeated = await replacement.upload(active[1])
    assert.equal(repeated.status, 201)
    assert.equal((await repeated.json()).indexEntry.artifactId, active[1].artifactId)
    const rejectedBytes = await replacement.upload(overByteCapacity)
    assert.equal(rejectedBytes.status, 409)
    assert.equal(rejectedBytes.headers.get('x-antifraud-upload-reason'), 'quota-limit')
    const newUpload = await replacement.upload(remainingInvoice)
    assert.equal(newUpload.status, 201, await newUpload.clone().text())
    assert.equal((await newUpload.json()).indexEntry.artifactId, remainingInvoice.artifactId)
    const fresh = await replacement.request(sourceSession.token, '/v1/document-index/invoices/' + remainingInvoice.artifactId + '/file')
    assert.equal(fresh.status, 200)
    assert.deepEqual(Buffer.from(await fresh.arrayBuffer()), remainingInvoice.bytes)
    const rejectedCount = await replacement.upload(overFileCapacity)
    assert.equal(rejectedCount.status, 409)
    assert.equal(rejectedCount.headers.get('x-antifraud-upload-reason'), 'quota-limit')
    for (const denied of [overByteCapacity, overFileCapacity]) {
      assert.equal((await replacement.request(sourceSession.token, '/v1/document-index/invoices/' + denied.artifactId + '/file')).status, 404)
    }
    await replacement.stop()
  }
  await verifyRecoveredAccess(restored.host)
  const wrongKeys = await startGateway(restored.host, {indexKey: keys.indexKey, encryptionKey: randomBytes(32)})
  const unavailable = await wrongKeys.request(accounting.token)
  assert.equal(unavailable.status, 503)
  assert.deepEqual(await unavailable.json(), {error: 'Document disclosure service unavailable.'})
  await wrongKeys.stop()
  await restored.stop()

  const older = await emulator(projectId, work, olderSnapshot)
  stops.push(older.stop)
  assert.notEqual(older.host, restored.host)
  const recovery = new Firestore({projectId, host: older.host, ssl: false})
  try {
    const disclosureRepo = createFirestoreDocumentDisclosureRepository(recovery, prefix, keys)
    const admissions = createFirestoreDocumentAccessAdmissions(recovery, prefix, admissionKey, authority)
    const decisions = JSON.parse(await readFile(withdrawalFile, 'utf8'))
    // Only a private operator client opens the older snapshot at this point.
    assert.equal((await admissions.resolveRecipient(decisions.recipientToken)).installationReference, recipient.installationReference)
    assert.equal((await admissions.resolveInvoiceSender(decisions.supplierToken.binding)).senderReference,
      decisions.supplierToken.senderReference)
    for (const change of decisions.disclosures) {
      const record = await disclosureRepo.get(change.disclosureId)
      assert.deepEqual(record.source, change.source)
      assert.equal(record.entry.artifactId, change.artifactId)
      assert.equal(record.revoked, false)
    }
    for (let attempt = 0; attempt < 2; attempt++) {
      for (const change of decisions.disclosures) {
        assert.equal(await disclosureRepo.revoke(change.disclosureId, change.source), true)
        assert.equal((await disclosureRepo.get(change.disclosureId)).revoked, true)
      }
      await admissions.revoke('recipient', decisions.recipientToken)
      assert.equal(await admissions.resolveRecipient(decisions.recipientToken), undefined)
      await admissions.revoke('invoice-sender', decisions.supplierToken.binding)
      assert.equal(await admissions.resolveInvoiceSender(decisions.supplierToken.binding), undefined)
    }
  } finally {
    await recovery.terminate()
  }
  await verifyRecoveredAccess(older.host)
  t.diagnostic(JSON.stringify({restoredFileTypes: active.map(file => file.mediaType), largestRestoredOriginal: active[0].bytes.byteLength, originalsAndTokensAbsentFromExport: true, restoredGrantCount: 2,
    withdrawnGrantCount: 2, revokedTokenDenied: true, revokedSupplierDenied: true, recoveredExactSupplierReceipt: true, unrelatedInstallationDenied: true, incorrectKeyDenied: true, restoredOlderSnapshot: true, reconciledBeforeGatewayStarted: true, repeatedReplayPreservedWithdrawals: true, restoredByteQuotaEnforced: true, restoredFileQuotaEnforced: true, exactUploadReservationReused: true}))
})
