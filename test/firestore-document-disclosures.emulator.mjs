// Flow contract: a source creates a protected disclosure; an ERP session reads after a Gateway restart. The wrong tenant fails, concurrent owner withdrawal succeeds, and the same recipient stays denied after a second restart. Firestore reveals neither the source nor recipient claims. Paged discovery advances even when roles or withdrawals hide a page, and cursors remain bound to the installation. Concurrent recovery of a registered creation converges on one protected grant and a delayed retry retains its revocation.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {
  buildDidCommInlineBinaryAttachment, buildSha3_384EvidenceContentIdFromDigest, SyntheticConfidentialDocumentFixture,
} from 'antifraud-data-utils-ts'
import {NodeManagedWallet} from 'antifraud-sdk-node-ts'
import {
  ConfidentialArtifactStore, createAntifraudGatewayHttpHandler, createFirestoreDocumentDisclosureRepository,
  DocumentDisclosureManager, FirestoreGatewayDocumentBackend, GatewayDocumentObjectBackend, NamespacedGatewayDocumentStore,
} from '../dist/index.js'

const source = {
  tenantId: 'tenant:disclosure-farm', organizationReference: 'org:disclosure-farm',
  employeeReference: 'employee:disclosure-owner', active: true,
  groupReferences: ['group:disclosure-billing'], capabilities: ['document-disclosure:manage', 'confidential-artifact:write'],
}
const recipient = {
  tenantId: 'tenant:disclosure-accounting', organizationReference: 'org:disclosure-accounting',
  employeeReference: 'employee:disclosure-accountant', assignmentReference: 'assignment:disclosure-accounting',
  roleReference: 'role:disclosure-bookkeeper', installationReference: 'installation:disclosure-erpnext',
}
const recipientReference = 'connection:disclosure-erpnext'
const bytes = Buffer.from('%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n')
const artifactId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const base = '/v1/document-disclosures'

test('withdrawal and sealed exact disclosure survive replacement Gateway and Firestore clients', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const prefix = `antifraud_test_${randomUUID().replaceAll('-', '')}_`
  const projectId = 'gudi-disclosures-emulator'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const walletSeed = randomBytes(32).toString('hex')
  const db = new Firestore({projectId})
  t.after(() => db.terminate())
  const repository = createFirestoreDocumentDisclosureRepository(db, prefix, keys)

  async function start() {
    const client = new Firestore({projectId})
    const wallet = new NodeManagedWallet()
    await wallet.provision(source.organizationReference, {seedMaterial: walletSeed})
    const artifacts = new ConfidentialArtifactStore({
      objects: new GatewayDocumentObjectBackend(new NamespacedGatewayDocumentStore(new FirestoreGatewayDocumentBackend(client), 'antifraud_demo_')),
      objectPrefix: prefix,
      wallet: {
        protectArtifact: (owner, input) => wallet.protectArtifactBytes(owner, input),
        unprotectArtifact: (owner, input) => wallet.unprotectArtifactBytes(owner, input),
      },
    })
    const manager = new DocumentDisclosureManager({
      repository: createFirestoreDocumentDisclosureRepository(client, prefix, keys),
      artifacts,
      resolveRecipient: async reference => reference === recipientReference ? recipient : undefined,
    })
    const handler = createAntifraudGatewayHttpHandler({
      artifacts,
      resolveActor: async token => token === 'source' ? source : token === 'other' ? {...source, tenantId: 'tenant:wrong'} : undefined,
      disclosures: {manager, authenticateRecipient: async token => token === 'recipient' ? recipient : undefined},
    })
    const server = createServer(handler)
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    let stopped = false
    const stop = async () => {
      if (stopped) return
      stopped = true
      await new Promise(resolve => server.close(resolve))
      await client.terminate()
    }
    t.after(stop)
    return {
      stop,
      request: (path, token, method = 'GET', command) => fetch(`http://127.0.0.1:${server.address().port}${path}`, {
        method, headers: {authorization: `Bearer ${token}`, ...(command ? {'content-type': 'application/json'} : {})},
        ...(command ? {body: JSON.stringify(command)} : {}),
      }),
    }
  }

  const first = await start()
  const attachmentId = 'urn:attachment:synthetic-durable-original'
  const uploaded = await first.request('/v1/confidential-artifacts', 'source', 'POST', {
    document: {
      manifest: SyntheticConfidentialDocumentFixture.manifest,
      documents: [{
        ...SyntheticConfidentialDocumentFixture.document,
        attachment: {
          id: attachmentId, mediaType: 'application/pdf', contentSize: bytes.byteLength,
          contentUrl: `/v1/confidential-artifacts/${encodeURIComponent(artifactId)}`,
          digestAlgorithm: 'sha3-384', digest: createHash('sha3-384').update(bytes).digest('base64'),
          contentId: artifactId,
        },
      }],
    },
    attachment: buildDidCommInlineBinaryAttachment({id: attachmentId, mediaType: 'application/pdf', bytes}),
    fileName: 'invoice.pdf',
  })
  assert.equal(uploaded.status, 201)
  assert.equal((await uploaded.json()).artifact.artifactId, artifactId)
  const grant = await first.request(base, 'source', 'POST', {artifactId, recipientReference, expiresAt: Date.now() + 120_000})
  assert.equal(grant.status, 201)
  const entry = await grant.json()
  await first.stop()

  const second = await start()
  const file = `${base}/${entry.id}/file`
  const read = await second.request(file, 'recipient')
  assert.equal(read.status, 200)
  assert.deepEqual(Buffer.from(await read.arrayBuffer()), bytes)
  assert.deepEqual(await (await second.request(base, 'recipient')).json(), {items: [entry]})

  const stored = await repository.get(entry.id)
  assert.deepEqual(stored.entry, entry)
  assert.deepEqual(await repository.listForInstallation('tenant:wrong', recipient.installationReference), [])
  const separate = createFirestoreDocumentDisclosureRepository(db, prefix + 'other_', keys)
  assert.equal(await separate.get(entry.id), undefined)
  await assert.rejects(repository.create(stored))
  const rows = await db.collection(prefix + 'document_disclosures').get()
  assert.equal(rows.size, 1)
  const row = rows.docs[0]
  assert.deepEqual(Object.keys(row.data()).sort(), ['ciphertext', 'installationIndex', 'iv', 'tag'])
  const raw = JSON.stringify({id: row.id, fields: row.data()})
  for (const privateValue of [entry.id, artifactId, recipientReference, ...Object.values(recipient), source.organizationReference]) {
    assert.equal(raw.includes(privateValue), false)
  }
  const foreign = db.collection(prefix + 'document_disclosures').doc('a'.repeat(64))
  await foreign.create(row.data())
  await assert.rejects(repository.listForInstallation(recipient.tenantId, recipient.installationReference))
  await foreign.delete()

  const path = `${base}/${entry.id}`
  assert.equal((await second.request(path, 'other', 'DELETE')).status, 404)
  const concurrent = await start()
  const withdrawals = await Promise.all([second.request(path, 'source', 'DELETE'), concurrent.request(path, 'source', 'DELETE')])
  assert.deepEqual(withdrawals.map(value => value.status), [204, 204])
  await Promise.all([second.stop(), concurrent.stop()])

  const third = await start()
  assert.deepEqual(await (await third.request(base, 'recipient')).json(), {items: []})
  assert.equal((await third.request(file, 'recipient')).status, 404)
  assert.equal((await repository.get(entry.id)).revoked, true)
  assert.deepEqual(Object.keys((await row.ref.get()).data()).sort(), ['ciphertext', 'iv', 'tag'])
})

test('finds invoice grants only under the exact source and removes both indices when withdrawn', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const db = new Firestore({projectId: 'gudi-disclosures-emulator'})
  t.after(() => db.terminate())
  const prefix = `antifraud_test_${randomUUID().replaceAll('-', '')}_`
  const repository = createFirestoreDocumentDisclosureRepository(db, prefix, {encryptionKey: randomBytes(32), indexKey: randomBytes(32)})
  const actor = {tenantId: source.tenantId, organizationReference: source.organizationReference}
  const grant = {
    entry: {id: randomUUID(), artifactId, sourceOrganizationReference: actor.organizationReference,
      expiresAt: Date.now() + 600_000},
    source: actor, recipientReference, recipient, revoked: false, indexedInvoice: true,
  }
  const nonInvoice = {...grant, entry: {...grant.entry, id: randomUUID()}, indexedInvoice: undefined}
  await Promise.all([repository.create(grant), repository.create(nonInvoice)])
  assert.deepEqual(await repository.listForInvoice(actor, artifactId), {records: [grant]})
  assert.deepEqual(await repository.listForInvoice({...actor, tenantId: 'tenant:other'}, artifactId), {records: []})
  assert.deepEqual(await repository.listForInvoice(actor, 'other-version'), {records: []})
  const rows = await db.collection(prefix + 'document_disclosures').get()
  const indexed = rows.docs.find(row => row.data().invoiceIndex !== undefined)
  assert.ok(indexed)
  assert.deepEqual(Object.keys(indexed.data()).sort(), ['ciphertext', 'installationIndex', 'invoiceIndex', 'iv', 'tag'])
  assert.equal(JSON.stringify(indexed.data()).includes(artifactId), false)
  assert.equal(await repository.revoke(grant.entry.id, actor), true)
  assert.deepEqual(await repository.listForInvoice(actor, artifactId), {records: []})
  assert.deepEqual((await repository.listForInstallation(recipient.tenantId, recipient.installationReference)).map(record => record.entry.id),
    [nonInvoice.entry.id])
  assert.deepEqual(Object.keys((await indexed.ref.get()).data()).sort(), ['ciphertext', 'iv', 'tag'])
})


test('pages accounting discovery past other assignments and withdrawals without exposing their grants', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const db = new Firestore({projectId: 'gudi-disclosures-emulator'})
  t.after(() => db.terminate())
  const prefix = `antifraud_test_${randomUUID().replaceAll('-', '')}_`
  const repository = createFirestoreDocumentDisclosureRepository(db, prefix, {encryptionKey: randomBytes(32), indexKey: randomBytes(32)})
  const otherAssignment = {...recipient, assignmentReference: 'assignment:different-bookkeeper'}
  const otherInstallation = {...recipient, installationReference: 'installation:other-bookkeeper'}
  const connections = new Map([['own', recipient], ['assignment', otherAssignment], ['installation', otherInstallation]])
  const records = Array.from({length: 28}, () => ({
    entry: {id: randomUUID(), artifactId, sourceOrganizationReference: source.organizationReference, expiresAt: Date.now() + 120_000},
    source, recipientReference: 'assignment', recipient: otherAssignment, revoked: false, indexedInvoice: true,
  }))
  await Promise.all(records.map(record => repository.create(record)))
  const stored = await repository.listForInstallation(recipient.tenantId, recipient.installationReference)
  assert.equal(stored.length, 28)
  const eligible = stored.at(-1)

  const manager = new DocumentDisclosureManager({
    repository, artifacts: {async get() {assert.fail('Discovery must not read a direct disclosure original.')}},
    resolveRecipient: async reference => connections.get(reference),
  })
  const server = createServer(createAntifraudGatewayHttpHandler({
    resolveActor: async () => source,
    disclosures: {manager, authenticateRecipient: async token => connections.get(token)},
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise(done => server.close(done)))
  const request = (who, suffix = '') => fetch(`http://127.0.0.1:${server.address().port}${base}?page=1${suffix}`, {
    headers: {authorization: 'Bearer ' + who},
  })
  const first = await request('assignment')
  assert.equal(first.status, 200)
  const page = await first.json()
  assert.equal(page.items.length, 25)
  assert.ok(page.nextCursor)
  assert.equal((await request('installation', '&cursor=' + page.nextCursor)).status, 400)
  assert.equal((await request('assignment', '&cursor=' + page.nextCursor + '&cursor=' + page.nextCursor)).status, 400)
  const empty = await (await request('own')).json()
  assert.deepEqual(empty.items, [])
  assert.ok(empty.nextCursor)
  const withdrawn = await repository.revoke(eligible.entry.id, source)
  assert.equal(withdrawn, true)
  const second = await request('assignment', '&cursor=' + page.nextCursor)
  assert.equal(second.status, 200)
  const tail = await second.json()
  assert.equal(tail.nextCursor, undefined)
  assert.ok(tail.items.every(entry => entry.id !== eligible.entry.id))
  assert.equal(new Set([...page.items, ...tail.items].map(item => item.id)).size, 27)
})


test('atomically recovers the exact registered grant and retains a later withdrawal', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'gudi-disclosure-recovery'
  const clients = [new Firestore({projectId}), new Firestore({projectId})]
  t.after(() => Promise.all(clients.map(client => client.terminate())))
  const prefix = 'grant_recovery_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const [first, second] = clients.map(client => createFirestoreDocumentDisclosureRepository(client, prefix, keys))
  const record = {
    entry: {id: randomUUID(), artifactId, sourceOrganizationReference: source.organizationReference, expiresAt: Date.now() + 60_000},
    source: {tenantId: source.tenantId, organizationReference: source.organizationReference},
    recipientReference, recipient, revoked: false, indexedInvoice: true,
  }
  assert.deepEqual(await Promise.all([first.createOnce(record), second.createOnce(record)]), [record, record])
  assert.equal((await second.listForInvoice(record.source, artifactId)).records.length, 1)
  assert.equal(await first.revoke(record.entry.id, record.source), true)
  assert.deepEqual(await second.createOnce(record), {...record, revoked:true})
  assert.deepEqual((await first.listForInvoice(record.source, artifactId)).records, [])
})
