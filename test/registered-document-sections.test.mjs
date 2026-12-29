// Flow contract: an enrolled reader submits ordered section catalog and page operations.
// The exchange repeats the existing section authorization before releasing its saved reply.
// A changed policy, foreign tenant or missing section scope cannot recover the earlier result.
// Registered deployments reject every direct section route before handling its operation.
// An original is version pinned, and only its correlated binary attachment crosses the encrypted reply.
// Filing a governed link binds the previewed provider bytes; retrieving its receipt rechecks the binding without writing again.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import {CryptographyService} from 'antifraud-data-utils-ts/cryptography'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {readDidCommCommunicationBatch} from 'antifraud-data-utils-ts/didcomm-contracts'
import {EncryptedInvoiceCommunicationExchange} from '../dist/encrypted-invoice-communication-exchange.js'
import {createAntifraudGatewayHttpHandler} from '../dist/index.js'
import {InMemorySectionDocumentIndexRepository, SectionDocumentIndex} from '../dist/section-document-index.js'
import {InMemoryLinkedDocumentRepository, LinkedDocumentManager} from '../dist/linked-document-manager.js'
import {createHealthInvoiceCustody} from './helpers/registered-health-invoice-custody.mjs'

const actor = {
  tenantId: 'tenant:buyer', organizationReference: 'org:buyer', employeeReference: 'worker:buyer',
  assignmentReference: 'assignment:buyer', active: true, groupReferences: ['group:documents'],
  capabilities: ['document-section:read'],
}
const classification = {id: 'https://schema.org/DigitalDocument', mediaTypes: ['application/pdf']}
const policy = {id: 'agreements', classifications: [classification], read: true, write: false}
const bytes = Buffer.from('%PDF-1.4\nSection original\n%%EOF')
const document = {entryId: '1'.repeat(64), classification: classification.id, documentReference: 'urn:document:one',
  artifactId: buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest()),
  mediaType: 'application/pdf', origin: 'uploaded', indexedAt: '2026-12-29T00:00:00Z'}
const catalogOperation = {type: 'DocumentSection', id: 'catalog',
  meta: {request: {method: 'GET', operation: 'read-document-section-catalog'}}}
const pageOperation = {type: 'DocumentSection', id: policy.id,
  meta: {request: {method: 'GET', operation: 'list-document-section'}}}
const entry = (id, operation) => ({communication: {id}, attachments: [], operations: [operation]})
const batch = {messageId: 'message:sections', threadId: 'thread:sections', expiresAt: 1800000060,
  entries: [entry('communication:catalog', catalogOperation), entry('communication:page', pageOperation)]}

test('pins a governed link to previewed bytes and reads its receipt without repeating the filing', async () => {
  const writer = {...actor, capabilities: ['document-section:write', 'linked-document:register']}
  let current = writer
  let providerBytes = bytes
  let providerAdmitted = true
  let bindings = 0
  const linked = new InMemoryLinkedDocumentRepository()
  const sections = new SectionDocumentIndex({
    resolvePolicy: async () => [{...policy, write: true}],
    repository: new InMemorySectionDocumentIndexRepository(),
    linkedDocuments: new LinkedDocumentManager({
      repository: {get: linked.get.bind(linked), async bind(...input) {bindings++; return linked.bind(...input)}},
      async resolveProvider(scope, provider, section, reference) {
        assert.equal(scope.tenantId, actor.tenantId)
        assert.deepEqual([provider, section, reference], ['provider:one', policy.id, 'file:one'])
        if (providerAdmitted) return {async read() {
          return {bytes: providerBytes, fileName: 'Agreement.pdf', mediaType: 'application/pdf'}
        }}
      },
    }),
  })
  const metadata = {documentReference: document.documentReference, classification: classification.id,
    providerReference: 'provider:one', providerDocumentReference: 'file:one'}
  const messages = new Map()
  const replies = new Map()
  const exchange = new EncryptedInvoiceCommunicationExchange({
    sections, now: () => 1800000000,
    jobs: {async admit() {return 'admitted'}, async claim(_scope, id) {return {ciphertext: id, token: 'lease'}},
      async complete(_scope, id, _token, result) {replies.set(id, result); return true},
      async readReply(_scope, request) {return replies.get(request.messageId)}},
    verification: {async executeCommunicationBatch() {assert.fail('Section link used the invoice reader')}},
    async authenticate() {return {actor: current, clientId: 'client:links', enrollmentVersion: 'binding:1',
      async open(id) {return messages.get(id)}, async seal(reply) {return JSON.stringify(reply)}}},
  })
  function request(id, method, operation, fields) {
    messages.set(id, {...batch, messageId: id, entries: [entry('communication:link', {type: 'DocumentSection',
      id: policy.id, meta: {request: {method, operation}, ...metadata, ...fields}})]})
    return async () => id
  }
  const preview = request('message:preview', 'GET', 'preview-document-section-link', {})
  await exchange.submit('writer', preview)
  const previewed = JSON.parse(await exchange.retrieve('writer', preview)).results[0].preview
  assert.deepEqual(previewed, {artifactId: document.artifactId, mediaType: 'application/pdf', fileName: 'Agreement.pdf'})
  assert.equal(bindings, 0)
  const file = request('message:file', 'POST', 'register-document-section-link', {artifactId: previewed.artifactId})
  providerBytes = Buffer.from('changed')
  await assert.rejects(exchange.submit('writer', file), {code: 'unavailable'})
  assert.equal(bindings, 0)
  providerBytes = bytes
  await exchange.submit('writer', file)
  const filed = JSON.parse(await exchange.retrieve('writer', file)).results[0].entry
  assert.equal(filed.artifactId, previewed.artifactId)
  assert.equal(filed.origin, 'linked')
  assert.deepEqual(JSON.parse(await exchange.retrieve('writer', file)).results[0].entry, filed)
  assert.equal(bindings, 1)
  providerAdmitted = false
  await assert.rejects(exchange.retrieve('writer', file), {code: 'unavailable'})
  providerAdmitted = true
  current = {...writer, capabilities: ['document-section:write']}
  await assert.rejects(exchange.retrieve('writer', file), {code: 'unavailable'})
  assert.equal(bindings, 1)
})

test('returns ordered catalog and page results only while the registered section reader stays authorized', async () => {
  let principal = actor
  let currentPolicy = [policy]
  let message = batch
  let stored
  let storedScope
  let pages = 0
  const sections = new SectionDocumentIndex({
    resolvePolicy: async () => currentPolicy,
    repository: {async list(scope) {
      assert.equal(scope.tenantId, actor.tenantId)
      assert.equal(scope.organizationReference, actor.organizationReference)
      assert.equal(scope.section, policy.id)
      pages++
      return {entries: [document]}
    }},
  })
  const exchange = new EncryptedInvoiceCommunicationExchange({
    now: () => 1800000000, sections,
    jobs: {
      async admit(scope) {storedScope = scope; return 'admitted'},
      async claim() {return {ciphertext: 'joined-envelope', token: 'lease'}},
      async complete(_scope, _id, _token, result) {stored = result; return true},
      async readReply(scope) {return scope.tenantId === storedScope?.tenantId ? stored : undefined},
    },
    verification: {async executeCommunicationBatch() {assert.fail('Section reads use their own policy')}},
    async authenticate() {
      return {actor: principal, clientId: 'client:documents', enrollmentVersion: 'binding:1',
        async open() {return message}, async seal(reply) {return JSON.stringify(reply)}}
    },
  })
  const envelope = async () => 'joined-envelope'
  await exchange.submit('reader', envelope)
  assert.deepEqual(JSON.parse(await exchange.retrieve('reader', envelope)), {
    inReplyTo: batch.messageId, threadId: batch.threadId,
    results: [
      {communicationId: 'communication:catalog', sections: [policy]},
      {communicationId: 'communication:page', page: {entries: [document]}},
    ],
  })
  currentPolicy = []
  await assert.rejects(exchange.retrieve('reader', envelope), {code: 'unavailable'})
  currentPolicy = [policy]
  principal = {...actor, tenantId: 'tenant:foreign'}
  await assert.rejects(exchange.retrieve('reader', envelope), {code: 'unavailable'})
  principal = {...actor, capabilities: ['confidential-artifact:read']}
  await assert.rejects(exchange.retrieve('reader', envelope), {code: 'unavailable'})
  principal = actor
  message = {...batch, entries: [...batch.entries, entry('communication:invalid', {
    ...pageOperation, meta: {...pageOperation.meta, manifestVersion: 'unrelated'},
  })]}
  await assert.rejects(exchange.submit('reader', envelope), {code: 'invalid'})
  assert.equal(pages, 2)
})

test('serves registered section reads over encrypted POST and disables direct section routes', async t => {
  const register = await createHealthInvoiceCustody(new CryptographyService({
    async getRandomBytes(length) {return randomBytes(length)},
    async digestString(value, algorithm) {return createHash(algorithm.replaceAll('-', '').toLowerCase()).update(value).digest('hex')},
    randomUUID,
  }))
  const clientId = 'client:sections'
  const {enrollment, transport} = await register({subject: 'sections-holder', clientId})
  let reader = actor
  let reply
  const sections = new SectionDocumentIndex({
    resolvePolicy: async () => [policy],
    repository: {async list() {return {entries: [document]}}, async get() {return document}},
    artifactsForTenant: () => ({async get() {return {bytes, fileName: 'Agreement.pdf', mediaType: document.mediaType}}}),
  })
  const authenticate = async credential => credential === 'sections-reader' ? reader : undefined
  const exchange = new EncryptedInvoiceCommunicationExchange({
    sections,
    jobs: {
      async admit() {return 'admitted'},
      async claim() {return {ciphertext: encrypted, token: 'lease'}},
      async complete(_scope, _id, _token, result) {reply = result; return true},
      async readReply() {return reply},
    },
    verification: {async executeCommunicationBatch() {assert.fail('Section read routed to invoices')}},
    async authenticate(credential) {
      const principal = await authenticate(credential)
      if (principal) return {...enrollment, actor: principal, clientId}
    },
  })
  const seal = (id, entries) => transport.seal({
    id, thid: batch.threadId,
    body: {data: entries.map(({communication}, i) => ({
      ...communication, type: 'Communication',
      relationships: {operationDocument: {data: {type: 'Attachment', id: 'operations-' + i}}},
    }))},
    attachments: entries.map(({operations}, i) => ({
      id: 'operations-' + i, media_type: 'application/vnd.api+json', data: {json: {data: operations}},
    })),
  })
  let encrypted = await seal(batch.messageId, batch.entries)
  const server = createServer(createAntifraudGatewayHttpHandler({
    resolveActor: authenticate, sectionIndex: sections, invoiceCommunications: exchange,
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise(resolve => server.close(resolve)))
  const origin = 'http://127.0.0.1:' + server.address().port
  const headers = {authorization: 'Bearer sections-reader', 'content-type': 'application/json'}
  for (const [method, suffix] of [
    ['GET', ''], ['GET', '/agreements'], ['GET', '/agreements/' + document.entryId + '/file'],
    ['POST', '/agreements/uploads'], ['POST', '/agreements/links'],
  ]) {
    const direct = await fetch(origin + '/v1/document-index/sections' + suffix, {method, headers})
    assert.equal(direct.status, 404)
    assert.equal(direct.headers.get('cache-control'), 'no-store')
    assert.deepEqual(await direct.json(), {error: 'Not found.'})
  }
  const post = path => fetch(origin + '/v1/didcomm/communications' + path, {
    method: 'POST', headers, body: JSON.stringify({request: encrypted}),
  })
  assert.equal((await post('')).status, 202)
  const result = await post('/_result')
  assert.equal(result.status, 200)
  assert.equal(result.headers.get('cache-control'), 'no-store')
  const envelope = await result.json()
  assert.deepEqual(Object.keys(envelope), ['response'])
  const opened = await transport.openVerifiedReply(envelope.response)
  assert.equal(opened.results[0].sections[0].id, policy.id)
  assert.deepEqual(opened.results[1].page.entries, [document])
  const originalRequest = {type: 'DocumentSection', id: policy.id, meta: {
    request: {method: 'GET', operation: 'read-document-section-original'}, offset: 0,
    entryId: document.entryId, artifactId: document.artifactId,
  }}
  encrypted = await seal('message:wrong-version', [entry('communication:original', {...originalRequest,
    meta: {...originalRequest.meta, artifactId: buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update('wrong').digest())},
  })])
  assert.equal((await post('')).status, 404)
  encrypted = await seal('message:original', [entry('communication:original', originalRequest)])
  assert.equal((await post('')).status, 202)
  const originalResult = await post('/_result')
  assert.equal(originalResult.status, 200)
  const originalReply = await transport.openVerifiedReply((await originalResult.json()).response)
  assert.deepEqual(originalReply.results, [{communicationId: 'communication:original',
    original: {section: policy.id, entryId: document.entryId, artifactId: document.artifactId,
      mediaType: document.mediaType, fileName: 'Agreement.pdf'}}])
  const [original] = readDidCommCommunicationBatch(originalReply)
  assert.equal(original.communication.id, 'communication:original')
  assert.deepEqual(Buffer.from(original.attachments[0].data.base64, 'base64url'), bytes)
  reader = {...actor, capabilities: []}
  const revoked = await post('/_result')
  assert.equal(revoked.status, 404)
  assert.equal('response' in await revoked.json(), false)
})
