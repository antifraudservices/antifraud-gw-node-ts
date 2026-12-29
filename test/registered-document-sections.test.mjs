// Flow contract: an enrolled reader submits ordered section catalog and page operations.
// The exchange repeats the existing section authorization before releasing its saved reply.
// A changed policy, foreign tenant or missing section scope cannot recover the earlier result.
// Registered deployments reject every direct section route before handling its operation.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import {CryptographyService} from 'antifraud-data-utils-ts/cryptography'
import {EncryptedInvoiceCommunicationExchange} from '../dist/encrypted-invoice-communication-exchange.js'
import {createAntifraudGatewayHttpHandler} from '../dist/index.js'
import {SectionDocumentIndex} from '../dist/section-document-index.js'
import {createHealthInvoiceCustody} from './helpers/registered-health-invoice-custody.mjs'

const actor = {
  tenantId: 'tenant:buyer', organizationReference: 'org:buyer', employeeReference: 'worker:buyer',
  assignmentReference: 'assignment:buyer', active: true, groupReferences: ['group:documents'],
  capabilities: ['document-section:read'],
}
const classification = {id: 'https://schema.org/DigitalDocument', mediaTypes: ['application/pdf']}
const policy = {id: 'agreements', classifications: [classification], read: true, write: false}
const document = {entryId: '1'.repeat(64), classification: classification.id, documentReference: 'urn:document:one',
  artifactId: 'artifact:one', mediaType: 'application/pdf', origin: 'uploaded', indexedAt: '2026-12-29T00:00:00Z'}
const catalogOperation = {type: 'DocumentSection', id: 'catalog',
  meta: {request: {method: 'GET', operation: 'read-document-section-catalog'}}}
const pageOperation = {type: 'DocumentSection', id: policy.id,
  meta: {request: {method: 'GET', operation: 'list-document-section'}}}
const entry = (id, operation) => ({communication: {id}, attachments: [], operations: [operation]})
const batch = {messageId: 'message:sections', threadId: 'thread:sections', expiresAt: 1800000060,
  entries: [entry('communication:catalog', catalogOperation), entry('communication:page', pageOperation)]}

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
    repository: {async list() {return {entries: [document]}}},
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
  const encrypted = await transport.seal({
    id: batch.messageId, thid: batch.threadId,
    body: {data: batch.entries.map(({communication}, i) => ({
      ...communication, type: 'Communication',
      relationships: {operationDocument: {data: {type: 'Attachment', id: 'operations-' + i}}},
    }))},
    attachments: batch.entries.map(({operations}, i) => ({
      id: 'operations-' + i, media_type: 'application/vnd.api+json', data: {json: {data: operations}},
    })),
  })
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
  reader = {...actor, capabilities: []}
  const revoked = await post('/_result')
  assert.equal(revoked.status, 404)
  assert.equal('response' in await revoked.json(), false)
})
