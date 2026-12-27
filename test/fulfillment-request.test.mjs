// Flow contract: a supplier addresses acceptance using only an approved order reference. The buyer inbox contains no originals. Only the live selected assignment can find and sign the exact request after reload. Expiry and reassignment suppress the old request.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as gw from '../dist/index.js'

const seller = {tenantId: 'tenant:supplier', organizationReference: 'org:supplier', employeeReference: 'employee:dispatch',
  assignmentReference: 'assignment:supplier'}
const buyer = {tenantId: 'tenant:buyer', organizationReference: 'org:buyer', employeeReference: 'employee:receiver',
  assignmentReference: 'assignment:buyer'}
const actor = (person, capability) => ({...person, active: true, groupReferences: ['group:orders'], capabilities: [capability]})
const original = Buffer.from('%PDF-1.4\nSynthetic delivery\n%%EOF')
const contentId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(original).digest())
const subject = {supplierReference: seller.organizationReference, receiverReference: buyer.organizationReference,
  role: 'receipt', contentId, documentReference: 'RECEIPT-1'}
const now = 1798000000000
const order = {supplier: seller, participant: buyer, expiresAt: now + 600_000,
  subject, original: {artifactId: contentId, origin: 'uploaded'}, mediaType: 'application/pdf'}

test('routes an exact live order to the addressed recipient and keeps request metadata private', async t => {
  let governing = order
  let sellerActive = true
  let originalReads = 0
  let changedOriginal = false
  let approval
  const requests = new gw.FulfillmentRequestManager({
    repository: new gw.InMemoryFulfillmentRequestRepository(),
    now: () => now,
    async resolveOrder(issuer, ref) {
      assert.equal(issuer.assignmentReference, seller.assignmentReference)
      return ref === 'ORDER-1' ? governing : undefined
    },
    async readOriginal(scope, file) {
      assert.deepEqual(scope, {tenantId: seller.tenantId, organizationReference: seller.organizationReference})
      assert.equal(file.artifactId, contentId)
      originalReads++
      return changedOriginal ? Buffer.from('new file') : original
    },
  })
  const signer = new gw.FulfillmentSigningManager({
    resolveRequest: requests.resolveRequest.bind(requests), now: () => now,
    async readOriginal(scope) {
      assert.deepEqual(scope, {tenantId: seller.tenantId, organizationReference: seller.organizationReference})
      return original
    },
    resolveSignerKey: async () => ({kty: 'AKP', alg: 'ML-DSA-65', pub: 'ZW5yb2xsZWQ', kid: 'buyer:key'}),
    encode: subject => Buffer.from(JSON.stringify(subject)), verify: async () => {},
    repository: {async bind(scope, _subject, proof) {
      assert.deepEqual(scope, {tenantId: buyer.tenantId, organizationReference: buyer.organizationReference})
      approval = proof
      return true
    }, async get() {return approval}},
  })
  const server = createServer(gw.createAntifraudGatewayHttpHandler({
    fulfillmentRequests: requests, fulfillmentSigning: signer, resolveActor: async token => {
      if (token === 'seller') return actor(seller, sellerActive ? 'fulfillment:request' : 'agreement:sign')
      if (token === 'buyer') return actor(buyer, 'fulfillment:accept')
      if (token === 'other') return actor({...buyer, assignmentReference: 'assignment:other'}, 'fulfillment:accept')
    },
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const root = `http://127.0.0.1:${server.address().port}/v1/document-index/fulfillment`
  const send = (route, token, body) => fetch(root + route, {method: body ? 'POST' : 'GET',
    headers: {authorization: 'Bearer ' + token, 'content-type': 'application/json'}, ...(body && {body: JSON.stringify(body)})})
  const issue = (token = 'seller', body = {orderReference: 'ORDER-1'}) => send('/requests', token, body)
  assert.equal((await issue('buyer')).status, 403)
  assert.equal((await issue('seller', {orderReference: 'ORDER-1', receiverReference: 'org:chosen'})).status, 400)
  assert.equal((await issue('seller', {orderReference: 'ORDER-unknown'})).status, 404)
  assert.equal(originalReads, 0)
  changedOriginal = true
  assert.equal((await issue()).status, 404)
  changedOriginal = false
  const [first, retry] = await Promise.all([issue(), issue()])
  assert.equal(first.status, 201)
  assert.equal(retry.status, 201)
  const receipt = await first.json()
  assert.deepEqual(receipt, await retry.json())
  assert.equal(receipt.documentReference, subject.documentReference)
  assert.equal('participant' in receipt, false)
  const readsBeforeInbox = originalReads
  assert.deepEqual(await (await send('/requests', 'other')).json(), {entries: []})
  const inbox = await (await send('/requests', 'buyer')).json()
  assert.deepEqual(inbox, {entries: [receipt]})
  assert.equal(originalReads, readsBeforeInbox)
  const requestPath = '/' + receipt.requestId + '/signing-request'
  assert.equal((await send(requestPath, 'seller')).status, 403)
  assert.equal((await send(requestPath, 'other')).status, 404)
  const review = await send(requestPath, 'buyer')
  assert.equal(review.status, 200)
  assert.deepEqual(Buffer.from((await review.json()).original, 'base64'), original)
  assert.equal((await send('/' + receipt.requestId + '/proofs', 'buyer', {proof: 'header..receiverProof'})).status, 200)
  governing = {...order, participant: {...buyer, assignmentReference: 'assignment:other'}}
  assert.equal((await send(requestPath, 'buyer')).status, 404)
  assert.deepEqual(await (await send('/requests', 'buyer')).json(), {entries: []})
  assert.equal((await issue()).status, 201)
  assert.equal((await (await send('/requests', 'other')).json()).entries.length, 1)
  governing = {...order, expiresAt: now}
  assert.equal((await issue()).status, 404)
  sellerActive = false
  assert.equal((await issue()).status, 403)
})
