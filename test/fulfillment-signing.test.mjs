// Flow contract: an addressed receiver can review and submit acceptance before invoicing. A different tenant, assignment or product scope cannot retrieve the original. A stale request, changed provider copy or withdrawn signer cannot write. Exact retries are idempotent.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as gw from '../dist/index.js'

const participant = {tenantId: 'tenant:farm', organizationReference: 'org:farm', employeeReference: 'employee:receiver',
  assignmentReference: 'assignment:receiving'}
const actor = {...participant, active: true, groupReferences: ['group:receiving'], capabilities: ['fulfillment:accept']}
const bytes = Buffer.from('%PDF-1.4\nSynthetic delivery\n%%EOF')
const contentId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const subject = {contentId, role: 'receipt', documentReference: 'RECEIPT-129',
  receiverReference: actor.organizationReference, supplierReference: 'org:feed-supplier'}
const now = 1730000000000
const key = {kty: 'AKP', alg: 'ML-DSA-65', pub: 'bGFi', kid: 'receiver:key'}
const proof = 'header..receiverSignature'

test('reviews the exact acceptance and registers it only with the current actor, original and key', async t => {
  let mode = 'valid'
  let stored
  let reads = 0
  let writes = 0
  const manager = new gw.FulfillmentSigningManager({
    now: () => now,
    async resolveRequest(scope, id) {
      if (mode === 'request-withdrawn' || scope.tenantId !== participant.tenantId || id !== 'delivery-review-129') return
      return {participant, subject, original: {artifactId: contentId, origin: 'linked'},
        expiresAt: mode === 'expired' ? now : now + 25_000}
    },
    async readOriginal(scope, reference) {
      assert.equal(scope.organizationReference, participant.organizationReference)
      assert.deepEqual(reference, {artifactId: contentId, origin: 'linked'})
      reads++
      return mode === 'changed' ? Buffer.from('new source') : bytes
    },
    async resolveSignerKey() {return key},
    encode: input => Buffer.from(JSON.stringify(input)),
    async verify(input) {
      assert.deepEqual(input.original, new Uint8Array(bytes))
      assert.equal(input.trustedReceiver.key.kid, key.kid)
      if (input.proof !== proof && input.proof !== 'header..differentValid') throw new Error('Rejected proof')
      if (mode === 'withdraw-during-verification') mode = 'request-withdrawn'
    },
    repository: {
      async bind(scope, selection, incoming) {
        assert.deepEqual(scope, {tenantId: participant.tenantId, organizationReference: participant.organizationReference})
        assert.deepEqual(selection, subject)
        if (stored !== undefined) return stored === incoming
        stored = incoming
        writes++
        return true
      },
      async get() {return stored},
    },
  })
  const server = createServer(gw.createAntifraudGatewayHttpHandler({
    fulfillmentSigning: manager,
    resolveActor: async token => token === 'receiver' ? actor : token === 'other' ? {...actor, assignmentReference: 'assignment:outside'}
      : token === 'cross' ? {...actor, tenantId: 'tenant:outside'} : token === 'unscoped' ? {...actor, capabilities: ['agreement:sign']} : undefined,
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const send = (token, method = 'GET', data = {proof}) => fetch(
    `http://127.0.0.1:${server.address().port}/v1/document-index/fulfillment/delivery-review-129/${method === 'GET' ? 'signing-request' : 'proofs'}`,
    {method, headers: {authorization: 'Bearer ' + token, 'content-type': 'application/json'},
      ...(method === 'POST' && {body: JSON.stringify(data)})},
  )
  assert.equal((await send('other')).status, 404)
  assert.equal((await send('cross')).status, 404)
  assert.equal((await send('unscoped')).status, 403)
  assert.equal(reads, 0)
  const request = await send('receiver')
  assert.equal(request.status, 200)
  assert.equal(request.headers.get('cache-control'), 'no-store')
  const draft = await request.json()
  assert.deepEqual(Buffer.from(draft.original, 'base64'), bytes)
  assert.deepEqual(JSON.parse(Buffer.from(draft.payload, 'base64')), subject)
  assert.equal(draft.contentId, contentId)
  assert.equal(draft.keyId, key.kid)
  assert.equal((await send('receiver', 'POST', {proof, scope: participant})).status, 400)
  assert.equal((await send('receiver', 'POST', {proof: 'header..forged'})).status, 400)
  for (const state of ['expired', 'changed', 'withdraw-during-verification']) {
    mode = state
    assert.equal((await send('receiver', 'POST')).status, 404)
  }
  assert.equal(writes, 0)
  mode = 'valid'
  const registered = await send('receiver', 'POST')
  assert.equal(registered.status, 200)
  assert.deepEqual(await registered.json(), {status: 'registered', contentId, documentReference: 'RECEIPT-129'})
  assert.equal((await send('receiver', 'POST')).status, 200)
  assert.equal((await send('receiver', 'POST', {proof: 'header..differentValid'})).status, 409)
  assert.equal(writes, 1)
})
