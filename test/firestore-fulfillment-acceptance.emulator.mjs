// Flow contract: recipient acceptance remains an immutable encrypted record keyed by the exact transaction subject. A separately authenticated organization and a different receiver or original cannot reuse it.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as gateway from '../dist/index.js'

test('reopens and isolates an exact acceptance proof without plaintext document metadata', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'gudi-disclosures-emulator'
  const first = new Firestore({projectId})
  const second = new Firestore({projectId})
  t.after(() => Promise.all([first.terminate(), second.terminate()]))
  const prefix = 'gudi_fulfillment_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const scope = {tenantId: 'tenant:buyer', organizationReference: 'org:buyer'}
  const cid = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
  const selection = {role: 'receipt', receiverReference: scope.organizationReference, supplierReference: 'org:seller',
    documentReference: 'RECEIPT-EXACT-101', contentId: cid('original delivery receipt')}
  const proof = 'syntheticHeader..syntheticProof'
  const repo1 = gateway.createFirestoreFulfillmentAcceptanceRepository(first, prefix, keys)
  const repo2 = gateway.createFirestoreFulfillmentAcceptanceRepository(second, prefix, keys)
  assert.deepEqual(await Promise.all([repo1.bind(scope, selection, proof), repo2.bind(scope, selection, proof)]), [true, true])
  assert.equal(await repo2.bind(scope, selection, 'syntheticHeader..differentProof'), false)
  assert.equal(await repo2.get(scope, selection), proof)
  for (const altered of [{receiverReference: 'org:other'}, {supplierReference: 'org:other'}, {role: 'service-acceptance'},
    {documentReference: 'RECEIPT-OTHER'}, {contentId: cid('other receipt')}]) {
    assert.equal(await repo2.get(scope, {...selection, ...altered}), undefined)
  }
  assert.equal(await repo2.get({...scope, tenantId: 'tenant:other'}, selection), undefined)
  const rows = await second.collection(prefix + 'fulfillment_acceptances').get()
  assert.equal(rows.size, 1)
  assert.deepEqual(Object.keys(rows.docs[0].data()).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
  for (const privateValue of [...Object.values(selection), ...Object.values(scope), proof]) {
    assert.equal(JSON.stringify(rows.docs[0].data()).includes(privateValue), false)
  }
})
