// Flow contract: re-open the addressed order request with a separate Firestore client. Only the exact tenant, organization, person and assignment locate it, and no invoice or recipient identifier remains in plaintext.
import assert from 'node:assert/strict'
import {randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {createFirestoreFulfillmentRequestRepository} from '../dist/index.js'

test('persists an idempotent addressed request without plaintext identifiers', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'gudi-disclosures-emulator'
  const first = new Firestore({projectId})
  const second = new Firestore({projectId})
  t.after(() => Promise.all([first.terminate(), second.terminate()]))
  const prefix = 'gudi_request_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const participant = {tenantId: 'tenant:receiver', organizationReference: 'org:receiver', employeeReference: 'employee:stock',
    assignmentReference: 'assignment:receipt'}
  const supplier = {tenantId: 'tenant:issuer', organizationReference: 'org:issuer', employeeReference: 'employee:outbound',
    assignmentReference: 'assignment:dispatch'}
  const entry = {requestId: 'request:' + 'a'.repeat(64), orderReference: 'ORDER-129', participant, supplier}
  const a = createFirestoreFulfillmentRequestRepository(first, prefix, keys)
  const b = createFirestoreFulfillmentRequestRepository(second, prefix, keys)
  assert.deepEqual(await Promise.all([a.record(participant, entry), b.record(participant, entry)]), [entry, entry])
  assert.deepEqual(await b.get(participant, entry.requestId), entry)
  assert.deepEqual(await b.list(participant), {entries: [entry]})
  for (const field of Object.keys(participant)) {
    const outsider = {...participant, [field]: 'other:' + field}
    assert.equal(await b.get(outsider, entry.requestId), undefined)
    assert.deepEqual(await b.list(outsider), {entries: []})
  }
  const rows = await second.collection(prefix + 'fulfillment_requests').get()
  assert.equal(rows.size, 1)
  assert.deepEqual(Object.keys(rows.docs[0].data()).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
  for (const value of [...Object.values(participant), ...Object.values(supplier), entry.requestId, entry.orderReference]) {
    assert.equal(JSON.stringify(rows.docs[0].data()).includes(value), false)
  }
})
