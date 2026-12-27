// Flow contract: linked document bindings survive independent Firestore clients. Concurrent competing connections cannot replace a binding; encrypted records and blind identifiers conceal provider and document references.
import assert from 'node:assert/strict'
import {randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {createFirestoreLinkedDocumentRepository} from '../dist/index.js'

test('keeps the first encrypted linked binding across restarts and isolates tenants', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'gudi-disclosures-emulator'
  const prefix = `antifraud_test_${randomUUID().replaceAll('-', '')}_`
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const [first, second] = [new Firestore({projectId}), new Firestore({projectId})]
  const openClients = new Set([first, second])
  t.after(() => Promise.all([...openClients].map(client => client.terminate())))
  const scope = {tenantId: 'tenant:linked-farm', organizationReference: 'org:linked-farm'}
  const otherScope = {...scope, tenantId: 'tenant:separate'}
  const binding = {
    artifactId: 'z-example-content-id',
    providerReference: 'provider:organization-cloud',
    documentReference: 'file:unique-invoice',
    mediaType: 'application/pdf',
    fileName: 'internal-invoice.pdf',
  }
  const other = {...binding, documentReference: 'file:other-invoice'}
  const repositories = [first, second].map(db => createFirestoreLinkedDocumentRepository(db, prefix, keys))
  const outcomes = await Promise.all([repositories[0].bind(scope, binding), repositories[1].bind(scope, other)])
  assert.deepEqual(outcomes.toSorted(), [false, true])
  const winner = outcomes[0] ? binding : other
  await Promise.all([first.terminate(), second.terminate()])
  openClients.clear()

  const restarted = new Firestore({projectId})
  openClients.add(restarted)
  const resumed = createFirestoreLinkedDocumentRepository(restarted, prefix, keys)
  assert.deepEqual(await resumed.get(scope, binding.artifactId), winner)
  assert.equal(await resumed.bind(scope, winner), true)
  assert.equal(await resumed.get(otherScope, binding.artifactId), undefined)
  const rows = await restarted.collection(prefix + 'linked_document_bindings').get()
  assert.equal(rows.size, 1)
  const row = rows.docs[0]
  assert.match(row.id, /^[a-f0-9]{64}$/u)
  assert.deepEqual(Object.keys(row.data()).sort(), ['ciphertext', 'iv', 'tag'])
  for (const reference of [...Object.values(scope), ...Object.values(winner)]) {
    assert.equal(JSON.stringify(row.data()).includes(reference), false)
  }
})
