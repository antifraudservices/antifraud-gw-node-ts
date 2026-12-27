// Flow contract: an invitation is durable for the addressed tenant, organization, employee and assignment only. Duplicate publication creates one index entry. Pagination uses the protected scope and survives reopening the Firestore client.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as gateway from '../dist/index.js'

test('persists invitations without cross-address reads or pagination duplicates', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const project = {projectId: 'gudi-disclosures-emulator'}
  const clients = new Set()
  t.after(() => Promise.all([...clients].map(db => db.terminate())))
  const prefix = 'antifraud_test_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const addressed = {tenantId: 'tenant:north', organizationReference: 'org:supplier',
    employeeReference: 'employee:sales', assignmentReference: 'assignment:sales'}
  const other = {...addressed, organizationReference: 'org:farm'}
  const versions = Array.from({length: 26}, (_, i) =>
    buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update('agreement-version-' + i).digest()))
  const writer = new Firestore(project)
  clients.add(writer)
  const invitations = gateway.createFirestoreAgreementInvitationRepository(writer, prefix, keys)
  await Promise.all(versions.map(version => invitations.address(version, [addressed, other])))
  await Promise.all([invitations.address(versions[0], [addressed, other]), invitations.address(versions[0], [other, addressed])])
  await writer.terminate()
  clients.delete(writer)
  const reopened = new Firestore(project)
  clients.add(reopened)
  const inbox = gateway.createFirestoreAgreementInvitationRepository(reopened, prefix, keys)
  const first = await inbox.list(addressed)
  assert.equal(first.versions.length, 25)
  assert.match(first.nextCursor, /^[0-9a-f]{64}$/u)
  const second = await inbox.list(addressed, first.nextCursor)
  assert.equal(second.nextCursor, undefined)
  assert.deepEqual([...first.versions, ...second.versions].sort(), versions.sort())
  for (const diff of [{tenantId: 'tenant:south'}, {organizationReference: 'org:neighbour'},
    {employeeReference: 'employee:other'}, {assignmentReference: 'assignment:expired'}]) {
    assert.deepEqual(await inbox.list({...addressed, ...diff}), {versions: []})
  }
  const snapshot = await reopened.collection(prefix + 'agreement_invitations').get()
  assert.equal(snapshot.size, 52)
  for (const row of snapshot.docs) {
    assert.deepEqual(Object.keys(row.data()).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
    for (const privateId of [...Object.values(addressed), ...versions]) assert.equal(JSON.stringify(row.data()).includes(privateId), false)
  }
})
