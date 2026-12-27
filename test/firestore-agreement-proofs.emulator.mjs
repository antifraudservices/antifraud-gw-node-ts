// Flow contract: a version's protected approval record uses an atomic append at the expected position. Competing approvals cannot overwrite a committed proof, and a fresh Firestore client can recover only the intended version's data.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as gateway from '../dist/index.js'

const cid = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())

test('recovers the encrypted agreement approvals after a conflicting concurrent write and a restart', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const config = {projectId: 'gudi-disclosures-emulator'}
  const prefix = 'antifraud_test_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const clients = [new Firestore(config), new Firestore(config)]
  t.after(() => Promise.all(clients.map(client => client.terminate())))
  const [first, second] = clients.map(client => gateway.createFirestoreAgreementProofRepository(client, prefix, keys))
  const version = cid('approved agreement')
  const otherVersion = cid('different agreement')
  const record = name => ({
    participant: {tenantId: 'tenant:' + name, organizationReference: 'org:' + name,
      employeeReference: 'employee:' + name, assignmentReference: 'assignment:' + name},
    keyThumbprint: randomBytes(32).toString('base64url'), proof: 'protected-proof-' + name, recordedAt: Date.now(),
  })
  const choices = [record('supplier'), record('parallel')]
  const attempts = await Promise.all([first.append(version, 0, choices[0]), second.append(version, 0, choices[1])])
  assert.deepEqual(attempts.toSorted(), [false, true])
  const chosen = choices[attempts.indexOf(true)]
  const last = record('farm')
  assert.equal(await second.append(version, 1, last), true)
  await Promise.all(clients.splice(0).map(client => client.terminate()))
  const reopened = new Firestore(config)
  clients.push(reopened)
  const durable = gateway.createFirestoreAgreementProofRepository(reopened, prefix, keys)
  assert.deepEqual(await durable.read(version), [chosen, last])
  assert.deepEqual(await durable.read(otherVersion), [])
  await durable.append(otherVersion, 0, record('other'))
  const rows = await reopened.collection(prefix + 'agreement_proofs').get()
  assert.equal(rows.size, 2)
  for (const row of rows.docs) {
    assert.deepEqual(Object.keys(row.data()).sort(), ['ciphertext', 'iv', 'tag'])
    assert.equal(JSON.stringify(row.data()).includes(chosen.proof), false)
    assert.equal(row.id.includes(version), false)
  }
  await rows.docs[1].ref.set(rows.docs[0].data())
  assert.equal((await Promise.allSettled([durable.read(version), durable.read(otherVersion)]))
    .filter(outcome => outcome.status === 'rejected').length, 1)
})
