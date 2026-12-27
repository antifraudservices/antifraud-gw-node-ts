// Flow contract: authenticated uploads reserve against persistent per-actor file and byte limits. Concurrent new uploads cannot exceed either limit. Retries of the same original reuse one reservation. Another tenant or employee uses a different quota. Storage errors do not reopen capacity that may still be occupied.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as gateway from '../dist/index.js'

const actor = {tenantId: 'tenant:quota', organizationReference: 'org:quota', employeeReference: 'employee:quota'}
const artifact = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
const one = {placement: 'organization', artifactId: artifact('one'), byteCount: 8}
const two = {placement: 'section', artifactId: artifact('two'), byteCount: 6}
const three = {placement: 'organization', artifactId: artifact('three'), byteCount: 1}

test('counts bytes and files transactionally across checked uploads and reconnects', {timeout: 20000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const prefix = 'antifraud_document_quota_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  let limits = {files: 2, bytes: 12}
  const clients = []
  t.after(() => Promise.all(clients.map(client => client.terminate())))
  const open = () => {
    const db = new Firestore({projectId: 'gudi-disclosures-emulator'})
    clients.push(db)
    const reserve = gateway.createFirestoreDocumentUploadQuota(db, prefix, keys, async scope => {
      assert.ok(scope.employeeReference)
      return limits
    })
    return {db, reserve}
  }
  const writer = open()
  const otherWriter = open()
  const completed = await Promise.allSettled([
    writer.reserve(actor, one), otherWriter.reserve(actor, two),
  ])
  assert.equal(completed.filter(item => item.status === 'fulfilled').length, 1)
  assert.equal(completed.find(item => item.status === 'rejected').reason.code, 'limit')
  const accepted = completed[0].status === 'fulfilled' ? one : two
  const resumed = open()
  await Promise.all([resumed.reserve(actor, accepted), otherWriter.reserve(actor, accepted)])
  await assert.rejects(resumed.reserve(actor, {...accepted, byteCount: accepted.byteCount - 1}), {code: 'invalid'})
  await resumed.reserve(actor, three)
  await assert.rejects(resumed.reserve(actor, {...three, artifactId: artifact('next')}), {code: 'limit'})
  await resumed.reserve(actor, accepted)
  await resumed.reserve({...actor, employeeReference: 'employee:other'}, one)
  await resumed.reserve({...actor, tenantId: 'tenant:other'}, one)
  await assert.rejects(resumed.reserve(actor, {...one, placement: 'foreign'}), {code: 'invalid'})
  limits = undefined
  await assert.rejects(resumed.reserve(actor, accepted), {code: 'unavailable'})
  const snapshot = await resumed.db.collection(prefix + 'document_upload_quota').get()
  assert.ok(snapshot.size > 0)
  for (const doc of snapshot.docs) {
    assert.deepEqual(Object.keys(doc.data()).sort(), ['ciphertext', 'iv', 'tag'])
    for (const value of [...Object.values(actor), one.artifactId]) assert.equal(JSON.stringify(doc.data()).includes(value), false)
  }
})
