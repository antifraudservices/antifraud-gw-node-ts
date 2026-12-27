// Flow contract: the protected education collection records exact credential versions for one holder, survives a new Firestore client, and keeps same-organization subjects isolated. An exact retry is idempotent and a conflicting listing cannot replace the original.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as gateway from '../dist/index.js'

const version = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())

test('reopens the exact holder collection with only protected Firestore entries', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'gudi-disclosures-emulator'
  const prefix = 'antifraud_education_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const clients = new Set()
  t.after(() => Promise.all([...clients].map(client => client.terminate())))
  const open = () => {
    const db = new Firestore({projectId})
    clients.add(db)
    return {db, index: gateway.createFirestoreEducationBookletIndex(db, prefix, keys)}
  }
  const first = open()
  const second = open()
  const holder = {tenantId: 'tenant:one', organizationReference: 'org:individual', subjectReference: 'subject:holder'}
  const other = {...holder, subjectReference: 'subject:other'}
  const otherTenant = {...holder, tenantId: 'tenant:other'}
  const items = Array.from({length: 27}, (_, i) => ({
    credentialVersion: version('training reference ' + i),
    qualificationReference: 'urn:example:qualification:' + i,
    label: 'Private training title ' + i,
    type: 'training',
  }))
  const selected = items[0]
  assert.deepEqual(await Promise.all([first.index.record(holder, selected), second.index.record(holder, selected)]), [selected, selected])
  await assert.rejects(second.index.record(holder, {...selected, qualificationReference: 'urn:example:wrong'}))
  await assert.rejects(second.index.record(holder, {...selected, credentialVersion: 'invalid'}))
  await Promise.all(items.slice(1).map(item => first.index.record(holder, item)))
  await second.index.record(other, selected)
  await Promise.all([first.db.terminate(), second.db.terminate()])
  clients.clear()

  const restarted = open()
  const page1 = await restarted.index.list(holder)
  assert.equal(page1.entries.length, 25)
  assert.match(page1.nextCursor, /^[0-9a-f]{64}$/u)
  const page2 = await restarted.index.list(holder, page1.nextCursor)
  assert.equal(page2.entries.length, 2)
  assert.equal(page2.nextCursor, undefined)
  assert.deepEqual([...page1.entries, ...page2.entries].map(item => item.credentialVersion).toSorted(),
    items.map(item => item.credentialVersion).toSorted())
  assert.deepEqual(await restarted.index.get(holder, selected.credentialVersion), selected)
  assert.deepEqual(await restarted.index.list(other), {entries: [selected]})
  assert.deepEqual(await restarted.index.list(otherTenant), {entries: []})
  assert.equal(await restarted.index.get(other, items[1].credentialVersion), undefined)
  const rows = await restarted.db.collection(prefix + 'education_booklet_index').get()
  assert.equal(rows.size, 28)
  for (const row of rows.docs) {
    assert.deepEqual(Object.keys(row.data()).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
    for (const privateValue of [...Object.values(holder), selected.label, selected.credentialVersion, selected.qualificationReference]) {
      assert.equal(JSON.stringify(row.data()).includes(privateValue), false)
    }
  }
})
