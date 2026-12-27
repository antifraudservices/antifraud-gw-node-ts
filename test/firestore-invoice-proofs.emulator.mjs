// Flow contract: a trusted source binds one invoice proof to both exact representations in one commit. Concurrent retry is idempotent, a competing registration creates no partial aliases, and a different tenant or organization cannot recover the proof. A new Firestore client recovers the original binding and rejects copied ciphertext.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as gateway from '../dist/index.js'

const cid = text => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(text).digest())

test('commits and recovers an immutable encrypted invoice proof for both representations', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const prefix = `antifraud_test_${randomUUID().replaceAll('-', '')}_`
  const projectId = 'gudi-disclosures-emulator'
  const scope = {tenantId: 'tenant:invoice-proof', organizationReference: 'org:invoice-buyer'}
  const clients = new Set()
  t.after(() => Promise.all([...clients].map(client => client.terminate())))
  function open() {
    const db = new Firestore({projectId})
    clients.add(db)
    return {db, proofs: gateway.createFirestoreInvoiceProofRepository(db, prefix, keys)}
  }
  const first = open()
  const concurrent = open()
  const representations = [cid('invoice PDF'), cid('invoice XML')]
  const replacement = cid('other XML')
  const evidence = {
    issuerReference: 'org:invoice-supplier', manifestBytes: new Uint8Array(Buffer.from('synthetic invoice manifest')),
    proof: 'synthetic.detached.proof',
    originals: [
      {artifactId: representations[0], origin: 'uploaded'},
      {artifactId: representations[1], origin: 'linked'},
      {artifactId: cid('delivery receipt'), origin: 'uploaded'},
    ],
  }
  assert.deepEqual(await Promise.all([
    first.proofs.bind(scope, representations, evidence),
    concurrent.proofs.bind(scope, [...representations].reverse(), {...evidence, originals: [...evidence.originals].reverse()}),
  ]), [true, true])
  assert.equal(await concurrent.proofs.bind(scope, [representations[0], replacement], {
    ...evidence, proof: 'different.proof',
    originals: evidence.originals.map(original => original.artifactId === representations[1]
      ? {...original, artifactId: replacement} : original),
  }), false)
  await assert.rejects(first.proofs.bind(scope, [representations[0], replacement], evidence), /representation/u)
  await Promise.all([...clients].map(client => client.terminate()))
  clients.clear()

  const resumed = open()
  for (const id of representations) {
    const recovered = await resumed.proofs.get(scope, id)
    assert.deepEqual({...recovered, originals: recovered.originals.toSorted((a, b) => a.artifactId.localeCompare(b.artifactId))},
      {...evidence, originals: evidence.originals.toSorted((a, b) => a.artifactId.localeCompare(b.artifactId))})
    assert.equal(await resumed.proofs.get({...scope, tenantId: 'tenant:other'}, id), undefined)
    assert.equal(await resumed.proofs.get({...scope, organizationReference: 'org:other'}, id), undefined)
  }
  assert.equal(await resumed.proofs.get(scope, replacement), undefined)
  assert.equal(await resumed.proofs.get(scope, evidence.originals[2].artifactId), undefined)
  const rows = await resumed.db.collection(prefix + 'invoice_proofs').get()
  assert.equal(rows.size, 2)
  for (const row of rows.docs) {
    assert.deepEqual(Object.keys(row.data()).sort(), ['ciphertext', 'iv', 'tag'])
    for (const value of [scope.tenantId, scope.organizationReference, evidence.issuerReference, ...representations, evidence.proof]) {
      assert.equal((row.id + JSON.stringify(row.data())).includes(value), false)
    }
  }
  const [one, two] = rows.docs
  await two.ref.set(one.data())
  const copies = await Promise.allSettled(representations.map(id => resumed.proofs.get(scope, id)))
  assert.equal(copies.filter(result => result.status === 'rejected').length, 1)
})
