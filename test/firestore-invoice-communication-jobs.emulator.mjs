// Flow contract:
// 1. Two independently configured clients admit the same encrypted request for one authenticated assignment.
// 2. One admission wins, an exact retry reuses the job and different bytes for the same ID conflict.
// 3. Only the owning tenant, organization, assignment and enrolled client can claim or recover the job.
// 4. After worker loss, another worker takes the expired lease. A stale worker cannot commit a reply.
// 5. Independent clients recover the exact committed encrypted reply. Duplicate processing and expired reads are denied.
// 6. An admitted upload above a Firestore document's size limit is recovered without changing the ciphertext; completion clears its encrypted parts.
// 7. Only a job admitted as an offline chunk can persist and recover a reply above the ordinary envelope limit.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {CryptographyService} from 'antifraud-data-utils-ts/cryptography'
import * as gateway from '../dist/index.js'

test('durably admits exact encrypted invoice work and fences reply commits across workers', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'gudi-invoice-communications'
  const firstDb = new Firestore({projectId})
  const secondDb = new Firestore({projectId})
  t.after(async () => { await Promise.all([firstDb.terminate(), secondDb.terminate()]) })
  const prefix = 'invoice_communication_' + randomUUID().replaceAll('-', '') + '_'
  const first = new gateway.FirestoreInvoiceCommunicationJobs(firstDb, prefix)
  const second = new gateway.FirestoreInvoiceCommunicationJobs(secondDb, prefix)
  const scope = {tenantId: 'tenant:buyer', organizationReference: 'org:buyer', employeeReference: 'actor:bookkeeper',
    assignmentReference: 'assignment:books', clientId: 'client:erp'}
  const now = Math.floor(Date.now() / 1000)
  const crypto = new CryptographyService({
    async getRandomBytes(length) {return randomBytes(length)},
    async digestString(value, algorithm) {return createHash(algorithm.replace('-', '').toLowerCase()).update(value).digest('hex')},
    randomUUID,
  })
  const sender = await crypto.generateKeyPairMlKem()
  const receiver = await crypto.generateKeyPairMlKem()
  const seal = content => crypto.encryptJweToCompact(content, {cty: 'JWS', enc: 'A256GCM'},
    {...sender.publicJWKey, dBytes: sender.secretKeyBytes}, receiver.publicJWKey)
  const request = {messageId: 'invoice-verification-1', ciphertext: await seal('synthetic invoice selection'), expiresAt: now + 90,
    enrollmentVersion: 'enrollment:1'}
  const resultDigest = createHash('sha256').update('synthetic invoice evidence').digest('hex')
  const reply = {ciphertext: await seal('synthetic invoice evidence'), resultDigest}

  assert.deepEqual((await Promise.all([first.admit(scope, request, now), second.admit(scope, request, now)])).sort(),
    ['accepted', 'duplicate'])
  assert.equal(await second.admit(scope, {...request, ciphertext: await seal('different work')}, now + 1), 'conflict')
  assert.equal(await second.admit(scope, {...request, expiresAt: now + 95}, now + 1), 'conflict')

  const wrongScopes = [{tenantId: 'tenant:other'}, {organizationReference: 'org:other'}, {employeeReference: 'actor:other'},
    {assignmentReference: 'assignment:other'}, {clientId: 'client:other'}].map(changes => ({...scope, ...changes}))
  for (const other of wrongScopes) assert.equal(await second.claim(other, request.messageId, now + 1, 5), undefined)
  const claims = await Promise.all([first.claim(scope, request.messageId, now + 1, 5), second.claim(scope, request.messageId, now + 1, 5)])
  assert.equal(claims.filter(Boolean).length, 1)
  const [original] = claims.filter(Boolean)
  assert.equal(original.ciphertext, request.ciphertext)
  assert.equal(await second.claim(scope, request.messageId, now + 5, 5), undefined)
  const recovered = new gateway.FirestoreInvoiceCommunicationJobs(secondDb, prefix)
  const lease = await recovered.claim(scope, request.messageId, now + 6, 5)
  assert.equal(lease.ciphertext, request.ciphertext)
  assert.notEqual(lease.token, original.token)
  assert.equal(await first.complete(scope, request.messageId, original.token, reply, now + 7), false)
  await assert.rejects(() => recovered.complete(scope, request.messageId, lease.token, {...reply, ciphertext: 'plaintext reply'}, now + 7), TypeError)
  const largeReply = {...reply, ciphertext: await seal('z'.repeat(400 * 1024))}
  assert.ok(largeReply.ciphertext.length > 128 * 1024 && largeReply.ciphertext.length < 768 * 1024)
  await assert.rejects(recovered.complete(scope, request.messageId, lease.token, largeReply, now + 7), /admitted limit/u)
  assert.equal(await recovered.complete(scope, request.messageId, lease.token, reply, now + 7), true)
  assert.equal(await recovered.complete(scope, request.messageId, lease.token, {...reply, ciphertext: await seal('replacement')}, now + 7), false)
  assert.equal(await first.admit(scope, request, now + 7), 'duplicate')
  assert.equal(await first.claim(scope, request.messageId, now + 7, 5), undefined)
  for (const other of wrongScopes) assert.equal(await second.readReply(other, request, now + 8), undefined)
  const restartedDb = new Firestore({projectId})
  t.after(() => restartedDb.terminate())
  const restarted = new gateway.FirestoreInvoiceCommunicationJobs(restartedDb, prefix)
  assert.deepEqual(await restarted.readReply(scope, request, now + 89), reply)
  assert.equal(await restarted.readReply(scope, {...request, enrollmentVersion: 'enrollment:2'}, now + 89), undefined)
  assert.equal(await recovered.readReply(scope, request, now + 90), undefined)
  assert.equal(await second.admit(scope, request, now + 90), 'expired')

  const collections = await firstDb.listCollections()
  const collection = collections.find(entry => entry.id.startsWith(prefix))
  assert.ok(collection)
  const {docs} = await collection.get()
  assert.equal(docs.length, 1)
  const persisted = JSON.stringify(docs[0].data())
  for (const privateValue of [request.messageId, scope.tenantId, scope.employeeReference, lease.token,
    request.ciphertext, 'synthetic invoice selection', 'synthetic invoice evidence']) assert.ok(!persisted.includes(privateValue))

  const offlineChunk = {...request, messageId: 'offline-chunk-1', offlineChunk: true}
  assert.equal(await first.admit(scope, offlineChunk, now + 1), 'accepted')
  const offlineLease = await second.claim(scope, offlineChunk.messageId, now + 2, 5)
  assert.equal(await first.complete(scope, offlineChunk.messageId, offlineLease.token, largeReply, now + 3), true)
  assert.deepEqual(await restarted.readReply(scope, offlineChunk, now + 4), largeReply)
  assert.equal(await restarted.readReply(scope, {...offlineChunk, offlineChunk: false}, now + 4), undefined)

  const upload = {...request, messageId: 'document-upload-1',
    ciphertext: await seal('x'.repeat(1050 * 1024)), sectionUpload: true}
  assert.ok(upload.ciphertext.length > 1024 * 1024, 'The encrypted fixture exceeds one Firestore document.')
  await assert.rejects(first.admit(scope, {...upload, sectionUpload: false}, now + 1), TypeError)
  assert.equal(await first.admit(scope, upload, now + 1), 'accepted')
  assert.equal(await second.admit(scope, upload, now + 1), 'duplicate')
  assert.equal(await second.claim({...scope, tenantId: 'tenant:foreign'}, upload.messageId, now + 2, 5), undefined)
  const fragments = (await collection.get()).docs.filter(doc => doc.data().part !== undefined)
  assert.ok(fragments.length > 1)
  for (const fragment of fragments) {
    const row = fragment.data()
    assert.ok(row.ciphertext.length <= 512 * 1024)
    assert.equal(row.deleteAfter.toMillis(), upload.expiresAt * 1000)
  }
  const fragment = fragments[0]
  const originalPart = fragment.data().ciphertext
  const firstCharacter = originalPart.startsWith('a') ? 'b' : 'a'
  await fragment.ref.update({ciphertext: firstCharacter + originalPart.slice(1)})
  assert.equal(await restarted.claim(scope, upload.messageId, now + 2, 5), undefined)
  await fragment.ref.update({ciphertext: originalPart})
  const uploadLease = await restarted.claim(scope, upload.messageId, now + 2, 5)
  assert.equal(uploadLease.ciphertext, upload.ciphertext)
  assert.equal(await first.complete(scope, upload.messageId, uploadLease.token, reply, now + 3), true)
  assert.deepEqual(await second.readReply(scope, upload, now + 3), reply)
  assert.equal((await collection.get()).docs.length, 3)
})
