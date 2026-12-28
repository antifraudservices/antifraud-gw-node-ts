// Flow contract:
// 1. A trusted controller authorizes one exact publisher, assignment and approved agreement version.
// 2. Reopen the protected repository and recheck the owner and current controller approval.
// 3. Withdraw during the authority lookup and reject in-flight reads and stale reauthorizations.
// 4. A new approved decision can restore access using the current revision. Identifiers stay encrypted.
// 5. Withdraw after the outside authorization lookup and before the invitation transaction. All recipient inboxes stay empty.
// 6. Approve a new decision and prove that the same transaction addresses all recipients idempotently.
import assert from 'node:assert/strict'
import {createHash, randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as gateway from '../dist/index.js'

const version = contentVersion('first')
const otherVersion = contentVersion('second')
const actor = {tenantId: 'tenant:contract-buyer', organizationReference: 'org:contract-buyer',
  employeeReference: 'employee:contract-controller', assignmentReference: 'assignment:contract-controller'}
const initial = {publisher: actor, manifestVersion: version, expectedRevision: null,
  decisionReference: 'decision:agreement-publication', approved: true}
function contentVersion(value) {
  return buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
}

test('keeps publication approvals durable, owner-scoped and revocable', {timeout: 30000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const prefix = 'antifraud_agreement_publish_test_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const clients = []
  let current = true
  let gate
  const authority = {
    async resolveAgreement(id) {
      if (id === version) return {original: {tenantId: actor.tenantId, organizationReference: actor.organizationReference}}
    },
    async authorizeChange(command) {
      return command.decisionReference !== 'decision:unapproved'
    },
    async isApprovalCurrent(command) {
      assert.equal(command.approved, true)
      assert.deepEqual(command.publisher, actor)
      assert.equal(command.manifestVersion, version)
      if (gate) {
        gate.entered.resolve()
        await gate.resume.promise
      }
      return current
    },
  }
  const open = () => {
    const db = new Firestore({projectId: 'gudi-disclosures-emulator'})
    clients.push(db)
    return gateway.createFirestoreAgreementPublicationAuthorizations(db, prefix, keys, authority)
  }
  const collection = () => clients[0].collection(prefix + 'agreement_publication_authorizations')
  t.after(async () => {
    try {
      if (clients.length) await clients[0].recursiveDelete(collection())
    } finally {
      await Promise.all(clients.map(db => db.terminate()))
    }
  })

  const writer = open()
  assert.equal(await writer.change({...initial, decisionReference: 'decision:unapproved'}), undefined)
  assert.equal(await writer.change({...initial, publisher: {...actor, tenantId: 'tenant:other'}}), undefined)
  const competitor = {...initial, decisionReference: 'decision:competing'}
  const outcomes = await Promise.all([writer.change(initial), open().change(competitor)])
  assert.equal(outcomes.filter(Boolean).length, 1)
  const approved = outcomes.find(Boolean)
  assert.equal(await writer.change(outcomes[0] ? initial : competitor), approved)

  const reopened = open()
  assert.equal(await reopened.authorizeInvitationPublication(actor, version), true)
  assert.equal(await reopened.authorizeInvitationPublication(actor, otherVersion), false)
  for (const wrong of [{tenantId: 'tenant:other'}, {organizationReference: 'org:other'},
    {employeeReference: 'employee:other'}, {assignmentReference: 'assignment:other'}]) {
    assert.equal(await reopened.authorizeInvitationPublication({...actor, ...wrong}, version), false)
  }
  current = false
  assert.equal(await reopened.authorizeInvitationPublication(actor, version), false)
  current = true

  gate = {entered: Promise.withResolvers(), resume: Promise.withResolvers()}
  const pending = reopened.authorizeInvitationPublication(actor, version)
  await gate.entered.promise
  const withdrawal = {...initial, approved: false, expectedRevision: approved, decisionReference: 'decision:withdrawn'}
  const revoked = await writer.change(withdrawal)
  gate.resume.resolve()
  gate = undefined
  assert.ok(revoked && revoked !== approved)
  assert.equal(await pending, false)
  assert.equal(await open().authorizeInvitationPublication(actor, version), false)
  assert.equal(await open().readRevision(actor, version), revoked)
  assert.equal(await writer.change(withdrawal), revoked)
  assert.equal(await writer.change(initial), undefined)
  assert.equal(await writer.change({...initial, expectedRevision: approved}), undefined)
  const restored = await writer.change({...initial, expectedRevision: revoked, decisionReference: 'decision:restore'})
  assert.ok(restored && restored !== revoked)
  assert.equal(await reopened.authorizeInvitationPublication(actor, version), true)

  const rows = await collection().get()
  assert.equal(rows.size, 1)
  const document = rows.docs[0]
  assert.deepEqual(Object.keys(document.data()).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
  const raw = JSON.stringify({id: document.id, data: document.data()})
  for (const value of [...Object.values(actor), version, restored, 'decision:restore']) assert.ok(!raw.includes(value))

  const recipient = {tenantId: 'tenant:other', organizationReference: 'org:other',
    employeeReference: 'employee:other', assignmentReference: 'assignment:other'}
  const roster = [actor, recipient]
  let beforeCommit
  const isolated = clients[0]
  const publisher = gateway.createFirestoreAgreementPublicationAuthorizations({
    collection: isolated.collection.bind(isolated),
    async runTransaction(callback) {
      await beforeCommit?.()
      return isolated.runTransaction(callback)
    },
  }, prefix, keys, authority)
  t.after(() => {
    const cleanup = new Firestore({projectId: 'gudi-disclosures-emulator'})
    return cleanup.recursiveDelete(cleanup.collection(prefix + 'agreement_invitations'))
      .finally(() => cleanup.terminate())
  })
  await assert.rejects(publisher.commitInvitationPublication(actor, version, roster, async () => {
    throw new Error('Publisher assignment withdrawn.')
  }), /Publisher assignment withdrawn/u)
  for (const participant of roster) assert.deepEqual((await publisher.invitations.list(participant)).versions, [])

  let withdrawnAtCommit
  beforeCommit = async () => {
    beforeCommit = undefined
    withdrawnAtCommit = await writer.change({...withdrawal, decisionReference: 'decision:during-commit', expectedRevision: restored})
  }
  assert.equal(await publisher.commitInvitationPublication(actor, version, roster), false)
  assert.ok(withdrawnAtCommit)
  for (const participant of roster) assert.deepEqual((await publisher.invitations.list(participant)).versions, [])
  assert.ok(await writer.change({...initial, expectedRevision: withdrawnAtCommit, decisionReference: 'decision:republish'}))
  assert.equal(await publisher.commitInvitationPublication(actor, version, roster), true)
  assert.equal(await publisher.commitInvitationPublication(actor, version, roster), true)
  for (const participant of roster) assert.deepEqual((await publisher.invitations.list(participant)).versions, [version])
})
