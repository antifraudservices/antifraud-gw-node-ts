// Flow contract: 1) create and confirm employer evidence; 2) submit simultaneous issuer revocations from two Firestore clients; 3) read the winning revocation through a rebuilt adapter and reject reconfirmation. Persistence invariants: the clients share a governed Demo namespace and atomically commit only one terminal decision. Issuer authorization is proved separately at the Gateway HTTP boundary.
import assert from 'node:assert/strict'
import {randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import {
  FirestoreGatewayDocumentBackend, GatewayDocumentQualificationLedger, NamespacedGatewayDocumentStore,
} from '../dist/index.js'

test('commits one terminal revocation across independent Firestore clients', async () => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'demo-antifraud-qualification'
  const firstDb = new Firestore({projectId})
  const secondDb = new Firestore({projectId})
  const ledger = db => new GatewayDocumentQualificationLedger(
    new NamespacedGatewayDocumentStore(new FirestoreGatewayDocumentBackend(db), 'antifraud_demo_'),
  )
  const first = ledger(firstDb)
  const second = ledger(secondDb)
  const channel = 'qualification-education-na'
  const evidenceId = 'evidence:' + randomUUID()
  const anchor = {
    evidenceId, subjectReference: 'person:synthetic', employerOrganizationReference: 'org:employer',
    issuerOrganizationReference: 'org:issuer', qualificationReference: 'qualification:synthetic',
    documentCid: 'zOpaque', employerProofReference: 'proof:employer',
    status: 'pending-issuer-confirmation',
    recordedAt: '2026-10-18T00:00:00.000Z', updatedAt: '2026-10-18T00:00:00.000Z',
  }
  const confirmation = {
    status: 'confirmed', issuerProofReference: 'proof:confirmation', updatedAt: '2026-10-19T00:00:00.000Z',
  }
  const revocation = {
    status: 'revoked', issuerProofReference: 'proof:revocation', updatedAt: '2026-10-20T00:00:00.000Z',
  }
  try {
    await first.create(channel, anchor)
    await second.update(channel, evidenceId, confirmation)
    const attempts = await Promise.allSettled([
      first.update(channel, evidenceId, revocation), second.update(channel, evidenceId, revocation),
    ])
    const rejected = attempts.filter(result => result.status === 'rejected')
    assert.equal(rejected.length, 1)
    assert.match(rejected[0].reason.message, /transition revoked -> revoked/u)
    const reopened = ledger(secondDb)
    await assert.rejects(reopened.update(channel, evidenceId, confirmation), /transition revoked -> confirmed/u)
    assert.deepEqual(await reopened.read(channel, evidenceId), {...anchor, ...revocation})
  } finally {
    await Promise.all([firstDb.terminate(), secondDb.terminate()])
  }
})
