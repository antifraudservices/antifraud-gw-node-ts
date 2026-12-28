// Flow contract: 1. A controller binds a verified recipient address to its filing account and delivery operations.
// 2. A separate Gateway client resolves the exact active account. It denies an unknown address, a changed assignment and a different tenant.
// 3. A withdrawal during an authority read stops the pending resolution. Reopen and deny the withdrawn route.
// 4. An explicit replacement preserves the verified organization address and rejects stale revisions.
// Persistence: route, authority and assignment references are private. The destination route grants only filing permissions.
import assert from 'node:assert/strict'
import {randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import * as gateway from '../dist/index.js'

test('resolves the exact governed invoice destination and withdraws it durably', {timeout: 15000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const writerDb = new Firestore({projectId: 'gudi-disclosures-emulator'})
  const readerDb = new Firestore({projectId: 'gudi-disclosures-emulator'})
  t.after(() => Promise.all([writerDb.terminate(), readerDb.terminate()]))
  const prefix = 'antifraud_destination_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const recipientReference = 'did:example:receipt-address'
  const owner = {tenantId: 'tenant:recipient', organizationReference: 'org:recipient'}
  const assignment = {employeeReference: 'service:inbound-invoices', assignmentReference: 'assignment:inbound'}
  const filing = {...assignment, capabilities: ['confidential-artifact:write']}
  const approval = {recipientReference, owner, filing, decisionReference: 'controller:enable', expectedRevision: null}
  let verified = owner
  let account = {...owner, ...assignment, active: true, groupReferences: ['group:incoming'],
    capabilities: ['confidential-artifact:write', 'linked-document:register', 'confidential-artifact:read']}
  let pause
  let entered
  const decisionReferences = new Set([approval.decisionReference])
  const authority = {
    async authorizeChange(command) {return decisionReferences.has(command.decisionReference)},
    async resolveVerifiedOrganization(reference) {
      if (reference === recipientReference) return verified
    },
    async resolveFilingAssignment(scope) {
      assert.deepEqual({tenantId: scope.tenantId, organizationReference: scope.organizationReference}, owner)
      assert.equal(scope.employeeReference, assignment.employeeReference)
      if (pause) {entered(); await pause}
      return account
    },
  }
  const writer = gateway.createFirestoreInvoiceDestinations(writerDb, prefix, keys, authority)
  const reader = gateway.createFirestoreInvoiceDestinations(readerDb, prefix, keys, authority)
  assert.equal(await writer.change({...approval, decisionReference: 'unapproved'}), undefined)
  assert.equal(await reader.resolveVerifiedRecipient(recipientReference), undefined)
  const [revision, repeated] = await Promise.all([writer.change(approval), reader.change(approval)])
  assert.ok(revision)
  assert.equal(repeated, revision)
  assert.deepEqual(await reader.resolveVerifiedRecipient(recipientReference), {
    recipientReference, actor: {...account, capabilities: filing.capabilities},
  })
  assert.equal(await reader.resolveVerifiedRecipient('did:example:unknown'), undefined)
  verified = {...owner, tenantId: 'tenant:other'}
  assert.equal(await reader.resolveVerifiedRecipient(recipientReference), undefined)
  verified = owner
  account = {...account, assignmentReference: 'assignment:replacement'}
  assert.equal(await reader.resolveVerifiedRecipient(recipientReference), undefined)
  account = {...account, ...assignment, active: false}
  assert.equal(await reader.resolveVerifiedRecipient(recipientReference), undefined)
  account = {...account, active: true}

  let release
  pause = new Promise(done => {release = done})
  const started = new Promise(done => {entered = done})
  const pending = reader.resolveVerifiedRecipient(recipientReference)
  const withdrawal = {...approval, filing: null, decisionReference: 'controller:disable', expectedRevision: revision}
  decisionReferences.add(withdrawal.decisionReference)
  let stopped
  try {
    await Promise.race([started, pending.then(() => {throw new Error('The lookup missed the current account.')})])
    assert.equal(await writer.change({...withdrawal, owner: {...owner, tenantId: 'tenant:other'}}), undefined)
    stopped = await writer.change(withdrawal)
    assert.ok(stopped)
  } finally {
    release()
    await pending
    pause = undefined
  }
  assert.equal(await pending, undefined)
  const reopened = gateway.createFirestoreInvoiceDestinations(readerDb, prefix, keys, authority)
  assert.equal(await reopened.resolveVerifiedRecipient(recipientReference), undefined)
  assert.equal(await writer.change(approval), undefined)
  account = {...account, assignmentReference: 'assignment:replacement'}
  const replacement = {...approval, expectedRevision: stopped, decisionReference: 'controller:replace',
    filing: {...filing, assignmentReference: account.assignmentReference}}
  decisionReferences.add(replacement.decisionReference)
  assert.ok(await writer.change(replacement))
  assert.equal(await writer.change(withdrawal), undefined)
  assert.equal((await reopened.resolveVerifiedRecipient(recipientReference)).actor.assignmentReference, account.assignmentReference)

  const rows = await readerDb.collection(prefix + 'invoice_destinations').get()
  assert.equal(rows.size, 1)
  const raw = JSON.stringify(rows.docs.map(row => [row.id, row.data()]))
  for (const secret of [recipientReference, ...Object.values(owner), ...Object.values(assignment), replacement.decisionReference]) {
    assert.equal(raw.includes(secret), false)
  }
})
