// Flow contract: 1. An authorized controller approves one verified supplier's exact sending service.
// 2. The protected registry reopens through a different Firestore client and supplies only the approved operations to token admission.
// 3. Another organization cannot withdraw the service. A changed assignment or missing organization verification denies it.
// 4. An authorized withdrawal during a live lookup denies the pending token use. Reopening cannot restore the approval.
// Persistence: service scopes, approval references and token bindings remain encrypted and no bearer token is stored.
import assert from 'node:assert/strict'
import {randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import * as gateway from '../dist/index.js'

test('resolves a controller-approved supplier service and persists its exact withdrawal', {timeout: 15000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const writerClient = new Firestore({projectId: 'gudi-disclosures-emulator'})
  const readerClient = new Firestore({projectId: 'gudi-disclosures-emulator'})
  t.after(() => Promise.all([writerClient.terminate(), readerClient.terminate()]))

  const prefix = 'antifraud_sender_service_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const selection = {senderReference: 'did:example:supplier', serviceReference: 'service:erpnext-dispatch'}
  const organization = {tenantId: 'tenant:supplier', organizationReference: 'org:supplier'}
  const service = {...organization, ...selection, capabilities: ['confidential-artifact:write']}
  const approval = {decisionReference: 'approval:supplier-controller', service}
  const withdrawal = {...selection, ...organization, decisionReference: 'withdrawal:supplier-controller'}
  let verified = true
  let live = service
  let pauseAssignment
  let lookupStarted
  const authority = {
    async authorizeApproval(decision, proposed) {
      return decision === approval.decisionReference && proposed.tenantId === organization.tenantId
        && proposed.organizationReference === organization.organizationReference
    },
    async authorizeWithdrawal(decision, scope) {
      return decision === withdrawal.decisionReference && scope.tenantId === organization.tenantId
        && scope.organizationReference === organization.organizationReference
    },
    async resolveVerifiedOrganization(scope) {
      if (verified && scope.tenantId === organization.tenantId && scope.organizationReference === organization.organizationReference) {
        return {...organization, senderReference: selection.senderReference}
      }
    },
    async resolveAssignment(expected) {
      assert.deepEqual(expected, {...organization, ...selection})
      if (pauseAssignment) {lookupStarted(); await pauseAssignment}
      return live
    },
  }
  const writer = gateway.createFirestoreInvoiceDeliveryServices(writerClient, prefix, keys, authority)
  const reader = gateway.createFirestoreInvoiceDeliveryServices(readerClient, prefix, keys, authority)
  assert.equal(await writer.approve({...approval, decisionReference: 'unverified-approval'}), false)
  assert.equal(await reader.resolve(selection), undefined)
  assert.equal(await writer.approve(approval), true)
  assert.equal(await writer.approve(approval), true)
  live = {...service, capabilities: ['confidential-artifact:write', 'linked-document:register']}
  assert.equal(await writer.approve({...approval, service: live}), false)
  assert.equal(await writer.withdraw({...withdrawal, organizationReference: 'org:unrelated'}), false)
  assert.deepEqual(await reader.resolve(selection), {...selection, capabilities: service.capabilities})
  live = {...service, serviceReference: 'service:different'}
  assert.equal(await reader.resolve(selection), undefined)
  live = service
  verified = false
  assert.equal(await reader.resolve(selection), undefined)
  verified = true

  const tokenBinding = {issuer: 'https://identity.example.invalid', subject: 'sender', clientId: 'invoice-worker', tokenId: 'token:sender'}
  const admissions = gateway.createFirestoreDocumentAccessAdmissions(readerClient, prefix, keys, {
    async resolveSourceAssignment() {}, async resolveDisclosureRecipient() {}, resolveInvoiceSender: reader.resolve,
  })
  assert.equal(await admissions.admitInvoiceSender({binding: tokenBinding, identity: {...selection,
    capabilities: ['confidential-artifact:write', 'linked-document:register']}, expiresAt: Math.floor(Date.now() / 1000) + 60}), true)
  assert.deepEqual(await admissions.resolveInvoiceSender(tokenBinding), {senderReference: selection.senderReference, serviceReference: selection.serviceReference, capabilities: service.capabilities})

  let release
  pauseAssignment = new Promise(done => {release = done})
  const entered = new Promise(done => {lookupStarted = done})
  const pending = admissions.resolveInvoiceSender(tokenBinding)
  try {
    await Promise.race([entered, pending.then(() => {throw new Error('The lookup never reached the live assignment.')})])
    assert.equal(await writer.withdraw(withdrawal), true)
  } finally {
    release()
    await pending
    pauseAssignment = undefined
  }
  assert.equal(await pending, undefined)
  assert.equal(await writer.withdraw(withdrawal), true)
  assert.equal(await writer.approve(approval), false)
  const reopened = gateway.createFirestoreInvoiceDeliveryServices(readerClient, prefix, keys, authority)
  assert.equal(await reopened.resolve(selection), undefined)
  const rows = await readerClient.collection(prefix + 'invoice_delivery_services').get()
  assert.equal(rows.size, 1)
  const raw = JSON.stringify(rows.docs.map(row => [row.id, row.data()]))
  for (const secret of [...Object.values(selection), ...Object.values(organization), approval.decisionReference, withdrawal.decisionReference]) {
    assert.equal(raw.includes(secret), false)
  }
})
