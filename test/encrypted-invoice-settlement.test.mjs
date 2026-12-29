// Flow contract: a registered settlement reader submits exact invoice versions in an encrypted Communication.
// Receipt identities and adjudication references stay within the billing authority.
// A document-only actor and a reader revoked after admission cannot retrieve a stored balance.
import assert from 'node:assert/strict'
import test from 'node:test'
import {createHash} from 'node:crypto'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {InvoiceSettlementConflictError} from '../dist/firestore-invoice-settlement.js'
import {EncryptedInvoiceCommunicationExchange} from '../dist/encrypted-invoice-communication-exchange.js'

const invoiceVersion = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update('signed fixture').digest())
const invoiceReference = 'invoice:clinic'
const operation = {type: 'Invoice', id: invoiceReference,
  meta: {request: {method: 'GET', operation: 'read-invoice-settlement'}, manifestVersion: invoiceVersion}}
const actor = {tenantId: 'tenant:buyer', organizationReference: 'org:buyer',
  employeeReference: 'worker:buyer', assignmentReference: 'assignment:billing', active: true,
  groupReferences: ['group:billing'], capabilities: ['invoice:settlement:read']}
const batch = {messageId: 'message:balance', threadId: 'thread:billing', expiresAt: 1800000060,
  entries: [{communication: {id: 'communication:balance'}, attachments: [], operations: [operation]}]}
const full = {invoiceReference, invoiceVersion, adjudicationReference: 'adjudication:private',
  currency: 'USD', mode: 'owner-reimbursement', invoiceTotalMinor: 10000, ownerResponsibilityMinor: 2000,
  insurerResponsibilityMinor: 8000, ownerPayableToClinicMinor: 0, insurerPayableToClinicMinor: 0,
  invoiceBalanceMinor: 0, ownerReimbursementBalanceMinor: 1000, receipts: [{receiptReference: 'receipt:private'}]}

test('returns only the authorized balance and withholds it after withdrawal or provider change', async () => {
  let current = actor
  let authorized = true
  let changedBinding = false
  let settlement = full
  let message = batch
  let stored
  let reads = 0
  const exchange = new EncryptedInvoiceCommunicationExchange({
    now: () => 1800000000,
    jobs: {async admit() {return 'admitted'}, async claim() {return {ciphertext: 'joined-envelope', token: 'lease'}},
      async complete(_scope, _id, _token, result) {stored = result; return true}, async readReply() {return stored}},
    verification: {async executeCommunicationBatch() {assert.fail('Settlement must use its separate authority')}},
    settlements: {async read(principal, reference, refresh, version) {
      assert.deepEqual(principal, actor)
      assert.equal(reference, invoiceReference)
      assert.equal(version, invoiceVersion)
      assert.deepEqual(await refresh(), actor)
      reads++
      if (changedBinding) throw new InvoiceSettlementConflictError('Synthetic binding changed')
      return authorized ? settlement : undefined
    }},
    async authenticate() {
      return {actor: current, clientId: 'client:billing', enrollmentVersion: 'binding:1',
        async open() {return message}, async seal(reply) {return JSON.stringify(reply)}}
    },
  })
  const envelope = async () => 'joined-envelope'
  await exchange.submit('registered-test-reader', envelope)
  const result = JSON.parse(await exchange.retrieve('registered-test-reader', envelope))
  const {adjudicationReference, receipts, ...balance} = full
  assert.deepEqual(result, {inReplyTo: batch.messageId, threadId: batch.threadId,
    results: [{communicationId: 'communication:balance', settlement: balance}]})
  settlement = {...full, ownerReimbursementBalanceMinor: 0}
  await assert.rejects(exchange.retrieve('registered-test-reader', envelope), {code: 'unavailable'})
  settlement = full
  changedBinding = true
  await assert.rejects(exchange.retrieve('registered-test-reader', envelope), {code: 'unavailable'})
  changedBinding = false
  authorized = false
  await assert.rejects(exchange.retrieve('registered-test-reader', envelope), {code: 'unavailable'})
  current = {...actor, capabilities: ['confidential-artifact:read']}
  await assert.rejects(exchange.submit('registered-test-reader', envelope), {code: 'unavailable'})
  current = actor
  message = {...batch, entries: [{...batch.entries[0],
    operations: [{...operation, meta: {...operation.meta, cursor: 'unrelated'}}]}]}
  await assert.rejects(exchange.submit('registered-test-reader', envelope), {code: 'invalid'})
  assert.equal(reads, 5)
})
