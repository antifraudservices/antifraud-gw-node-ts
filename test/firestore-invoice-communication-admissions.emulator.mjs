// Flow contract:
// 1. Authorize registered DIDComm custody for an exact accounting installation and its approved source.
// 2. Resolve it across clients and refreshed tokens. Reject another issuer, subject, client, installation or source.
// 3. Rotate the custody registration and require a new generation. Withhold a lookup interrupted by withdrawal.
// 4. Reject stale enrollment retries and confirm that the Firestore documents expose no principal or custody reference.
import assert from 'node:assert/strict'
import {randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import * as gateway from '../dist/index.js'

test('keeps enrolled invoice custody scoped and revocable across Firestore clients', async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'gudi-communications-' + randomUUID().slice(0, 8)
  const clients = [new Firestore({projectId}), new Firestore({projectId})]
  t.after(() => Promise.all(clients.map(client => client.terminate())))
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const binding = {issuer: 'https://issuer.example.invalid/', subject: 'synthetic-accounting', clientId: 'accounting-sdk', tokenId: 'first-token'}
  const recipient = {
    principalType: 'workload', purpose: 'invoice-accounting', operations: ['discover', 'verify', 'download'],
    tenantId: 'synthetic-accounting-tenant', organizationReference: 'accounting-org',
    assignmentReference: 'accounting-assignment', installationReference: 'erpnext-installation',
    serviceReference: 'accounting-service', sourceTenantId: 'source-tenant', sourceOrganizationReference: 'source-org',
  }
  const selection = {binding, principal: {kind: 'disclosed', recipient}}
  let pending
  let custodyVersion = 'key-generation-1'
  let enabled = true
  const authority = {
    async authorizeChange(command) {return command.decisionReference === 'approved'},
    async openCustody(approved, reference) {
      assert.notEqual(approved.binding, binding)
      assert.equal('tokenId' in approved.binding, false)
      assert.equal(approved.binding.clientId, binding.clientId)
      assert.equal(approved.principal.recipient.installationReference, recipient.installationReference)
      assert.match(reference, /^registered-custody-[12]$/u)
      await pending?.()
      if (enabled) return {enrollmentVersion: custodyVersion, async open() {}, async seal() {}}
    },
  }
  const prefix = 'antifraud_test_communications_'
  const [writer, reader] = clients.map(db => gateway.createFirestoreInvoiceCommunicationAdmissions(db, prefix, keys, authority))
  const initial = {selection, expectedRevision: null, custodyReference: 'registered-custody-1', decisionReference: 'approved'}
  assert.equal(await writer.change({...initial, decisionReference: 'unapproved'}), undefined)
  assert.equal(await reader.resolveDisclosureEnrollment(binding, recipient), undefined)
  const first = await writer.change(initial)
  assert.ok(first)
  assert.equal(await writer.change(initial), first)
  const active = await reader.resolveDisclosureEnrollment({...binding, tokenId: 'refreshed-token'}, recipient)
  assert.equal(typeof active.open, 'function')
  for (const foreign of [
    {...binding, issuer: 'https://other.example.invalid/'}, {...binding, subject: 'foreign'}, {...binding, clientId: 'foreign'},
  ]) assert.equal(await reader.resolveDisclosureEnrollment(foreign, recipient), undefined)
  assert.equal(await reader.resolveDisclosureEnrollment(binding, {...recipient, installationReference: 'foreign'}), undefined)
  assert.equal(await reader.resolveDisclosureEnrollment(binding, {...recipient, sourceTenantId: 'foreign'}), undefined)
  enabled = false
  assert.equal(await reader.resolveDisclosureEnrollment(binding, recipient), undefined)
  enabled = true
  custodyVersion = 'key-generation-2'
  const rotatedAtProvider = await reader.resolveDisclosureEnrollment(binding, recipient)
  assert.notEqual(rotatedAtProvider.enrollmentVersion, active.enrollmentVersion)
  const second = await writer.change({...initial, expectedRevision: first, custodyReference: 'registered-custody-2'})
  assert.ok(second)
  assert.notEqual((await reader.resolveDisclosureEnrollment(binding, recipient)).enrollmentVersion, rotatedAtProvider.enrollmentVersion)

  const entered = Promise.withResolvers()
  const resume = Promise.withResolvers()
  pending = async () => {entered.resolve(); await resume.promise}
  const inFlight = reader.resolveDisclosureEnrollment(binding, recipient)
  await entered.promise
  assert.ok(await writer.change({...initial, expectedRevision: second, custodyReference: null}))
  resume.resolve()
  assert.equal(await inFlight, undefined)
  assert.equal(await reader.resolveDisclosureEnrollment(binding, recipient), undefined)
  assert.equal(await writer.change(initial), undefined)
  const snapshot = await clients[1].collection(prefix + 'invoice_communication_admissions').get()
  assert.equal(snapshot.size, 1)
  const persisted = JSON.stringify(snapshot.docs[0].data())
  for (const text of [binding.subject, recipient.installationReference, recipient.sourceOrganizationReference, initial.custodyReference]) {
    assert.equal(persisted.includes(text), false)
  }
})
