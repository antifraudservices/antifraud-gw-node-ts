// Flow contract:
// 1. Admit a buyer's exact verified issuer, supplier identifier and scheme after a controller decision.
// 2. Reopen Firestore and reject other tenants, buyers, issuers and changes not authorized by the identity authority.
// 3. Withdraw during a lookup, deny the in-flight and reopened readers, and reject stale writes.
// 4. Restore only by a new decision against the current revision. Persist identifiers only in the protected row.
import assert from 'node:assert/strict'
import {randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import * as gateway from '../dist/index.js'

const scope = {tenantId: 'tenant:invoice-buyer', organizationReference: 'org:invoice-buyer'}
const issuerReference = 'org:verified-supplier'
const identity = {supplierId: 'LEGAL-SUPPLIER-123', supplierIdScheme: 'example-registry'}
const firstDecision = {scope, issuerReference, identity, expectedRevision: null, decisionReference: 'decision:initial'}

test('persists current approved supplier identity and blocks withdrawal races', {timeout: 30000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const prefix = 'antifraud_supplier_test_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const clients = []
  let gate
  let identityCurrent = true
  const authority = {
    async authorizeChange(decision) {
      return decision.decisionReference !== 'decision:unauthorized'
        && decision.scope.tenantId === scope.tenantId && decision.scope.organizationReference === scope.organizationReference
        && decision.issuerReference === issuerReference
    },
    async verifySupplierIdentity(owner, issuer, supplier) {
      assert.deepEqual(owner, scope)
      assert.equal(issuer, issuerReference)
      if (gate) {
        gate.entered.resolve()
        await gate.resume.promise
      }
      return identityCurrent && supplier.supplierId === identity.supplierId
        && supplier.supplierIdScheme === identity.supplierIdScheme
    },
  }
  const open = () => {
    const db = new Firestore({projectId: 'gudi-disclosures-emulator'})
    clients.push(db)
    return gateway.createFirestoreAccountingSupplierAdmissions(db, prefix, keys, authority)
  }
  const collection = () => clients[0].collection(prefix + 'accounting_supplier_admissions')
  t.after(async () => {
    try {
      if (clients.length) await clients[0].recursiveDelete(collection())
    } finally {
      await Promise.all(clients.map(db => db.terminate()))
    }
  })
  const writer = open()
  assert.equal(await writer.change({...firstDecision, decisionReference: 'decision:unauthorized'}), undefined)
  assert.equal(await writer.change({...firstDecision, identity: {...identity, supplierIdScheme: 'unverified-registry'}}), undefined)

  const competing = {...firstDecision, decisionReference: 'decision:competitor'}
  const results = await Promise.all([writer.change(firstDecision), open().change(competing)])
  assert.equal(results.filter(Boolean).length, 1)
  const first = results.find(Boolean)
  assert.equal(await writer.change(results[0] ? firstDecision : competing), first)
  const reopened = open()
  assert.deepEqual(await reopened.resolveApprovedSupplier(scope, issuerReference), identity)
  assert.equal(await reopened.resolveApprovedSupplier({...scope, tenantId: 'tenant:other'}, issuerReference), undefined)
  assert.equal(await reopened.resolveApprovedSupplier({...scope, organizationReference: 'org:other'}, issuerReference), undefined)
  assert.equal(await reopened.resolveApprovedSupplier(scope, 'org:other'), undefined)
  identityCurrent = false
  assert.equal(await reopened.resolveApprovedSupplier(scope, issuerReference), undefined)
  identityCurrent = true

  gate = {entered: Promise.withResolvers(), resume: Promise.withResolvers()}
  const pending = reopened.resolveApprovedSupplier(scope, issuerReference)
  await gate.entered.promise
  const withdraw = {...firstDecision, identity: null, decisionReference: 'decision:withdraw', expectedRevision: first}
  const withdrawn = await writer.change(withdraw)
  gate.resume.resolve()
  gate = undefined
  assert.ok(withdrawn && withdrawn !== first)
  assert.equal(await pending, undefined)
  assert.equal(await writer.change(withdraw), withdrawn)
  assert.equal(await open().resolveApprovedSupplier(scope, issuerReference), undefined)
  assert.equal(await open().readRevision(scope, issuerReference), withdrawn)
  assert.equal(await writer.change(firstDecision), undefined)
  assert.equal(await writer.change({...firstDecision, expectedRevision: first}), undefined)

  const restored = await writer.change({...firstDecision, decisionReference: 'decision:restore', expectedRevision: withdrawn})
  assert.ok(restored && restored !== withdrawn)
  assert.deepEqual(await reopened.resolveApprovedSupplier(scope, issuerReference), identity)

  const persisted = await collection().get()
  assert.equal(persisted.size, 1)
  assert.deepEqual(Object.keys(persisted.docs[0].data()).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
  const raw = JSON.stringify({id: persisted.docs[0].id, data: persisted.docs[0].data()})
  for (const secret of [...Object.values(scope), issuerReference, ...Object.values(identity), restored, 'decision:restore']) {
    assert.equal(raw.includes(secret), false)
  }
})
