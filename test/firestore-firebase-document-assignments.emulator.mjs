// Flow contract:
// 1. Only an approved operator decision can enroll a Firebase UID for an exact project, tenant and portal client.
// 2. A separate Firestore reader confirms current workforce authority and resolves the documented scope.
// 3. Withdrawal during that verification invalidates the in-flight request and future requests.
// 4. A stale decision cannot restore the assignment and Firestore contains only protected labels and ciphertext.
import assert from 'node:assert/strict'
import {randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import * as gateway from '../dist/index.js'

test('resolves current verified document assignments by the Firebase enrollment tuple', {timeout:30000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST ?? '', /^127\.0\.0\.1:[0-9]+$/u)
  const projectId = 'demo-gudi-auth'
  const prefix = 'test_document_assignments_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey:randomBytes(32), indexKey:randomBytes(32)}
  const writerDb = new Firestore({projectId})
  const readerDb = new Firestore({projectId})
  const collection = writerDb.collection(prefix + 'firebase_document_assignments')
  t.after(async () => {
    try {await writerDb.recursiveDelete(collection)}
    finally {await Promise.all([writerDb.terminate(), readerDb.terminate()])}
  })
  const login = {projectId, tenantId:'tenant:firebase-beta', clientId:'portal:professional', uid:'uid:approved'}
  const expiresAt = 1_800_000_100
  const assignment = {subject:'employee:approved', identity:{
    tenantId:'tenant:approved', organizationReference:'org:approved',
    employeeReference:'employee:approved', assignmentReference:'assignment:approved',
  }, scopes:['document:read-own'], expiresAt}
  const approve = {login, assignment, expectedRevision:null, decisionReference:'decision:approve'}
  let verified = true
  let gate
  const authority = {
    now:() => 1_800_000_000,
    async authorizeChange(command) {return command.decisionReference !== 'decision:forbidden'},
    async verifyAssignment(candidate, actual) {
      assert.deepEqual(candidate,login)
      if (gate) {
        gate.entered.resolve()
        await gate.resume.promise
      }
      return verified && actual.identity.assignmentReference === assignment.identity.assignmentReference
    },
  }
  const writer = gateway.createFirestoreFirebaseDocumentAssignments(writerDb,prefix,keys,authority)
  const reader = gateway.createFirestoreFirebaseDocumentAssignments(readerDb,prefix,keys,authority)

  assert.equal(await reader.resolve(login),undefined)
  assert.equal(await writer.change({...approve,decisionReference:'decision:forbidden'}),undefined)
  await assert.rejects(writer.change({...approve,assignment:{...assignment,scopes:['document:retrieve-invoices']}}),TypeError)
  const competing = {...approve, decisionReference:'decision:competing'}
  const candidates = await Promise.all([writer.change(approve), reader.change(competing)])
  assert.equal(candidates.filter(Boolean).length,1)
  const revision = candidates.find(Boolean)
  assert.ok(revision)
  assert.equal(await writer.change(candidates[0] ? approve : competing),revision)
  assert.deepEqual(await reader.resolve(login),{...assignment,revision})
  for (const wrong of [{uid:'uid:other'}, {projectId:'demo-other'}, {clientId:'portal:personal'}, {tenantId:undefined}]) {
    assert.equal(await reader.resolve({...login,...wrong}),undefined)
  }
  verified = false
  assert.equal(await reader.resolve(login),undefined)
  verified = true

  gate = {entered:Promise.withResolvers(),resume:Promise.withResolvers()}
  const inFlight = reader.resolve(login)
  await gate.entered.promise
  const withdraw = {...approve,assignment:null,expectedRevision:revision,decisionReference:'decision:withdraw'}
  const withdrawn = await writer.change(withdraw)
  assert.ok(withdrawn && withdrawn !== revision)
  gate.resume.resolve()
  gate = undefined
  assert.equal(await inFlight,undefined)
  assert.equal(await writer.change(withdraw),withdrawn)
  assert.equal(await reader.resolve(login),undefined)
  assert.equal(await writer.change(approve),undefined)

  const rows = await collection.get()
  assert.equal(rows.size,1)
  assert.deepEqual(Object.keys(rows.docs[0].data()).sort(),['ciphertext','iv','scopeIndex','tag'])
  const raw = JSON.stringify([rows.docs[0].id, rows.docs[0].data()])
  for (const value of [...Object.values(login),...Object.values(assignment.identity),assignment.subject,withdrawn]) {
    assert.equal(raw.includes(value),false)
  }
})
