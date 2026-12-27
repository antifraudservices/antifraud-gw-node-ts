// Flow contract: trusted writers admit an exact provider document for one organization and section. A fresh Gateway client observes withdrawal. A stale writer cannot reactivate or replace a later revision. The linked reader withholds bytes if authorization changes during retrieval.
import assert from 'node:assert/strict'
import {randomBytes, randomUUID} from 'node:crypto'
import test from 'node:test'
import {Firestore} from '@google-cloud/firestore'
import * as gateway from '../dist/index.js'

const owner = {tenantId: 'tenant:invoice-buyer', organizationReference: 'org:invoice-buyer'}
const selection = {...owner, providerReference: 'provider:erp', documentReference: 'invoice:opaque'}
const bytes = Buffer.from('%PDF-1.4\nSynthetic invoice\n%%EOF')
const actor = {...owner, active: true, employeeReference: 'employee:buyer', groupReferences: ['group:buyers'],
  capabilities: ['linked-document:register']}

test('persists exact provider authority, rejects stale transitions and isolates every scope', {timeout: 20000}, async t => {
  assert.match(process.env.FIRESTORE_EMULATOR_HOST || '', /^127\.0\.0\.1:[0-9]+$/u)
  const prefix = 'antifraud_provider_authority_' + randomUUID().replaceAll('-', '') + '_'
  const keys = {encryptionKey: randomBytes(32), indexKey: randomBytes(32)}
  const clients = []
  t.after(() => Promise.all(clients.map(db => db.terminate())))
  const open = () => {
    const db = new Firestore({projectId: 'gudi-disclosures-emulator'})
    clients.push(db)
    return {db, admissions: gateway.createFirestoreLinkedProviderAdmissions(db, prefix, keys)}
  }
  const writer = open()
  const providerReference = 'registered-reader:erp'
  const [first, conflict] = await Promise.all([
    writer.admissions.change(selection, null, providerReference),
    open().admissions.change(selection, null, 'registered-reader:competing'),
  ]).then(results => results.sort((a, b) => Number(Boolean(b)) - Number(Boolean(a))))
  assert.ok(first?.readerReference)
  assert.equal(conflict, undefined)
  const {admissions, db} = open()
  assert.deepEqual(await admissions.get(selection), first)
  for (const scope of [
    {tenantId: 'tenant:other'}, {organizationReference: 'org:other'}, {section: 'agreements'},
    {providerReference: 'provider:other'}, {documentReference: 'invoice:other'},
  ]) assert.equal(await admissions.get({...selection, ...scope}), undefined)

  let pause
  const manager = new gateway.LinkedDocumentManager({
    repository: new gateway.InMemoryLinkedDocumentRepository(),
    resolveProvider: gateway.createAdmittedLinkedProviderResolver(admissions, async (target, ref) => {
      assert.deepEqual(target, selection)
      assert.equal(ref, first.readerReference)
      return {async read(documentReference) {
        assert.equal(documentReference, selection.documentReference)
        if (pause) {
          pause.entered.resolve()
          await pause.resume.promise
        }
        return {bytes, mediaType: 'application/pdf', fileName: 'synthetic.pdf'}
      }}
    }),
  })
  const registration = await manager.registerFromProvider(actor, selection)
  assert.deepEqual(Buffer.from((await manager.read(owner, registration.artifactId)).bytes), bytes)
  pause = {entered: Promise.withResolvers(), resume: Promise.withResolvers()}
  const denied = assert.rejects(manager.read(owner, registration.artifactId), {code: 'unavailable'})
  await pause.entered.promise
  const withdrawn = await writer.admissions.change(selection, first.revision, null)
  pause.resume.resolve()
  await denied
  assert.equal(withdrawn.readerReference, null)
  assert.notEqual(withdrawn.revision, first.revision)
  assert.deepEqual(await open().admissions.get(selection), withdrawn)
  await assert.rejects(manager.read(owner, registration.artifactId), {code: 'unavailable'})
  assert.equal(await admissions.change(selection, null, providerReference), undefined)
  assert.equal(await admissions.change(selection, first.revision, providerReference), undefined)
  pause = undefined
  const restored = await admissions.change(selection, withdrawn.revision, first.readerReference)
  assert.notEqual(restored.revision, first.revision)
  assert.deepEqual(Buffer.from((await manager.read(owner, registration.artifactId)).bytes), bytes)

  const stored = await db.collection(prefix + 'linked_provider_admissions').get()
  assert.equal(stored.size, 1)
  const row = stored.docs[0].data()
  assert.deepEqual(Object.keys(row).sort(), ['ciphertext', 'iv', 'scopeIndex', 'tag'])
  for (const value of [...Object.values(selection), restored.readerReference, restored.revision]) {
    assert.equal(JSON.stringify(row).includes(value), false)
  }
})
