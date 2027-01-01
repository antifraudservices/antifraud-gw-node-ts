// Flow contract: a verified holder can select exact education versions from their private collection. Export requires current holder and per-item permission before and after shared verification. Unselected, private and unverified originals do not leave the Gateway. The printable annex has one page for each selected credential and the registered operation returns only bounded, correlated PDF slices.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {PDFDocument} from 'pdf-lib'
import * as gateway from '../dist/index.js'
import * as bookletCommunication from '../dist/education-booklet-communication.js'
import {InMemoryGatewayDocumentBackend, NamespacedGatewayDocumentStore} from '../dist/demo-persistence.js'
import {createInvoiceOfflineExports, offlineExportChunkSize} from '../dist/invoice-offline-exports.js'
import {randomBytes} from 'node:crypto'

const cid = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const actor = {tenantId: 'tenant:my-records', organizationReference: 'org:individual', employeeReference: 'holder:my-account',
  assignmentReference: 'assignment:my-account', active: true, groupReferences: ['group:education'],
  capabilities: ['education:export-booklet']}
const holder = {tenantId: actor.tenantId, organizationReference: actor.organizationReference, subjectReference: 'subject:student'}
const originals = ['synthetic training original', 'synthetic diploma original', 'other student original'].map(value => Buffer.from(value))
const manifests = ['training manifest', 'diploma manifest', 'other manifest'].map(value => Buffer.from(value))
const versions = manifests.map(cid)
const selected = [versions[1]]
const index = Buffer.from('synthetic booklet index')
const summary = {credentialVersion: versions[1], qualificationReference: 'qual:diploma', type: 'degree', label: 'Diploma'}

test('prepares one exact JSON package and stops every further chunk after withdrawal or expiry', async () => {
  assert.equal(typeof bookletCommunication.executeEducationBookletPackage, 'function')
  const now = Math.floor(Date.now() / 1000)
  let clock = now
  let allowed = true
  let exports = 0
  const snapshot = Buffer.from(JSON.stringify({validUntil: (now + 35) * 1000})).toString('base64')
  const bundle = {bookletVersion: cid(index), credentials: [{snapshot: {bytes: snapshot}, original: 'a'.repeat(270000)}]}
  const manager = {
    async authorizePackage() {
      if (!allowed) throw new gateway.EducationBookletExportError('unavailable')
      return bundle.bookletVersion
    },
    async export() {exports++; return bundle},
  }
  const storage = createInvoiceOfflineExports(new NamespacedGatewayDocumentStore(new InMemoryGatewayDocumentBackend(), 'dev_test_booklets__'),
    {encryptionKey: randomBytes(32), indexKey: randomBytes(32)})
  const scope = {...actor, clientId: 'client:portal', enrollmentVersion: 'enrollment:current'}
  const batch = (request, extra = {}) => ({messageId: request.method === 'POST' ? 'prepare' : 'chunk', threadId: 'thread',
    expiresAt: now + 60, entries: [{communication: {id: 'entry'}, attachments: [], operations: [{type: 'EducationBooklet', id: 'booklets',
      meta: {request, credentialVersions: selected, ...extra}}]}]})
  const prepare = batch({operation: 'prepare-education-booklet-package', method: 'POST'})
  const chunk = offset => batch({operation: 'read-education-booklet-package', method: 'GET'}, {exportHandle: 'prepare', offset})
  const execute = (input, phase, selectedScope = scope) => bookletCommunication.executeEducationBookletPackage(
    input, selectedScope, async () => actor, {manager, store: storage}, phase, () => clock)
  const descriptor = (await execute(prepare, 'submit')).results[0].archive
  assert.equal(descriptor.expiresAt, now + 35)
  assert.equal(descriptor.contentId, cid(Buffer.from(JSON.stringify(bundle))))
  assert.deepEqual((await execute(prepare, 'retrieve')).results[0].archive, descriptor)
  const parts = await Promise.all([0, offlineExportChunkSize].map(offset => execute(chunk(offset), 'retrieve')))
  assert.deepEqual(Buffer.concat(parts.map(part => Buffer.from(part.attachments[0].data.base64, 'base64'))),
    Buffer.from(JSON.stringify(bundle)))
  assert.equal(exports, 1)
  await assert.rejects(execute(chunk(0), 'retrieve', {...scope, enrollmentVersion: 'other'}), {code: 'unavailable'})
  allowed = false
  await assert.rejects(execute(chunk(0), 'retrieve'), {code: 'unavailable'})
  allowed = true
  clock = now + 35
  await assert.rejects(execute(chunk(0), 'retrieve'), {code: 'unavailable'})
})

test('returns only the selected registered PDF slice and refuses invalid selection before opening evidence', async () => {
  assert.equal(typeof bookletCommunication.executeEducationBookletAnnex, 'function')
  const pdf = Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.alloc(33000, 10)])
  const calls = []
  const batch = (extra = {}) => ({messageId: 'message', threadId: 'thread', entries: [{
    communication: {id: 'entry'}, attachments: [], operations: [{type: 'EducationBooklet', id: 'booklets',
      meta: {request: {method: 'GET', operation: 'read-education-booklet-annex'}, credentialVersions: selected,
        paper: 'letter', offset: 32768, ...extra}}],
  }]})
  const execute = input => bookletCommunication.executeEducationBookletAnnex(input, {async exportAnnex(holderActor, selection, reacquire, paper) {
    assert.equal(await reacquire(), actor)
    calls.push({holderActor, selection, paper})
    return pdf
  }}, async () => actor)
  await assert.rejects(execute(batch({subjectReference: 'another-subject'})), {code: 'invalid'})
  await assert.rejects(execute(batch({credentialVersions: [...selected, ...selected]})), {code: 'invalid'})
  assert.deepEqual(calls, [])
  const result = await execute(batch())
  assert.deepEqual(calls, [{holderActor: actor, selection: selected, paper: 'letter'}])
  assert.deepEqual(result.results, [{communicationId: 'entry', annex: {credentialVersions: selected, paper: 'letter',
    mediaType: 'application/pdf', annexContentId: cid(pdf)}}])
  assert.equal(result.inReplyTo, 'message')
  assert.equal(result.body.data[0].meta.totalBytes, pdf.length)
  assert.equal(result.attachments.length, 1)
  assert.deepEqual(Buffer.from(result.attachments[0].data.base64, 'base64'), pdf.subarray(32768))
})

test('exports only the authorized holder selection and rechecks after verification', async t => {
  let available = true
  let verified = true
  let sessionActive = true
  let mode = 'normal'
  let requests = 0
  const authority = new gateway.EducationBookletExportManager({
    resolveHolder: async input => input.assignmentReference === actor.assignmentReference ? holder : undefined,
    list: async scope => {
      assert.deepEqual(scope, holder)
      return {entries: [summary]}
    },
    authorize: async (scope, version) => {
      assert.deepEqual(scope, holder)
      return available && versions.slice(0, 2).includes(version)
    },
    readCredential: async (scope, version) => {
      assert.deepEqual(scope, holder)
      assert.equal(version, versions[1])
      requests++
      return {manifest: manifests[1], originals: [{contentId: cid(originals[1]), bytes: originals[1]}],
        qrParts: ['pqc:/1/2/1234567', 'pqc:/2/2/2345678'],
        snapshot: {bytes: Buffer.from('synthetic signed status'), proof: 'synthetic status proof'}}
    },
    encodeIndex(input) {
      assert.deepEqual(input, {subjectReference: holder.subjectReference, credentialVersions: selected})
      return index
    },
    verify: async input => {
      assert.deepEqual(input.holder, holder)
      assert.equal(input.bookletVersion, cid(index))
      assert.equal(input.credentials.length, 1)
      if (mode === 'grant-withdrawn') available = false
      if (mode === 'credential-withdrawn') verified = false
      if (mode === 'session-withdrawn') sessionActive = false
      return verified ? {status: 'verified', bookletVersion: cid(index), entries: [{credentialVersion: versions[1], status: 'verified'}]}
        : {status: 'incomplete'}
    },
  })
  const server = createServer(gateway.createAntifraudGatewayHttpHandler({
    educationBooklets: authority,
    resolveActor: async token => token === 'holder' ? (sessionActive ? actor : undefined)
      : token === 'staff' ? {...actor, assignmentReference: 'assignment:other-staff'}
        : token === 'read-only' ? {...actor, capabilities: ['confidential-artifact:read']} : undefined,
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const url = `http://127.0.0.1:${server.address().port}/v1/document-index/education-booklets`
  const headers = token => ({authorization: 'Bearer ' + token, 'content-type': 'application/json'})
  const list = await fetch(url, {headers: headers('holder')})
  assert.equal(list.status, 200)
  assert.deepEqual(await list.json(), {entries: [summary]})
  const download = (fields = {credentialVersions: selected}, token = 'holder', suffix = '') =>
    fetch(url + suffix, {method: 'POST', headers: headers(token), body: JSON.stringify(fields)})
  assert.equal((await download()).headers.get('cache-control'), 'no-store')
  assert.equal(requests, 1)
  assert.equal((await download({credentialVersions: [versions[1], versions[2]]})).status, 404)
  assert.equal((await download({credentialVersions: [versions[1], versions[1]]})).status, 400)
  assert.equal((await download({credentialVersions: selected, subjectReference: 'student:other'})).status, 400)
  assert.equal((await download({credentialVersions: selected}, 'staff')).status, 404)
  assert.equal((await download({credentialVersions: selected}, 'read-only')).status, 403)
  assert.equal(requests, 1)
  const complete = await download()
  assert.equal(complete.status, 200)
  assert.match(complete.headers.get('content-disposition'), /attachment;.*education-booklet/u)
  const bundle = await complete.json()
  assert.equal(bundle.profile, 'offline-education-booklet-v1')
  assert.equal(bundle.bookletVersion, cid(index))
  assert.deepEqual(bundle.credentials.map(entry => entry.originals[0].contentId), [cid(originals[1])])
  assert.equal(Buffer.from(bundle.credentials[0].originals[0].bytes, 'base64').toString(), originals[1].toString())
  const annex = await download(undefined, 'holder', '?format=proof-annex&paper=letter')
  assert.equal(annex.status, 200)
  assert.equal(annex.headers.get('content-type'), 'application/pdf')
  assert.equal(annex.headers.get('content-disposition'), 'attachment; filename="education-booklet-annex.pdf"')
  assert.equal(annex.headers.get('cache-control'), 'no-store')
  assert.equal(annex.headers.get('x-content-type-options'), 'nosniff')
  const pages = (await PDFDocument.load(await annex.arrayBuffer())).getPages()
  assert.equal(pages.length, 1)
  assert.deepEqual([pages[0].getWidth(), pages[0].getHeight()], [612, 792])
  assert.equal((await download({credentialVersions: [versions[2]]}, 'holder', '?format=proof-annex')).status, 404)
  assert.equal((await download(undefined, 'staff', '?format=proof-annex')).status, 404)
  assert.equal((await download(undefined, 'holder', '?format=proof-annex&extra=1')).status, 400)
  for (const value of ['grant-withdrawn', 'credential-withdrawn', 'session-withdrawn']) {
    mode = value
    assert.equal((await download()).status, 404)
    available = true
    verified = true
    sessionActive = true
    assert.equal((await download(undefined, 'holder', '?format=proof-annex')).status, 404)
    available = true
    verified = true
    sessionActive = true
  }
})
