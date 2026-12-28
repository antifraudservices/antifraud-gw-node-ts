// Flow contract: active holders file and reopen exact versions in sections supplied by trusted policy. Unknown classifications, cross-tenant requests and revoked access disclose no original. Provider links preserve the selected bytes. A page discloses no references when its assignment or section permission is withdrawn while storage is being read. Catalog discovery discloses no section or classification when the assignment, group or capabilities change during policy lookup. Upload admission runs before a section file can be stored. Filing under a withdrawn assignment or section policy publishes neither an uploaded entry nor a provider link.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {NodeManagedWallet} from 'antifraud-sdk-node-ts'
import * as gateway from '../dist/index.js'

const tenantId = 'tenant:one'
const organizationReference = 'org:holder'
const holder = {tenantId, organizationReference, employeeReference: 'employee:holder', assignmentReference: 'assignment:holder',
  active: true, groupReferences: ['group:holder'],
  capabilities: ['document-section:read', 'document-section:write', 'linked-document:register']}
const section = 'agreements'
const classification = 'https://schema.org/DigitalDocument'
const documentReference = 'urn:document:agreement-one'
const original = Buffer.from('%PDF-1.4\nTest agreement\n%%EOF')
const changed = Buffer.from('%PDF-1.4\nReplacement agreement\n%%EOF')
const artifactId = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const upload = (bytes, overrides = {}) => ({
  documentReference, classification, artifactId: artifactId(bytes), bytes, mediaType: 'application/pdf', fileName: 'agreement.pdf', ...overrides,
})
const hasCode = code => failure => failure.code === code

test('section indexes keep exact uploaded and linked versions under live holder access', async () => {
  const wallet = new NodeManagedWallet()
  await wallet.provision(organizationReference)
  const objects = new gateway.InMemoryGatewayObjectBackend()
  const artifacts = new gateway.ConfidentialArtifactStore({
    objects, objectPrefix: 'sections:',
    wallet: {protectArtifact: (...args) => wallet.protectArtifactBytes(...args),
      unprotectArtifact: (...args) => wallet.unprotectArtifactBytes(...args)},
  })
  const repository = new gateway.InMemorySectionDocumentIndexRepository()
  let providerBytes = changed
  let providerMediaType = 'application/pdf'
  let providerReads = 0
  let withdrawDuringProviderRead = false
  let enabled = true
  const linkedDocuments = new gateway.LinkedDocumentManager({
    repository: new gateway.InMemoryLinkedDocumentRepository(),
    resolveProvider: async (source, reference) => source.tenantId === tenantId && reference === 'approved:provider' ? {
      async read(reference) {
        assert.equal(reference, 'provider:agreement')
        ++providerReads
        if (withdrawDuringProviderRead) enabled = false
        return {bytes: providerBytes, mediaType: providerMediaType, fileName: 'agreement.pdf'}
      },
    } : undefined,
  })
  const setup = () => new gateway.SectionDocumentIndex({repository, linkedDocuments,
    artifactsForTenant: scope => artifacts.forTenant(scope),
    resolvePolicy: async () => enabled ? [{id: section, label: 'Signed agreements', classifications: [{id: classification, label: 'Signed business record', mediaTypes: ['application/pdf']}],
      read: true, write: true}] : [],
  })
  const index = setup()
  assert.deepEqual(await index.catalog(holder), [{id: section, label: 'Signed agreements',
    classifications: [{id: classification, label: 'Signed business record', mediaTypes: ['application/pdf']}], read: true, write: true}])
  await assert.rejects(index.upload(holder, section, upload(original, {classification: 'https://schema.org/Invoice'})), hasCode('invalid'))
  await assert.rejects(index.upload(holder, section, upload(changed, {artifactId: artifactId(original)})), hasCode('invalid'))
  const entry = await index.upload(holder, section, upload(original))
  const retry = await artifacts.forTenant(tenantId).put({
    artifactId: entry.artifactId, organizationReference, mediaType: 'application/pdf',
    fileName: 'agreement.pdf', bytes: original, retryExact: true,
  })
  const encrypted = JSON.parse(await objects.get(retry.objectName))
  assert.deepEqual(Object.keys(encrypted), ['sealed'])
  for (const privateValue of [tenantId, organizationReference, entry.artifactId, 'agreement.pdf']) {
    assert.equal(JSON.stringify(encrypted).includes(privateValue), false)
  }
  await assert.rejects(index.read(holder, 'other-section', entry.entryId), hasCode('unavailable'))
  assert.deepEqual(await index.upload(holder, section, upload(original)), entry)
  const duplicate = await index.upload(holder, section, upload(original, {documentReference: 'urn:document:another-agreement'}))
  assert.notEqual(duplicate.entryId, entry.entryId)
  assert.equal(duplicate.artifactId, entry.artifactId)
  await assert.rejects(artifacts.get(entry.artifactId, organizationReference), /not found/u)
  await assert.rejects(artifacts.forTenant('tenant:other').get(entry.artifactId, organizationReference), /not found/u)
  const reopened = setup()
  assert.deepEqual(Buffer.from((await reopened.read(holder, section, entry.entryId)).bytes), original)
  const outsider = {...holder, tenantId: 'tenant:other'}
  assert.deepEqual(await index.list(outsider, section), {entries: []})
  await assert.rejects(index.read(outsider, section, entry.entryId), hasCode('unavailable'))
  await assert.rejects(index.list({...holder, active: false}, section), hasCode('forbidden'))
  const ref = {documentReference, classification, providerReference: 'approved:provider', providerDocumentReference: 'provider:agreement'}
  await assert.rejects(index.link({...holder, capabilities: ['linked-document:register']}, section, ref), hasCode('forbidden'))
  assert.equal(providerReads, 0)
  providerMediaType = 'text/plain'
  await assert.rejects(index.link(holder, section, ref), hasCode('invalid'))
  assert.equal(await linkedDocuments.read(holder, artifactId(changed), section), undefined)
  providerMediaType = 'application/pdf'
  withdrawDuringProviderRead = true
  await assert.rejects(index.link(holder, section, ref), hasCode('unavailable'))
  enabled = true
  withdrawDuringProviderRead = false
  assert.equal(await linkedDocuments.read(holder, artifactId(changed), section), undefined)
  assert.equal((await index.list(holder, section)).entries.length, 2)
  const linked = await index.link(holder, section, ref)
  assert.notEqual(linked.entryId, entry.entryId)
  assert.equal(linked.artifactId, artifactId(changed))
  assert.equal(await linkedDocuments.read(holder, linked.artifactId), undefined)
  assert.deepEqual(Buffer.from((await reopened.read(holder, section, linked.entryId)).bytes), changed)
  providerBytes = original
  await assert.rejects(reopened.read(holder, section, linked.entryId), hasCode('unavailable'))
  const beforeWithdrawal = providerReads
  enabled = false
  assert.deepEqual(await index.catalog(holder), [])
  await assert.rejects(index.read(holder, section, linked.entryId), hasCode('unavailable'))
  assert.equal(providerReads, beforeWithdrawal)
})

test('HTTP sections enforce their own scopes and publish only a governed original download', async t => {
  const {createServer} = await import('node:http')
  const {once} = await import('node:events')
  const {buildDidCommInlineBinaryAttachment} = await import('antifraud-data-utils-ts')
  const storage = new Map()
  const repository = new gateway.InMemorySectionDocumentIndexRepository()
  let onRecord
  let onList
  let duringCatalogResolution
  let canReadSection = true
  let quotaAvailable = true
  let duringUploadAdmission
  let duringArtifactWrite
  const index = new gateway.SectionDocumentIndex({
    repository: {
      async record(...args) {
        const entry = await repository.record(...args)
        onRecord?.()
        return entry
      },
      get: (...args) => repository.get(...args),
      async list(...args) {
        const page = await repository.list(...args)
        onList?.()
        return page
      },
    },
    artifactsForTenant: id => {
      assert.equal(id, tenantId)
      return {
        async put(value) {
          storage.set(value.artifactId, value)
          duringArtifactWrite?.()
        },
        async get(artifactId) { return storage.get(artifactId) },
      }
    },
    linkedDocuments: {},
    async admitDocumentUpload(source, placement, original) {
      assert.equal(source.employeeReference, holder.employeeReference)
      assert.equal(placement, 'section')
      assert.equal(original.artifactId, artifactId(original.bytes))
      if (!quotaAvailable) throw new gateway.DocumentUploadQuotaError('limit')
      duringUploadAdmission?.()
    },
    async resolvePolicy() {
      duringCatalogResolution?.()
      return [{id: section, label: 'Signed agreements', classifications: [{id: classification,
        label: 'Signed business record', mediaTypes: ['application/pdf']}], read: canReadSection, write: true}]
    },
  })
  let actor = holder
  const server = createServer(gateway.createAntifraudGatewayHttpHandler({
    sectionIndex: index, resolveActor: async credential => credential === 'holder' ? actor : undefined,
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise(resolve => server.close(resolve)))
  const root = '/v1/document-index/sections'
  const request = (path, method = 'GET', data) => fetch('http://127.0.0.1:' + server.address().port + root + path, {
    method, headers: {authorization: 'Bearer holder', ...(data && {'content-type': 'application/json'})},
    ...(data && {body: JSON.stringify(data)}),
  })
  assert.equal((await request('')).status, 200)
  for (const changed of [
    undefined,
    {...holder, assignmentReference: 'assignment:replacement'},
    {...holder, groupReferences: ['group:other']},
    {...holder, capabilities: ['document-section:read']},
  ]) {
    duringCatalogResolution = () => { actor = changed }
    const denied = await request('')
    assert.equal(denied.status, 404)
    assert.equal(denied.headers.get('cache-control'), 'no-store')
    const body = await denied.text()
    assert.equal(body.includes('Signed agreements'), false)
    assert.equal(body.includes(classification), false)
    actor = holder
  }
  duringCatalogResolution = undefined
  const currentCatalog = await request('')
  assert.equal(currentCatalog.status, 200)
  assert.equal((await currentCatalog.json()).sections[0].id, section)
  const file = upload(original)
  const attachmentId = 'urn:attachment:section-agreement'
  const body = {
    document: {
      manifest: {id: 'urn:manifest:section-agreement', name: 'Agreement', additionalType: classification, version: '1'},
      documents: [{id: documentReference, name: 'Original', additionalType: classification, version: '1',
        attachment: {id: attachmentId, mediaType: file.mediaType, contentSize: original.length,
          contentUrl: '/v1/confidential-artifacts/' + file.artifactId, digestAlgorithm: 'sha3-384',
          digest: createHash('sha3-384').update(original).digest('base64'), contentId: file.artifactId}}],
    },
    attachment: buildDidCommInlineBinaryAttachment({id: attachmentId, mediaType: file.mediaType, bytes: original}),
    fileName: file.fileName,
  }
  quotaAvailable = false
  const deniedUpload = await request('/agreements/uploads', 'POST', body)
  assert.equal(deniedUpload.status, 409)
  assert.equal(deniedUpload.headers.get('x-antifraud-upload-reason'), 'quota-limit')
  assert.deepEqual(await deniedUpload.json(), {error: 'The document storage limit has been reached.'})
  assert.equal(storage.size, 0)
  quotaAvailable = true
  duringUploadAdmission = () => { actor = {...holder, assignmentReference: 'assignment:replacement'} }
  assert.equal((await request('/agreements/uploads', 'POST', body)).status, 404)
  assert.equal(storage.size, 0)
  actor = holder
  duringUploadAdmission = undefined
  duringArtifactWrite = () => { actor = {...holder, assignmentReference: 'assignment:replacement'} }
  assert.equal((await request('/agreements/uploads', 'POST', body)).status, 404)
  actor = holder
  duringArtifactWrite = undefined
  assert.deepEqual(await (await request('/agreements')).json(), {entries: []})
  onRecord = () => { actor = {...holder, assignmentReference: 'assignment:replacement'} }
  const deniedReceipt = await request('/agreements/uploads', 'POST', body)
  assert.equal(deniedReceipt.status, 404)
  assert.ok(!(await deniedReceipt.text()).includes(documentReference))
  actor = holder
  onRecord = undefined
  const response = await request('/agreements/uploads', 'POST', body)
  assert.equal(response.status, 201, await response.clone().text())
  const entry = await response.json()
  const path = '/agreements/' + entry.entryId + '/file'
  const downloaded = await request(path)
  assert.equal(downloaded.status, 200)
  assert.equal(downloaded.headers.get('cache-control'), 'no-store')
  assert.equal(downloaded.headers.get('x-content-type-options'), 'nosniff')
  assert.deepEqual(Buffer.from(await downloaded.arrayBuffer()), original)
  assert.deepEqual(await (await request('/agreements')).json(), {entries: [entry]})
  onList = () => { actor = {...holder, assignmentReference: 'assignment:replacement'} }
  const afterReassignment = await request('/agreements')
  assert.equal(afterReassignment.status, 404)
  assert.ok(!(await afterReassignment.text()).includes(entry.documentReference))
  actor = holder
  onList = () => { canReadSection = false }
  const afterPolicyWithdrawal = await request('/agreements')
  assert.equal(afterPolicyWithdrawal.status, 404)
  assert.ok(!(await afterPolicyWithdrawal.text()).includes(entry.documentReference))
  const catalog = await (await request('')).json()
  assert.deepEqual(catalog.sections.map(({read, write}) => ({read, write})), [{read: false, write: true}])
  actor = {...holder, capabilities: ['confidential-artifact:read', 'confidential-artifact:write']}
  assert.equal((await request(path)).status, 403)
  assert.equal((await request('/agreements/uploads', 'POST', body)).status, 403)
})
