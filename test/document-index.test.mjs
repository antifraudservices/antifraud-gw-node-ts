// Flow contract: an authorized source files the exact uploaded or provider-hosted invoice in its own private index. A new Gateway process can list and recover the same invoice. Another tenant using the same organization string cannot see the entry, and changing bytes or repeating the upload cannot replace a version. A withdrawal during a page or original read blocks the in-flight disclosure. Revocation during upload admission or provider fetch cannot create an indexed invoice or release a filing receipt. The invoice PDF path accepts two MiB and rejects larger bytes or large envelopes for other document types. A mislabeled or malformed invoice cannot create an artifact or a provider binding.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import {NodeManagedWallet} from 'antifraud-sdk-node-ts'
import {
  buildSha3_384EvidenceContentIdFromDigest, buildDidCommInlineBinaryAttachment,
} from 'antifraud-data-utils-ts'
import {
  ConfidentialArtifactStore, createAntifraudGatewayHttpHandler, InMemoryGatewayObjectBackend,
  InvoiceDocumentIndex, InMemoryInvoiceDocumentIndexRepository, InMemoryLinkedDocumentRepository, LinkedDocumentManager,
  DocumentDisclosureManager, InMemoryDocumentDisclosureRepository,
} from '../dist/index.js'

const source = {
  tenantId: 'tenant:index-one', organizationReference: 'org:index-source', employeeReference: 'employee:index',
  assignmentReference: 'assignment:index', active: true, groupReferences: ['group:billing'],
  capabilities: ['confidential-artifact:write', 'confidential-artifact:read', 'linked-document:register', 'document-disclosure:manage'],
}
const accountant = {
  tenantId: 'tenant:accountant', organizationReference: 'org:accountant', employeeReference: 'employee:bookkeeper',
  assignmentReference: 'assignment:books', roleReference: 'role:bookkeeper', installationReference: 'installation:erpnext',
}
const invoiceType = 'https://schema.org/Invoice'
const base = '/v1/document-index/invoices'
const bytes = Buffer.from('%PDF-1.4\nsynthetic indexed original\n%%EOF\n')
const hosted = Buffer.from('%PDF-1.4\nsynthetic provider invoice\n%%EOF\n')
const hash = value => createHash('sha3-384').update(value).digest()
const id = value => buildSha3_384EvidenceContentIdFromDigest(hash(value))
const pdfId = id(bytes)
const hostedId = id(hosted)

function uploadBody(value = bytes, mediaType = 'application/pdf', fileName = 'invoice.pdf') {
  const attachmentId = 'urn:attachment:index-original'
  const doc = (reference, name) => ({id: reference, name, additionalType: invoiceType, version: '1'})
  return {
    document: {
      manifest: doc('urn:manifest:index-original', 'Invoice original'),
      documents: [{
        ...doc('urn:document:index-original', 'Original PDF'),
        attachment: {id: attachmentId, mediaType, contentSize: value.length,
          contentUrl: '/v1/confidential-artifacts/' + id(value), digestAlgorithm: 'sha3-384',
          digest: hash(value).toString('base64'), contentId: id(value)},
      }],
    },
    attachment: buildDidCommInlineBinaryAttachment({id: attachmentId, mediaType, bytes: value}),
    fileName,
  }
}

test('persists indexed originals independently of the request and keeps them private to source scope', async t => {
  const storedIndex = new InMemoryInvoiceDocumentIndexRepository()
  let sourceActor = source
  let afterPage
  let afterRecord
  let afterProviderRead
  let afterAdmission
  const repository = {
    async record(...args) {
      const entry = await storedIndex.record(...args)
      afterRecord?.()
      return entry
    },
    get: (...args) => storedIndex.get(...args),
    async list(...args) {
      const page = await storedIndex.list(...args)
      afterPage?.()
      return page
    },
  }
  const wallet = new NodeManagedWallet()
  await wallet.provision(source.organizationReference)
  const artifacts = new ConfidentialArtifactStore({
    objects: new InMemoryGatewayObjectBackend(), objectPrefix: 'index-proof:',
    wallet: {
      protectArtifact: (owner, value) => wallet.protectArtifactBytes(owner, value),
      unprotectArtifact: (owner, value) => wallet.unprotectArtifactBytes(owner, value),
    },
  })
  const disclosureRepository = new InMemoryDocumentDisclosureRepository()
  let providerBytes = hosted
  const bindings = new InMemoryLinkedDocumentRepository()
  const linkedDocuments = new LinkedDocumentManager({
    repository: bindings,
    async resolveProvider(scope, providerReference) {
      if (scope.tenantId === source.tenantId && providerReference === 'connection:billing') {
        return {async read(documentReference) {
          assert.equal(documentReference, 'invoice:014')
          afterProviderRead?.()
          return {bytes: providerBytes, mediaType: 'application/pdf', fileName: 'linked-invoice.pdf'}
        }}
      }
    },
  })
  async function start() {
    const index = new InvoiceDocumentIndex({repository, artifacts, linkedDocuments, now: () => new Date('2026-12-26T18:00:00Z')})
    const server = createServer(createAntifraudGatewayHttpHandler({
      invoiceIndex: index, linkedDocuments, artifacts,
      async admitDocumentUpload() { afterAdmission?.() },
      disclosures: {
        manager: new DocumentDisclosureManager({artifacts, linkedDocuments, repository: disclosureRepository,
          resolveRecipient: async reference => reference === 'connection:accountant' ? accountant : undefined}),
        authenticateRecipient: async token => token === 'erp' ? accountant : undefined,
      },
      resolveActor: async token => token === 'owner' ? sourceActor
        : token === 'other' ? {...source, tenantId: 'tenant:other'} : undefined,
    }))
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(() => { if (server.listening) server.close() })
    return {server, request: (path, token = 'owner', method = 'GET', body) =>
      fetch(`http://127.0.0.1:${server.address().port}${path}`, {
        method, headers: {authorization: `Bearer ${token}`, ...(body ? {'content-type': 'application/json'} : {})},
        ...(body ? {body: JSON.stringify(body)} : {}),
      })}
  }

  const created = await start()
  const providerRequest = {providerReference: 'connection:billing', documentReference: 'invoice:014'}
  await t.test('withdrawal during admission withholds upload and indexed entry', async () => {
    const value = Buffer.concat([bytes, Buffer.from('% withdrawn during admission')])
    afterAdmission = () => { sourceActor = {...source, assignmentReference: 'assignment:replacement'} }
    try {
      const result = await created.request('/v1/confidential-artifacts', 'owner', 'POST', uploadBody(value))
      assert.equal(result.status, 404)
      await assert.rejects(artifacts.get(id(value), source.organizationReference), /not found/u)
      assert.equal(await storedIndex.get(source, id(value)), undefined)
    } finally {
      afterAdmission = undefined
      sourceActor = source
    }
  })
  await t.test('loss of the link capability during provider fetch withholds binding and receipt', async () => {
    const value = Buffer.concat([hosted, Buffer.from('% withdrawn during provider fetch')])
    providerBytes = value
    afterProviderRead = () => {
      sourceActor = {...source, capabilities: source.capabilities.filter(capability => capability !== 'linked-document:register')}
    }
    try {
      const result = await created.request(base, 'owner', 'POST', providerRequest)
      assert.equal(result.status, 404)
      assert.equal(await bindings.get(source, id(value)), undefined)
      assert.equal(await storedIndex.get(source, id(value)), undefined)

      sourceActor = source
      await linkedDocuments.register(source, {...providerRequest, artifactId: id(value)})
      sourceActor = source
      const prebound = await created.request(base, 'owner', 'POST', {artifactId: id(value)})
      assert.equal(prebound.status, 404)
      assert.equal(await storedIndex.get(source, id(value)), undefined)
    } finally {
      afterProviderRead = undefined
      sourceActor = source
      providerBytes = hosted
    }
  })
  const malformedPdf = Buffer.from('An invoice description without PDF content.')
  const malformedXml = Buffer.from('<?xml version="1.0"?><Invoice><ID>1</Invoice>')
  for (const invalid of [
    uploadBody(malformedPdf),
    uploadBody(bytes, 'application/pdf', 'invoice.txt'),
    uploadBody(malformedXml, 'application/xml', 'invoice.xml'),
  ]) {
    assert.equal((await created.request('/v1/confidential-artifacts', 'owner', 'POST', invalid)).status, 400)
  }
  await assert.rejects(artifacts.get(id(malformedPdf), source.organizationReference))
  await assert.rejects(artifacts.get(id(malformedXml), source.organizationReference))
  assert.deepEqual((await (await created.request(base)).json()).entries, [])
  afterRecord = () => { sourceActor = {...source, assignmentReference: 'assignment:replacement'} }
  try {
    const result = await created.request('/v1/confidential-artifacts', 'owner', 'POST', uploadBody())
    assert.equal(result.status, 404)
    assert.ok(!(await result.text()).includes(pdfId))
  } finally {
    afterRecord = undefined
    sourceActor = source
  }
  for (let attempt = 0; attempt < 2; attempt++) {
    const put = await created.request('/v1/confidential-artifacts', 'owner', 'POST', uploadBody())
    assert.equal(put.status, 201)
    const receipt = await put.json()
    assert.equal(receipt.artifact.artifactId, pdfId)
    assert.equal(receipt.indexEntry.artifactId, pdfId)
  }
  providerBytes = malformedPdf
  assert.equal((await created.request(base, 'owner', 'POST', providerRequest)).status, 400)
  assert.equal(await bindings.get(source, id(malformedPdf)), undefined)
  providerBytes = hosted
  const linked = await created.request(base, 'owner', 'POST', providerRequest)
  assert.equal(linked.status, 201)
  assert.equal((await linked.json()).artifactId, hostedId)
  assert.equal((await created.request(base, 'owner', 'POST', {artifactId: hostedId})).status, 201)
  assert.equal((await created.request(base, 'other', 'POST', providerRequest)).status, 404)
  assert.equal((await created.request(base, 'owner', 'POST', {...providerRequest, url: 'https://unused.example'})).status, 400)
  assert.equal((await created.request(base, 'other', 'POST', {artifactId: hostedId})).status, 404)
  await new Promise(resolve => created.server.close(resolve))

  const reopened = await start()
  const visible = await reopened.request(base)
  assert.equal(visible.status, 200)
  assert.equal(visible.headers.get('cache-control'), 'no-store')
  const {entries} = await visible.json()
  assert.equal(entries.length, 2)
  assert.deepEqual(entries.map(item => item.artifactId).toSorted(), [pdfId, hostedId].toSorted())
  assert.equal(entries[0].classification, invoiceType)
  assert.deepEqual((await (await reopened.request(base, 'other')).json()).entries, [])
  const linkedPath = base + '/' + hostedId + '/file'
  assert.equal((await reopened.request(linkedPath, 'other')).status, 404)
  const direct = await reopened.request(base + '/' + pdfId + '/file')
  assert.deepEqual(Buffer.from(await direct.arrayBuffer()), bytes)
  assert.deepEqual(Buffer.from(await (await reopened.request(linkedPath)).arrayBuffer()), hosted)
  const shareAt = artifactId => base + '/' + artifactId + '/disclosures'
  const pdfShares = shareAt(pdfId)
  const linkedShares = shareAt(hostedId)
  const grantRequest = {recipientReference: 'connection:accountant', expiresAt: Date.now() + 60_000}
  assert.equal((await reopened.request(pdfShares, 'owner', 'POST', {...grantRequest, expiresAt: Date.now() + 31 * 86_400_000})).status, 400)
  const grants = await Promise.all([pdfShares, linkedShares].map(path => reopened.request(path, 'owner', 'POST', grantRequest)))
  assert.deepEqual(grants.map(response => response.status), [201, 201])
  const [pdfGrant, linkedGrant] = await Promise.all(grants.map(response => response.json()))
  const managed = await (await reopened.request(pdfShares)).json()
  assert.deepEqual(managed.entries.map(entry => [entry.id, entry.recipientReference]), [[pdfGrant.id, 'connection:accountant']])
  assert.equal((await reopened.request(pdfShares, 'other')).status, 404)
  const recipientOriginal = grant => reopened.request(`/v1/document-disclosures/${grant.id}/file`, 'erp')
  assert.deepEqual(Buffer.from(await (await recipientOriginal(pdfGrant)).arrayBuffer()), bytes)
  assert.deepEqual(Buffer.from(await (await recipientOriginal(linkedGrant)).arrayBuffer()), hosted)
  assert.equal((await reopened.request(linkedShares + '/' + pdfGrant.id, 'owner', 'DELETE')).status, 404)
  assert.equal((await reopened.request(pdfShares + '/' + pdfGrant.id, 'other', 'DELETE')).status, 404)
  assert.equal((await reopened.request(pdfShares + '/' + pdfGrant.id, 'owner', 'DELETE')).status, 204)
  assert.equal((await recipientOriginal(pdfGrant)).status, 404)
  assert.deepEqual((await (await reopened.request(pdfShares)).json()).entries, [])
  assert.equal((await recipientOriginal(linkedGrant)).status, 200)
  afterPage = () => { sourceActor = {...source, assignmentReference: 'assignment:replacement'} }
  const withdrawnPage = await reopened.request(base)
  assert.equal(withdrawnPage.status, 404)
  assert.ok(!(await withdrawnPage.text()).includes(hostedId))
  afterPage = undefined
  sourceActor = source
  afterProviderRead = () => { sourceActor = undefined }
  const withdrawnFile = await reopened.request(linkedPath)
  assert.equal(withdrawnFile.status, 404)
  assert.ok(!(await withdrawnFile.text()).includes(hosted.toString()))
  afterProviderRead = undefined
  sourceActor = source
  providerBytes = Buffer.concat([hosted, Buffer.from(' ')])
  assert.equal((await reopened.request(linkedPath)).status, 404)
  assert.equal((await reopened.request(base + '?cursor=invalid/cursor')).status, 400)
  const validXml = Buffer.from('<?xml version="1.0" encoding="UTF-8"?><Invoice><Reference>1</Reference></Invoice>')
  const xmlEntry = await reopened.request('/v1/confidential-artifacts', 'owner', 'POST',
    uploadBody(validXml, 'text/xml', 'INVOICE.XML'))
  assert.equal(xmlEntry.status, 201)
  const xmlDownload = await reopened.request(base + '/' + id(validXml) + '/file')
  assert.equal(xmlDownload.status, 200)
  assert.equal(xmlDownload.headers.get('x-content-type-options'), 'nosniff')
  assert.deepEqual(Buffer.from(await xmlDownload.arrayBuffer()), validXml)

  const boundary = 2 * 1024 * 1024
  const large = Buffer.concat([bytes, Buffer.alloc(boundary - bytes.length, 32)])
  const oversized = Buffer.concat([large, Buffer.from(' ')])
  const largeUpload = await reopened.request('/v1/confidential-artifacts', 'owner', 'POST', uploadBody(large))
  assert.equal(largeUpload.status, 201)
  const largeFile = await reopened.request(base + '/' + id(large) + '/file')
  assert.equal(largeFile.status, 200)
  assert.deepEqual(Buffer.from(await largeFile.arrayBuffer()), large)
  assert.equal((await reopened.request('/v1/confidential-artifacts', 'owner', 'POST', uploadBody(oversized))).status, 400)
  assert.equal(await storedIndex.get(source, id(oversized)), undefined)

  const longXml = Buffer.from('<Invoice>' + ' '.repeat(1024 * 1024) + '</Invoice>')
  assert.equal((await reopened.request('/v1/confidential-artifacts', 'owner', 'POST',
    uploadBody(longXml, 'application/xml', 'invoice.xml'))).status, 400)
  assert.equal(await storedIndex.get(source, id(longXml)), undefined)
})
