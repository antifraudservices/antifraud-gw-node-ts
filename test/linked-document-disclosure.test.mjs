// Flow contract: an authorized source binds an exact original in its own approved provider connection. Only the granted ERP connection can read it. Changed provider bytes, disconnection, cross-tenant registration revocation and stale in-flight provider assignments fail closed, with separate previously issued upload grants still reading their original. The approved HTTP provider receives only its configured credential and exact opaque path, including when a provider attempts a redirect. The QuickBooks reader resolves a selected company and invoice through approved admission and rejects changed or non-PDF content.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {
  createAntifraudGatewayHttpHandler, createHttpLinkedDocumentProvider, DocumentDisclosureManager, InMemoryDocumentDisclosureRepository,
  createAdmittedLinkedProviderResolver, InMemoryLinkedDocumentRepository, LinkedDocumentManager,
} from '../dist/index.js'

const owner = {
  tenantId: 'tenant:source', organizationReference: 'org:source', employeeReference: 'employee:source',
  active: true, groupReferences: ['group:billing'],
  capabilities: ['linked-document:register', 'document-disclosure:manage'],
}
const target = {
  tenantId: 'tenant:accounting', organizationReference: 'org:accounting', employeeReference: 'employee:accountant',
  assignmentReference: 'assignment:accounting', roleReference: 'role:bookkeeper', installationReference: 'installation:erpnext',
}
const bytes = Buffer.from('exact expected original')
const cid = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const command = {artifactId: cid, providerReference: 'provider:billing', documentReference: 'file:invoice-014'}
const share = {artifactId: cid, recipientReference: 'recipient:accountant', expiresAt: 1000}

test('validates the authorized provider binding and preserves exact source selection', {timeout: 10_000}, async t => {
  let providerBytes = bytes
  let enabled = true
  let invoiceAssignment = 'invoice-assignment:1'
  let pause
  const pauseProviderRead = () => {
    const entered = Promise.withResolvers()
    const resume = Promise.withResolvers()
    pause = {entered, resume}
    return pause
  }
  let providerReads = 0
  const artifact = input => ({bytes: input, mediaType: 'application/pdf', fileName: 'invoice.pdf'})
  const repository = new InMemoryLinkedDocumentRepository()
  const linkedDocuments = new LinkedDocumentManager({
    repository,
    async resolveProvider(source, provider, _section, documentReference) {
      if (!enabled || source.tenantId !== owner.tenantId || source.organizationReference !== owner.organizationReference
        || provider !== command.providerReference) return undefined
      if (documentReference !== command.documentReference || !invoiceAssignment) return undefined
      return {authorizationRevision: invoiceAssignment, async read(reference) {
        assert.equal(reference, command.documentReference)
        providerReads++
        const waiting = pause
        if (waiting) {
          pause = undefined
          waiting.entered.resolve()
          await waiting.resume.promise
        }
        return artifact(providerBytes)
      }}
    },
  })
  const disclosures = new DocumentDisclosureManager({
    repository: new InMemoryDocumentDisclosureRepository(), linkedDocuments,
    artifacts: {async get(id, organization) {
      assert.equal(id, cid)
      assert.equal(organization, owner.organizationReference)
      return {...artifact(bytes), fileName: 'uploaded-copy.pdf'}
    }},
    resolveRecipient: async ref => ref === share.recipientReference ? target : undefined,
    now: () => 100,
  })

  const prior = await disclosures.create(owner, share)
  await assert.rejects(linkedDocuments.register({...owner, tenantId: 'tenant:other'}, command), {code: 'unavailable'})
  await assert.rejects(linkedDocuments.register({...owner, capabilities: []}, command), {code: 'forbidden'})
  await assert.rejects(linkedDocuments.register(owner, {...command, documentReference: 'not/a/provider/reference'}), {code: 'invalid'})
  assert.equal(providerReads, 0)
  const beforeRegistration = pauseProviderRead()
  const rejectedRegistration = assert.rejects(linkedDocuments.register(owner, command), {code: 'unavailable'})
  await beforeRegistration.entered.promise
  invoiceAssignment = undefined
  beforeRegistration.resume.resolve()
  await rejectedRegistration
  assert.equal(await repository.get(owner, cid), undefined)
  invoiceAssignment = 'invoice-assignment:2'
  const registered = await linkedDocuments.register(owner, command)
  assert.deepEqual(registered, {artifactId: cid, mediaType: 'application/pdf', fileName: 'invoice.pdf'})
  assert.deepEqual(await linkedDocuments.register(owner, command), registered)
  const issued = await disclosures.create(owner, share)
  assert.equal((await disclosures.read(target, prior.id)).fileName, 'uploaded-copy.pdf')
  assert.equal((await disclosures.read(target, issued.id)).fileName, 'invoice.pdf')

  const server = createServer(createAntifraudGatewayHttpHandler({
    linkedDocuments,
    disclosures: {
      manager: disclosures,
      authenticateRecipient: async bearer => bearer === 'erp' ? target : undefined,
    },
    resolveActor: async token => token === 'owner' ? owner : undefined,
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const url = `http://127.0.0.1:${server.address().port}`
  const register = content => fetch(url + '/v1/linked-documents', {
    method: 'POST', headers: {authorization: 'Bearer owner', 'content-type': 'application/json'}, body: JSON.stringify(content),
  })
  const status = await register(command)
  assert.equal(status.status, 201)
  assert.deepEqual(await status.json(), registered)
  const before = providerReads
  assert.equal((await register({...command, providerUrl: 'https://example.invalid/unused'})).status, 400)
  assert.equal(providerReads, before)

  assert.equal((await register({...command, documentReference: 'file:unassigned'})).status, 404)
  const read = () => fetch(url + `/v1/document-disclosures/${issued.id}/file`, {headers: {authorization: 'Bearer erp'}})
  const ok = await read()
  assert.equal(ok.status, 200)
  assert.deepEqual(Buffer.from(await ok.arrayBuffer()), bytes)
  for (const replacement of ['invoice-assignment:3', undefined]) {
    const inFlight = pauseProviderRead()
    const pending = read()
    await inFlight.entered.promise
    invoiceAssignment = replacement
    inFlight.resume.resolve()
    const denied = await pending
    assert.equal(denied.status, 404)
    assert.equal((await denied.text()).includes(bytes.toString()), false)
    if (!invoiceAssignment) {
      const before = providerReads
      assert.equal((await read()).status, 404)
      assert.equal(providerReads, before)
    }
  }
  invoiceAssignment = 'invoice-assignment:4'
  assert.equal((await read()).status, 200)
  providerBytes = Buffer.alloc(bytes.length, 1)
  assert.equal((await read()).status, 404)
  providerBytes = bytes
  enabled = false
  assert.equal((await read()).status, 404)
  assert.equal((await disclosures.read(target, prior.id)).fileName, 'uploaded-copy.pdf')
  enabled = true
  await disclosures.revoke(owner, issued.id)
  const readsBeforeRevoked = providerReads
  assert.equal((await read()).status, 404)
  assert.equal(providerReads, readsBeforeRevoked)
})

test('reads an authenticated approved HTTP provider and refuses redirects and oversized responses', async t => {
  const requests = []
  const service = createServer((req, res) => {
    requests.push({url: req.url, authorized: req.headers.authorization === 'Bearer provider-fixture'})
    if (req.url === '/protected/file%3Aother') {
      res.writeHead(302, {location: '/unapproved'}).end()
      return
    }
    if (req.url === '/protected/file%3Alarge') {
      res.writeHead(200, {'content-type': 'application/pdf'})
      res.write(Buffer.alloc(25))
      res.end(Buffer.alloc(25))
      return
    }
    if (req.url !== '/protected/file%3Ainvoice-014' || req.headers.authorization !== 'Bearer provider-fixture') {
      res.writeHead(403).end()
      return
    }
    res.writeHead(200, {'content-type': 'application/pdf'}).end(bytes)
  })
  service.listen(0, '127.0.0.1')
  await once(service, 'listening')
  t.after(() => service.close())
  const config = {
    endpoint: `http://127.0.0.1:${service.address().port}/protected/`,
    allowLoopbackTest: true, maxBytes: 32,
    resolveBearer: async () => 'provider-fixture',
  }
  assert.throws(() => createHttpLinkedDocumentProvider({...config, allowLoopbackTest: false}))
  const provider = createHttpLinkedDocumentProvider(config)
  assert.deepEqual(Buffer.from((await provider.read('file:invoice-014')).bytes), bytes)
  await assert.rejects(provider.read('file:other'))
  await assert.rejects(provider.read('file:large'))
  await assert.rejects(provider.read('x/other'))
  assert.deepEqual(requests, [
    {url: '/protected/file%3Ainvoice-014', authorized: true},
    {url: '/protected/file%3Aother', authorized: true},
    {url: '/protected/file%3Alarge', authorized: true},
  ])
})

test('binds the exact QuickBooks PDF from the admitted company and invoice', async t => {
  const gateway = await import('../dist/index.js')
  const requests = []
  const original = Buffer.from('%PDF-1.4\nSynthetic QuickBooks invoice\n%%EOF\n')
  let response = original
  let revision = 'approved:one'
  const service = createServer((req, res) => {
    requests.push({url: req.url, accepted: req.headers.accept, authenticated: req.headers.authorization === 'Bearer sandbox-fixture'})
    res.writeHead(200, {'content-type': 'application/pdf'}).end(response)
  })
  service.listen(0, '127.0.0.1')
  await once(service, 'listening')
  t.after(() => service.close())
  const config = {
    environment: 'sandbox',
    loopbackTestOrigin: 'http://127.0.0.1:' + service.address().port,
    realmId: '12345',
    resolveBearer: async () => 'sandbox-fixture',
  }
  assert.throws(() => gateway.createQuickBooksInvoicePdfProvider({...config, environment: 'production'}))
  assert.throws(() => gateway.createQuickBooksInvoicePdfProvider({...config, loopbackTestOrigin: 'http://example.invalid'}))
  assert.throws(() => gateway.createQuickBooksInvoicePdfProvider({...config, realmId: '123/45'}))
  const provider = gateway.createQuickBooksInvoicePdfProvider(config)
  const resolveProvider = createAdmittedLinkedProviderResolver({
    async get(selection) {
      if (revision && selection.tenantId === owner.tenantId && selection.organizationReference === owner.organizationReference
        && selection.providerReference === 'provider:quickbooks' && selection.documentReference === '81' && !selection.section) {
        return {readerReference: 'reader:quickbooks-fixture', documentReference: '81', revision}
      }
    },
  }, async (_selection, readerReference) => readerReference === 'reader:quickbooks-fixture' ? provider : undefined)
  const manager = new LinkedDocumentManager({repository: new InMemoryLinkedDocumentRepository(), resolveProvider})
  const link = {providerReference: 'provider:quickbooks', documentReference: '81'}
  await assert.rejects(provider.read('81/99'), {code: 'invalid'})
  await assert.rejects(manager.registerFromProvider(owner, {...link, documentReference: '82'}), {code: 'unavailable'})
  await assert.rejects(manager.registerFromProvider({...owner, tenantId: 'tenant:foreign'}, link), {code: 'unavailable'})
  assert.equal(requests.length, 0)
  const indexed = await manager.registerFromProvider(owner, link)
  assert.equal(indexed.mediaType, 'application/pdf')
  assert.deepEqual(Buffer.from((await manager.read(owner, indexed.artifactId)).bytes), original)
  response = Buffer.concat([original, Buffer.from('changed form rendering')])
  await assert.rejects(manager.read(owner, indexed.artifactId), {code: 'unavailable'})
  response = Buffer.from('unexpected reply')
  await assert.rejects(provider.read('81'), {code: 'unavailable'})
  assert.deepEqual(requests, Array.from({length: 4}, () =>
    ({url: '/v3/company/12345/invoice/81/pdf', accepted: 'application/pdf', authenticated: true})))
  revision = undefined
  await assert.rejects(manager.read(owner, indexed.artifactId), {code: 'unavailable'})
  assert.equal(requests.length, 4)
})
