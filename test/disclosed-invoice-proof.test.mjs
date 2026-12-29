// Flow contract: an active grant from the invoice index permits an accounting installation to check the exact invoice proof. General file grants, different installations and withdrawn grants cannot obtain proof status. A withdrawal during verification suppresses an otherwise valid result. The legacy response includes no other original identifiers or issuer details. An explicit request for the signed representation authorizes the same exact proof and respects withdrawal. Two current installation grants for the exact signed invoice allow access to its checkout receipt, with revocation rechecked after reading.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import {
  createAntifraudGatewayHttpHandler, DocumentDisclosureManager, InMemoryDocumentDisclosureRepository,
} from '../dist/index.js'

test('a scoped disclosure gives accounting a minimal proof receipt until withdrawal', async t => {
  const bytes = Buffer.from('synthetic invoice PDF')
  const artifactId = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
  const manifestVersion = buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update('synthetic manifest').digest())
  const source = {tenantId: 'tenant:owner', organizationReference: 'org:owner', employeeReference: 'employee:owner',
    active: true, groupReferences: ['group:billing'], capabilities: ['document-disclosure:manage']}
  const recipient = {tenantId: 'tenant:accounting', organizationReference: 'org:accounting',
    employeeReference: 'employee:bookkeeper', assignmentReference: 'assignment:accounting',
    roleReference: 'role:accountant', installationReference: 'installation:erp'}
  const manager = new DocumentDisclosureManager({
    repository: new InMemoryDocumentDisclosureRepository(),
    resolveRecipient: async ref => ref === 'connection:accounting' ? recipient : undefined,
    artifacts: {async get() {return {bytes, fileName: 'invoice.pdf', mediaType: 'application/pdf'}}},
  })
  const command = {artifactId, recipientReference: 'connection:accounting', expiresAt: Date.now() + 10_000}
  const invoice = await manager.createForInvoice(source, command, 'uploaded')
  const general = await manager.create(source, command)
  const entered = Promise.withResolvers()
  const resume = Promise.withResolvers()
  let hold = false
  let checks = 0
  let fulfillmentVerified = false
  const server = createServer(createAntifraudGatewayHttpHandler({
    resolveActor: async token => token === 'owner' ? source : undefined,
    invoiceProofVerification: {async checkForGrant(scope, id, origin) {
      assert.deepEqual(scope, {tenantId: source.tenantId, organizationReference: source.organizationReference})
      assert.equal(id, artifactId)
      assert.equal(origin, 'uploaded')
      checks++
      if (hold) {
        entered.resolve()
        await resume.promise
      }
      return {status: 'verified', artifactId, manifestVersion, representation: 'invoice-pdf', issuerReference: 'org:supplier', invoiceReference: 'private-bill', ...(fulfillmentVerified ? {acceptedFulfillmentOriginals: 1} : {})}
    }},
    disclosures: {manager, authenticateRecipient: async token => token === 'erp' ? recipient
      : token === 'wrong' ? {...recipient, installationReference: 'installation:other'} : undefined},
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const request = (id, {token = 'erp', suffix = '', method = 'GET'} = {}) => fetch(
    `http://127.0.0.1:${server.address().port}/v1/document-disclosures/${id}/verification${suffix}`,
    {method, headers: {authorization: 'Bearer ' + token}},
  )
  assert.equal((await request(invoice.id, {token: 'owner'})).status, 401)
  assert.equal((await request(invoice.id, {token: 'wrong'})).status, 404)
  assert.equal((await request(general.id)).status, 404)
  assert.equal((await request(invoice.id, {token: 'owner', method: 'DELETE'})).status, 404)
  assert.equal((await request(invoice.id, {suffix: '?issuer=other'})).status, 400)
  assert.equal(checks, 0)
  const result = await request(invoice.id)
  assert.equal(result.status, 200)
  assert.equal(result.headers.get('cache-control'), 'no-store')
  assert.deepEqual(await result.json(), {status: 'verified', artifactId, manifestVersion})
  fulfillmentVerified = true
  assert.deepEqual(await (await request(invoice.id)).json(), {status: 'verified', artifactId, manifestVersion, acceptedFulfillmentOriginals: 1})
  assert.equal((await request(general.id, {suffix: '?representation=1'})).status, 404)
  assert.equal((await request(invoice.id, {token: 'wrong', suffix: '?representation=1'})).status, 404)
  assert.equal((await request(invoice.id, {suffix: '?representation=1&representation=1'})).status, 400)
  const detailed = await request(invoice.id, {suffix: '?representation=1'})
  assert.equal(detailed.status, 200)
  assert.deepEqual(await detailed.json(), {status: 'verified', artifactId, manifestVersion,
    representation: 'invoice-pdf', acceptedFulfillmentOriginals: 1})
  hold = true
  const pending = request(invoice.id, {suffix: '?representation=1'})
  await entered.promise
  await manager.revoke(source, invoice.id)
  resume.resolve()
  assert.equal((await pending).status, 404)
  assert.equal((await request(invoice.id)).status, 404)
  assert.equal(checks, 4)
})

test('the exact checkout receipt requires both signed invoice grants at the same installation', async t => {
  const idFor = value => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(value).digest())
  const receipt = Buffer.from(JSON.stringify({
    invoiceReference: 'professional-licence', receiptReference: 'professional-licence-payment-receipt',
    environment: 'sandbox', verifiedAt: '2026-12-29T10:00:00Z', paymentStatus: 'paid', amountTotalMinor: 387, currency: 'CAD',
  }) + '\n')
  const pdfArtifactId = idFor('pdf')
  const ublArtifactId = idFor('ubl')
  const receiptArtifactId = idFor(receipt)
  const manifestVersion = idFor('manifest')
  const owner = {tenantId: 'tenant:buyer', organizationReference: 'org:buyer'}
  const actor = {...owner, employeeReference: 'employee:owner', active: true,
    groupReferences: ['group:billing'], capabilities: ['document-disclosure:manage']}
  const recipient = {tenantId: 'tenant:accountant', organizationReference: 'org:accountant',
    employeeReference: 'employee:bookkeeper', assignmentReference: 'assignment:billing',
    roleReference: 'role:accountant', installationReference: 'installation:erp'}
  const entered = Promise.withResolvers()
  const resume = Promise.withResolvers()
  let hold = false
  let reads = 0
  let mismatch = false
  const manager = new DocumentDisclosureManager({
    repository: new InMemoryDocumentDisclosureRepository(),
    resolveRecipient: async ref => ref === 'connection:erp' ? recipient : undefined,
    artifacts: {async get(id) {
      if (id === receiptArtifactId) {
        reads++
        if (hold) {
          entered.resolve()
          await resume.promise
        }
        return {bytes: receipt, mediaType: 'application/json', fileName: 'payment-receipt.json'}
      }
      return {bytes: Buffer.from(id === pdfArtifactId ? 'pdf' : 'ubl'), mediaType: 'application/pdf', fileName: 'invoice.pdf'}
    }},
    async findCheckoutReceipt(scope, originals) {
      assert.deepEqual(scope, owner)
      assert.deepEqual(originals, {pdfArtifactId, ublArtifactId})
      return receiptArtifactId
    },
  })
  const grant = artifactId => manager.createForInvoice(actor, {
    artifactId, recipientReference: 'connection:erp', expiresAt: Date.now() + 60_000,
  }, 'uploaded')
  const pdf = await grant(pdfArtifactId)
  const ubl = await grant(ublArtifactId)
  const server = createServer(createAntifraudGatewayHttpHandler({
    resolveActor: async () => undefined,
    disclosures: {manager, authenticateRecipient: async token => token === 'erp' ? recipient
      : token === 'other' ? {...recipient, installationReference: 'installation:wrong'} : undefined},
    invoiceProofVerification: {async checkForGrant(_scope, artifactId) {
      const isPdf = artifactId === pdfArtifactId
      return {status: 'verified', artifactId, manifestVersion: mismatch && !isPdf ? idFor('other') : manifestVersion,
        representation: isPdf ? 'invoice-pdf' : 'invoice-ubl', invoiceReference: 'professional-licence', issuerReference: 'org:seller'}
    }},
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const request = (token = 'erp', ublId = ubl.id) => fetch(
    `http://127.0.0.1:${server.address().port}/v1/document-disclosures/${pdf.id}/checkout-receipt?ubl=${ublId}`,
    {headers: {authorization: 'Bearer ' + token}},
  )
  assert.equal((await request('other')).status, 404)
  assert.equal((await request('erp', pdf.id)).status, 404)
  mismatch = true
  assert.equal((await request()).status, 404)
  mismatch = false
  assert.equal(reads, 0)
  const success = await request()
  assert.equal(success.status, 200)
  assert.equal(success.headers.get('cache-control'), 'no-store')
  assert.equal(success.headers.get('x-antifraud-content-id'), receiptArtifactId)
  assert.deepEqual(Buffer.from(await success.arrayBuffer()), receipt)
  hold = true
  const pending = request()
  await entered.promise
  await manager.revoke(actor, ubl.id)
  resume.resolve()
  assert.equal((await pending).status, 404)
  assert.equal((await request()).status, 404)
  assert.equal(reads, 2)
})
