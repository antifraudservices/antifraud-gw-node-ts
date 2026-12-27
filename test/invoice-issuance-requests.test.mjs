// Flow contract: prepare and rediscover only the supplier's addressed invoice request. Concurrent retries bind one exact version. A changed draft, recipient, assignment or source copy cannot reuse the request.
import assert from 'node:assert/strict'
import {createHash, generateKeyPairSync} from 'node:crypto'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as gw from '../dist/index.js'

const hash = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const issuer = {tenantId: 'tenant:supplier', organizationReference: 'org:supplier', employeeReference: 'employee:clerk',
  assignmentReference: 'assignment:billing', active: true, groupReferences: ['group:billing'], capabilities: ['invoice:issue-proof']}
const buyer = {tenantId: 'tenant:farm', organizationReference: 'org:farm'}
const originals = [Buffer.from('%PDF-1.4\nSynthetic invoice\n%%EOF'), Buffer.from('<Invoice/>')]
  .map((bytes, index) => ({bytes, origin: index ? 'linked' : 'uploaded', role: index ? 'invoice-ubl' : 'invoice-pdf',
    mediaType: index ? 'application/xml' : 'application/pdf', artifactId: hash(bytes)}))
const manifest = {issuerReference: issuer.organizationReference, invoiceReference: 'INVOICE-129',
  documents: originals.map(({artifactId, mediaType, role}) => ({contentId: artifactId, mediaType, role}))}
const key = {...generateKeyPairSync('ml-dsa-65').publicKey.export({format: 'jwk'}), kid: 'supplier:key'}

test('records, lists and reopens only the current invoice addressed to the authenticated actor', async t => {
  let source = 'current'
  let reads = 0
  let keyReads = 0
  let records = 0
  const requests = new Map()
  const invoiceIssuing = new gw.InvoiceIssuingManager({
    requests: {
      async resolveInvoice(participant, invoiceReference) {
        if (participant.assignmentReference !== issuer.assignmentReference || invoiceReference !== 'approved-129'
          || source === 'withdrawn') return
        return {participant: issuer, recipient: source === 'different-buyer' ? {...buyer, tenantId: 'tenant:switched'} : buyer,
          issuerReference: issuer.organizationReference, expiresAt: 1800000000000,
          manifestBytes: Buffer.from(JSON.stringify(source === 'revised' ? {...manifest, invoiceReference: 'REVISION-2'} : manifest)),
          originals: originals.map(({artifactId, origin}) => ({artifactId, origin: source === 'new-location' ? 'uploaded' : origin})),
        }
      },
      repository: {
        async record(participant, entry) {
          assert.deepEqual(participant, {tenantId: issuer.tenantId, organizationReference: issuer.organizationReference,
            employeeReference: issuer.employeeReference, assignmentReference: issuer.assignmentReference})
          records++
          if (!requests.has(entry.requestId)) requests.set(entry.requestId, entry)
          return requests.get(entry.requestId)
        },
        async get(participant, id) {
          if (participant.assignmentReference === issuer.assignmentReference && source !== 'unavailable-readback') return requests.get(id)
        },
        async list(participant) {
          return {entries: participant.assignmentReference === issuer.assignmentReference ? [...requests.values()] : []}
        },
      },
    },
    decodeManifest: bytes => JSON.parse(Buffer.from(bytes)),
    async resolveSignerKey() {keyReads++; return key},
    async resolveTrustedIssuer(reference) {return {reference, key}},
    async readOriginal(_, reference) {
      reads++
      if (source === 'changed-copy') return Buffer.from('substituted')
      return originals.find(item => item.artifactId === reference.artifactId && item.origin === reference.origin)?.bytes
    },
    now: () => 1798392602000,
  })
  const server = createServer(gw.createAntifraudGatewayHttpHandler({invoiceIssuing,
    resolveActor: async token => token === 'supplier' ? issuer : token === 'other-assignment'
      ? {...issuer, assignmentReference: 'assignment:unaddressed'} : token === 'unscoped' ? {...issuer, capabilities: ['fulfillment:request']} : undefined,
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const fetchFrom = (path, token = 'supplier', data) => fetch(
    `http://127.0.0.1:${server.address().port}/v1/document-index/invoice-issuance/${path}`,
    {headers: {authorization: 'Bearer ' + token, 'content-type': 'application/json'},
      ...(data && {method: 'POST', body: JSON.stringify(data)})},
  )
  const command = {invoiceReference: 'approved-129'}
  assert.equal((await fetchFrom('requests', 'unscoped', command)).status, 403)
  assert.equal((await fetchFrom('requests', 'other-assignment', command)).status, 404)
  assert.equal((await fetchFrom('requests', 'supplier', {...command, buyer})).status, 400)
  assert.equal(keyReads, 0)
  assert.equal(reads, 0)
  source = 'changed-copy'
  assert.equal((await fetchFrom('requests', 'supplier', command)).status, 404)
  assert.equal(records, 0)
  source = 'current'
  const results = await Promise.all([fetchFrom('requests', 'supplier', command), fetchFrom('requests', 'supplier', command)])
  assert.deepEqual(results.map(result => result.status), [201, 201])
  const [first, second] = await Promise.all(results.map(result => result.json()))
  assert.deepEqual(first, second)
  assert.match(first.requestId, /^request:[0-9a-f]{64}$/u)
  assert.deepEqual(Object.keys(first).sort(), ['expiresAt', 'invoiceReference', 'manifestVersion', 'requestId'])
  assert.equal(first.invoiceReference, manifest.invoiceReference)
  assert.equal(requests.size, 1)
  assert.deepEqual(Object.keys(requests.get(first.requestId)).sort(), ['invoiceReference', 'requestId'])
  const list = await fetchFrom('requests')
  assert.equal(list.headers.get('cache-control'), 'no-store')
  assert.deepEqual(await list.json(), {entries: [first]})
  assert.deepEqual(await (await fetchFrom('requests', 'other-assignment')).json(), {entries: []})
  const review = first.requestId + '/signing-request'
  assert.equal((await fetchFrom(review, 'other-assignment')).status, 404)
  assert.equal((await fetchFrom(review)).status, 200)
  for (const stale of ['withdrawn', 'revised', 'different-buyer', 'new-location']) {
    source = stale
    assert.equal((await fetchFrom(review)).status, 404, stale)
    assert.deepEqual(await (await fetchFrom('requests')).json(), {entries: []}, stale)
  }
  source = 'unavailable-readback'
  assert.equal((await fetchFrom('requests', 'supplier', command)).status, 404)
})
