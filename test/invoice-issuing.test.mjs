// Flow contract: the review manifest and one version-pinned original are independently authorized. Only the addressed supplier assignment may review canonical invoice bytes or submit the enrolled organization's detached proof. Stale originals or revoked authority prevent either representation from binding. Success requires exact readback for both the PDF and accounting XML and a current issuer through standing access synchronization.
import assert from 'node:assert/strict'
import {createHash, generateKeyPairSync, sign, verify} from 'node:crypto'
import {once} from 'node:events'
import {createServer} from 'node:http'
import test from 'node:test'
import {buildSha3_384EvidenceContentIdFromDigest} from 'antifraud-data-utils-ts'
import * as gw from '../dist/index.js'

const hash = bytes => buildSha3_384EvidenceContentIdFromDigest(createHash('sha3-384').update(bytes).digest())
const issuer = {tenantId: 'tenant:supplier', organizationReference: 'org:supplier', employeeReference: 'employee:clerk',
  assignmentReference: 'assignment:billing', active: true, groupReferences: ['group:billing'], capabilities: ['invoice:issue-proof']}
const recipient = {tenantId: 'tenant:farm', organizationReference: 'org:farm'}
const originals = [
  {bytes: Buffer.from('%PDF-1.4\nSynthetic invoice\n%%EOF'), origin: 'uploaded', role: 'invoice-pdf', mediaType: 'application/pdf'},
  {bytes: Buffer.from('<Invoice/>'), origin: 'linked', role: 'invoice-ubl', mediaType: 'application/xml'},
  {bytes: Buffer.from('%PDF-1.4\nSynthetic delivery acceptance\n%%EOF'), origin: 'linked', role: 'receipt', mediaType: 'application/pdf'},
].map(input => ({...input, artifactId: hash(input.bytes)}))
const manifest = {issuerReference: issuer.organizationReference, invoiceReference: 'INVOICE-129',
  documents: originals.map(({artifactId, mediaType, role}) => ({contentId: artifactId, mediaType, role}))}
const manifestBytes = Buffer.from(JSON.stringify(manifest))
const version = hash(manifestBytes)
const {privateKey, publicKey} = generateKeyPairSync('ml-dsa-65')
const key = {...publicKey.export({format: 'jwk'}), kid: 'supplier:key'}
const header = Buffer.from(JSON.stringify({alg: key.alg, kid: key.kid})).toString('base64url')
const signingInput = Buffer.concat([Buffer.from(header + '.'), manifestBytes])
const proof = header + '..' + sign(null, signingInput, privateKey).toString('base64url')

test('supplier proof issuance checks scoped review, detached proof, revocation and exact buyer readback', async t => {
  let state = 'valid'
  let reads = 0
  let writes = 0
  let synchronized = 0
  const stored = new Map()
  const invoiceIssuing = new gw.InvoiceIssuingManager({
    async resolveRequest(scope, id) {
      if (id !== 'bill-129' || scope.tenantId !== issuer.tenantId || state === 'request-revoked') return
      return {participant: issuer, recipient, issuerReference: issuer.organizationReference,
        manifestBytes, originals: originals.map(({artifactId, origin}) => ({artifactId, origin})),
        expiresAt: state === 'expired' ? 0 : Number.MAX_SAFE_INTEGER}
    },
    decodeManifest: bytes => JSON.parse(Buffer.from(bytes).toString()),
    async resolveSignerKey() {return key},
    async resolveTrustedIssuer(reference, scope) {
      assert.equal(reference, issuer.organizationReference)
      assert.deepEqual(scope, recipient)
      if (state !== 'trust-revoked') return {reference, key}
    },
    async readOriginal(scope, {artifactId, origin}) {
      reads++
      assert.deepEqual(scope, recipient)
      const original = originals.find(item => item.artifactId === artifactId && item.origin === origin)
      return state === 'changed' && origin === 'linked' ? Buffer.from('changed bytes') : original?.bytes
    },
    async verify(input) {
      assert.equal(input.trustedIssuer.key.kid, key.kid)
      assert.deepEqual(input.originals.map(item => hash(item.bytes)), originals.map(item => item.artifactId))
      const [protectedHeader, , signature] = input.proof.split('.')
      assert.equal(protectedHeader, header)
      assert.ok(verify(null, Buffer.concat([Buffer.from(header + '.'), Buffer.from(input.manifestBytes)]),
        publicKey, Buffer.from(signature, 'base64url')))
      if (state === 'withdraw-during-verification') state = 'request-revoked'
      if (state === 'change-during-verification') state = 'changed'
      return {manifest, versionId: version}
    },
    repository: {
      async bind(scope, ids, evidence) {
        assert.deepEqual(scope, recipient)
        assert.deepEqual(ids, originals.slice(0, 2).map(item => item.artifactId))
        if (stored.size) return [...stored.values()].every(value => value.proof === evidence.proof)
        for (const id of ids) stored.set(id, evidence)
        writes++
        return true
      },
      async get(scope, id) {
        assert.deepEqual(scope, recipient)
        if (state === 'withdraw-during-readback') state = 'request-revoked'
        return state === 'readback-missing' && id === originals[1].artifactId ? undefined : stored.get(id)
      },
    },
  }, async (_buyer, _issuerReference, _version, _originals, requireCurrent) => {
    if (state === 'withdraw-during-synchronization') {
      state = 'request-revoked'
      await requireCurrent()
    }
    synchronized++
  })
  const review = await invoiceIssuing.prepareManifest(issuer, 'bill-129', async () => issuer)
  assert.equal(review.manifestVersion, version)
  assert.deepEqual(Buffer.from(review.payload), manifestBytes)
  assert.equal(reads, 0)
  const attachment = originals[1]
  const selection = {manifestVersion: version, artifactId: attachment.artifactId}
  const document = await invoiceIssuing.readReviewOriginal(issuer, 'bill-129', selection, async () => issuer)
  assert.deepEqual(Buffer.from(document.bytes), attachment.bytes)
  assert.equal(document.contentId, attachment.artifactId)
  assert.equal(reads, 1)
  await assert.rejects(invoiceIssuing.readReviewOriginal(issuer, 'bill-129',
    {...selection, manifestVersion: hash(Buffer.from('another manifest'))}, async () => issuer), {code: 'unavailable'})
  await assert.rejects(invoiceIssuing.readReviewOriginal(issuer, 'bill-129',
    {...selection, artifactId: hash(Buffer.from('an unlisted original'))}, async () => issuer), {code: 'unavailable'})
  assert.equal(reads, 1)
  state = 'changed'
  await assert.rejects(invoiceIssuing.readReviewOriginal(issuer, 'bill-129', selection, async () => issuer), {code: 'unavailable'})
  state = 'valid'
  await assert.rejects(invoiceIssuing.readReviewOriginal(issuer, 'bill-129', selection, async () => {
    state = 'request-revoked'
    return issuer
  }), {code: 'unavailable'})
  state = 'valid'
  reads = 0
  const server = createServer(gw.createAntifraudGatewayHttpHandler({invoiceIssuing,
    resolveActor: async token => ({supplier: issuer,
      wrong: {...issuer, assignmentReference: 'assignment:despatch'},
      buyer: {...issuer, ...recipient},
      unscoped: {...issuer, capabilities: ['fulfillment:request']}})[token],
  }))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  const send = (token, method = 'GET', data = {manifestVersion: version, proof}) => fetch(
    `http://127.0.0.1:${server.address().port}/v1/document-index/invoice-issuance/bill-129/${method === 'GET' ? 'signing-request' : 'proofs'}`,
    {method, headers: {authorization: 'Bearer ' + token, 'content-type': 'application/json'},
      ...(method === 'POST' && {body: JSON.stringify(data)})},
  )
  assert.equal((await send('wrong')).status, 404)
  assert.equal((await send('buyer')).status, 404)
  assert.equal((await send('unscoped')).status, 403)
  assert.equal(reads, 0)
  const response = await send('supplier')
  assert.equal(response.status, 200)
  assert.equal(response.headers.get('cache-control'), 'no-store')
  const draft = await response.json()
  assert.equal(draft.manifestVersion, version)
  assert.equal(draft.keyId, key.kid)
  assert.deepEqual(Buffer.from(draft.payload, 'base64'), manifestBytes)
  assert.deepEqual(draft.originals.map(({original}) => Buffer.from(original, 'base64')), originals.map(item => item.bytes))
  assert.equal((await send('supplier', 'POST', {manifestVersion: version, proof, recipient})).status, 400)
  assert.equal((await send('supplier', 'POST', {manifestVersion: version, proof: header + '..Zm9yZ2Vk'})).status, 400)
  assert.equal((await send('supplier', 'POST', {manifestVersion: hash(Buffer.from('stale')), proof})).status, 404)
  for (const failure of ['expired', 'changed', 'trust-revoked', 'withdraw-during-verification', 'change-during-verification']) {
    state = failure
    assert.equal((await send('supplier', 'POST')).status, 404, failure)
  }
  assert.equal(writes, 0)
  for (const withdrawal of ['withdraw-during-readback', 'withdraw-during-synchronization']) {
    state = withdrawal
    const denied = await send('supplier', 'POST')
    assert.equal(denied.status, 404, withdrawal)
    assert.equal((await denied.text()).includes(version), false)
    assert.equal(stored.size, 2)
    assert.equal(synchronized, 0)
  }
  state = 'valid'
  const result = await send('supplier', 'POST')
  assert.equal(result.status, 200)
  assert.deepEqual(await result.json(), {status: 'registered', manifestVersion: version})
  assert.equal((await send('supplier', 'POST')).status, 200)
  const alternate = header + '..' + sign(null, signingInput, privateKey).toString('base64url')
  assert.notEqual(alternate, proof)
  assert.equal((await send('supplier', 'POST', {manifestVersion: version, proof: alternate})).status, 409)
  assert.equal(writes, 1)
  state = 'readback-missing'
  assert.equal((await send('supplier', 'POST')).status, 404)
})
