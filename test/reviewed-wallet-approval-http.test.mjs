// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// Authenticate a tenant lookup for exact active employment, approved evidence and enrolled wallet.
// Sign a request-bound receipt and deny replay, foreign employees and replaced wallet bindings.
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {generateKeyPairSync, randomUUID, sign, verify} from 'node:crypto'
import test from 'node:test'
import {canonicalRequestDigest} from 'antifraud-data-utils-ts/clearing-house'
import {SchemaOrgPersonClaim} from 'antifraud-data-utils-ts/schema-org-claims'
import {toJwkThumbprintSha256Urn} from 'antifraud-data-utils-ts/jwk-thumbprints'
import * as runtime from '../dist/index.js'

const tenant = 'did:web:example.invalid:tenant'
const provider = 'did:web:example.invalid:review-authority'
const employee = 'did:web:example.invalid:employee'
const employer = 'org:employer'
const current = Math.floor(Date.now()/1000)
const configuration = 'employer-identity'
const path = '/v1/clearing-house/workforce/wallet-approval'

function key() {
  const {publicKey, privateKey} = generateKeyPairSync('ec', {namedCurve: 'prime256v1'})
  return {publicKey, privateKey, jwk: {...publicKey.export({format: 'jwk'}), kid: randomUUID(), alg: 'ES256'}}
}
const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')
function compact(pair, claims) {
  const signed = encode({alg: 'ES256', kid: pair.jwk.kid}) + '.' + encode(claims)
  return signed + '.' + sign('sha256', Buffer.from(signed), {key: pair.privateKey, dsaEncoding: 'ieee-p1363'}).toString('base64url')
}

test('serves a signed reviewed wallet receipt through the Gateway HTTP boundary', async () => {
  const requester = key()
  const authority = key()
  const wallet = toJwkThumbprintSha256Urn(key().jwk)
  const requested = {tenant_did: tenant, employee_id: randomUUID(), holder_reference: employee, client_id: randomUUID(),
    configuration_id: configuration}
  const ledgerBinding = {employerOrganizationReference: employer, employmentReference: 'employment:employee', holderReference: employee,
    evidenceId: 'evidence:subject', subjectReference: 'person:employee', revision: 'review:current', sourceDigest: 'source', approvalDigest: 'approval'}
  const walletRecord = {tenantDid: tenant, employerOrganizationReference: employer, employeeId: requested.employee_id,
    clientId: requested.client_id, holderReference: employee, active: true, configurationId: configuration,
    employmentReference: ledgerBinding.employmentReference, evidenceId: ledgerBinding.evidenceId, walletKeyThumbprint: wallet}
  let activeRecord = walletRecord
  let responseWasSigned = false
  let replaceWhileSigning = false
  let withdrawReview = false
  let withdrawWhileSigning = false
  let reviewedReads = 0
  const approvalStore = {
    async bindReviewedIdentityEvidence(input) {
      reviewedReads++
      assert.deepEqual(input, {employerOrganizationReference: employer, holderReference: employee, evidenceId: ledgerBinding.evidenceId})
      return ledgerBinding
    },
    async readReviewedIdentityEvidence(binding) {
      assert.equal(binding, ledgerBinding)
      if (withdrawReview) return undefined
      return {revision: ledgerBinding.revision, claims: {[SchemaOrgPersonClaim.GivenName]: 'Review'}}
    },
  }
  let reviewedWalletAuthority
  const server = createServer((request, response) => runtime.createAntifraudGatewayHttpHandler({
    gateway: {}, reviewedWalletAuthority, resolveActor: async () => undefined,
  })(request, response))
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const endpoint = `http://127.0.0.1:${server.address().port}${path}`
  try {
    if (runtime.ReviewedWalletApprovalManager) {
      reviewedWalletAuthority = new runtime.ReviewedWalletApprovalManager({endpoint, issuer: provider,
        networkKind: 'test', replay: new runtime.MemoryPresentationReplayStore(), evidence: approvalStore, now: () => current,
        authority: {
          kind: 'memory',
          readTenant: async value => value === tenant ? {active: true, tenantDid: tenant, employerOrganizationReference: employer,
            configurations: {[configuration]: 'identity'}, jwks: {keys: [requester.jwk]}} : undefined,
          readWallet: async () => activeRecord,
        },
        signReceipt: async payload => {
          responseWasSigned = true
          if (replaceWhileSigning) activeRecord = {...walletRecord, active: false}
          if (withdrawWhileSigning) withdrawReview = true
          return compact(authority, payload)
        },
      })
    }
    const request = (body, assertion) => fetch(endpoint, {method: 'POST', headers: {'content-type': 'application/json',
      ...(assertion && {authorization: 'Bearer ' + assertion})}, body: JSON.stringify(body)})
    const assertion = (body, pair = requester) => compact(pair, {iss: tenant, sub: tenant, aud: endpoint, jti: randomUUID(),
      iat: current, exp: current + 60, request_hash: canonicalRequestDigest(body)})
    const body = {...requested, nonce: randomUUID()}
    const grant = assertion(body)
    const result = await request(body, grant)
    assert.equal(result.status, 200)
    assert.equal(result.headers.get('cache-control'), 'no-store')
    assert.equal(result.headers.get('content-type'), 'application/jwt')
    const [header, payload, signature] = (await result.text()).split('.')
    assert.equal(verify('sha256', Buffer.from(header + '.' + payload), {key: authority.publicKey, dsaEncoding: 'ieee-p1363'}, Buffer.from(signature, 'base64url')), true)
    assert.deepEqual(JSON.parse(Buffer.from(payload, 'base64url')), {
      iss: provider, aud: tenant, sub: employee, iat: current, exp: current + 60,
      jti: JSON.parse(Buffer.from(payload, 'base64url')).jti, request_hash: canonicalRequestDigest(body),
      revision: canonicalRequestDigest(ledgerBinding), wallet_key_thumbprint: wallet, claims: {[SchemaOrgPersonClaim.GivenName]: 'Review'},
    })
    assert.equal(responseWasSigned, true)
    assert.equal((await request(body, grant)).status, 403)
    assert.equal((await request(body)).status, 401)
    const fresh = {...body, nonce: randomUUID()}
    assert.equal((await request(fresh, assertion(fresh, authority))).status, 403)
    assert.equal((await request({...fresh, client_id: randomUUID()}, assertion(fresh))).status, 403)
    const foreign = {...fresh, employee_id: randomUUID()}
    assert.equal((await request(foreign, assertion(foreign))).status, 404)
    assert.equal(reviewedReads, 2)
    replaceWhileSigning = true
    const latest = {...requested, nonce: randomUUID()}
    assert.equal((await request(latest, assertion(latest))).status, 404)
    replaceWhileSigning = false
    activeRecord = walletRecord
    withdrawWhileSigning = true
    const withdrawn = {...requested, nonce: randomUUID()}
    assert.equal((await request(withdrawn, assertion(withdrawn))).status, 404)
  } finally { await new Promise(resolve => server.close(resolve)) }
})
