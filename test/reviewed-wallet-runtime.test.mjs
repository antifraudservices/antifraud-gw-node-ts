// Flow contract: reuse shared test fixtures and canonical types; do not introduce duplicated literals.
// Explicit reviewed-wallet startup selects durable authority and managed signing. It exposes the
// existing signed route and health only. Demo tokens and memory providers cannot enable it.
import assert from 'node:assert/strict'
import {generateKeyPairSync, randomUUID, sign, verify} from 'node:crypto'
import test from 'node:test'
import {canonicalRequestDigest} from 'antifraud-data-utils-ts/clearing-house'
import {SchemaOrgPersonClaim} from 'antifraud-data-utils-ts/schema-org-claims'
import * as runtime from '../dist/index.js'

test('starts the dedicated authority runtime only with explicit governed resources', async () => {
  const tenant = 'did:web:example.invalid:tenant'
  const issuer = 'did:web:example.invalid:authority'
  const endpoint = 'https://example.invalid' + runtime.reviewedWalletApprovalPath
  const environment = {ANTIFRAUD_RUNTIME:'reviewed-wallet-authority', ANTIFRAUD_NETWORK_KIND:'test-network',
    ANTIFRAUD_TEST_NETWORK_ENABLED:'true', ANTIFRAUD_REVIEWED_WALLET_ENDPOINT:endpoint,
    ANTIFRAUD_REVIEWED_WALLET_SOURCE_MODULE:'/opt/example/wallet-source.mjs',
    ANTIFRAUD_REVIEWED_WALLET_SIGNER_JSON:JSON.stringify({issuer, kid:'signing-key'})}
  const keys = generateKeyPairSync('ec', {namedCurve:'prime256v1'})
  const requester = {...keys.publicKey.export({format:'jwk'}), alg:'ES256', kid:'requester'}
  const wallet = 'urn:ietf:params:oauth:jwk-thumbprint:sha-256:' + 'A'.repeat(43)
  const employerOrganizationReference = 'org:example'
  const employmentReference = 'employment:example'
  const evidenceId = 'evidence:example'
  const claims = {[SchemaOrgPersonClaim.GivenName]:'Review'}
  const replay = new Set()
  let closed = false
  let managedPins
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')
  const compact = (payload, kid) => {
    const input = encode({alg:'ES256', kid}) + '.' + encode(payload)
    return input + '.' + sign('sha256', Buffer.from(input), {key:keys.privateKey, dsaEncoding:'ieee-p1363'}).toString('base64url')
  }
  const sources = {
    async openSource(modulePath, networkKind) {
      assert.equal(modulePath, environment.ANTIFRAUD_REVIEWED_WALLET_SOURCE_MODULE)
      assert.equal(networkKind, 'test-network')
      return {
        authority: {kind:'fabric',
          async readTenant() {
            return {tenantDid:tenant, active:true, employerOrganizationReference, configurations:{identity:'identity'}, jwks:{keys:[requester]}}
          },
          async readWallet(lookup) {
            return {...lookup, active:true, employerOrganizationReference, employmentReference, evidenceId, walletKeyThumbprint:wallet}
          },
        },
        evidence: {bindReviewedIdentityEvidence: async () => ({employmentReference}),
          readReviewedIdentityEvidence: async () => ({claims}),
          bindReviewedQualificationEvidence: async () => undefined,
          readReviewedQualificationEvidence: async () => undefined},
        close: async () => { closed = true },
      }
    },
    async openManaged(config, prefix) {
      managedPins = {config,prefix}
      return {
        replay: {kind:'durable', async consume(key) { if (replay.has(key)) return false; replay.add(key); return true }},
        signReceipt: async payload => compact(payload, 'signing-key'),
        close: async () => {},
      }
    },
  }
  const result = await runtime.createConfiguredAntifraudServer(environment, sources)
  await new Promise(resolve => result.server.listen(0, '127.0.0.1', resolve))
  try {
    assert.equal(result.runtime, 'reviewed-wallet-authority')
    assert.deepEqual(managedPins, {config:{issuer,kid:'signing-key'}, prefix:'antifraud_test_network_'})
    const origin = 'http://127.0.0.1:' + result.server.address().port
    assert.equal((await fetch(origin + '/healthz')).status, 200)
    assert.equal((await fetch(origin + '/v1/controller/employees')).status, 404)
    const now = Math.floor(Date.now()/1000)
    const body = {tenant_did:tenant, employee_id:randomUUID(), client_id:randomUUID(),
      holder_reference:'did:web:example.invalid:employee', configuration_id:'identity', nonce:randomUUID()}
    const assertion = compact({iss:tenant,sub:tenant,aud:endpoint,iat:now,exp:now+60,jti:randomUUID(),
      request_hash:canonicalRequestDigest(body)}, 'requester')
    const request = () => fetch(origin + runtime.reviewedWalletApprovalPath, {method:'POST',
      headers:{'content-type':'application/json', authorization:'Bearer '+assertion}, body:JSON.stringify(body)})
    const response = await request()
    assert.equal(response.status, 200)
    const [header,payload,signature] = (await response.text()).split('.')
    assert.equal(verify('sha256',Buffer.from(header+'.'+payload),{key:keys.publicKey,dsaEncoding:'ieee-p1363'},Buffer.from(signature,'base64url')), true)
    assert.deepEqual(JSON.parse(Buffer.from(payload,'base64url')).claims, claims)
    assert.equal((await request()).status, 403)
  } finally { await result.close() }
  assert.equal(closed,true)
  await assert.rejects(() => runtime.createConfiguredAntifraudServer({...environment,ANTIFRAUD_DEMO_MODE:'true'},sources), /governed/i)
  await assert.rejects(() => runtime.createConfiguredAntifraudServer({...environment,ANTIFRAUD_TEST_NETWORK_ENABLED:'false'},sources), /governed/i)
  let invalidSourceClosed = false
  await assert.rejects(() => runtime.createConfiguredAntifraudServer(environment, {
    openSource: async () => ({authority: {kind:'memory'}, close: async () => {invalidSourceClosed = true}}),
    openManaged: async () => assert.fail('Managed resources must not open for an invalid source'),
  }), /current Fabric authority/i)
  assert.equal(invalidSourceClosed,true)
})
