// Flow contract: accept only the private Professional BFF handoff for a selected local SOS Gateway. Pass the exact authenticated Order to the installed SOS SDK and retain its collection and sealed destination for the mounted worker. Refuse another origin, missing buyer scope, or a different invoice before starting the acceptance fixture.
import assert from 'node:assert/strict'
import {mkdtemp, rm, writeFile} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import test from 'node:test'

const gatewayOrigin = 'https://127.0.0.1:24443'
const issuerReference = 'did:web:127.0.0.1%3A24443'
const tenantId = 'synthetic-buyer'
const offerId = 'synthetic-offer'
const collection = {resourceType: 'Bundle', type: 'collection', entry: [{resource: {resourceType: 'Invoice'}}]}
const handoff = {gatewayBaseUrl: gatewayOrigin, tenantId, checkoutSessionId: 'cs_test_fresh_purchase',
  invoiceDeliveryTarget: {recipientIndexReference: 'urn:tenant:' + tenantId, recipientScopeDigest: 'a'.repeat(64),
    serviceReference: 'https://127.0.0.1:24444/v1/didcomm/invoice-intake'},
  order: {offerId, receipt: {claims: {marker: 'exact-authenticated-order'}}, result: {poll: {body: {data: []}}}}}

async function loadFixture(t) {
  const directory = await mkdtemp(join(tmpdir(), 'professional-order-handoff-'))
  t.after(() => rm(directory, {recursive: true, force: true}))
  const path = join(directory, 'order.json')
  const {readProfessionalLicenceOrderHandoff} = await import('./helpers/professional-licence-order-handoff.mjs')
  let reads = 0
  return {path, reads: () => reads, async read(value, origin = gatewayOrigin, mode = 0o600) {
    await rm(path, {force: true})
    await writeFile(path, JSON.stringify(value), {mode})
    return readProfessionalLicenceOrderHandoff(path, {gatewayOrigin: origin, issuerReference,
      readConfirmedSandboxLicenseOrder(order, expected) {
        reads++
        assert.deepEqual(order, handoff.order)
        assert.deepEqual(expected, {offerId, tenantId, issuerReference})
        return {offerId, issuedInvoice: {collection, recipientReference: 'urn:tenant:' + tenantId}}
      }})
  }}
}

test('uses the exact private BFF confirmation and its already sealed destination', async t => {
  const f = await loadFixture(t)
  assert.deepEqual(await f.read(handoff), {...handoff, collection})
  assert.equal(f.reads(), 1)
})

test('refuses an untrusted origin, nonprivate capture, invalid Checkout and unbound buyer before SDK validation', async t => {
  const f = await loadFixture(t)
  await assert.rejects(f.read(handoff, 'https://127.0.0.1:24445'), /configured local SOS Gateway/u)
  await assert.rejects(f.read(handoff, gatewayOrigin, 0o644), /private handoff/u)
  await assert.rejects(f.read({...handoff, checkoutSessionId: 'cs_live_not_sandbox'}), /Sandbox Order/u)
  await assert.rejects(f.read({...handoff, invoiceDeliveryTarget: {...handoff.invoiceDeliveryTarget,
    serviceReference: 'https://foreign.example/v1/didcomm/invoice-intake'}}), /sealed buyer destination/u)
  await assert.rejects(f.read({...handoff, invoiceDeliveryTarget: {...handoff.invoiceDeliveryTarget,
    recipientScopeDigest: undefined}}), /sealed buyer destination/u)
  assert.equal(f.reads(), 0)
})
