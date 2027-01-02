// Flow contract: verify the exact open Checkout and its buyer scope before arming the local licence acceptance worker. One confirmed Order starts the real acceptance runner once; replay remains pending until verified delivery completes. A cancelled or different scope cannot start or read back the worker.
import assert from 'node:assert/strict'
import test from 'node:test'

const gatewayBaseUrl = 'https://127.0.0.1:24443'
const tenantId = 'synthetic-buyer'
const offerId = 'offer-a'
const checkoutSessionId = 'cs_test_purchase_a'
const checkout = {checkoutSessionId, checkoutUrl: 'https://checkout.stripe.com/c/pay/' + checkoutSessionId,
  amountTotalMinor: 250, currency: 'CAD', quantity: 1}
const target = {recipientIndexReference: 'urn:tenant:' + tenantId, recipientScopeDigest: 'a'.repeat(64),
  serviceReference: 'https://127.0.0.1:24444/v1/didcomm/invoice-intake'}
const quote = {gatewayBaseUrl, tenantId, offerId, checkout}
const order = {offerId, receipt: {claims: {'org.schema.Order.partOfInvoice': 'invoice-a'}}, result: {poll: {body: {data: []}}}}
const purchase = {gatewayBaseUrl, tenantId, checkoutSessionId, order, invoiceDeliveryTarget: target}
const proof = {status: 'registered', invoiceReference: 'invoice-a', manifestVersion: 'version-a'}

async function openRelay({result}) {
  const {createProfessionalLicenceBrowserRelay} = await import('./helpers/professional-licence-browser-relay.mjs')
  const inputs = []
  const relay = createProfessionalLicenceBrowserRelay({async checkReadiness(input) {
    return input.tenantId === tenantId && input.gatewayBaseUrl === gatewayBaseUrl ? target : false
  }, async runAcceptance(input) {inputs.push(input); return result}})
  return {relay, inputs}
}

test('starts one acceptance from the exact paid browser Order and keeps replay pending until registration', async () => {
  const {promise, resolve} = Promise.withResolvers()
  const {relay, inputs} = await openRelay({result: promise})
  assert.deepEqual(await relay('checkInvoiceDeliveryReadiness', quote), target)
  assert.deepEqual(await relay('checkInvoiceDeliveryReadiness', {...quote, offerId: 'cancelled',
    checkout: {...checkout, checkoutSessionId: 'cs_test_cancelled'}}), target)
  assert.equal(await relay('deliverConfirmedLicenseInvoice', purchase), undefined)
  assert.equal(await relay('deliverConfirmedLicenseInvoice', purchase), undefined)
  assert.deepEqual(inputs, [purchase])
  await assert.rejects(relay('deliverConfirmedLicenseInvoice', {...purchase, checkoutSessionId:'cs_test_cancelled'}), /quoted buyer/u)
  await assert.rejects(relay('deliverConfirmedLicenseInvoice', {...purchase, order: {...order, receipt: {claims: {}}}}), /confirmed Order/u)
  resolve(proof)
  await promise
  await new Promise(setImmediate)
  assert.deepEqual(await relay('deliverConfirmedLicenseInvoice', purchase), proof)
  assert.deepEqual(inputs, [purchase])
})

test('withholds unquoted, foreign and changed intake deliveries before starting acceptance', async () => {
  const {relay, inputs} = await openRelay({result: Promise.resolve(proof)})
  await assert.rejects(relay('deliverConfirmedLicenseInvoice', purchase), /quoted buyer/u)
  assert.deepEqual(await relay('checkInvoiceDeliveryReadiness', quote), target)
  await assert.rejects(relay('deliverConfirmedLicenseInvoice', {...purchase, tenantId:'foreign'}), /quoted buyer/u)
  await assert.rejects(relay('deliverConfirmedLicenseInvoice', {...purchase, invoiceDeliveryTarget:{...target,
    serviceReference: target.serviceReference.replace(':24444', ':24445')}}), /quoted buyer/u)
  assert.deepEqual(inputs, [])
})
