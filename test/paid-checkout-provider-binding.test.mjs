// Flow contract: read one exact Stripe test Checkout over the trusted provider endpoint. Match the open session and hosted URL before redirecting the controller. Require the paid session to match the protected SOS Offer, tenant and currency/total before handing the verified Order to the registered invoice worker. No provider credential or complete session is returned. Stop reading an oversized provider stream before any approval is used.
import assert from 'node:assert/strict'
import test from 'node:test'

const checkoutSessionId = 'cs_test_provider_fixture'
const key = 'rk_test_provider_fixture'
const expected = {checkoutSessionId, offerId: 'sale-offer', tenantId: 'buyer-a', amountTotalMinor: 250, currency: 'CAD'}
const response = {id: checkoutSessionId, livemode: false, mode: 'payment', payment_status: 'paid',
  status: 'complete', client_reference_id: expected.tenantId, metadata: {offerId: expected.offerId},
  amount_total: expected.amountTotalMinor, currency: 'cad'}

test('authenticates exact paid Sandbox terms and rejects mismatches or a different route', async () => {
  const {verifyPaidStripeCheckout} = await import('../dist/stripe-sandbox-licence-payment.js')
  let calls = 0
  const fetchReply = (data, status = 200) => async (url, request) => {
    calls++
    assert.equal(String(url), 'https://api.stripe.com/v1/checkout/sessions/' + checkoutSessionId)
    assert.equal(request.method, 'GET')
    assert.equal(request.redirect, 'error')
    assert.equal(request.headers.authorization, 'Bearer ' + key)
    return Response.json(data, {status})
  }
  assert.equal(await verifyPaidStripeCheckout(expected, key, fetchReply(response)), checkoutSessionId)
  for (const replacement of [
    {id: 'cs_test_different'}, {livemode: true}, {mode: 'subscription'}, {payment_status: 'unpaid'},
    {status: 'open'}, {client_reference_id: 'buyer-b'}, {metadata: {offerId: 'other-offer'}},
    {amount_total: 251}, {currency: 'usd'},
  ]) {
    await assert.rejects(() => verifyPaidStripeCheckout(expected, key, fetchReply({...response, ...replacement})), /does not match/i)
  }
  await assert.rejects(() => verifyPaidStripeCheckout(expected, key, fetchReply({}, 403)), /provider returned HTTP 403/i)
  const before = calls
  await assert.rejects(() => verifyPaidStripeCheckout(expected, 'sk_live_fake', fetchReply(response)), /test credential/i)
  await assert.rejects(() => verifyPaidStripeCheckout({...expected, checkoutSessionId: 'cs_test_fake/path'}, key,
    fetchReply(response)), /checkout binding/i)
  assert.equal(calls, before)
})


test('stops oversized Stripe readback even when the Checkout fields are otherwise correct', async () => {
  const {verifyPaidStripeCheckout} = await import('../dist/stripe-sandbox-licence-payment.js')
  const padded = JSON.stringify({...response, description: 'x'.repeat(1_048_576)})
  await assert.rejects(() => verifyPaidStripeCheckout(expected, key, async () => new Response(padded)),
    /exceeds the accepted size/u)
  let cancelled = false
  const chunk = new Uint8Array(1024 * 1024)
  let remainingChunks = 4
  const oversized = new ReadableStream({
    pull(controller) {
      if (remainingChunks-- > 0) controller.enqueue(chunk)
      else controller.close()
    },
    cancel() {cancelled = true},
  })
  await assert.rejects(() => verifyPaidStripeCheckout(expected, key, async () => new Response(oversized)),
    /exceeds the accepted size/u)
  assert.equal(cancelled, true)
})

test('verifies a fresh open Checkout without accepting it as paid or exposing provider fields', async () => {
  const {verifyOpenStripeCheckout, verifyPaidStripeCheckout} = await import('../dist/stripe-sandbox-licence-payment.js')
  const offer = {...expected, quantity: 2, checkoutUrl: 'https://checkout.stripe.com/c/pay/' + checkoutSessionId + '#opaque'}
  const open = {...response, status: 'open', payment_status: 'unpaid',
    metadata: {...response.metadata, quantity: '2'}, url: offer.checkoutUrl}
  let calls = 0
  const read = data => async (url, options) => {
    calls++
    assert.equal(url, 'https://api.stripe.com/v1/checkout/sessions/' + checkoutSessionId)
    assert.equal(options.redirect, 'error')
    return Response.json(data)
  }
  assert.equal(await verifyOpenStripeCheckout(offer, key, read(open)), checkoutSessionId)
  for (const changed of [{livemode: true}, {client_reference_id: 'another-buyer'}, {amount_total: 251},
    {currency: 'usd'}, {metadata: {offerId: expected.offerId, quantity: '1'}},
    {metadata: {offerId: 'another-offer', quantity: '2'}}, {status: 'expired'}, {payment_status: 'paid'},
    {url: null}, {url: offer.checkoutUrl + '-changed'}, {url: offer.checkoutUrl.replace('checkout.stripe.com','example.invalid')}]) {
    await assert.rejects(() => verifyOpenStripeCheckout(offer, key, read({...open, ...changed})), /does not match/u)
  }
  await assert.rejects(() => verifyPaidStripeCheckout(expected, key, read(open)), /does not match/u)
  const before = calls
  await assert.rejects(() => verifyOpenStripeCheckout({...offer, quantity: 0}, key, read(open)), /checkout binding/u)
  await assert.rejects(() => verifyOpenStripeCheckout({...offer, checkoutUrl: offer.checkoutUrl.replace(checkoutSessionId,'cs_test_other')}, key, read(open)), /checkout binding/u)
  assert.equal(calls, before)
})


const orderPayment = {
  checkoutSessionId, offerId: expected.offerId, recipientReference: 'urn:tenant:buyer-a',
  issuerReference: 'did:web:seller.example', recipientIndexReference: 'did:web:buyer.example',
  invoiceIdentifier: 'invoice-1',
  binding: {invoiceReference: 'invoice-1', pdfContentId: 'pdf', ublContentId: 'ubl', checkoutReceiptContentId: 'receipt'},
  payment: {environment: 'sandbox', paymentStatus: 'paid', amountTotalMinor: 250, currency: 'CAD'},
}

test('the issuer uses an exact live approval and the Stripe payment together', async () => {
  const {createStripeSandboxLicencePaymentResolver} = await import('../dist/stripe-sandbox-licence-payment.js')
  const approval = {decisionReference: 'approval:offer', expiresAt: 2000}
  let read = 0
  let requested = 0
  let state = 'current'
  const resolve = createStripeSandboxLicencePaymentResolver({
    async readCurrentApproval(input) {
      assert.deepEqual(input, orderPayment)
      read++
      return state === 'withdrawn' ? undefined : approval
    },
    async readStripeCredential() {return key},
    async fetch(url) {
      assert.equal(url, 'https://api.stripe.com/v1/checkout/sessions/' + checkoutSessionId)
      requested++
      if (state === 'withdraw-during-verification') state = 'withdrawn'
      if (state === 'change-during-verification') approval.expiresAt++
      return Response.json(response)
    },
    now: () => 1000,
  })
  assert.deepEqual(await resolve(orderPayment), approval)
  assert.equal(read, 2)
  state = 'withdrawn'
  assert.equal(await resolve(orderPayment), undefined)
  assert.equal(requested, 1)
  state = 'withdraw-during-verification'
  assert.equal(await resolve(orderPayment), undefined)
  state = 'change-during-verification'
  assert.equal(await resolve(orderPayment), undefined)
  assert.equal(requested, 3)
})

test('does not call Stripe for an invalid or unapproved invoice payment', async () => {
  const {createStripeSandboxLicencePaymentResolver} = await import('../dist/stripe-sandbox-licence-payment.js')
  let read = 0
  const resolve = createStripeSandboxLicencePaymentResolver({
    async readCurrentApproval() {read++; return {decisionReference: 'approval:expired', expiresAt: 1000}},
    async readStripeCredential() {assert.fail('No provider credential should be needed.')},
    async fetch() {assert.fail('An expired approval must not query the provider.')},
    now: () => 1000,
  })
  for (const payment of [{...orderPayment, recipientReference: 'urn:other:buyer-a'},
    {...orderPayment, checkoutSessionId: 'cs_live_not-a-sandbox'},
    {...orderPayment, payment: {...orderPayment.payment, amountTotalMinor: 0}}]) {
    assert.equal(await resolve(payment), undefined)
  }
  assert.equal(read, 0)
  assert.equal(await resolve(orderPayment), undefined)
  assert.equal(read, 1)
})
