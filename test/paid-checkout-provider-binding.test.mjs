// Flow contract: read one exact Stripe test Checkout over the trusted provider endpoint. Require the paid session to match the protected SOS Offer, tenant and currency/total before handing the verified Order to the registered invoice worker. No provider credential or complete session is returned.
import assert from 'node:assert/strict'
import test from 'node:test'

const checkoutSessionId = 'cs_test_provider_fixture'
const key = 'rk_test_provider_fixture'
const expected = {checkoutSessionId, offerId: 'sale-offer', tenantId: 'buyer-a', amountTotalMinor: 250, currency: 'CAD'}
const response = {id: checkoutSessionId, livemode: false, mode: 'payment', payment_status: 'paid',
  status: 'complete', client_reference_id: expected.tenantId, metadata: {offerId: expected.offerId},
  amount_total: expected.amountTotalMinor, currency: 'cad'}

test('authenticates exact paid Sandbox terms and rejects mismatches or a different route', async () => {
  const {verifyPaidStripeCheckout} = await import('./support/paid-checkout-provider-binding.mjs')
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
