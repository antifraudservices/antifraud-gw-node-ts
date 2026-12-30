/** Resolve a paid test Checkout for one authenticated SOS Offer before paid-invoice acceptance. */
export async function verifyPaidStripeCheckout(expected, stripeTestCredential, request = fetch) {
  if (typeof stripeTestCredential !== 'string' || !/^(?:sk|rk)_test_[A-Za-z0-9_]+$/u.test(stripeTestCredential)) {
    throw new TypeError('A Stripe test credential is required.')
  }
  const {checkoutSessionId, offerId, tenantId, amountTotalMinor, currency} = expected
  if (typeof checkoutSessionId !== 'string' || !/^cs_test_[A-Za-z0-9_]{1,200}$/u.test(checkoutSessionId) ||
      typeof offerId !== 'string' || !offerId || typeof tenantId !== 'string' || !tenantId ||
      !Number.isSafeInteger(amountTotalMinor) || amountTotalMinor < 1 || !['CAD', 'EUR', 'USD'].includes(currency)) {
    throw new TypeError('An exact paid Sandbox checkout binding is required.')
  }
  const result = await request('https://api.stripe.com/v1/checkout/sessions/' + checkoutSessionId, {
    method: 'GET', redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(10_000),
    headers: {authorization: 'Bearer ' + stripeTestCredential, accept: 'application/json'},
  })
  if (!result.ok) {
    await result.body?.cancel()
    throw new Error('Stripe Sandbox provider returned HTTP ' + result.status + '.')
  }
  const session = await result.json()
  if (session?.id !== checkoutSessionId || session.livemode !== false || session.mode !== 'payment' ||
      session.status !== 'complete' || session.payment_status !== 'paid' || session.client_reference_id !== tenantId ||
      session.metadata?.offerId !== offerId || session.amount_total !== amountTotalMinor ||
      session.currency !== currency.toLowerCase()) {
    throw new Error('Stripe Sandbox Checkout does not match the issued professional licence Order.')
  }
  return checkoutSessionId
}
