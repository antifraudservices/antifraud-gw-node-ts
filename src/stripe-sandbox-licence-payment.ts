import type {LicenceInvoicePayment} from './invoice-issuance-approvals.js'
import {readBoundedResponseText} from './bounded-response-text.js'
import {filingReference, matches} from './governed-section-original.js'

const checkoutId = /^cs_test_[A-Za-z0-9_]{1,200}$/u
const testCredential = /^(?:sk|rk)_test_[A-Za-z0-9_]+$/u
const maximumCheckoutResponseBytes = 1024 * 1024
const currencies = new Set(['CAD', 'EUR', 'USD'])

type StripeCheckoutBinding = Readonly<{
  checkoutSessionId: string
  offerId: string
  tenantId: string
  amountTotalMinor: number
  currency: string
}>

export type StripeOpenCheckoutBinding = StripeCheckoutBinding & Readonly<{quantity: number; checkoutUrl?: string}>

type PaymentDecision = Readonly<{decisionReference: string; expiresAt: number}>

/** Independently verify the exact paid SOS Offer with the authorized Sandbox adapter. */
export async function verifyPaidStripeCheckout(expected: StripeCheckoutBinding, credential: string, request = globalThis.fetch) {
  const {checkoutSessionId} = expected
  const session = await readExactStripeCheckout(expected, credential, request)
  if (session.status !== 'complete' || session.payment_status !== 'paid') {
    throw new Error('Stripe Sandbox Checkout does not match the issued professional licence Order.')
  }
  return checkoutSessionId
}

/** Independently verify an open Sandbox quote before releasing its Checkout address. */
export async function verifyOpenStripeCheckout(expected: StripeOpenCheckoutBinding, credential: string, request = globalThis.fetch) {
  const {quantity, checkoutSessionId, checkoutUrl} = expected
  if (!Number.isSafeInteger(quantity) || quantity < 1 || quantity > 100
    || (checkoutUrl !== undefined && !isBoundCheckoutUrl(checkoutUrl, checkoutSessionId))) {
    throw new TypeError('An exact open Sandbox checkout binding is required.')
  }
  const session = await readExactStripeCheckout(expected, credential, request)
  if (session.status !== 'open' || session.payment_status !== 'unpaid' || session.metadata?.quantity !== String(quantity)
    || (checkoutUrl !== undefined && session.url !== checkoutUrl)) {
    throw new Error('Stripe Sandbox Checkout does not match the open professional licence Offer.')
  }
  return checkoutSessionId
}

function isBoundCheckoutUrl(value: string, sessionId: string): boolean {
  if (typeof value !== 'string' || value.length > 8192 || !URL.canParse(value)) return false
  const url = new URL(value)
  return url.origin === 'https://checkout.stripe.com' && !url.username && !url.password
    && (url.pathname === '/c/pay/' + sessionId || url.pathname === '/g/pay/' + sessionId)
}

async function readExactStripeCheckout(expected: StripeCheckoutBinding, credential: string, request: typeof globalThis.fetch) {
  if (!matches(testCredential, credential)) throw new TypeError('A Stripe test credential is required.')
  if (!isValidBinding(expected)) throw new TypeError('An exact Sandbox checkout binding is required.')
  const {checkoutSessionId, offerId, tenantId, amountTotalMinor, currency} = expected
  const result = await request('https://api.stripe.com/v1/checkout/sessions/' + checkoutSessionId, {
    method: 'GET', redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(10_000),
    headers: {authorization: 'Bearer ' + credential, accept: 'application/json'},
  })
  if (!result.ok) {
    await result.body?.cancel()
    throw new Error('Stripe Sandbox provider returned HTTP ' + result.status + '.')
  }
  const session = JSON.parse(await readBoundedResponseText(result, maximumCheckoutResponseBytes, 'Stripe Checkout response'))
  if (session?.id !== checkoutSessionId || session.livemode !== false || session.mode !== 'payment'
    || session.client_reference_id !== tenantId || session.metadata?.offerId !== offerId
    || session.amount_total !== amountTotalMinor || session.currency !== currency.toLowerCase()) {
    throw new Error('Stripe Sandbox Checkout does not match the expected professional licence binding.')
  }
  return session
}

/** Compose the issuer's independently governed approval with a read of its exact Stripe payment. */
export function createStripeSandboxLicencePaymentResolver({
  readCurrentApproval, readStripeCredential, fetch: request = globalThis.fetch, now = Date.now,
}: Readonly<{
  readCurrentApproval(input: LicenceInvoicePayment): Promise<PaymentDecision | undefined>
  readStripeCredential(issuerReference: string): Promise<string>
  fetch?: typeof globalThis.fetch
  now?: () => number
}>) {
  return async (input: LicenceInvoicePayment): Promise<PaymentDecision | undefined> => {
    const exact = structuredClone(input)
    const {checkoutSessionId, offerId, recipientReference, payment} = exact
    const tenantPrefix = 'urn:tenant:'
    if (typeof recipientReference !== 'string' || !recipientReference.startsWith(tenantPrefix)
      || payment?.environment !== 'sandbox' || payment.paymentStatus !== 'paid') return
    const expected = {checkoutSessionId, offerId, tenantId: recipientReference.slice(tenantPrefix.length),
      amountTotalMinor: payment.amountTotalMinor, currency: payment.currency}
    if (!isValidBinding(expected)) return

    const readApproval = async () => {
      const approval = await readCurrentApproval(structuredClone(exact))
      if (matches(filingReference, approval?.decisionReference) && Number.isSafeInteger(approval?.expiresAt)
        && approval.expiresAt > now()) {
        return {decisionReference: approval.decisionReference, expiresAt: approval.expiresAt}
      }
    }
    const approval = await readApproval()
    if (!approval) return
    await verifyPaidStripeCheckout(expected, await readStripeCredential(exact.issuerReference), request)
    const current = await readApproval()
    if (current?.decisionReference === approval.decisionReference && current.expiresAt === approval.expiresAt) return current
  }
}

function isValidBinding({checkoutSessionId, offerId, tenantId, amountTotalMinor, currency}: StripeCheckoutBinding): boolean {
  return matches(checkoutId, checkoutSessionId) && matches(filingReference, offerId) && matches(filingReference, tenantId)
    && Number.isSafeInteger(amountTotalMinor) && amountTotalMinor > 0 && currencies.has(currency)
}
