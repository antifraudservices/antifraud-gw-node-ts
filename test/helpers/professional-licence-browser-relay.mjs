// Flow contract: relay one real browser purchase to the registered delivery and accounting fixture after independent Checkout readiness. A second version or scope never reuses its result.
import {isDeepStrictEqual} from 'node:util'

export const paidBrowserBuyerScope = Object.freeze({tenantId: 'tenant:buyer', organizationReference: 'org:buyer'})

export function createProfessionalLicenceBrowserRelay({checkReadiness, runAcceptance}) {
  const quotes = new Map()
  let attempt
  const orderBody = order => order?.result?.poll?.body?.body?.data ?? order?.result?.poll?.body?.data
  return async (operation, input) => {
    if (operation === 'validateInvoiceDeliveryConfiguration') return
    if (operation === 'checkInvoiceDeliveryReadiness') {
      const target = await checkReadiness(input)
      if (!target) return false
      const {checkout, gatewayBaseUrl, tenantId, offerId} = input
      const scope = {gatewayBaseUrl, tenantId, offerId, target}
      const previous = quotes.get(checkout.checkoutSessionId)
      if (previous && !isDeepStrictEqual(previous, scope)) return false
      quotes.set(checkout.checkoutSessionId, structuredClone(scope))
      return target
    }
    const {checkoutSessionId, gatewayBaseUrl, tenantId, order, invoiceDeliveryTarget} = input ?? {}
    const quote = quotes.get(checkoutSessionId)
    if (operation !== 'deliverConfirmedLicenseInvoice' || !quote || quote.gatewayBaseUrl !== gatewayBaseUrl
      || quote.tenantId !== tenantId || quote.offerId !== order?.offerId || !isDeepStrictEqual(quote.target, invoiceDeliveryTarget)) {
      throw new Error('The confirmed purchase does not match its quoted buyer and destination.')
    }
    const invoiceReference = order.receipt?.claims?.['org.schema.Order.partOfInvoice']
    if (typeof invoiceReference !== 'string' || !invoiceReference || !Array.isArray(orderBody(order))
      || (attempt && (attempt.checkoutSessionId !== checkoutSessionId || !isDeepStrictEqual(attempt.order.receipt, order.receipt)
        || !isDeepStrictEqual(orderBody(attempt.order), orderBody(order))))) {
      throw new Error('The browser relay requires the same exact confirmed Order.')
    }
    if (!attempt) {
      const current = {checkoutSessionId, order: structuredClone(order)}
      attempt = current
      void (async () => {
        try {
          const result = await runAcceptance(structuredClone(input))
          if (result?.status !== 'registered' || result.invoiceReference !== invoiceReference || !result.manifestVersion) {
            throw new Error('The filed invoice does not match the confirmed Order.')
          }
          current.result = result
        } catch {
          current.failed = true
        }
      })()
    }
    if (attempt.failed) throw new Error('The registered licence acceptance worker failed.')
    return attempt.result
  }
}
