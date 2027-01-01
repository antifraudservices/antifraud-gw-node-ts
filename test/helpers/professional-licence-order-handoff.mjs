// Flow contract: read a private, local BFF handoff and reuse the SOS SDK's authenticated Order projection. The test fixture must preserve the Order and its selected buyer destination.
import {open} from 'node:fs/promises'
import {isAbsolute} from 'node:path'

function localHttpsReference(value, pathname) {
  const url = typeof value === 'string' ? URL.parse(value) : null
  return url?.protocol === 'https:' && url.hostname === '127.0.0.1' && url.port && url.pathname === pathname
    && !url.username && !url.password && !url.search && !url.hash ? url : undefined
}

export async function readProfessionalLicenceOrderHandoff(path, {gatewayOrigin, issuerReference, readConfirmedSandboxLicenseOrder}) {
  if (!isAbsolute(path)) throw new Error('Use the absolute path of the private handoff.')
  const file = await open(path, 'r')
  let handoff
  try {
    const info = await file.stat()
    if (!info.isFile() || (info.mode & 0o077) !== 0 || info.size > 16 * 1024 * 1024) {
      throw new Error('The paid licence fixture requires a bounded private handoff.')
    }
    handoff = JSON.parse(await file.readFile('utf8'))
  } finally {
    await file.close()
  }
  const gateway = localHttpsReference(gatewayOrigin, '/')
  if (!gateway || handoff?.gatewayBaseUrl !== gatewayOrigin || gateway.origin !== gatewayOrigin) {
    throw new Error('The handoff must match the configured local SOS Gateway.')
  }
  const {tenantId, checkoutSessionId, invoiceDeliveryTarget, order} = handoff
  if (typeof tenantId !== 'string' || !/^[-A-Za-z0-9]+$/u.test(tenantId) || tenantId === 'host'
    || typeof checkoutSessionId !== 'string' || !/^cs_test_[A-Za-z0-9_]{1,200}$/u.test(checkoutSessionId)
    || typeof order?.offerId !== 'string' || !order.offerId) throw new Error('The handoff must contain the confirmed Sandbox Order.')
  const {recipientIndexReference, recipientScopeDigest, serviceReference} = invoiceDeliveryTarget ?? {}
  const intake = localHttpsReference(serviceReference, '/v1/didcomm/invoice-intake')
  if (typeof recipientIndexReference !== 'string' || !recipientIndexReference.trim()
    || typeof recipientScopeDigest !== 'string' || !/^[a-f0-9]{64}$/u.test(recipientScopeDigest)
    || !intake || intake.href !== serviceReference) {
    throw new Error('The handoff must contain the sealed buyer destination.')
  }
  const {issuedInvoice: {collection}} = readConfirmedSandboxLicenseOrder(order, {offerId: order.offerId, tenantId, issuerReference})
  return {gatewayBaseUrl: gatewayOrigin, tenantId, checkoutSessionId, invoiceDeliveryTarget, order, collection}
}
