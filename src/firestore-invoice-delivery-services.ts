import {isDeepStrictEqual} from 'node:util'
import type {Firestore} from '@google-cloud/firestore'
import type {VerifiedInvoiceSender} from './addressed-invoice-intake.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'

type OrganizationScope = Readonly<{tenantId: string; organizationReference: string}>
type ServiceSelection = Readonly<{senderReference: string; serviceReference: string}>
type ServiceIdentity = OrganizationScope & ServiceSelection
type InvoiceDeliveryService = ServiceIdentity & VerifiedInvoiceSender
type ServiceApproval = Readonly<{decisionReference: string; service: InvoiceDeliveryService}>
type ServiceWithdrawal = ServiceIdentity & Readonly<{decisionReference: string}>
type StoredService = ServiceApproval & Readonly<{withdrawalReference?: string}>

export type InvoiceDeliveryServiceAuthority = Readonly<{
  /** Verify the supplier controller's current decision for the exact service and its allowed operations. */
  authorizeApproval(decisionReference: string, service: InvoiceDeliveryService): Promise<boolean>
  /** Verify a controller withdrawal for the exact service owned by that organization. */
  authorizeWithdrawal(decisionReference: string, scope: ServiceIdentity): Promise<boolean>
  /** Resolve the current verified supplier in the same data space and tenant. */
  resolveVerifiedOrganization(scope: OrganizationScope): Promise<(OrganizationScope & Pick<ServiceSelection, 'senderReference'>) | undefined>
  /** Resolve the approved installation or workload's current assignment. */
  resolveAssignment(identity: ServiceIdentity): Promise<InvoiceDeliveryService | undefined>
}>

function isReference(value: unknown): value is string {
  return typeof value === 'string' && /^[^\s\p{Cc}]{1,256}$/u.test(value)
}

function identityOf({tenantId, organizationReference, senderReference, serviceReference}: ServiceIdentity): ServiceIdentity {
  return {tenantId, organizationReference, senderReference, serviceReference}
}

/** Controller enrollment writer and live supplier service reader for document access-token admissions. */
export function createFirestoreInvoiceDeliveryServices(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: ProtectedDocumentIndexKeys,
  authority: InvoiceDeliveryServiceAuthority,
) {
  const index = createFirestoreProtectedDocumentIndex<ServiceSelection, StoredService>(firestore, prefix, keys, {
    collection: 'invoice_delivery_services', domain: 'antifraud.invoice-delivery-services.v1',
    scope: scope => [scope.senderReference], entryId: row => row.service.serviceReference, pageSize: 1,
    invalidCursor: () => new Error('Invalid invoice delivery service cursor.'),
  })

  async function check(approval: ServiceApproval) {
    const service = approval.service
    const identity = identityOf(service)
    const verified = await authority.resolveVerifiedOrganization({
      tenantId: identity.tenantId, organizationReference: identity.organizationReference,
    })
    if (!verified || verified.tenantId !== identity.tenantId || verified.organizationReference !== identity.organizationReference
      || verified.senderReference !== identity.senderReference
      || !await authority.authorizeApproval(approval.decisionReference, structuredClone(service))) return undefined
    const current = await authority.resolveAssignment({...identity})
    if (!current || !isDeepStrictEqual(identityOf(current), identity) || !Array.isArray(current.capabilities)) return undefined
    const capabilities = service.capabilities.filter(capability => current.capabilities.includes(capability))
    return capabilities.length ? {senderReference: identity.senderReference, serviceReference: identity.serviceReference, capabilities} : undefined
  }

  async function resolve(selection: ServiceSelection) {
    const {senderReference, serviceReference} = selection
    if (![senderReference, serviceReference].every(isReference)) return undefined
    const exact = {senderReference, serviceReference}
    const snapshot = await index.get(exact, serviceReference)
    if (!snapshot || snapshot.withdrawalReference) return undefined
    const current = await check(snapshot)
    if (current && isDeepStrictEqual(await index.get(exact, serviceReference), snapshot)) return current
  }

  return {
    async approve({decisionReference, service}: ServiceApproval): Promise<boolean> {
      const identity = identityOf(service)
      const {capabilities} = service
      if (![decisionReference, ...Object.values(identity)].every(isReference) || !Array.isArray(capabilities) || !capabilities.length
        || capabilities.some(capability => capability !== 'confidential-artifact:write' && capability !== 'linked-document:register')) {
        throw new TypeError('Invalid invoice delivery service approval.')
      }
      const record = {decisionReference, service: {...identity, capabilities: [...new Set(capabilities)].sort()}}
      if (!await check(record)) return false
      return isDeepStrictEqual(await index.record(identity, record), record) && !!await resolve(identity)
    },
    async withdraw(withdrawal: ServiceWithdrawal): Promise<boolean> {
      const identity = identityOf(withdrawal)
      const {decisionReference} = withdrawal
      if (![decisionReference, ...Object.values(identity)].every(isReference)) {
        throw new TypeError('Invalid invoice delivery service withdrawal.')
      }
      const snapshot = await index.get(identity, identity.serviceReference)
      if (!snapshot || !isDeepStrictEqual(identityOf(snapshot.service), identity)
        || !await authority.authorizeWithdrawal(decisionReference, {...identity})) return false
      if (snapshot.withdrawalReference) return true
      const retired = {...snapshot, withdrawalReference: decisionReference}
      const updated = await index.replaceIf(identity, retired, current => isDeepStrictEqual(current, snapshot))
      if (updated) return true
      const current = await index.get(identity, identity.serviceReference)
      return !!current?.withdrawalReference && isDeepStrictEqual(identityOf(current.service), identity)
    },
    resolve,
  }
}
