import {randomUUID} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'
import type {Firestore} from '@google-cloud/firestore'
import type {InvoiceDeliveryDirectory, VerifiedInvoiceSender} from './addressed-invoice-intake.js'
import {createFirestoreProtectedDocumentIndex, type ProtectedDocumentIndexKeys} from './firestore-protected-document-index.js'
import type {WorkforceActor} from './index.js'

type Owner = Readonly<Pick<WorkforceActor, 'tenantId' | 'organizationReference'>>
type FilingAssignment = Required<Pick<WorkforceActor, 'employeeReference' | 'assignmentReference'>>
type FilingRoute = FilingAssignment & Pick<VerifiedInvoiceSender, 'capabilities'>
type RouteDecision = Readonly<{
  recipientReference: string
  owner: Owner
  filing: FilingRoute | null
  decisionReference: string
  expectedRevision: string | null
}>
type StoredRoute = RouteDecision & Readonly<{revision: string}>

export type InvoiceDestinationAuthority = Readonly<{
  /** Check the current recipient controller decision for this exact route and predecessor. */
  authorizeChange(command: RouteDecision): Promise<boolean>
  /** Resolve the current verified organization independently of any sender. */
  resolveVerifiedOrganization(recipientReference: string): Promise<Owner | undefined>
  /** Obtain the current assignment for the recipient's filing account. */
  resolveFilingAssignment(identity: Owner & FilingAssignment): Promise<WorkforceActor | undefined>
}>

function isReference(value: unknown): value is string {
  return typeof value === 'string' && /^[^\s\p{Cc}]{1,256}$/u.test(value)
}

function ownerOf({tenantId, organizationReference}: Owner): Owner {
  return {tenantId, organizationReference}
}

function decisionOf({recipientReference, owner, filing, decisionReference, expectedRevision}: RouteDecision): RouteDecision {
  return {recipientReference, owner, filing, decisionReference, expectedRevision}
}

/** Protected directory for receiving invoices from independently verified senders. */
export function createFirestoreInvoiceDestinations(
  firestore: Pick<Firestore, 'collection' | 'runTransaction'>,
  prefix: string,
  keys: ProtectedDocumentIndexKeys,
  authority: InvoiceDestinationAuthority,
) {
  const index = createFirestoreProtectedDocumentIndex<undefined, StoredRoute>(firestore, prefix, keys, {
    collection: 'invoice_destinations', domain: 'antifraud.invoice-destinations.v1',
    scope: () => [], entryId: row => row.recipientReference, pageSize: 1,
    invalidCursor: () => new Error('Invalid invoice destination cursor.'),
  })

  async function currentFiling(command: RouteDecision): Promise<WorkforceActor | undefined> {
    const {owner, filing, recipientReference} = command
    if (!filing) return undefined
    const verified = await authority.resolveVerifiedOrganization(recipientReference)
    if (!verified || !isDeepStrictEqual(ownerOf(verified), owner)) return undefined
    const {employeeReference, assignmentReference} = filing
    const live = await authority.resolveFilingAssignment({...owner, employeeReference, assignmentReference})
    if (!live?.active || !isDeepStrictEqual(ownerOf(live), owner) || live.employeeReference !== employeeReference
      || live.assignmentReference !== assignmentReference || !live.groupReferences?.length
      || !live.groupReferences.every(isReference) || !Array.isArray(live.capabilities)) return undefined
    const capabilities = filing.capabilities.filter(capability => live.capabilities.includes(capability))
    return capabilities.length ? {
      ...owner, employeeReference, assignmentReference, active: true,
      groupReferences: [...live.groupReferences], capabilities,
    } : undefined
  }

  const resolveVerifiedRecipient: InvoiceDeliveryDirectory['resolveVerifiedRecipient'] = async recipientReference => {
    if (!isReference(recipientReference)) return undefined
    const route = await index.get(undefined, recipientReference)
    if (!route?.filing || !await authority.authorizeChange(structuredClone(decisionOf(route)))) return undefined
    const actor = await currentFiling(route)
    if (actor && isDeepStrictEqual(await index.get(undefined, recipientReference), route)) return {recipientReference, actor}
  }

  return {
    async change(input: RouteDecision): Promise<string | undefined> {
      const {recipientReference, filing, decisionReference, expectedRevision} = input
      const owner = ownerOf(input.owner)
      if (![recipientReference, decisionReference, owner.tenantId, owner.organizationReference].every(isReference)
        || (expectedRevision !== null && !isReference(expectedRevision))
        || (filing !== null && (![filing.employeeReference, filing.assignmentReference].every(isReference)
          || !Array.isArray(filing.capabilities) || !filing.capabilities.length
          || filing.capabilities.some(value => value !== 'confidential-artifact:write' && value !== 'linked-document:register')))) {
        throw new TypeError('Invalid invoice destination decision.')
      }
      const command = {recipientReference, owner, decisionReference, expectedRevision, filing: filing && {
        employeeReference: filing.employeeReference, assignmentReference: filing.assignmentReference,
        capabilities: [...new Set(filing.capabilities)].sort(),
      }}
      const current = await index.get(undefined, recipientReference)
      if ((current && !isDeepStrictEqual(current.owner, owner)) || (!current && !filing)
        || !await authority.authorizeChange(structuredClone(command))) return undefined
      if (current && isDeepStrictEqual(decisionOf(current), command)) return current.revision
      if ((current?.revision ?? null) !== expectedRevision || (filing && !await currentFiling(command))) return undefined
      const revision = randomUUID()
      const updated = await index.replaceIf(undefined, {...command, revision}, existing => isDeepStrictEqual(existing, current))
      if (updated) return updated.revision
      const repeated = await index.get(undefined, recipientReference)
      if (repeated && isDeepStrictEqual(decisionOf(repeated), command)) return repeated.revision
    },
    resolveVerifiedRecipient,
  }
}
